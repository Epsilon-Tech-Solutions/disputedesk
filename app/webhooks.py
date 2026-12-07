"""Shopify webhook receiver: raw-body HMAC verification, deduplication, replay protection, and queueing."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timedelta
from typing import Any

from app.audit import record_audit_event
from app.config import AppConfig
from app.security import compute_shopify_webhook_hmac, decrypt_secret, verify_shopify_webhook_hmac
from app.timezone_utils import parse_iso_utc, to_utc_iso, utc_now, utc_now_iso
from app.workflows import enqueue_job, process_job_queue


def _header_ci(headers: dict[str, str], name: str) -> str | None:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def receive_shopify_webhook(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    raw_body: bytes,
    headers: dict[str, str],
    process_immediately: bool = True,
    now_utc: datetime | None = None,
) -> tuple[int, dict[str, Any]]:
    """Validate HMAC on raw bytes, enforce deduplication and replay protection, and durably queue."""
    now = now_utc or utc_now()
    now_iso = to_utc_iso(now)

    topic = (_header_ci(headers, "X-Shopify-Topic") or "").strip()
    shop_domain = (_header_ci(headers, "X-Shopify-Shop-Domain") or "").strip().lower()
    webhook_event_id = (_header_ci(headers, "X-Shopify-Webhook-Id") or "").strip()
    hmac_header = _header_ci(headers, "X-Shopify-Hmac-Sha256")
    triggered_at_hdr = _header_ci(headers, "X-Shopify-Triggered-At")

    if not topic or not shop_domain or not webhook_event_id:
        return 400, {
            "status": "bad_request",
            "error": "Missing required Shopify webhook headers (Topic, Shop-Domain, Webhook-Id)",
        }

    shop_row = conn.execute("SELECT * FROM shops WHERE shop_domain = ?", (shop_domain,)).fetchone()
    tenant_id = shop_row["tenant_id"] if shop_row else None
    shop_id = shop_row["id"] if shop_row else None

    secret = config.shopify_client_secret
    if shop_row and shop_row["webhook_secret_encrypted"]:
        try:
            secret = decrypt_secret(
                config.master_key, shop_row["webhook_secret_encrypted"], aad=f"wh:{shop_domain}"
            )
        except Exception:
            secret = config.shopify_client_secret

    payload_sha = hashlib.sha256(raw_body).hexdigest()
    raw_text = raw_body.decode("utf-8", errors="replace")

    # 1. Constant-time raw-body HMAC verification
    if not verify_shopify_webhook_hmac(secret, raw_body, hmac_header):
        rej_id = f"whe_{uuid.uuid4().hex[:14]}"
        # Ensure unique webhook_event_id suffix if attacker sends colliding ID with bad HMAC
        stored_event_id = f"badhmac:{rej_id}:{webhook_event_id}"
        conn.execute(
            """
            INSERT INTO webhook_events (
                id, tenant_id, shop_id, webhook_event_id, topic, hmac_valid,
                payload_sha256, payload_json, event_timestamp_utc, status,
                error_message, received_at
            ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, 'rejected_invalid_hmac', ?, ?)
            """,
            (
                rej_id,
                tenant_id,
                shop_id,
                stored_event_id,
                topic,
                payload_sha,
                raw_text[:8000],
                triggered_at_hdr,
                "HMAC-SHA256 signature verification failed",
                now_iso,
            ),
        )
        if tenant_id:
            record_audit_event(
                conn,
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email="webhook_receiver",
                action="webhook.rejected_invalid_hmac",
                resource_type="webhook_event",
                resource_id=rej_id,
                details={"topic": topic, "shop_domain": shop_domain, "webhook_event_id": webhook_event_id},
            )
        return 401, {"status": "rejected_invalid_hmac", "error": "Invalid webhook HMAC signature"}

    # 2. Deduplication by webhook_event_id
    existing = conn.execute(
        "SELECT id, status FROM webhook_events WHERE webhook_event_id = ?", (webhook_event_id,)
    ).fetchone()
    if existing:
        if tenant_id:
            record_audit_event(
                conn,
                tenant_id=tenant_id,
                actor_user_id=None,
                actor_email="webhook_receiver",
                action="webhook.duplicate_ignored",
                resource_type="webhook_event",
                resource_id=existing["id"],
                details={"webhook_event_id": webhook_event_id, "topic": topic},
            )
        return 200, {
            "status": "duplicate_ignored",
            "webhook_event_id": webhook_event_id,
            "original_status": existing["status"],
        }

    # 3. Replay window protection using X-Shopify-Triggered-At
    if triggered_at_hdr:
        try:
            trig_dt = parse_iso_utc(triggered_at_hdr)
            age_seconds = (now - trig_dt).total_seconds()
            if age_seconds > config.webhook_replay_window_seconds:
                rep_id = f"whe_{uuid.uuid4().hex[:14]}"
                conn.execute(
                    """
                    INSERT INTO webhook_events (
                        id, tenant_id, shop_id, webhook_event_id, topic, hmac_valid,
                        payload_sha256, payload_json, event_timestamp_utc, status,
                        error_message, received_at
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 'rejected_replay', ?, ?)
                    """,
                    (
                        rep_id,
                        tenant_id,
                        shop_id,
                        webhook_event_id,
                        topic,
                        payload_sha,
                        raw_text[:8000],
                        triggered_at_hdr,
                        f"Webhook timestamp expired ({int(age_seconds)}s > {config.webhook_replay_window_seconds}s window)",
                        now_iso,
                    ),
                )
                if tenant_id:
                    record_audit_event(
                        conn,
                        tenant_id=tenant_id,
                        actor_user_id=None,
                        actor_email="webhook_receiver",
                        action="webhook.rejected_replay",
                        resource_type="webhook_event",
                        resource_id=rep_id,
                        details={"webhook_event_id": webhook_event_id, "age_seconds": int(age_seconds)},
                    )
                return 409, {
                    "status": "rejected_replay",
                    "error": "Webhook timestamp outside replay protection window",
                    "webhook_event_id": webhook_event_id,
                }
        except ValueError:
            return 400, {"status": "bad_request", "error": "Invalid X-Shopify-Triggered-At timestamp"}

    try:
        payload_obj = json.loads(raw_text)
    except json.JSONDecodeError:
        return 400, {"status": "bad_request", "error": "Malformed JSON payload"}

    if not shop_row:
        return 404, {"status": "unknown_shop", "error": f"Shop '{shop_domain}' is not registered"}

    # 4. Durably persist and queue event
    whe_id = f"whe_{uuid.uuid4().hex[:14]}"
    conn.execute(
        """
        INSERT INTO webhook_events (
            id, tenant_id, shop_id, webhook_event_id, topic, hmac_valid,
            payload_sha256, payload_json, event_timestamp_utc, status, received_at
        ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 'queued', ?)
        """,
        (
            whe_id,
            tenant_id,
            shop_id,
            webhook_event_id,
            topic,
            payload_sha,
            json.dumps(payload_obj),
            triggered_at_hdr or now_iso,
            now_iso,
        ),
    )

    job_id = None
    fault_override = payload_obj.get("_sim_fault")
    if topic in {"disputes/create", "disputes/update"}:
        job_id = enqueue_job(
            conn,
            tenant_id=tenant_id,
            shop_id=shop_id,
            job_type="process_webhook_dispute",
            payload={"dispute_payload": payload_obj, "fault_override": fault_override},
        )
    elif topic in {"orders/create", "orders/updated"}:
        job_id = enqueue_job(
            conn,
            tenant_id=tenant_id,
            shop_id=shop_id,
            job_type="process_webhook_order",
            payload={"order_payload": payload_obj},
        )
    elif topic in {"fulfillments/create", "fulfillments/update"}:
        job_id = enqueue_job(
            conn,
            tenant_id=tenant_id,
            shop_id=shop_id,
            job_type="process_webhook_fulfillment",
            payload={
                "shopify_order_id": payload_obj.get("shopify_order_id"),
                "fulfillment_payload": payload_obj,
            },
        )
    elif topic == "app/uninstalled":
        job_id = enqueue_job(
            conn,
            tenant_id=tenant_id,
            shop_id=shop_id,
            job_type="process_app_uninstalled",
            payload={"purge_immediately": bool(payload_obj.get("purge_immediately", False))},
        )
    else:
        conn.execute(
            "UPDATE webhook_events SET status = 'processed', processed_at = ? WHERE id = ?",
            (now_iso, whe_id),
        )
        return 200, {"status": "ignored_unsupported_topic", "webhook_event_id": webhook_event_id}

    if process_immediately:
        res = process_job_queue(conn, config, tenant_id=tenant_id)
        job_row = conn.execute("SELECT status, last_error FROM job_queue WHERE id = ?", (job_id,)).fetchone()
        if job_row and job_row["status"] == "completed":
            conn.execute(
                "UPDATE webhook_events SET status = 'processed', processed_at = ? WHERE id = ?",
                (utc_now_iso(), whe_id),
            )
            final_status = "processed"
        elif job_row and job_row["status"] == "dead_letter":
            conn.execute(
                "UPDATE webhook_events SET status = 'dead_letter', error_message = ? WHERE id = ?",
                (job_row["last_error"], whe_id),
            )
            final_status = "dead_letter"
        else:
            final_status = "queued_retry"
        return 200, {
            "status": final_status,
            "webhook_record_id": whe_id,
            "webhook_event_id": webhook_event_id,
            "job_id": job_id,
            "queue_result": res,
        }

    return 202, {
        "status": "queued",
        "webhook_record_id": whe_id,
        "webhook_event_id": webhook_event_id,
        "job_id": job_id,
    }


def simulate_webhook_scenario(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    shop_id: str,
    scenario: str,
    actor_user_id: str,
    actor_email: str,
    custom_event_id: str | None = None,
    custom_order_id: str | None = None,
) -> dict[str, Any]:
    """Build and dispatch realistic signed/tampered webhook scenarios from the UI Simulator."""
    shop = conn.execute(
        "SELECT * FROM shops WHERE id = ? AND tenant_id = ?", (shop_id, tenant_id)
    ).fetchone()
    if not shop:
        raise PermissionError("Shop not found for tenant")

    secret = config.shopify_client_secret
    if shop["webhook_secret_encrypted"]:
        secret = decrypt_secret(
            config.master_key, shop["webhook_secret_encrypted"], aad=f"wh:{shop['shop_domain']}"
        )

    now = utc_now()
    now_iso = to_utc_iso(now)
    triggered_at = now_iso
    event_id = custom_event_id or f"wh_sim_{uuid.uuid4().hex[:12]}"
    topic = "disputes/create"
    bad_hmac = False

    if scenario == "new_dispute_with_order":
        ord_id = custom_order_id or f"ord_sim_{uuid.uuid4().hex[:6]}"
        dsp_id = f"dp_sim_{uuid.uuid4().hex[:6]}"
        payload: dict[str, Any] = {
            "shopify_dispute_id": dsp_id,
            "shopify_order_id": ord_id,
            "amount_cents": 14900,
            "currency": shop["currency"],
            "reason": "PRODUCT_NOT_RECEIVED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=5)),
            "initiated_at_utc": to_utc_iso(now - timedelta(hours=6)),
            "updated_at": now_iso,
            "order_payload": {
                "shopify_order_id": ord_id,
                "order_name": f"#SIM-{ord_id[-4:].upper()}",
                "customer_name": "Jordan Mercer",
                "customer_email": "jordan.mercer@example.com",
                "shipping_address_summary": "410 Congress Ave, Austin, TX 78701, US",
                "billing_address_summary": "410 Congress Ave, Austin, TX 78701, US",
                "avs_result_code": "Y",
                "cvv_match_code": "M",
                "total_amount_cents": 14900,
                "currency": shop["currency"],
                "financial_status": "paid",
                "fulfillment_status": "fulfilled",
                "order_created_at": to_utc_iso(now - timedelta(days=9)),
                "line_items": [{"title": "Canvas Field Jacket", "quantity": 1, "sku": "CFJ-NVY-M"}],
                "refunds": [],
                "fulfillments": [
                    {
                        "shopify_fulfillment_id": f"ful_{ord_id}",
                        "status": "success",
                        "tracking_company": "UPS",
                        "tracking_number": f"1Z999AA10{uuid.uuid4().hex[:6].upper()}",
                        "shipped_at": to_utc_iso(now - timedelta(days=8)),
                        "delivered_at": to_utc_iso(now - timedelta(days=4)),
                        "tracking_events": [
                            {
                                "shopify_event_id": f"ev1_{ord_id}",
                                "status": "in_transit",
                                "message": "Departed Carrier Facility",
                                "location": "Dallas, TX",
                                "happened_at": to_utc_iso(now - timedelta(days=6)),
                            },
                            {
                                "shopify_event_id": f"ev2_{ord_id}",
                                "status": "delivered",
                                "message": "Delivered - Front Porch",
                                "location": "Austin, TX",
                                "happened_at": to_utc_iso(now - timedelta(days=4)),
                            },
                        ],
                    }
                ],
            },
        }
    elif scenario == "missing_order_dispute":
        dsp_id = f"dp_unres_{uuid.uuid4().hex[:6]}"
        ord_id = custom_order_id or f"missing_ord_{uuid.uuid4().hex[:6]}"
        payload = {
            "shopify_dispute_id": dsp_id,
            "shopify_order_id": ord_id,
            "amount_cents": 8850,
            "currency": shop["currency"],
            "reason": "FRAUDULENT",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=6)),
            "initiated_at_utc": now_iso,
            "updated_at": now_iso,
        }
    elif scenario == "duplicate_last_event":
        last_ev = conn.execute(
            """
            SELECT * FROM webhook_events
            WHERE tenant_id = ? AND shop_id = ? AND hmac_valid = 1 AND status = 'processed'
            ORDER BY received_at DESC LIMIT 1
            """,
            (tenant_id, shop_id),
        ).fetchone()
        if not last_ev:
            raise LookupError("No previously processed valid webhook event found to duplicate")
        event_id = last_ev["webhook_event_id"]
        topic = last_ev["topic"]
        payload = json.loads(last_ev["payload_json"])
    elif scenario == "stale_replay":
        triggered_at = to_utc_iso(now - timedelta(minutes=20))
        payload = {
            "shopify_dispute_id": f"dp_replay_{uuid.uuid4().hex[:6]}",
            "shopify_order_id": "ord_replay",
            "amount_cents": 5000,
            "currency": shop["currency"],
            "reason": "GENERAL",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=4)),
            "updated_at": triggered_at,
        }
    elif scenario == "invalid_hmac":
        bad_hmac = True
        payload = {
            "shopify_dispute_id": f"dp_bad_{uuid.uuid4().hex[:6]}",
            "amount_cents": 9900,
            "currency": shop["currency"],
            "reason": "FRAUDULENT",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=4)),
        }
    elif scenario == "out_of_order_update":
        topic = "disputes/update"
        dsp_id = f"dp_ooo_{uuid.uuid4().hex[:6]}"
        ord_id = custom_order_id or f"ord_ooo_{uuid.uuid4().hex[:5]}"
        # Simulate disputes/update arriving BEFORE disputes/create and without order in DB yet
        payload = {
            "shopify_dispute_id": dsp_id,
            "shopify_order_id": ord_id,
            "amount_cents": 19500,
            "currency": shop["currency"],
            "reason": "PRODUCT_NOT_RECEIVED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=3)),
            "initiated_at_utc": to_utc_iso(now - timedelta(hours=2)),
            "updated_at": now_iso,
        }
    elif scenario == "app_uninstalled":
        topic = "app/uninstalled"
        payload = {"shop_domain": shop["shop_domain"], "purge_immediately": False}
    else:
        raise ValueError(f"Unknown simulator scenario: {scenario}")

    raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = "tampered_invalid_hmac==" if bad_hmac else compute_shopify_webhook_hmac(secret, raw_bytes)
    headers = {
        "X-Shopify-Topic": topic,
        "X-Shopify-Shop-Domain": shop["shop_domain"],
        "X-Shopify-Webhook-Id": event_id,
        "X-Shopify-Hmac-Sha256": sig,
        "X-Shopify-Triggered-At": triggered_at,
    }
    status_code, result = receive_shopify_webhook(
        conn, config, raw_body=raw_bytes, headers=headers, process_immediately=True, now_utc=now
    )
    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="simulator.webhook_dispatched",
        resource_type="shop",
        resource_id=shop_id,
        details={"scenario": scenario, "http_status": status_code, "result_status": result.get("status")},
    )
    return {
        "scenario": scenario,
        "http_status": status_code,
        "topic": topic,
        "webhook_event_id": event_id,
        "hmac_signature": sig,
        "response": result,
    }
