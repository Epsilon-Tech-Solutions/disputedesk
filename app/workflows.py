"""Core DisputeDesk workflows: ingestion, reconciliation, queues, Shopify evidence update, manual submission."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import timedelta
from typing import Any

from app.audit import record_audit_event
from app.config import AppConfig
from app.db import TenantScopedDB, parse_json_field
from app.evidence import collect_and_evaluate_dispute_evidence
from app.files import purge_expired_evidence_files
from app.reminders import dispatch_due_reminders, schedule_dispute_reminders
from app.shopify_adapter import (
    MissingScopeError,
    ShopAccessRevokedError,
    ShopifyGraphQLAdapter,
    ShopifyRateLimitError,
    ShopifyTimeoutError,
    ShopifyTransientError,
    revoke_or_uninstall_shop,
)
from app.timezone_utils import parse_iso_utc, to_utc_iso, utc_now, utc_now_iso


def upsert_order_from_shopify_payload(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    shop_id: str,
    order_payload: dict[str, Any],
) -> dict[str, Any]:
    """Persist order, fulfillments, and tracking events without storing PAN/CVV."""
    shopify_order_id = str(order_payload["shopify_order_id"])
    now_iso = utc_now_iso()

    existing = conn.execute(
        "SELECT id FROM orders WHERE shop_id = ? AND shopify_order_id = ?",
        (shop_id, shopify_order_id),
    ).fetchone()
    order_id = existing["id"] if existing else f"ord_{uuid.uuid4().hex[:14]}"

    line_items_json = json.dumps(order_payload.get("line_items") or [])
    refunds_json = json.dumps(order_payload.get("refunds") or [])
    raw_ref = f"shopify:order:{shopify_order_id}"

    if existing:
        conn.execute(
            """
            UPDATE orders
            SET order_name = ?, customer_name = ?, customer_email = ?,
                shipping_address_summary = ?, billing_address_summary = ?,
                avs_result_code = ?, cvv_match_code = ?,
                total_amount_cents = ?, currency = ?, financial_status = ?,
                fulfillment_status = ?, line_items_json = ?, refunds_json = ?,
                policy_accepted_at = COALESCE(?, policy_accepted_at),
                policy_acceptance_source = COALESCE(?, policy_acceptance_source),
                updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (
                order_payload.get("order_name", f"#{shopify_order_id}"),
                order_payload.get("customer_name", "Customer"),
                order_payload.get("customer_email", "unknown@example.com"),
                order_payload.get("shipping_address_summary"),
                order_payload.get("billing_address_summary"),
                order_payload.get("avs_result_code"),
                order_payload.get("cvv_match_code"),
                int(order_payload.get("total_amount_cents", 0)),
                order_payload.get("currency", "USD"),
                order_payload.get("financial_status", "paid"),
                order_payload.get("fulfillment_status", "unfulfilled"),
                line_items_json,
                refunds_json,
                order_payload.get("policy_accepted_at"),
                order_payload.get("policy_acceptance_source"),
                order_payload.get("updated_at") or now_iso,
                order_id,
                tenant_id,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO orders (
                id, tenant_id, shop_id, shopify_order_id, order_name,
                customer_name, customer_email, shipping_address_summary, billing_address_summary,
                avs_result_code, cvv_match_code, total_amount_cents, currency,
                financial_status, fulfillment_status, line_items_json, refunds_json,
                order_created_at, policy_accepted_at, policy_acceptance_source,
                raw_source_ref, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                order_id,
                tenant_id,
                shop_id,
                shopify_order_id,
                order_payload.get("order_name", f"#{shopify_order_id}"),
                order_payload.get("customer_name", "Customer"),
                order_payload.get("customer_email", "unknown@example.com"),
                order_payload.get("shipping_address_summary"),
                order_payload.get("billing_address_summary"),
                order_payload.get("avs_result_code"),
                order_payload.get("cvv_match_code"),
                int(order_payload.get("total_amount_cents", 0)),
                order_payload.get("currency", "USD"),
                order_payload.get("financial_status", "paid"),
                order_payload.get("fulfillment_status", "unfulfilled"),
                line_items_json,
                refunds_json,
                order_payload.get("order_created_at") or now_iso,
                order_payload.get("policy_accepted_at"),
                order_payload.get("policy_acceptance_source"),
                raw_ref,
                now_iso,
                order_payload.get("updated_at") or now_iso,
            ),
        )

    for ful in order_payload.get("fulfillments") or []:
        upsert_fulfillment_payload(conn, tenant_id=tenant_id, shop_id=shop_id, order_id=order_id, ful_payload=ful)

    return dict(conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone())


def upsert_fulfillment_payload(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    shop_id: str,
    order_id: str,
    ful_payload: dict[str, Any],
) -> dict[str, Any]:
    """Upsert a fulfillment and its chronological carrier tracking events."""
    sfid = str(ful_payload["shopify_fulfillment_id"])
    now_iso = utc_now_iso()
    existing = conn.execute(
        "SELECT id FROM fulfillments WHERE shop_id = ? AND shopify_fulfillment_id = ?",
        (shop_id, sfid),
    ).fetchone()
    ful_id = existing["id"] if existing else f"ful_{uuid.uuid4().hex[:14]}"

    if existing:
        conn.execute(
            """
            UPDATE fulfillments
            SET status = ?, tracking_company = ?, tracking_number = ?,
                tracking_url = ?, shipped_at = COALESCE(?, shipped_at),
                delivered_at = COALESCE(?, delivered_at)
            WHERE id = ? AND tenant_id = ?
            """,
            (
                ful_payload.get("status", "success"),
                ful_payload.get("tracking_company"),
                ful_payload.get("tracking_number"),
                ful_payload.get("tracking_url"),
                ful_payload.get("shipped_at"),
                ful_payload.get("delivered_at"),
                ful_id,
                tenant_id,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO fulfillments (
                id, tenant_id, shop_id, order_id, shopify_fulfillment_id,
                status, tracking_company, tracking_number, tracking_url,
                shipped_at, delivered_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ful_id,
                tenant_id,
                shop_id,
                order_id,
                sfid,
                ful_payload.get("status", "success"),
                ful_payload.get("tracking_company"),
                ful_payload.get("tracking_number"),
                ful_payload.get("tracking_url"),
                ful_payload.get("shipped_at"),
                ful_payload.get("delivered_at"),
                ful_payload.get("created_at") or now_iso,
            ),
        )

    for ev in ful_payload.get("tracking_events") or []:
        seid = str(ev["shopify_event_id"])
        conn.execute(
            """
            INSERT INTO tracking_events (
                id, tenant_id, fulfillment_id, shopify_event_id,
                status, message, location, happened_at, timezone, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fulfillment_id, shopify_event_id) DO UPDATE SET
                status = excluded.status,
                message = excluded.message,
                location = excluded.location,
                happened_at = excluded.happened_at
            """,
            (
                f"trk_{uuid.uuid4().hex[:14]}",
                tenant_id,
                ful_id,
                seid,
                ev.get("status", "in_transit"),
                ev.get("message", "Tracking scan"),
                ev.get("location"),
                ev["happened_at"],
                ev.get("timezone") or "UTC",
                ev.get("source") or f"shopify:fulfillment:{sfid}",
            ),
        )
    return dict(conn.execute("SELECT * FROM fulfillments WHERE id = ?", (ful_id,)).fetchone())


def upsert_dispute_from_shopify_payload(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    shop: dict[str, Any],
    payload: dict[str, Any],
    fetch_order_via_api: bool = True,
    fault_override: str | None = None,
) -> dict[str, Any]:
    """Ingest or update a dispute idempotently, handling missing orders and out-of-order events."""
    shopify_dispute_id = str(payload["shopify_dispute_id"])
    shopify_order_id = str(payload["shopify_order_id"]) if payload.get("shopify_order_id") else None
    incoming_updated_at = payload.get("updated_at") or utc_now_iso()
    now_iso = utc_now_iso()

    # Check if inline order payload provided or local order exists or fetch via GraphQL
    order_row = None
    if payload.get("order_payload"):
        order_row = upsert_order_from_shopify_payload(
            conn, tenant_id=tenant_id, shop_id=shop["id"], order_payload=payload["order_payload"]
        )
    elif shopify_order_id:
        existing_order = conn.execute(
            "SELECT * FROM orders WHERE tenant_id = ? AND shop_id = ? AND shopify_order_id = ?",
            (tenant_id, shop["id"], shopify_order_id),
        ).fetchone()
        if existing_order:
            order_row = dict(existing_order)
        elif fetch_order_via_api and shop["status"] == "connected":
            adapter = ShopifyGraphQLAdapter(conn, config)
            try:
                fetched_order = adapter.fetch_order_by_id(
                    shop, shopify_order_id, fault_override=fault_override
                )
                if fetched_order:
                    order_row = upsert_order_from_shopify_payload(
                        conn, tenant_id=tenant_id, shop_id=shop["id"], order_payload=fetched_order
                    )
            except (ShopAccessRevokedError, MissingScopeError, ShopifyTransientError):
                # Never discard the dispute if order lookup fails; fall through to unresolved_order
                order_row = None

    order_id = order_row["id"] if order_row else None
    link_status = "linked" if order_id else "unresolved_order"

    existing = conn.execute(
        "SELECT * FROM disputes WHERE shop_id = ? AND shopify_dispute_id = ?",
        (shop["id"], shopify_dispute_id),
    ).fetchone()

    store_tz = payload.get("store_timezone") or shop["timezone"] or "UTC"

    if existing:
        dispute_id = existing["id"]
        # Out-of-order guard: don't regress status/due_date if an older event arrived late
        prev_ts = existing["last_event_updated_at"]
        is_stale_event = bool(prev_ts and parse_iso_utc(incoming_updated_at) < parse_iso_utc(prev_ts))

        if is_stale_event:
            # Still resolve missing order link if newly found
            if existing["link_status"] == "unresolved_order" and order_id:
                conn.execute(
                    "UPDATE disputes SET order_id = ?, link_status = 'linked', updated_at = ? WHERE id = ?",
                    (order_id, now_iso, dispute_id),
                )
        else:
            new_wf = existing["workflow_state"]
            # Reconcile only if merchant already finalized in Shopify Admin upstream
            if payload.get("submitted_in_admin_upstream") and new_wf != "submitted_in_shopify_admin":
                new_wf = "submitted_in_shopify_admin"
            conn.execute(
                """
                UPDATE disputes
                SET shopify_order_id = COALESCE(?, shopify_order_id),
                    order_id = COALESCE(?, order_id),
                    link_status = CASE WHEN COALESCE(?, order_id) IS NOT NULL THEN 'linked' ELSE 'unresolved_order' END,
                    amount_cents = ?, currency = ?, reason = ?, status = ?,
                    workflow_state = ?, due_at_utc = ?, store_timezone = ?,
                    last_event_updated_at = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ?
                """,
                (
                    shopify_order_id,
                    order_id,
                    order_id,
                    int(payload.get("amount_cents", existing["amount_cents"])),
                    payload.get("currency", existing["currency"]),
                    payload.get("reason", existing["reason"]),
                    payload.get("status", existing["status"]),
                    new_wf,
                    payload.get("due_at_utc", existing["due_at_utc"]),
                    store_tz,
                    incoming_updated_at,
                    now_iso,
                    dispute_id,
                    tenant_id,
                ),
            )
    else:
        dispute_id = f"dsp_{uuid.uuid4().hex[:14]}"
        init_wf = (
            "submitted_in_shopify_admin"
            if payload.get("submitted_in_admin_upstream")
            else "needs_review"
        )
        conn.execute(
            """
            INSERT INTO disputes (
                id, tenant_id, shop_id, shopify_dispute_id, shopify_dispute_gid,
                shopify_order_id, order_id, link_status, amount_cents, currency,
                reason, status, workflow_state, due_at_utc, store_timezone,
                initiated_at_utc, shopify_evidence_gid, last_event_updated_at,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dispute_id,
                tenant_id,
                shop["id"],
                shopify_dispute_id,
                payload.get("shopify_dispute_gid") or f"gid://shopify/ShopifyPaymentsDispute/{shopify_dispute_id}",
                shopify_order_id,
                order_id,
                link_status,
                int(payload.get("amount_cents", 0)),
                payload.get("currency", shop["currency"] or "USD"),
                payload.get("reason", "GENERAL"),
                payload.get("status", "needs_response"),
                init_wf,
                payload["due_at_utc"],
                store_tz,
                payload.get("initiated_at_utc") or now_iso,
                payload.get("shopify_evidence_gid")
                or f"gid://shopify/ShopifyPaymentsDisputeEvidence/{shopify_dispute_id}",
                incoming_updated_at,
                now_iso,
                now_iso,
            ),
        )
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            actor_user_id=None,
            actor_email="shopify_sync@disputedesk",
            action="dispute.ingested",
            resource_type="dispute",
            resource_id=dispute_id,
            details={
                "shopify_dispute_id": shopify_dispute_id,
                "link_status": link_status,
                "reason": payload.get("reason", "GENERAL"),
            },
        )

    collect_and_evaluate_dispute_evidence(conn, tenant_id=tenant_id, dispute_id=dispute_id)
    schedule_dispute_reminders(conn, tenant_id=tenant_id, dispute_id=dispute_id)
    return dict(conn.execute("SELECT * FROM disputes WHERE id = ?", (dispute_id,)).fetchone())


def sync_shop_disputes(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    shop_id: str,
    fault_override: str | None = None,
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    page_size: int = 2,
) -> dict[str, Any]:
    """Run GraphQL paginated sync for a connected shop."""
    tdb = TenantScopedDB(conn, tenant_id)
    shop = dict(tdb.require_by_id("shops", shop_id))
    adapter = ShopifyGraphQLAdapter(conn, config)
    now_iso = utc_now_iso()

    try:
        nodes, attempts, cost_history = adapter.fetch_all_disputes_paginated(
            shop, page_size=page_size, fault_override=fault_override, max_attempts=3
        )
    except (ShopAccessRevokedError, MissingScopeError, ShopifyTransientError) as exc:
        conn.execute(
            "UPDATE shops SET last_sync_status = 'error', last_error = ? WHERE id = ? AND tenant_id = ?",
            (str(exc), shop_id, tenant_id),
        )
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email or "scheduler@disputedesk",
            action="shop.sync_failed",
            resource_type="shop",
            resource_id=shop_id,
            details={"error_type": type(exc).__name__, "error": str(exc)},
        )
        raise

    synced_dispute_ids = []
    for node in nodes:
        d = upsert_dispute_from_shopify_payload(
            conn,
            config,
            tenant_id=tenant_id,
            shop=shop,
            payload=node,
            fetch_order_via_api=True,
            fault_override=fault_override if fault_override == "partial_data" else None,
        )
        synced_dispute_ids.append(d["id"])

    conn.execute(
        """
        UPDATE shops
        SET last_sync_at = ?, last_sync_status = 'ok', last_error = NULL
        WHERE id = ? AND tenant_id = ?
        """,
        (now_iso, shop_id, tenant_id),
    )
    conn.execute(
        """
        INSERT INTO shopify_sync_cursors (id, tenant_id, shop_id, resource_type, cursor_value, last_synced_at, last_status)
        VALUES (?, ?, ?, 'disputes', ?, ?, 'ok')
        ON CONFLICT(shop_id, resource_type) DO UPDATE SET
            cursor_value = excluded.cursor_value,
            last_synced_at = excluded.last_synced_at,
            last_status = 'ok'
        """,
        (f"cur_{uuid.uuid4().hex[:12]}", tenant_id, shop_id, str(len(nodes)), now_iso),
    )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email or "scheduler@disputedesk",
        action="shop.synced",
        resource_type="shop",
        resource_id=shop_id,
        details={
            "disputes_synced": len(synced_dispute_ids),
            "attempts": attempts,
            "cost_pages": len(cost_history),
        },
    )
    return {
        "shop_id": shop_id,
        "disputes_synced": len(synced_dispute_ids),
        "dispute_ids": synced_dispute_ids,
        "attempts": attempts,
        "cost_history": cost_history,
        "synced_at": now_iso,
    }


def link_unresolved_order_manually(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    dispute_id: str,
    shopify_order_id: str,
    user_id: str,
    user_email: str,
) -> dict[str, Any]:
    """Manually link an unresolved dispute to an order from local DB or Shopify GraphQL."""
    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    shop = dict(tdb.require_by_id("shops", dispute["shop_id"]))

    order_row = conn.execute(
        "SELECT * FROM orders WHERE tenant_id = ? AND shop_id = ? AND shopify_order_id = ?",
        (tenant_id, shop["id"], shopify_order_id.strip()),
    ).fetchone()

    order_dict = dict(order_row) if order_row else None
    if not order_dict:
        adapter = ShopifyGraphQLAdapter(conn, config)
        fetched = adapter.fetch_order_by_id(shop, shopify_order_id.strip())
        if not fetched:
            raise LookupError(f"Order '{shopify_order_id}' not found in Shopify or local store records")
        order_dict = upsert_order_from_shopify_payload(
            conn, tenant_id=tenant_id, shop_id=shop["id"], order_payload=fetched
        )

    now_iso = utc_now_iso()
    conn.execute(
        """
        UPDATE disputes
        SET shopify_order_id = ?, order_id = ?, link_status = 'linked', updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (order_dict["shopify_order_id"], order_dict["id"], now_iso, dispute_id, tenant_id),
    )
    summary = collect_and_evaluate_dispute_evidence(conn, tenant_id=tenant_id, dispute_id=dispute_id)

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="dispute.order_linked",
        resource_type="dispute",
        resource_id=dispute_id,
        details={"order_id": order_dict["id"], "shopify_order_id": order_dict["shopify_order_id"]},
    )
    return summary


def build_shopify_evidence_preview(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    dispute_id: str,
) -> dict[str, str]:
    """Build proposed Shopify disputeEvidenceUpdate field values strictly from verified/uploaded sources."""
    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    order = (
        dict(tdb.get_by_id("orders", dispute["order_id"]))
        if dispute.get("order_id")
        else None
    )
    fulfillments = (
        [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM fulfillments WHERE tenant_id = ? AND order_id = ? ORDER BY created_at ASC",
                (tenant_id, order["id"]),
            ).fetchall()
        ]
        if order
        else []
    )
    items = [
        dict(r)
        for r in conn.execute(
            """
            SELECT * FROM evidence_items
            WHERE tenant_id = ? AND dispute_id = ? AND included_for_shopify_update = 1
              AND status IN ('verified_source', 'merchant_uploaded', 'needs_review')
            ORDER BY priority_rank ASC
            """,
            (tenant_id, dispute_id),
        ).fetchall()
    ]

    fields: dict[str, str] = {}
    if order:
        fields["customerEmailAddress"] = order["customer_email"]
        parts = order["customer_name"].split(" ", 1)
        fields["customerFirstName"] = parts[0]
        if len(parts) > 1:
            fields["customerLastName"] = parts[1]
        if order.get("shipping_address_summary"):
            fields["shippingAddress"] = order["shipping_address_summary"]

    if fulfillments:
        primary = fulfillments[0]
        if primary.get("tracking_number"):
            fields["shippingTrackingNumber"] = primary["tracking_number"]
        if primary.get("tracking_company"):
            fields["shippingCarrier"] = primary["tracking_company"]
        if primary.get("shipped_at"):
            fields["shippingDate"] = primary["shipped_at"]

    # Map policy/comms/summary fields strictly citing source_ref
    for it in items:
        fname = it.get("shopify_field_name")
        if fname == "refundPolicyDisclosure" and fname not in fields:
            fields[fname] = f"[{it['source_ref']}] {it['factual_description']}"
        elif fname == "cancellationPolicyDisclosure" and fname not in fields:
            fields[fname] = f"[{it['source_ref']}] {it['factual_description']}"
        elif fname == "cancellationRebuttal" and fname not in fields:
            fields[fname] = f"[{it['source_ref']}] {it['factual_description']}"
        elif fname == "customerCommunication":
            existing_cc = fields.get("customerCommunication", "")
            line = f"[{it['source_ref']}] {it['factual_description']}"
            fields["customerCommunication"] = (existing_cc + "\n" + line).strip()

    narrative_lines = [
        f"Source-backed summary for {dispute['shopify_dispute_id']} ({dispute['reason']}):"
    ]
    for idx, it in enumerate(items, start=1):
        narrative_lines.append(f"{idx}. [{it['status']}] {it['title']} ({it['source_ref']}): {it['factual_description']}")
    fields["uncategorizedText"] = "\n".join(narrative_lines)
    return fields


def confirm_and_push_shopify_evidence_update(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    dispute_id: str,
    user_id: str,
    user_email: str,
    selected_fields: dict[str, str],
    confirm_reviewed: bool,
    fault_override: str | None = None,
) -> dict[str, Any]:
    """Push ONLY user-reviewed & confirmed fields to Shopify disputeEvidenceUpdate mutation.

    NEVER marks dispute as submitted_in_shopify_admin.
    """
    if not confirm_reviewed:
        raise ValueError(
            "Operator must explicitly confirm that selected evidence fields were reviewed before updating Shopify"
        )

    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    shop = dict(tdb.require_by_id("shops", dispute["shop_id"]))

    if dispute["workflow_state"] == "submitted_in_shopify_admin":
        raise ValueError("Dispute is already marked submitted in Shopify Admin")

    adapter = ShopifyGraphQLAdapter(conn, config)
    response = adapter.dispute_evidence_update(
        shop,
        dispute,
        evidence_input=selected_fields,
        fault_override=fault_override,
    )

    now_iso = utc_now_iso()
    if response.get("status") == "updated_in_shopify":
        conn.execute(
            """
            UPDATE disputes
            SET workflow_state = 'updated_in_shopify',
                shopify_last_updated_at = ?,
                shopify_last_response_json = ?,
                updated_at = ?
            WHERE id = ? AND tenant_id = ?
            """,
            (now_iso, json.dumps(response), now_iso, dispute_id, tenant_id),
        )
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            actor_user_id=user_id,
            actor_email=user_email,
            action="dispute.shopify_evidence_updated",
            resource_type="dispute",
            resource_id=dispute_id,
            details={
                "updated_fields": sorted(selected_fields.keys()),
                "submitted_to_card_network": False,
                "manual_admin_submission_required": True,
            },
        )
    else:
        conn.execute(
            "UPDATE disputes SET shopify_last_response_json = ?, updated_at = ? WHERE id = ? AND tenant_id = ?",
            (json.dumps(response), now_iso, dispute_id, tenant_id),
        )
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            actor_user_id=user_id,
            actor_email=user_email,
            action="dispute.shopify_update_ambiguous_reconciled",
            resource_type="dispute",
            resource_id=dispute_id,
            details={"response_status": response.get("status")},
        )
    return response


def confirm_manual_shopify_admin_submission(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    dispute_id: str,
    user_id: str,
    user_email: str,
    confirm_submitted_in_shopify_admin: bool,
    reference_note: str = "",
) -> dict[str, Any]:
    """Record explicit user-attributed confirmation that the merchant submitted in Shopify Admin."""
    if not confirm_submitted_in_shopify_admin:
        raise ValueError(
            "Explicit confirmation is required: merchant must confirm final submission in Shopify Admin"
        )

    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    now_iso = utc_now_iso()

    conn.execute(
        """
        UPDATE disputes
        SET workflow_state = 'submitted_in_shopify_admin',
            status = CASE WHEN status = 'needs_response' THEN 'under_review' ELSE status END,
            submitted_in_admin_at = ?,
            submitted_confirmed_by_user_id = ?,
            submission_reference_note = ?,
            finalized_at = ?,
            updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (now_iso, user_id, reference_note.strip()[:250], now_iso, now_iso, dispute_id, tenant_id),
    )
    conn.execute(
        "UPDATE reminders SET status = 'cancelled' WHERE tenant_id = ? AND dispute_id = ? AND status = 'pending'",
        (tenant_id, dispute_id),
    )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="dispute.submission_confirmed_by_user",
        resource_type="dispute",
        resource_id=dispute_id,
        details={
            "confirmed_by_user_id": user_id,
            "confirmed_by_email": user_email,
            "submitted_in_admin_at": now_iso,
            "reference_note": reference_note.strip()[:250],
        },
    )
    return dict(tdb.require_by_id("disputes", dispute_id))


# ---------------------------------------------------------------------------
# Durable Job Queue, Dead-Letter Queue, and Scheduled Reconciliation
# ---------------------------------------------------------------------------

def enqueue_job(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    shop_id: str | None,
    job_type: str,
    payload: dict[str, Any],
    max_attempts: int = 3,
) -> str:
    job_id = f"job_{uuid.uuid4().hex[:14]}"
    now_iso = utc_now_iso()
    conn.execute(
        """
        INSERT INTO job_queue (
            id, tenant_id, shop_id, job_type, payload_json, status,
            attempts, max_attempts, next_run_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?)
        """,
        (job_id, tenant_id, shop_id, job_type, json.dumps(payload), max_attempts, now_iso, now_iso, now_iso),
    )
    return job_id


def process_job_queue(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str | None = None,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Process due jobs, applying exponential backoff on transient failures and DLQ when exhausted."""
    cutoff = now_iso or utc_now_iso()
    sql = "SELECT * FROM job_queue WHERE status = 'pending' AND next_run_at <= ?"
    params: list[Any] = [cutoff]
    if tenant_id:
        sql += " AND tenant_id = ?"
        params.append(tenant_id)
    sql += " ORDER BY created_at ASC LIMIT 25"

    jobs = conn.execute(sql, params).fetchall()
    completed = 0
    retried = 0
    dead_lettered = 0

    for job in jobs:
        attempts = int(job["attempts"]) + 1
        payload = parse_json_field(job["payload_json"], {})
        conn.execute(
            "UPDATE job_queue SET status = 'running', attempts = ?, updated_at = ? WHERE id = ?",
            (attempts, cutoff, job["id"]),
        )
        try:
            _execute_single_job(conn, config, dict(job), payload)
            conn.execute(
                "UPDATE job_queue SET status = 'completed', last_error = NULL, updated_at = ? WHERE id = ?",
                (utc_now_iso(), job["id"]),
            )
            completed += 1
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            if attempts >= int(job["max_attempts"]):
                conn.execute(
                    "UPDATE job_queue SET status = 'dead_letter', last_error = ?, updated_at = ? WHERE id = ?",
                    (err_msg, utc_now_iso(), job["id"]),
                )
                dlq_id = f"dlq_{uuid.uuid4().hex[:14]}"
                conn.execute(
                    """
                    INSERT INTO dead_letter_jobs (
                        id, tenant_id, shop_id, original_job_id, job_type,
                        payload_json, attempts, error_message, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dlq_id,
                        job["tenant_id"],
                        job["shop_id"],
                        job["id"],
                        job["job_type"],
                        job["payload_json"],
                        attempts,
                        err_msg,
                        utc_now_iso(),
                    ),
                )
                record_audit_event(
                    conn,
                    tenant_id=job["tenant_id"],
                    actor_user_id=None,
                    actor_email="worker@disputedesk",
                    action="job.dead_lettered",
                    resource_type="dead_letter_job",
                    resource_id=dlq_id,
                    details={"job_type": job["job_type"], "error": err_msg},
                )
                dead_lettered += 1
            else:
                backoff_secs = 2 ** attempts
                next_run = to_utc_iso(utc_now() + timedelta(seconds=backoff_secs))
                conn.execute(
                    "UPDATE job_queue SET status = 'pending', next_run_at = ?, last_error = ?, updated_at = ? WHERE id = ?",
                    (next_run, err_msg, utc_now_iso(), job["id"]),
                )
                retried += 1

    return {"completed": completed, "retried": retried, "dead_lettered": dead_lettered}


def _execute_single_job(
    conn: sqlite3.Connection, config: AppConfig, job: dict[str, Any], payload: dict[str, Any]
) -> None:
    jtype = job["job_type"]
    tid = job["tenant_id"]
    sid = job["shop_id"]
    if jtype == "sync_shop":
        sync_shop_disputes(
            conn,
            config,
            tenant_id=tid,
            shop_id=sid,
            fault_override=payload.get("fault_override"),
        )
    elif jtype == "process_webhook_dispute":
        shop = dict(TenantScopedDB(conn, tid).require_by_id("shops", sid))
        upsert_dispute_from_shopify_payload(
            conn,
            config,
            tenant_id=tid,
            shop=shop,
            payload=payload["dispute_payload"],
            fetch_order_via_api=True,
            fault_override=payload.get("fault_override"),
        )
    elif jtype == "process_webhook_order":
        upsert_order_from_shopify_payload(
            conn,
            tenant_id=tid,
            shop_id=sid,
            order_payload=payload["order_payload"],
        )
        # Re-link any unresolved disputes matching this order
        oid = str(payload["order_payload"]["shopify_order_id"])
        order_row = conn.execute(
            "SELECT id FROM orders WHERE tenant_id = ? AND shop_id = ? AND shopify_order_id = ?",
            (tid, sid, oid),
        ).fetchone()
        if order_row:
            matching_disputes = conn.execute(
                "SELECT id FROM disputes WHERE tenant_id = ? AND shop_id = ? AND shopify_order_id = ?",
                (tid, sid, oid),
            ).fetchall()
            for d in matching_disputes:
                conn.execute(
                    "UPDATE disputes SET order_id = ?, link_status = 'linked', updated_at = ? WHERE id = ?",
                    (order_row["id"], utc_now_iso(), d["id"]),
                )
                collect_and_evaluate_dispute_evidence(conn, tenant_id=tid, dispute_id=d["id"])
    elif jtype == "process_webhook_fulfillment":
        ord_sid = str(payload.get("shopify_order_id", ""))
        order_row = conn.execute(
            "SELECT id FROM orders WHERE tenant_id = ? AND shop_id = ? AND shopify_order_id = ?",
            (tid, sid, ord_sid),
        ).fetchone()
        if not order_row:
            raise LookupError(f"Order {ord_sid} not yet present for fulfillment webhook")
        upsert_fulfillment_payload(
            conn,
            tenant_id=tid,
            shop_id=sid,
            order_id=order_row["id"],
            ful_payload=payload["fulfillment_payload"],
        )
        matching_disputes = conn.execute(
            "SELECT id FROM disputes WHERE tenant_id = ? AND order_id = ?",
            (tid, order_row["id"]),
        ).fetchall()
        for d in matching_disputes:
            collect_and_evaluate_dispute_evidence(conn, tenant_id=tid, dispute_id=d["id"])
    elif jtype == "process_app_uninstalled":
        revoke_or_uninstall_shop(
            conn,
            config,
            tenant_id=tid,
            shop_id=sid,
            reason="app_uninstalled_webhook",
            purge_immediately=bool(payload.get("purge_immediately", False)),
        )
    else:
        raise ValueError(f"Unknown job_type: {jtype}")


def retry_dead_letter_job(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    dlq_id: str,
    user_id: str,
    user_email: str,
) -> dict[str, Any]:
    tdb = TenantScopedDB(conn, tenant_id)
    dlq = dict(tdb.require_by_id("dead_letter_jobs", dlq_id))
    payload = parse_json_field(dlq["payload_json"], {})
    # Clear fault override on operator manual retry unless explicitly kept
    payload.pop("fault_override", None)
    new_job_id = enqueue_job(
        conn,
        tenant_id=tenant_id,
        shop_id=dlq["shop_id"],
        job_type=dlq["job_type"],
        payload=payload,
        max_attempts=3,
    )
    conn.execute(
        "UPDATE dead_letter_jobs SET resolved_at = ? WHERE id = ? AND tenant_id = ?",
        (utc_now_iso(), dlq_id, tenant_id),
    )
    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="job.dlq_retried",
        resource_type="dead_letter_job",
        resource_id=dlq_id,
        details={"new_job_id": new_job_id},
    )
    return process_job_queue(conn, config, tenant_id=tenant_id)


def run_scheduled_reconciliation_tick(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str | None = None,
    sync_connected_shops: bool = True,
) -> dict[str, Any]:
    """Run one deterministic tick of queue worker, shop reconciliation, reminders, and retention purge."""
    queue_stats = process_job_queue(conn, config, tenant_id=tenant_id)

    synced_shops = 0
    sync_errors = 0
    if sync_connected_shops:
        sql = "SELECT id, tenant_id FROM shops WHERE status = 'connected'"
        params: list[Any] = []
        if tenant_id:
            sql += " AND tenant_id = ?"
            params.append(tenant_id)
        for s in conn.execute(sql, params).fetchall():
            try:
                sync_shop_disputes(conn, config, tenant_id=s["tenant_id"], shop_id=s["id"])
                synced_shops += 1
            except Exception:
                sync_errors += 1

    sent_reminders = dispatch_due_reminders(conn, tenant_id=tenant_id)
    purged_files = purge_expired_evidence_files(conn, config, tenant_id=tenant_id)

    return {
        "queue": queue_stats,
        "synced_shops": synced_shops,
        "sync_errors": sync_errors,
        "reminders_sent": len(sent_reminders),
        "files_purged": purged_files,
        "ran_at": utc_now_iso(),
    }
