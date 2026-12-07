"""Deterministic evidence collection, reason-ordered categorization, and integrity checks."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from typing import Any

from app.audit import record_audit_event
from app.db import TenantScopedDB, parse_json_field
from app.timezone_utils import format_dual_timezone, parse_iso_utc, utc_now_iso

# Priority maps by Shopify dispute reason: lower integer = higher priority (strongest evidence first)
REASON_PRIORITY_MAP: dict[str, dict[str, int]] = {
    "PRODUCT_NOT_RECEIVED": {
        "delivery_confirmation": 10,
        "fulfillment_record": 20,
        "customer_communication": 30,
        "policy_disclosure": 40,
        "order_context": 50,
        "refund_record": 60,
    },
    "CREDIT_NOT_PROCESSED": {
        "refund_record": 10,
        "policy_disclosure": 20,
        "customer_communication": 30,
        "delivery_confirmation": 40,
        "fulfillment_record": 45,
        "order_context": 50,
    },
    "FRAUDULENT": {
        "order_context": 10,
        "delivery_confirmation": 20,
        "fulfillment_record": 25,
        "customer_communication": 30,
        "policy_disclosure": 40,
        "refund_record": 60,
    },
    "PRODUCT_UNACCEPTABLE": {
        "customer_communication": 10,
        "policy_disclosure": 20,
        "order_context": 30,
        "delivery_confirmation": 40,
        "fulfillment_record": 45,
        "refund_record": 50,
    },
    "SUBSCRIPTION_CANCELED": {
        "policy_disclosure": 10,
        "customer_communication": 20,
        "refund_record": 30,
        "order_context": 40,
        "delivery_confirmation": 50,
        "fulfillment_record": 55,
    },
    "GENERAL": {
        "delivery_confirmation": 15,
        "refund_record": 20,
        "customer_communication": 30,
        "policy_disclosure": 40,
        "fulfillment_record": 45,
        "order_context": 50,
    },
}

RECOMMENDED_POLICY_BY_REASON: dict[str, str] = {
    "PRODUCT_NOT_RECEIVED": "shipping",
    "CREDIT_NOT_PROCESSED": "refund",
    "FRAUDULENT": "terms",
    "PRODUCT_UNACCEPTABLE": "refund",
    "SUBSCRIPTION_CANCELED": "cancellation",
    "GENERAL": "refund",
}

CATEGORY_SHOPIFY_FIELD: dict[str, str] = {
    "delivery_confirmation": "shippingTrackingNumber",
    "fulfillment_record": "shippingDate",
    "order_context": "customerEmailAddress",
    "customer_communication": "customerCommunication",
    "policy_disclosure": "refundPolicyDisclosure",
    "refund_record": "cancellationRebuttal",
}


def get_category_priority(reason: str, category: str) -> int:
    mapping = REASON_PRIORITY_MAP.get(reason, REASON_PRIORITY_MAP["GENERAL"])
    return mapping.get(category, 70)


def collect_and_evaluate_dispute_evidence(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    dispute_id: str,
) -> dict[str, Any]:
    """Deterministically collect source records, evaluate quality/contradictions, and save items.

    - Never fabricates evidence or alters original timestamps.
    - Never labels uploaded screenshots/files as verified_source.
    - Preserves operator-uploaded items (is_auto_collected = 0).
    """
    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    reason = dispute["reason"] or "GENERAL"
    store_tz = dispute["store_timezone"] or "UTC"
    now_iso = utc_now_iso()

    # Clear previously auto-collected items so deterministic evaluation reflects current source state
    conn.execute(
        "DELETE FROM evidence_items WHERE tenant_id = ? AND dispute_id = ? AND is_auto_collected = 1",
        (tenant_id, dispute_id),
    )

    # Re-evaluate priority ranks on existing merchant-uploaded items
    manual_items = conn.execute(
        "SELECT * FROM evidence_items WHERE tenant_id = ? AND dispute_id = ? AND is_auto_collected = 0",
        (tenant_id, dispute_id),
    ).fetchall()
    for m in manual_items:
        new_rank = get_category_priority(reason, m["category"])
        conn.execute(
            "UPDATE evidence_items SET priority_rank = ?, updated_at = ? WHERE id = ?",
            (new_rank, now_iso, m["id"]),
        )

    def insert_auto_item(
        *,
        category: str,
        title: str,
        factual_description: str,
        relevance_reason: str,
        source_type: str,
        source_ref: str,
        observed_at_utc: str | None,
        status: str,
        policy_snapshot_id: str | None = None,
        shopify_field_name: str | None = None,
    ) -> None:
        item_id = f"evi_{uuid.uuid4().hex[:14]}"
        rank = get_category_priority(reason, category)
        include_shopify = 1 if status in {"verified_source", "merchant_uploaded"} else 0
        conn.execute(
            """
            INSERT INTO evidence_items (
                id, tenant_id, dispute_id, category, priority_rank, title,
                factual_description, relevance_reason, source_type, source_ref,
                evidence_file_id, policy_snapshot_id, observed_at_utc, observed_timezone,
                status, shopify_field_name, include_in_packet, included_for_shopify_update,
                is_auto_collected, created_by_user_id, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, 1, ?, 1, NULL, ?, ?)
            """,
            (
                item_id,
                tenant_id,
                dispute_id,
                category,
                rank,
                title,
                factual_description,
                relevance_reason,
                source_type,
                source_ref,
                policy_snapshot_id,
                observed_at_utc,
                store_tz,
                status,
                shopify_field_name or CATEGORY_SHOPIFY_FIELD.get(category, "uncategorizedText"),
                include_shopify,
                now_iso,
                now_iso,
            ),
        )

    order = None
    if dispute.get("order_id"):
        order_row = tdb.get_by_id("orders", dispute["order_id"])
        order = dict(order_row) if order_row else None

    if not order or dispute["link_status"] == "unresolved_order":
        insert_auto_item(
            category="order_context",
            title="Linked Shopify Order Missing (Unresolved Link)",
            factual_description=(
                f"Dispute references Shopify order ID '{dispute.get('shopify_order_id') or 'unknown'}', "
                "but no matching order record has been retrieved from Shopify yet."
            ),
            relevance_reason="Order record is required to substantiate customer identity, line items, and fulfillment.",
            source_type="system_check",
            source_ref=f"dispute:{dispute['shopify_dispute_id']}:unresolved_order",
            observed_at_utc=dispute["initiated_at_utc"],
            status="missing",
        )
        insert_auto_item(
            category="delivery_confirmation",
            title="Delivery & Fulfillment Tracking Missing",
            factual_description="Cannot retrieve fulfillment or carrier tracking until linked order is resolved.",
            relevance_reason="Carrier tracking and delivery timestamps are critical proof against non-receipt claims.",
            source_type="system_check",
            source_ref=f"dispute:{dispute['shopify_dispute_id']}:missing_delivery",
            observed_at_utc=None,
            status="missing",
        )
    else:
        # 1. Order Context
        line_items = parse_json_field(order["line_items_json"], [])
        item_summary = ", ".join(
            f"{li.get('quantity', 1)}x {li.get('title', 'Item')} ({li.get('sku') or 'no-sku'})"
            for li in line_items
        ) or "No line items recorded"
        amount_display = f"{order['total_amount_cents'] / 100:.2f} {order['currency']}"
        risk_parts = []
        if order.get("avs_result_code"):
            risk_parts.append(f"AVS={order['avs_result_code']}")
        if order.get("cvv_match_code"):
            risk_parts.append(f"CVV_check={order['cvv_match_code']}")
        risk_note = f" Payment verification signals: {', '.join(risk_parts)}." if risk_parts else ""

        insert_auto_item(
            category="order_context",
            title=f"Shopify Order {order['order_name']} & Line Items",
            factual_description=(
                f"Order {order['order_name']} placed by {order['customer_name']} ({order['customer_email']}) "
                f"for {amount_display}. Items: {item_summary}. "
                f"Shipping address: {order.get('shipping_address_summary') or 'Not provided'}. "
                f"Financial status: {order['financial_status']}, fulfillment status: {order['fulfillment_status']}."
                f"{risk_note}"
            ),
            relevance_reason="Establishes legitimate purchase details, customer contact, and shipping destination.",
            source_type="shopify_order",
            source_ref=order["raw_source_ref"],
            observed_at_utc=order["order_created_at"],
            status="verified_source",
            shopify_field_name="customerEmailAddress",
        )

        # 2. Fulfillments & Tracking Events
        fulfillments = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM fulfillments WHERE tenant_id = ? AND order_id = ? ORDER BY created_at ASC",
                (tenant_id, order["id"]),
            ).fetchall()
        ]
        if not fulfillments:
            insert_auto_item(
                category="delivery_confirmation",
                title="Fulfillment & Tracking Missing",
                factual_description=(
                    f"Order {order['order_name']} currently has no fulfillment or carrier tracking records in Shopify."
                ),
                relevance_reason="Missing shipment/delivery proof creates high risk for delivery or fraud disputes.",
                source_type="system_check",
                source_ref=f"order:{order['shopify_order_id']}:no_fulfillment",
                observed_at_utc=None,
                status="missing",
            )
        else:
            dispute_init_dt = parse_iso_utc(dispute["initiated_at_utc"])
            for ful in fulfillments:
                events = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM tracking_events WHERE tenant_id = ? AND fulfillment_id = ? ORDER BY happened_at ASC",
                        (tenant_id, ful["id"]),
                    ).fetchall()
                ]
                tracking_num = ful.get("tracking_number") or "none"
                carrier = ful.get("tracking_company") or "Unknown Carrier"

                # Fulfillment dispatch record
                ful_status = "verified_source" if ful.get("shipped_at") else "needs_review"
                if ful.get("shipped_at") and ful.get("delivered_at"):
                    if parse_iso_utc(ful["shipped_at"]) > parse_iso_utc(ful["delivered_at"]):
                        ful_status = "contradictory"
                ship_desc = (
                    f"Fulfillment {ful['shopify_fulfillment_id']} via {carrier} "
                    f"(tracking: {tracking_num}, status: {ful['status']}). "
                    f"Shipped at: {ful.get('shipped_at') or 'unrecorded'}."
                )
                if ful_status == "contradictory":
                    ship_desc += " CONTRADICTION: Shipped timestamp occurs after recorded delivery timestamp."
                insert_auto_item(
                    category="fulfillment_record",
                    title=f"Fulfillment Dispatch ({carrier} {tracking_num})",
                    factual_description=ship_desc,
                    relevance_reason="Documents merchant dispatch and carrier handoff timeline.",
                    source_type="shopify_fulfillment",
                    source_ref=f"shopify:fulfillment:{ful['shopify_fulfillment_id']}",
                    observed_at_utc=ful.get("shipped_at") or ful["created_at"],
                    status=ful_status,
                    shopify_field_name="shippingDate",
                )

                # Delivery confirmation & tracking events
                if not events and not ful.get("delivered_at"):
                    insert_auto_item(
                        category="delivery_confirmation",
                        title=f"Carrier Delivery Scan Missing ({tracking_num})",
                        factual_description=(
                            f"Tracking number {tracking_num} ({carrier}) exists on fulfillment "
                            f"{ful['shopify_fulfillment_id']}, but zero carrier tracking events or delivery confirmations are recorded."
                        ),
                        relevance_reason="Card issuers require carrier delivery confirmation rather than label creation alone.",
                        source_type="system_check",
                        source_ref=f"shopify:fulfillment:{ful['shopify_fulfillment_id']}:missing_events",
                        observed_at_utc=ful.get("shipped_at"),
                        status="missing",
                    )
                else:
                    failure_events = [
                        e for e in events if (e["status"] or "").lower() in {"failure", "returned_to_sender", "cancelled"}
                    ]
                    delivered_events = [
                        e for e in events if (e["status"] or "").lower() == "delivered"
                    ]
                    delivered_at = ful.get("delivered_at") or (
                        delivered_events[-1]["happened_at"] if delivered_events else None
                    )
                    timeline_summary = "; ".join(
                        f"{e['happened_at']} [{e['status']}] {e['message']}"
                        + (f" ({e['location']})" if e.get("location") else "")
                        for e in events
                    )
                    if failure_events:
                        del_status = "contradictory"
                        desc = (
                            f"Carrier tracking {tracking_num} ({carrier}) shows delivery exception/return: "
                            f"{timeline_summary}"
                        )
                    elif delivered_at:
                        del_dt = parse_iso_utc(delivered_at)
                        if del_dt > dispute_init_dt:
                            del_status = "contradictory"
                            desc = (
                                f"CONTRADICTION: Carrier delivery ({delivered_at}) occurred AFTER dispute was opened "
                                f"({dispute['initiated_at_utc']}). Events: {timeline_summary}"
                            )
                        else:
                            del_status = "verified_source"
                            desc = (
                                f"Carrier {carrier} tracking {tracking_num} confirmed delivered at {delivered_at}. "
                                f"Events: {timeline_summary}"
                            )
                    else:
                        del_status = "needs_review"
                        desc = (
                            f"Carrier {carrier} tracking {tracking_num} is in transit without final delivery scan. "
                            f"Events: {timeline_summary}"
                        )

                    insert_auto_item(
                        category="delivery_confirmation",
                        title=f"Carrier Tracking Timeline ({carrier} {tracking_num})",
                        factual_description=desc,
                        relevance_reason="Chronological carrier tracking log showing delivery milestone.",
                        source_type="shopify_tracking",
                        source_ref=f"shopify:fulfillment:{ful['shopify_fulfillment_id']}:tracking:{tracking_num}",
                        observed_at_utc=delivered_at or (events[-1]["happened_at"] if events else ful["created_at"]),
                        status=del_status,
                        shopify_field_name="shippingTrackingNumber",
                    )

        # 3. Refund / Credit Records
        refunds = parse_json_field(order.get("refunds_json"), [])
        total_refunded_cents = sum(int(r.get("amount_cents", 0)) for r in refunds)
        if refunds:
            refund_notes = "; ".join(
                f"{r.get('shopify_refund_id', 'ref')}: {r.get('amount_cents', 0)/100:.2f} {order['currency']} at {r.get('created_at')} ({r.get('note') or 'no note'})"
                for r in refunds
            )
            if reason == "CREDIT_NOT_PROCESSED" and total_refunded_cents < int(dispute["amount_cents"]):
                ref_status = "contradictory"
                ref_desc = (
                    f"CONTRADICTION: Recorded refunds total {total_refunded_cents/100:.2f} {order['currency']}, "
                    f"which is less than disputed amount {dispute['amount_cents']/100:.2f} {dispute['currency']}. "
                    f"Records: {refund_notes}"
                )
            else:
                ref_status = "verified_source"
                ref_desc = f"Shopify refund record(s) totaling {total_refunded_cents/100:.2f} {order['currency']}: {refund_notes}"
            insert_auto_item(
                category="refund_record",
                title="Shopify Refund Ledger Record",
                factual_description=ref_desc,
                relevance_reason="Documents whether credit/refund was already issued on the transaction.",
                source_type="shopify_refund",
                source_ref=f"shopify:order:{order['shopify_order_id']}:refunds",
                observed_at_utc=refunds[-1].get("created_at") or order["updated_at"],
                status=ref_status,
                shopify_field_name="cancellationRebuttal",
            )
        elif reason == "CREDIT_NOT_PROCESSED":
            insert_auto_item(
                category="refund_record",
                title="No Shopify Refund Found for Credit-Not-Processed Claim",
                factual_description=(
                    f"Order {order['order_name']} financial status is '{order['financial_status']}' with zero recorded "
                    f"Shopify refunds, conflicting with a refund-issued rebuttal unless store credit/external refund is uploaded."
                ),
                relevance_reason="Direct proof of credit issuance is the primary evidence for CREDIT_NOT_PROCESSED.",
                source_type="system_check",
                source_ref=f"shopify:order:{order['shopify_order_id']}:no_refund",
                observed_at_utc=order["updated_at"],
                status="contradictory",
                shopify_field_name="cancellationRebuttal",
            )

    # 4. Policy Snapshot Evaluation (NEVER retroactively claim customer acceptance if absent)
    target_policy_type = RECOMMENDED_POLICY_BY_REASON.get(reason, "refund")
    policy_rows = conn.execute(
        """
        SELECT * FROM policy_snapshots
        WHERE tenant_id = ? AND shop_id = ? AND policy_type IN (?, 'refund', 'terms')
        ORDER BY CASE WHEN policy_type = ? THEN 0 ELSE 1 END, effective_from DESC
        """,
        (tenant_id, dispute["shop_id"], target_policy_type, target_policy_type),
    ).fetchall()

    if not policy_rows:
        insert_auto_item(
            category="policy_disclosure",
            title=f"{target_policy_type.title()} Policy Snapshot Missing",
            factual_description=(
                f"No versioned {target_policy_type} policy snapshot is captured for this store. "
                "Customer policy acceptance cannot be claimed without an active pre-order snapshot."
            ),
            relevance_reason="Policy disclosure supports refund, cancellation, and shipping terms.",
            source_type="system_check",
            source_ref=f"shop:{dispute['shop_id']}:missing_policy:{target_policy_type}",
            observed_at_utc=None,
            status="missing",
            shopify_field_name="refundPolicyDisclosure",
        )
    else:
        policy = dict(policy_rows[0])
        acceptance_recorded = bool(policy["customer_acceptance_recorded"])
        order_accepted_at = order.get("policy_accepted_at") if order else None
        order_created_at = order["order_created_at"] if order else dispute["initiated_at_utc"]

        eff_dt = parse_iso_utc(policy["effective_from"])
        ord_dt = parse_iso_utc(order_created_at)

        if eff_dt > ord_dt:
            pol_status = "contradictory"
            pol_desc = (
                f"CONTRADICTION: Policy '{policy['title']}' ({policy['version_label']}) effective_from "
                f"{policy['effective_from']} is AFTER order creation ({order_created_at}). "
                "Cannot substantiate pre-purchase disclosure; customer acceptance NOT recorded."
            )
        elif order_accepted_at and acceptance_recorded:
            pol_status = "verified_source"
            pol_desc = (
                f"Policy '{policy['title']}' ({policy['version_label']}, SHA-256 {policy['content_sha256'][:12]}...) "
                f"was effective {policy['effective_from']}. Customer acceptance recorded at {order_accepted_at} "
                f"({order.get('policy_acceptance_source') or policy['acceptance_evidence_note']})."
            )
        else:
            pol_status = "needs_review"
            pol_desc = (
                f"Policy '{policy['title']}' ({policy['version_label']}, SHA-256 {policy['content_sha256'][:12]}...) "
                f"was effective {policy['effective_from']} prior to order. However, checkout acceptance timestamp is "
                "ABSENT in order metadata — DisputeDesk will NOT claim customer acceptance."
            )

        insert_auto_item(
            category="policy_disclosure",
            title=f"Policy Snapshot: {policy['title']} ({policy['version_label']})",
            factual_description=pol_desc,
            relevance_reason="Documents merchant policy text without fabricating checkout acceptance.",
            source_type="policy_snapshot",
            source_ref=f"policy_snapshot:{policy['id']}:sha256:{policy['content_sha256'][:16]}",
            observed_at_utc=policy["captured_at"],
            status=pol_status,
            policy_snapshot_id=policy["id"],
            shopify_field_name=(
                "cancellationPolicyDisclosure"
                if policy["policy_type"] == "cancellation"
                else "refundPolicyDisclosure"
            ),
        )

    # 5. Customer Communication Check (look for manual/uploaded customer comms)
    has_comm = any(m["category"] == "customer_communication" for m in manual_items)
    if not has_comm:
        insert_auto_item(
            category="customer_communication",
            title="Customer Communication & Support Correspondence Missing",
            factual_description=(
                "No customer emails, chat transcripts, or support replies have been uploaded for this dispute yet."
            ),
            relevance_reason="Merchant-customer communication helps demonstrate customer interaction and resolution attempts.",
            source_type="system_check",
            source_ref=f"dispute:{dispute['shopify_dispute_id']}:missing_customer_comms",
            observed_at_utc=None,
            status="missing",
            shopify_field_name="customerCommunication",
        )

    return summarize_dispute_evidence(conn, tenant_id=tenant_id, dispute_id=dispute_id)


def add_uploaded_evidence_item(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    dispute_id: str,
    user_id: str,
    user_email: str,
    category: str,
    title: str,
    factual_description: str,
    relevance_reason: str,
    evidence_file_row: dict[str, Any],
    observed_at_utc: str | None = None,
) -> dict[str, Any]:
    """Attach an uploaded file as a merchant_uploaded evidence item (never verified_source)."""
    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    reason = dispute["reason"] or "GENERAL"
    now_iso = utc_now_iso()
    item_id = f"evi_{uuid.uuid4().hex[:14]}"
    rank = get_category_priority(reason, category)

    conn.execute(
        """
        INSERT INTO evidence_items (
            id, tenant_id, dispute_id, category, priority_rank, title,
            factual_description, relevance_reason, source_type, source_ref,
            evidence_file_id, policy_snapshot_id, observed_at_utc, observed_timezone,
            status, shopify_field_name, include_in_packet, included_for_shopify_update,
            is_auto_collected, created_by_user_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'merchant_upload', ?, ?, NULL, ?, ?, 'merchant_uploaded', ?, 1, 1, 0, ?, ?, ?)
        """,
        (
            item_id,
            tenant_id,
            dispute_id,
            category,
            rank,
            title.strip(),
            factual_description.strip(),
            relevance_reason.strip() or "Merchant-provided external supporting document",
            f"evidence_file:{evidence_file_row['id']}:sha256:{evidence_file_row['sha256_checksum'][:16]}",
            evidence_file_row["id"],
            observed_at_utc or evidence_file_row["uploaded_at"],
            dispute["store_timezone"] or "UTC",
            CATEGORY_SHOPIFY_FIELD.get(category, "uncategorizedText"),
            user_id,
            now_iso,
            now_iso,
        ),
    )

    # Re-evaluate auto items so missing customer_communication slot clears if now satisfied
    collect_and_evaluate_dispute_evidence(conn, tenant_id=tenant_id, dispute_id=dispute_id)

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="evidence.item_added",
        resource_type="evidence_item",
        resource_id=item_id,
        details={
            "dispute_id": dispute_id,
            "category": category,
            "status": "merchant_uploaded",
            "evidence_file_id": evidence_file_row["id"],
        },
    )
    row = conn.execute("SELECT * FROM evidence_items WHERE id = ?", (item_id,)).fetchone()
    return dict(row)


def update_evidence_item(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    dispute_id: str,
    item_id: str,
    user_id: str,
    user_email: str,
    include_in_packet: bool | None = None,
    included_for_shopify_update: bool | None = None,
    status: str | None = None,
    factual_description: str | None = None,
) -> dict[str, Any]:
    """Update operator curation flags on an evidence item with integrity guards.

    Integrity guard: an uploaded file can NEVER be promoted to 'verified_source',
    and auto-collected timestamps are never mutated.
    """
    tdb = TenantScopedDB(conn, tenant_id)
    item = dict(tdb.require_by_id("evidence_items", item_id))
    if item["dispute_id"] != dispute_id:
        raise PermissionError("Evidence item does not belong to dispute")

    new_packet = item["include_in_packet"] if include_in_packet is None else int(bool(include_in_packet))
    new_shopify = (
        item["included_for_shopify_update"]
        if included_for_shopify_update is None
        else int(bool(included_for_shopify_update))
    )
    new_status = item["status"]
    if status is not None:
        if item["source_type"] == "merchant_upload" and status == "verified_source":
            raise ValueError("Merchant-uploaded files cannot be marked as verified_source")
        if status not in {"verified_source", "merchant_uploaded", "needs_review", "missing", "contradictory"}:
            raise ValueError(f"Invalid evidence status: {status}")
        new_status = status

    new_desc = item["factual_description"]
    if factual_description is not None:
        if item["is_auto_collected"] == 1:
            raise ValueError("Auto-collected Shopify source descriptions cannot be altered")
        new_desc = factual_description.strip()

    now_iso = utc_now_iso()
    conn.execute(
        """
        UPDATE evidence_items
        SET include_in_packet = ?, included_for_shopify_update = ?,
            status = ?, factual_description = ?, updated_at = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (new_packet, new_shopify, new_status, new_desc, now_iso, item_id, tenant_id),
    )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="evidence.item_updated",
        resource_type="evidence_item",
        resource_id=item_id,
        details={
            "dispute_id": dispute_id,
            "include_in_packet": bool(new_packet),
            "included_for_shopify_update": bool(new_shopify),
            "status": new_status,
        },
    )
    return dict(tdb.require_by_id("evidence_items", item_id))


def create_policy_snapshot(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    shop_id: str,
    user_id: str,
    user_email: str,
    policy_type: str,
    version_label: str,
    title: str,
    content_text: str,
    source_url: str,
    effective_from: str,
    customer_acceptance_recorded: bool = False,
    acceptance_evidence_note: str = "",
) -> dict[str, Any]:
    """Capture a versioned policy snapshot. Never fabricates customer acceptance."""
    tdb = TenantScopedDB(conn, tenant_id)
    tdb.require_by_id("shops", shop_id)
    if policy_type not in {"refund", "shipping", "cancellation", "terms"}:
        raise ValueError(f"Unsupported policy_type: {policy_type}")
    if customer_acceptance_recorded and not acceptance_evidence_note.strip():
        raise ValueError("Cannot mark customer acceptance recorded without a verifiable evidence note")

    pol_id = f"pol_{uuid.uuid4().hex[:14]}"
    content_sha = hashlib.sha256(content_text.encode("utf-8")).hexdigest()
    now_iso = utc_now_iso()
    note = (
        acceptance_evidence_note.strip()
        if customer_acceptance_recorded
        else "No checkout acceptance timestamp recorded"
    )

    conn.execute(
        """
        INSERT INTO policy_snapshots (
            id, tenant_id, shop_id, policy_type, version_label, title,
            content_text, content_sha256, source_url, captured_at, effective_from,
            customer_acceptance_recorded, acceptance_evidence_note, created_by_user_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            pol_id,
            tenant_id,
            shop_id,
            policy_type,
            version_label.strip(),
            title.strip(),
            content_text.strip(),
            content_sha,
            source_url.strip(),
            now_iso,
            effective_from,
            int(bool(customer_acceptance_recorded)),
            note,
            user_id,
        ),
    )

    # Re-evaluate open disputes for this shop so completeness reflects new snapshot
    shop_disputes = conn.execute(
        "SELECT id FROM disputes WHERE tenant_id = ? AND shop_id = ?", (tenant_id, shop_id)
    ).fetchall()
    for d in shop_disputes:
        collect_and_evaluate_dispute_evidence(conn, tenant_id=tenant_id, dispute_id=d["id"])

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="policy.snapshot_created",
        resource_type="policy_snapshot",
        resource_id=pol_id,
        details={
            "shop_id": shop_id,
            "policy_type": policy_type,
            "version_label": version_label,
            "content_sha256": content_sha,
            "customer_acceptance_recorded": bool(customer_acceptance_recorded),
        },
    )
    row = conn.execute("SELECT * FROM policy_snapshots WHERE id = ?", (pol_id,)).fetchone()
    return dict(row)


def summarize_dispute_evidence(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    dispute_id: str,
) -> dict[str, Any]:
    """Return ordered evidence items, quality counts, contradictions, missing slots, and score."""
    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    store_tz = dispute["store_timezone"] or "UTC"

    rows = conn.execute(
        """
        SELECT * FROM evidence_items
        WHERE tenant_id = ? AND dispute_id = ?
        ORDER BY priority_rank ASC, COALESCE(observed_at_utc, created_at) ASC
        """,
        (tenant_id, dispute_id),
    ).fetchall()

    items: list[dict[str, Any]] = []
    counts = {
        "verified_source": 0,
        "merchant_uploaded": 0,
        "needs_review": 0,
        "missing": 0,
        "contradictory": 0,
    }
    missing_items: list[dict[str, str]] = []
    contradictions: list[dict[str, str]] = []

    for r in rows:
        item = dict(r)
        item["observed_dual_tz"] = format_dual_timezone(item.get("observed_at_utc"), store_tz)
        items.append(item)
        st = item["status"]
        if st in counts:
            counts[st] += 1
        if st == "missing":
            missing_items.append({"category": item["category"], "title": item["title"], "detail": item["factual_description"]})
        if st == "contradictory":
            contradictions.append({"category": item["category"], "title": item["title"], "detail": item["factual_description"]})

    total = len(items)
    covered = counts["verified_source"] + counts["merchant_uploaded"]
    # Partial credit (0.5) for needs_review, penalty for contradictions
    raw_score = ((covered + 0.5 * counts["needs_review"]) / total * 100.0) if total > 0 else 0.0
    if counts["contradictory"] > 0:
        raw_score = max(10.0, raw_score - 15.0 * counts["contradictory"])
    completeness_score = max(0, min(100, int(round(raw_score))))

    return {
        "dispute_id": dispute_id,
        "reason": dispute["reason"],
        "items": items,
        "counts": counts,
        "missing_items": missing_items,
        "contradictions": contradictions,
        "completeness_score": completeness_score,
    }
