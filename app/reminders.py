"""Due-date reminder scheduling and simulated email outbox delivery."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime
from typing import Any

from app.audit import record_audit_event
from app.db import parse_json_field
from app.timezone_utils import (
    compute_deadline_countdown,
    compute_reminder_scheduled_utc,
    format_dual_timezone,
    to_utc_iso,
    utc_now,
)


def schedule_dispute_reminders(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    dispute_id: str,
) -> list[dict[str, Any]]:
    """Create or refresh due-date reminders for a dispute according to tenant config."""
    dispute = conn.execute(
        "SELECT * FROM disputes WHERE id = ? AND tenant_id = ?", (dispute_id, tenant_id)
    ).fetchone()
    if not dispute:
        return []

    if dispute["workflow_state"] == "submitted_in_shopify_admin" or dispute["status"] in {"won", "lost", "accepted"}:
        conn.execute(
            "UPDATE reminders SET status = 'cancelled' WHERE tenant_id = ? AND dispute_id = ? AND status = 'pending'",
            (tenant_id, dispute_id),
        )
        return []

    tenant = conn.execute(
        "SELECT reminder_intervals_json FROM tenants WHERE id = ?", (tenant_id,)
    ).fetchone()
    intervals = parse_json_field(
        tenant["reminder_intervals_json"] if tenant else None,
        ["168h", "72h", "24h", "4h"],
    )
    store_tz = dispute["store_timezone"] or "UTC"
    due_at_utc = dispute["due_at_utc"]

    for interval_label in intervals:
        try:
            sched_dt = compute_reminder_scheduled_utc(due_at_utc, str(interval_label), store_tz)
        except ValueError:
            continue
        sched_iso = to_utc_iso(sched_dt)
        existing = conn.execute(
            "SELECT * FROM reminders WHERE dispute_id = ? AND interval_label = ?",
            (dispute_id, str(interval_label)),
        ).fetchone()
        if existing:
            if existing["status"] == "pending":
                conn.execute(
                    "UPDATE reminders SET scheduled_for_utc = ? WHERE id = ?",
                    (sched_iso, existing["id"]),
                )
        else:
            conn.execute(
                """
                INSERT INTO reminders (
                    id, tenant_id, dispute_id, interval_label, scheduled_for_utc, status
                ) VALUES (?, ?, ?, ?, ?, 'pending')
                """,
                (
                    f"rem_{uuid.uuid4().hex[:14]}",
                    tenant_id,
                    dispute_id,
                    str(interval_label),
                    sched_iso,
                ),
            )

    rows = conn.execute(
        "SELECT * FROM reminders WHERE tenant_id = ? AND dispute_id = ? ORDER BY scheduled_for_utc ASC",
        (tenant_id, dispute_id),
    ).fetchall()
    return [dict(r) for r in rows]


def dispatch_due_reminders(
    conn: sqlite3.Connection,
    *,
    tenant_id: str | None = None,
    now_utc: datetime | None = None,
) -> list[dict[str, Any]]:
    """Send all due pending reminders to the simulated email outbox."""
    now = now_utc or utc_now()
    now_iso = to_utc_iso(now)

    sql = """
        SELECT r.*, d.shopify_dispute_id, d.amount_cents, d.currency, d.reason,
               d.due_at_utc, d.store_timezone, d.workflow_state, d.status AS dispute_status,
               s.shop_domain
        FROM reminders r
        JOIN disputes d ON d.id = r.dispute_id
        JOIN shops s ON s.id = d.shop_id
        WHERE r.status = 'pending' AND r.scheduled_for_utc <= ?
          AND s.status = 'connected'
    """
    params: list[Any] = [now_iso]
    if tenant_id:
        sql += " AND r.tenant_id = ?"
        params.append(tenant_id)

    due_rows = conn.execute(sql, params).fetchall()
    sent_emails: list[dict[str, Any]] = []

    for row in due_rows:
        if row["workflow_state"] == "submitted_in_shopify_admin" or row["dispute_status"] in {"won", "lost", "accepted"}:
            conn.execute("UPDATE reminders SET status = 'cancelled' WHERE id = ?", (row["id"],))
            continue

        recipients = conn.execute(
            """
            SELECT u.email FROM users u
            JOIN tenant_user_roles tur ON tur.user_id = u.id
            WHERE tur.tenant_id = ? AND tur.role IN ('owner', 'ops_finance_lead')
            """,
            (row["tenant_id"],),
        ).fetchall()
        recipient_list = ", ".join(r["email"] for r in recipients) or "ops@merchant.local"

        missing_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM evidence_items WHERE tenant_id = ? AND dispute_id = ? AND status = 'missing'",
            (row["tenant_id"], row["dispute_id"]),
        ).fetchone()["c"]
        contra_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM evidence_items WHERE tenant_id = ? AND dispute_id = ? AND status = 'contradictory'",
            (row["tenant_id"], row["dispute_id"]),
        ).fetchone()["c"]

        due_dual = format_dual_timezone(row["due_at_utc"], row["store_timezone"])
        countdown = compute_deadline_countdown(row["due_at_utc"], now_utc=now)
        email_id = f"eml_{uuid.uuid4().hex[:14]}"
        subject = (
            f"[DisputeDesk Reminder - {row['interval_label']}] Dispute {row['shopify_dispute_id']} "
            f"({row['amount_cents']/100:.2f} {row['currency']}) due {due_dual['store_display']}"
        )
        body = (
            f"Store: {row['shop_domain']}\n"
            f"Dispute: {row['shopify_dispute_id']} | Reason: {row['reason']}\n"
            f"Amount: {row['amount_cents']/100:.2f} {row['currency']}\n"
            f"Deadline (Store TZ): {due_dual['store_display']}\n"
            f"Deadline (UTC): {due_dual['utc_display']}\n"
            f"Time remaining: {countdown['label']}\n"
            f"Current workflow state: {row['workflow_state']}\n"
            f"Diagnostics: {missing_cnt} missing evidence slot(s), {contra_cnt} contradiction(s).\n\n"
            "Action required: Review evidence in DisputeDesk, update supported fields via API if ready, "
            "and complete final submission manually in Shopify Admin."
        )

        conn.execute(
            """
            INSERT INTO email_outbox (
                id, tenant_id, recipient_email, subject, body_text,
                email_type, related_dispute_id, sent_at
            ) VALUES (?, ?, ?, ?, ?, 'due_date_reminder', ?, ?)
            """,
            (email_id, row["tenant_id"], recipient_list, subject, body, row["dispute_id"], now_iso),
        )
        conn.execute(
            "UPDATE reminders SET status = 'sent', sent_at = ?, outbox_email_id = ? WHERE id = ?",
            (now_iso, email_id, row["id"]),
        )
        record_audit_event(
            conn,
            tenant_id=row["tenant_id"],
            actor_user_id=None,
            actor_email="scheduler@disputedesk",
            action="reminder.sent",
            resource_type="dispute",
            resource_id=row["dispute_id"],
            details={
                "interval_label": row["interval_label"],
                "outbox_email_id": email_id,
                "recipients": recipient_list,
            },
        )
        sent_emails.append(
            dict(conn.execute("SELECT * FROM email_outbox WHERE id = ?", (email_id,)).fetchone())
        )

    return sent_emails
