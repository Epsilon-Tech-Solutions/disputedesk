"""Append-only audit trail helpers."""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from app.timezone_utils import utc_now_iso


def record_audit_event(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    actor_user_id: str | None,
    actor_email: str | None,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> str:
    """Append an immutable audit event row."""
    event_id = f"aud_{uuid.uuid4().hex[:16]}"
    conn.execute(
        """
        INSERT INTO audit_events (
            id, tenant_id, actor_user_id, actor_email, action,
            resource_type, resource_id, details_json, ip_address, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            tenant_id,
            actor_user_id,
            actor_email,
            action,
            resource_type,
            resource_id,
            json.dumps(details or {}, sort_keys=True),
            ip_address or "127.0.0.1",
            utc_now_iso(),
        ),
    )
    return event_id


def list_audit_events(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    action_filter: str | None = None,
    resource_type: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Query append-only audit events strictly scoped to tenant_id."""
    sql = "SELECT * FROM audit_events WHERE tenant_id = ?"
    params: list[Any] = [tenant_id]
    if action_filter:
        sql += " AND action LIKE ?"
        params.append(f"%{action_filter}%")
    if resource_type:
        sql += " AND resource_type = ?"
        params.append(resource_type)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(int(limit))
    rows = conn.execute(sql, params).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        try:
            item["details"] = json.loads(item.get("details_json") or "{}")
        except json.JSONDecodeError:
            item["details"] = {}
        result.append(item)
    return result
