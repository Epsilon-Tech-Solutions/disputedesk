"""SQLite database management, tenant-scoped DB accessor, and encrypted backup/restore."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from app.config import AppConfig, SCHEMA_PATH
from app.security import decrypt_bytes, encrypt_bytes
from app.timezone_utils import utc_now_iso


def get_connection(config: AppConfig) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys enabled."""
    conn = sqlite3.connect(str(config.db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    return conn


@contextmanager
def db_session(config: AppConfig) -> Iterator[sqlite3.Connection]:
    """Context manager opening a SQLite transaction and closing cleanly."""
    conn = get_connection(config)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(config: AppConfig) -> None:
    """Initialize SQLite schema if missing."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = get_connection(config)
    try:
        conn.executescript("PRAGMA journal_mode = WAL;\n" + schema_sql)
        conn.commit()
    finally:
        conn.close()


def db_is_seeded(config: AppConfig) -> bool:
    """Check whether database schema exists and has seeded tenants."""
    if not config.db_path.exists():
        return False
    conn = get_connection(config)
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='tenants'"
        ).fetchone()
        if not row:
            return False
        cnt = conn.execute("SELECT COUNT(*) AS c FROM tenants").fetchone()["c"]
        return int(cnt) > 0
    finally:
        conn.close()


class TenantAccessError(PermissionError):
    """Raised when a tenant-scoped database access violates tenant isolation."""


class TenantScopedDB:
    """Enforces tenant_id filtering at the database-access layer."""

    ALLOWED_TABLES = frozenset(
        {
            "shops",
            "orders",
            "fulfillments",
            "tracking_events",
            "disputes",
            "evidence_items",
            "evidence_files",
            "policy_snapshots",
            "evidence_packets",
            "shopify_sync_cursors",
            "webhook_events",
            "reminders",
            "email_outbox",
            "job_queue",
            "dead_letter_jobs",
            "audit_events",
            "tenant_user_roles",
        }
    )

    def __init__(self, conn: sqlite3.Connection, tenant_id: str) -> None:
        if not tenant_id:
            raise TenantAccessError("tenant_id is required for tenant-scoped queries")
        self.conn = conn
        self.tenant_id = tenant_id

    def get_by_id(self, table: str, record_id: str) -> sqlite3.Row | None:
        if table not in self.ALLOWED_TABLES:
            raise ValueError(f"Unsupported tenant table: {table}")
        return self.conn.execute(
            f"SELECT * FROM {table} WHERE id = ? AND tenant_id = ?",
            (record_id, self.tenant_id),
        ).fetchone()

    def require_by_id(self, table: str, record_id: str) -> sqlite3.Row:
        row = self.get_by_id(table, record_id)
        if row is None:
            raise TenantAccessError(f"{table} record {record_id} not found for tenant")
        return row

    def list_where(
        self,
        table: str,
        where_clause: str = "",
        params: tuple[Any, ...] = (),
        order_by: str = "",
    ) -> list[sqlite3.Row]:
        if table not in self.ALLOWED_TABLES:
            raise ValueError(f"Unsupported tenant table: {table}")
        sql = f"SELECT * FROM {table} WHERE tenant_id = ?"
        if where_clause:
            sql += f" AND ({where_clause})"
        if order_by:
            sql += f" ORDER BY {order_by}"
        return self.conn.execute(sql, (self.tenant_id, *params)).fetchall()


def create_encrypted_backup(config: AppConfig, label: str = "manual") -> dict[str, Any]:
    """Create a consistent SQLite backup and encrypt it with the master key."""
    config.backups_dir.mkdir(parents=True, exist_ok=True)
    backup_id = f"bkp_{uuid.uuid4().hex[:12]}"
    out_path = config.backups_dir / f"{backup_id}_{label}.ddbak"

    with tempfile.NamedTemporaryFile(suffix=".db", delete=True) as tmp:
        src = get_connection(config)
        dst = sqlite3.connect(tmp.name)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        raw_db_bytes = Path(tmp.name).read_bytes()

    encrypted = encrypt_bytes(config.master_key, raw_db_bytes, aad="disputedesk-backup")
    out_path.write_bytes(encrypted)
    return {
        "backup_id": backup_id,
        "path": str(out_path),
        "filename": out_path.name,
        "plaintext_bytes": len(raw_db_bytes),
        "encrypted_bytes": len(encrypted),
        "created_at": utc_now_iso(),
    }


def restore_encrypted_backup(
    config: AppConfig,
    backup_path: Path,
    target_db_path: Path | None = None,
) -> Path:
    """Decrypt and restore an encrypted SQLite backup to target_db_path (or config.db_path)."""
    blob = Path(backup_path).read_bytes()
    raw_db_bytes = decrypt_bytes(config.master_key, blob, aad="disputedesk-backup")
    dest = target_db_path or config.db_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".db", delete=True) as tmp:
        Path(tmp.name).write_bytes(raw_db_bytes)
        src = sqlite3.connect(tmp.name)
        dst = sqlite3.connect(str(dest))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
    return dest


def rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]


def parse_json_field(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default
