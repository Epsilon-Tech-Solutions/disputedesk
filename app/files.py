"""Private local object storage, upload validation, malware scan, signed URLs, and retention purge."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from app.audit import record_audit_event
from app.config import MAX_UPLOAD_BYTES, AppConfig
from app.db import TenantScopedDB
from app.security import create_signed_download_token, verify_signed_download_token
from app.timezone_utils import parse_iso_utc, to_utc_iso, utc_now, utc_now_iso

ALLOWED_FILE_SPECS: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".txt": {"text/plain"},
    ".csv": {"text/csv", "text/plain", "application/csv"},
    ".eml": {"message/rfc822", "text/plain"},
}

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
DANGEROUS_EXT_RE = re.compile(r"\.(exe|bat|cmd|sh|js|mjs|html|htm|svg|php|py|pl|rb|dll|so|msi|zip|tar|gz)$", re.I)


class FileValidationError(ValueError):
    """Raised when an uploaded evidence file fails validation or malware checks."""


def sanitize_filename(filename: str) -> str:
    base = Path(filename or "evidence.txt").name.strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned[:120] or "evidence.bin"


def _validate_magic_bytes(ext: str, content: bytes) -> None:
    if ext == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise FileValidationError("File content does not match PDF signature (%PDF-)")
    elif ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise FileValidationError("File content does not match PNG signature")
    elif ext in {".jpg", ".jpeg"}:
        if not content.startswith(b"\xff\xd8\xff"):
            raise FileValidationError("File content does not match JPEG signature")
    elif ext in {".txt", ".csv", ".eml"}:
        if b"\x00" in content:
            raise FileValidationError("Text/email evidence file contains binary null bytes")
        try:
            content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FileValidationError("Text/email evidence file must be valid UTF-8") from exc


def scan_for_malware(content: bytes) -> str:
    """Deterministic malware signature scan (EICAR and executable headers)."""
    if EICAR_SIGNATURE in content:
        raise FileValidationError("Malware signature detected (EICAR test pattern); upload rejected")
    if content.startswith(b"MZ") or content.startswith(b"\x7fELF"):
        raise FileValidationError("Executable binary signature detected; upload rejected")
    return "clean"


def store_evidence_file(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    dispute_id: str,
    user_id: str,
    user_email: str,
    filename: str,
    mime_type: str,
    content: bytes,
    source_label: str,
    retention_days: int | None = None,
) -> dict[str, Any]:
    """Validate, scan, hash, and persist an uploaded evidence file in private storage."""
    tdb = TenantScopedDB(conn, tenant_id)
    tdb.require_by_id("disputes", dispute_id)

    clean_name = sanitize_filename(filename)
    ext = Path(clean_name).suffix.lower()
    if ext not in ALLOWED_FILE_SPECS:
        raise FileValidationError(
            f"Unsupported file extension '{ext or '(none)'}'. Allowed: {', '.join(sorted(ALLOWED_FILE_SPECS))}"
        )
    # Prevent double dangerous extensions like receipt.pdf.exe or payload.html.txt check
    stem = Path(clean_name).stem
    if DANGEROUS_EXT_RE.search(stem):
        raise FileValidationError("Suspicious double extension in filename is not permitted")

    normalized_mime = (mime_type or "").split(";")[0].strip().lower()
    if normalized_mime not in ALLOWED_FILE_SPECS[ext]:
        raise FileValidationError(
            f"MIME type '{normalized_mime}' does not match allowed types for {ext}"
        )

    if not content:
        raise FileValidationError("Uploaded file is empty")
    if len(content) > MAX_UPLOAD_BYTES:
        raise FileValidationError(f"File exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes)")

    _validate_magic_bytes(ext, content)
    try:
        scan_status = scan_for_malware(content)
    except FileValidationError as exc:
        record_audit_event(
            conn,
            tenant_id=tenant_id,
            actor_user_id=user_id,
            actor_email=user_email,
            action="file.malware_rejected",
            resource_type="dispute",
            resource_id=dispute_id,
            details={"filename": clean_name, "reason": str(exc)},
        )
        raise

    sha256_hex = hashlib.sha256(content).hexdigest()
    file_id = f"evf_{uuid.uuid4().hex[:14]}"
    object_key = f"{tenant_id}/{file_id}{ext}.bin"
    dest_path = (config.objects_dir / object_key).resolve()
    if not str(dest_path).startswith(str(config.objects_dir.resolve())):
        raise FileValidationError("Invalid storage object path")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_bytes(content)
    try:
        os.chmod(dest_path, 0o600)
    except OSError:
        pass

    if retention_days is None:
        tenant_row = conn.execute(
            "SELECT retention_days FROM tenants WHERE id = ?", (tenant_id,)
        ).fetchone()
        retention_days = int(tenant_row["retention_days"]) if tenant_row else 90

    now_dt = utc_now()
    uploaded_at = to_utc_iso(now_dt)
    retention_until = to_utc_iso(now_dt + timedelta(days=max(1, int(retention_days))))

    conn.execute(
        """
        INSERT INTO evidence_files (
            id, tenant_id, dispute_id, object_key, original_filename,
            mime_type, extension, size_bytes, sha256_checksum, source_label,
            malware_scan_status, uploaded_by_user_id, uploaded_at, retention_until
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            file_id,
            tenant_id,
            dispute_id,
            object_key,
            clean_name,
            normalized_mime,
            ext,
            len(content),
            sha256_hex,
            (source_label or "Merchant External Upload").strip()[:120],
            scan_status,
            user_id,
            uploaded_at,
            retention_until,
        ),
    )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="file.uploaded",
        resource_type="evidence_file",
        resource_id=file_id,
        details={
            "dispute_id": dispute_id,
            "filename": clean_name,
            "mime_type": normalized_mime,
            "size_bytes": len(content),
            "sha256": sha256_hex,
            "source_label": source_label,
            "retention_until": retention_until,
        },
    )

    row = conn.execute("SELECT * FROM evidence_files WHERE id = ?", (file_id,)).fetchone()
    return dict(row)


def generate_signed_file_url(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    file_id: str,
    user_id: str,
    ttl_seconds: int | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Generate a short-lived signed download URL authorized for the tenant."""
    tdb = TenantScopedDB(conn, tenant_id)
    file_row = tdb.require_by_id("evidence_files", file_id)
    if file_row["deleted_at"] is not None:
        raise FileNotFoundError("Evidence file has been deleted per retention policy")

    ttl = int(ttl_seconds if ttl_seconds is not None else config.signed_url_ttl_seconds)
    token, exp_ts = create_signed_download_token(
        config.master_key,
        file_id=file_id,
        tenant_id=tenant_id,
        issued_to_user_id=user_id,
        ttl_seconds=ttl,
        now_ts=now_ts,
    )
    return {
        "file_id": file_id,
        "download_url": f"/api/files/download?token={token}",
        "token": token,
        "expires_at_ts": exp_ts,
        "ttl_seconds": ttl,
    }


def resolve_signed_file_download(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    token: str,
    requesting_tenant_id: str,
    requesting_user_id: str,
    requesting_user_email: str,
    now_ts: int | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Verify signed token, expiry, and tenant authorization, then read private bytes."""
    payload = verify_signed_download_token(config.master_key, token, now_ts=now_ts)
    token_tenant_id = payload["tid"]
    file_id = payload["fid"]
    if token_tenant_id != requesting_tenant_id:
        raise PermissionError("Cross-tenant file download forbidden")

    tdb = TenantScopedDB(conn, requesting_tenant_id)
    row = tdb.require_by_id("evidence_files", file_id)
    if row["deleted_at"] is not None:
        raise FileNotFoundError("Evidence file is no longer available (retention purged)")

    obj_path = (config.objects_dir / row["object_key"]).resolve()
    if not str(obj_path).startswith(str(config.objects_dir.resolve())) or not obj_path.exists():
        raise FileNotFoundError("Private evidence object missing on disk")

    content = obj_path.read_bytes()
    actual_sha = hashlib.sha256(content).hexdigest()
    if actual_sha != row["sha256_checksum"]:
        raise RuntimeError("Evidence file checksum mismatch")

    record_audit_event(
        conn,
        tenant_id=requesting_tenant_id,
        actor_user_id=requesting_user_id,
        actor_email=requesting_user_email,
        action="file.downloaded",
        resource_type="evidence_file",
        resource_id=file_id,
        details={"dispute_id": row["dispute_id"], "filename": row["original_filename"]},
    )
    return dict(row), content


def purge_expired_evidence_files(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str | None = None,
    force_shop_id: str | None = None,
    reason: str = "retention_expired",
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    now_iso: str | None = None,
) -> int:
    """Delete private evidence objects past retention or belonging to an uninstalled shop."""
    cutoff = parse_iso_utc(now_iso or utc_now_iso())
    sql = """
        SELECT ef.*, d.shop_id
        FROM evidence_files ef
        JOIN disputes d ON d.id = ef.dispute_id
        WHERE ef.deleted_at IS NULL
    """
    params: list[Any] = []
    if tenant_id:
        sql += " AND ef.tenant_id = ?"
        params.append(tenant_id)
    if force_shop_id:
        sql += " AND d.shop_id = ?"
        params.append(force_shop_id)

    rows = conn.execute(sql, params).fetchall()
    purged_count = 0
    now_str = to_utc_iso(cutoff)

    for row in rows:
        should_purge = bool(force_shop_id)
        if not should_purge:
            ret_dt = parse_iso_utc(row["retention_until"])
            if ret_dt <= cutoff:
                should_purge = True
        if not should_purge:
            continue

        obj_path = (config.objects_dir / row["object_key"]).resolve()
        if str(obj_path).startswith(str(config.objects_dir.resolve())) and obj_path.exists():
            obj_path.unlink()

        conn.execute(
            "UPDATE evidence_files SET deleted_at = ?, deletion_reason = ? WHERE id = ?",
            (now_str, reason, row["id"]),
        )
        conn.execute(
            """
            UPDATE evidence_items
            SET status = 'missing',
                factual_description = '[Evidence file removed under retention/uninstall policy]',
                updated_at = ?
            WHERE evidence_file_id = ? AND tenant_id = ?
            """,
            (now_str, row["id"], row["tenant_id"]),
        )
        record_audit_event(
            conn,
            tenant_id=row["tenant_id"],
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action="file.retention_purged",
            resource_type="evidence_file",
            resource_id=row["id"],
            details={"reason": reason, "filename": row["original_filename"]},
        )
        purged_count += 1

    return purged_count
