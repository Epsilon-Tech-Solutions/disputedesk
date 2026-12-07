"""HTTP server, routing, authentication middleware, CSRF, RBAC, and API handlers."""

from __future__ import annotations

import base64
import html
import json
import re
import sqlite3
import threading
import time
import uuid
from datetime import timedelta
from email.parser import BytesParser
from email.policy import default as email_policy
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.audit import list_audit_events, record_audit_event
from app.config import MAX_UPLOAD_BYTES, STATIC_DIR, AppConfig
from app.db import (
    TenantAccessError,
    TenantScopedDB,
    create_encrypted_backup,
    db_session,
    parse_json_field,
)
from app.evidence import (
    add_uploaded_evidence_item,
    collect_and_evaluate_dispute_evidence,
    create_policy_snapshot,
    summarize_dispute_evidence,
    update_evidence_item,
)
from app.files import (
    FileValidationError,
    generate_signed_file_url,
    purge_expired_evidence_files,
    resolve_signed_file_download,
    store_evidence_file,
)
from app.packets import generate_evidence_packet, read_packet_pdf
from app.reminders import dispatch_due_reminders, schedule_dispute_reminders
from app.security import (
    compute_totp,
    decrypt_secret,
    encrypt_secret,
    generate_token,
    generate_totp_secret,
    has_permission,
    hash_password,
    hash_session_token,
    verify_csrf,
    verify_password,
    verify_totp,
)
from app.shopify_adapter import (
    MissingScopeError,
    OAuthValidationError,
    ShopAccessRevokedError,
    ShopifyTransientError,
    complete_oauth_callback,
    compute_oauth_callback_hmac,
    revoke_or_uninstall_shop,
    start_oauth_install,
)
from app.timezone_utils import compute_deadline_countdown, format_dual_timezone, to_utc_iso, utc_now, utc_now_iso
from app.webhooks import receive_shopify_webhook, simulate_webhook_scenario
from app.workflows import (
    build_shopify_evidence_preview,
    confirm_and_push_shopify_evidence_update,
    confirm_manual_shopify_admin_submission,
    enqueue_job,
    link_unresolved_order_manually,
    process_job_queue,
    retry_dead_letter_job,
    run_scheduled_reconciliation_tick,
    sync_shop_disputes,
)

SESSION_COOKIE_NAME = "dd_session"
STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


class HTTPError(Exception):
    def __init__(self, status_code: int, message: str, extra: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.extra = extra or {}


def _parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    header_blob = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
    msg = BytesParser(policy=email_policy).parsebytes(header_blob + body)
    if not msg.is_multipart():
        raise HTTPError(400, "Expected multipart/form-data payload")
    fields: dict[str, str] = {}
    files: dict[str, dict[str, Any]] = {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        filename = part.get_filename()
        raw_payload = part.get_payload(decode=True) or b""
        if filename is not None:
            files[name] = {
                "filename": filename,
                "content_type": part.get_content_type() or "application/octet-stream",
                "content": raw_payload,
            }
        else:
            fields[name] = raw_payload.decode("utf-8", errors="replace")
    return fields, files


def _sanitize_shop_view(shop: dict[str, Any]) -> dict[str, Any]:
    """Strip encrypted secrets before returning shop metadata to API callers."""
    return {
        "id": shop["id"],
        "tenant_id": shop["tenant_id"],
        "shop_domain": shop["shop_domain"],
        "shop_name": shop["shop_name"],
        "timezone": shop["timezone"],
        "currency": shop["currency"],
        "scopes": [s for s in (shop.get("scopes") or "").split(",") if s],
        "token_fingerprint": shop.get("token_fingerprint"),
        "api_version": shop["api_version"],
        "status": shop["status"],
        "last_sync_at": shop.get("last_sync_at"),
        "last_sync_status": shop.get("last_sync_status"),
        "last_error": shop.get("last_error"),
        "installed_at": shop["installed_at"],
        "revoked_at": shop.get("revoked_at"),
        "retention_purge_due_at": shop.get("retention_purge_due_at"),
        "retention_purged_at": shop.get("retention_purged_at"),
    }


def _enrich_dispute_summary(conn: sqlite3.Connection, row: dict[str, Any]) -> dict[str, Any]:
    store_tz = row.get("store_timezone") or "UTC"
    due_dual = format_dual_timezone(row["due_at_utc"], store_tz)
    countdown = compute_deadline_countdown(row["due_at_utc"])
    summary = summarize_dispute_evidence(conn, tenant_id=row["tenant_id"], dispute_id=row["id"])

    order_info = None
    if row.get("order_id"):
        ord_row = conn.execute(
            "SELECT id, order_name, customer_name, customer_email, fulfillment_status, financial_status FROM orders WHERE id = ? AND tenant_id = ?",
            (row["order_id"], row["tenant_id"]),
        ).fetchone()
        if ord_row:
            order_info = dict(ord_row)

    shop_row = conn.execute(
        "SELECT shop_domain, shop_name, status FROM shops WHERE id = ? AND tenant_id = ?",
        (row["shop_id"], row["tenant_id"]),
    ).fetchone()

    confirmed_by = None
    if row.get("submitted_confirmed_by_user_id"):
        u = conn.execute(
            "SELECT id, email, full_name FROM users WHERE id = ?",
            (row["submitted_confirmed_by_user_id"],),
        ).fetchone()
        confirmed_by = dict(u) if u else None

    return {
        "id": row["id"],
        "tenant_id": row["tenant_id"],
        "shop_id": row["shop_id"],
        "shop": dict(shop_row) if shop_row else None,
        "shopify_dispute_id": row["shopify_dispute_id"],
        "shopify_dispute_gid": row["shopify_dispute_gid"],
        "shopify_order_id": row.get("shopify_order_id"),
        "order_id": row.get("order_id"),
        "order_summary": order_info,
        "link_status": row["link_status"],
        "amount_cents": row["amount_cents"],
        "currency": row["currency"],
        "reason": row["reason"],
        "status": row["status"],
        "workflow_state": row["workflow_state"],
        "due_at_utc": row["due_at_utc"],
        "store_timezone": store_tz,
        "due_dual_tz": due_dual,
        "countdown": countdown,
        "initiated_at_utc": row["initiated_at_utc"],
        "initiated_dual_tz": format_dual_timezone(row["initiated_at_utc"], store_tz),
        "completeness_score": summary["completeness_score"],
        "quality_counts": summary["counts"],
        "shopify_last_updated_at": row.get("shopify_last_updated_at"),
        "submitted_in_admin_at": row.get("submitted_in_admin_at"),
        "submitted_confirmed_by": confirmed_by,
        "submission_reference_note": row.get("submission_reference_note"),
        "finalized_at": row.get("finalized_at"),
        "updated_at": row["updated_at"],
    }


def make_handler(config: AppConfig) -> type[BaseHTTPRequestHandler]:
    """Bind AppConfig into a ThreadingHTTPServer request handler class."""

    class DisputeDeskHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep server stdout clean during tests unless DISPUTEDESK_VERBOSE=1
            import os

            if os.environ.get("DISPUTEDESK_VERBOSE") == "1":
                super().log_message(fmt, *args)

        # ------------------------------------------------------------------
        # Response helpers with mandatory security headers
        # ------------------------------------------------------------------
        def _security_header_pairs(self, *, is_api: bool = True) -> list[tuple[str, str]]:
            pairs = [
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
                (
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                    "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
                ),
            ]
            if is_api:
                pairs.append(("Cache-Control", "no-store"))
            return pairs

        def _send_json(
            self,
            status_code: int,
            payload: dict[str, Any] | list[Any],
            *,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            headers = [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(body))),
            ]
            headers.extend(self._security_header_pairs(is_api=True))
            if extra_headers:
                headers.extend(extra_headers)
            self._queued_response = (status_code, headers, body)

        def _send_bytes(
            self,
            status_code: int,
            content_type: str,
            body: bytes,
            *,
            is_api: bool = False,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            headers = [
                ("Content-Type", content_type),
                ("Content-Length", str(len(body))),
            ]
            headers.extend(self._security_header_pairs(is_api=is_api))
            if extra_headers:
                headers.extend(extra_headers)
            self._queued_response = (status_code, headers, body)

        def _send_redirect(self, location: str) -> None:
            headers = [("Location", location), ("Content-Length", "0")]
            headers.extend(self._security_header_pairs(is_api=False))
            self._queued_response = (302, headers, b"")

        def _flush_response(self) -> None:
            if self._queued_response is None:
                return
            status_code, headers, body = self._queued_response
            self.send_response(status_code)
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _read_raw_body(self, max_bytes: int = MAX_UPLOAD_BYTES + 2 * 1024 * 1024) -> bytes:
            cl_hdr = self.headers.get("Content-Length")
            if not cl_hdr:
                return b""
            length = int(cl_hdr)
            if length > max_bytes:
                raise HTTPError(413, "Request payload too large")
            if length <= 0:
                return b""
            return self.rfile.read(length)

        def _read_json_body(self) -> dict[str, Any]:
            raw = self._read_raw_body()
            if not raw:
                return {}
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HTTPError(400, "Invalid JSON request body") from exc
            if not isinstance(obj, dict):
                raise HTTPError(400, "JSON body must be an object")
            return obj

        def _get_session_cookie(self) -> str | None:
            hdr = self.headers.get("Cookie")
            if not hdr:
                return None
            c = cookies.SimpleCookie()
            c.load(hdr)
            morsel = c.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel else None

        def _build_session_cookie_header(self, raw_token: str, max_age: int) -> str:
            parts = [
                f"{SESSION_COOKIE_NAME}={raw_token}",
                "Path=/",
                "HttpOnly",
                "SameSite=Lax",
                f"Max-Age={max_age}",
            ]
            if config.secure_cookies or self.headers.get("X-Forwarded-Proto") == "https":
                parts.append("Secure")
            return "; ".join(parts)

        def _require_auth(
            self,
            conn: sqlite3.Connection,
            *,
            permission: str | None = None,
            check_csrf: bool = False,
        ) -> dict[str, Any]:
            raw_token = self._get_session_cookie()
            if not raw_token:
                raise HTTPError(401, "Authentication required")
            token_hash = hash_session_token(raw_token)
            row = conn.execute(
                """
                SELECT s.*, u.email, u.full_name, u.email_verified, u.mfa_enabled,
                       t.name AS tenant_name, t.slug AS tenant_slug,
                       tur.role
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                JOIN tenants t ON t.id = s.tenant_id
                JOIN tenant_user_roles tur ON tur.user_id = s.user_id AND tur.tenant_id = s.tenant_id
                WHERE s.token_hash = ? AND s.revoked_at IS NULL
                """,
                (token_hash,),
            ).fetchone()
            if not row:
                raise HTTPError(401, "Invalid or revoked session")
            if utc_now_iso() > row["expires_at"]:
                raise HTTPError(401, "Session expired")
            if not row["mfa_verified"]:
                raise HTTPError(401, "MFA verification required")

            if check_csrf:
                provided_csrf = self.headers.get("X-CSRF-Token")
                if not verify_csrf(row["csrf_token"], provided_csrf):
                    raise HTTPError(403, "CSRF token validation failed")

            if permission and not has_permission(row["role"], permission):
                raise HTTPError(
                    403,
                    f"Role '{row['role']}' does not have permission '{permission}'",
                )
            return dict(row)

        def _create_session(
            self, conn: sqlite3.Connection, *, user_id: str, tenant_id: str
        ) -> tuple[str, str]:
            raw_token = generate_token(32)
            csrf_token = generate_token(24)
            now = utc_now()
            expires_at = to_utc_iso(now + timedelta(hours=config.session_ttl_hours))
            conn.execute(
                """
                INSERT INTO sessions (
                    id, token_hash, user_id, tenant_id, csrf_token, mfa_verified, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    f"ses_{uuid.uuid4().hex[:14]}",
                    hash_session_token(raw_token),
                    user_id,
                    tenant_id,
                    csrf_token,
                    expires_at,
                    to_utc_iso(now),
                ),
            )
            return raw_token, csrf_token

        # ------------------------------------------------------------------
        # HTTP verbs
        # ------------------------------------------------------------------
        def do_GET(self) -> None:
            self._handle_request("GET")

        def do_POST(self) -> None:
            self._handle_request("POST")

        def do_PATCH(self) -> None:
            self._handle_request("PATCH")

        def do_PUT(self) -> None:
            self._handle_request("PUT")

        def do_DELETE(self) -> None:
            self._handle_request("DELETE")

        def _handle_request(self, method: str) -> None:
            self._queued_response = None
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            try:
                if method == "GET" and path in STATIC_FILES:
                    fname, ctype = STATIC_FILES[path]
                    file_path = (STATIC_DIR / fname).resolve()
                    if not str(file_path).startswith(str(STATIC_DIR.resolve())) or not file_path.exists():
                        raise HTTPError(404, "Static asset not found")
                    self._send_bytes(200, ctype, file_path.read_bytes(), is_api=False)
                elif method == "GET" and path == "/health":
                    self._send_json(200, {"status": "ok", "api_version": config.shopify_api_version})
                elif method == "POST" and path == "/webhooks/shopify":
                    self._handle_webhook_inbound()
                elif method == "GET" and path == "/oauth/shopify/authorize":
                    self._handle_oauth_consent_page(query)
                elif method == "GET" and path == "/oauth/shopify/callback":
                    self._handle_oauth_callback(query)
                else:
                    self._dispatch_api(method, path, query)

            except HTTPError as err:
                body = {"error": err.message, **err.extra}
                self._send_json(err.status_code, body)
            except TenantAccessError as err:
                self._send_json(404, {"error": str(err)})
            except PermissionError as err:
                self._send_json(403, {"error": str(err)})
            except (FileValidationError, OAuthValidationError, ValueError) as err:
                self._send_json(422, {"error": str(err)})
            except (ShopAccessRevokedError, MissingScopeError) as err:
                self._send_json(403, {"error": str(err), "error_type": type(err).__name__})
            except ShopifyTransientError as err:
                self._send_json(503, {"error": str(err), "error_type": type(err).__name__})
            except (FileNotFoundError, LookupError) as err:
                self._send_json(404, {"error": str(err)})
            except Exception as exc:
                self._send_json(500, {"error": f"Internal server error: {type(exc).__name__}: {exc}"})

            self._flush_response()

        # ------------------------------------------------------------------
        # Inbound Shopify Webhook & Simulated OAuth Consent/Callback
        # ------------------------------------------------------------------
        def _handle_webhook_inbound(self) -> None:
            raw_body = self._read_raw_body()
            headers = {k: v for k, v in self.headers.items()}
            with db_session(config) as conn:
                status_code, res = receive_shopify_webhook(
                    conn, config, raw_body=raw_body, headers=headers, process_immediately=True
                )
            self._send_json(status_code, res)

        def _handle_oauth_consent_page(self, query: dict[str, list[str]]) -> None:
            shop = html.escape((query.get("shop") or [""])[0])
            state = html.escape((query.get("state") or [""])[0])
            scope = html.escape((query.get("scope") or [""])[0])
            raw_shop = (query.get("shop") or [""])[0]
            raw_state = (query.get("state") or [""])[0]
            code = f"code_{uuid.uuid4().hex[:12]}"
            valid_hmac = compute_oauth_callback_hmac(config.shopify_client_secret, raw_shop, code, raw_state)
            approve_url = (
                f"/oauth/shopify/callback?code={code}&shop={shop}&state={state}"
                f"&scope={scope}&hmac={valid_hmac}"
            )
            bad_scope_url = (
                f"/oauth/shopify/callback?code={code}&shop={shop}&state={state}"
                f"&scope=read_orders&hmac={valid_hmac}"
            )
            bad_state_url = (
                f"/oauth/shopify/callback?code={code}&shop={shop}&state=tampered_state"
                f"&scope={scope}&hmac=badhmac"
            )
            page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Shopify App Install Simulation</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f4f6f8;margin:0;padding:40px;color:#1a1f36}}
.card{{max-width:560px;margin:0 auto;background:#fff;border:1px solid #dde3ec;border-radius:12px;padding:28px;box-shadow:0 6px 20px rgba(0,0,0,.06)}}
.badge{{display:inline-block;background:#e8f5e9;color:#1b5e20;padding:3px 9px;border-radius:99px;font-size:12px;font-weight:600}}
ul{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px 28px;font-family:monospace;font-size:13px}}
.btn{{display:inline-block;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600;margin-right:8px;margin-top:10px;font-size:14px}}
.primary{{background:#008060;color:#fff}}
.warn{{background:#fff3cd;color:#856404;border:1px solid #ffeeba}}
.danger{{background:#fdecea;color:#b71c1c;border:1px solid #f5c6cb}}
</style></head><body><div class="card">
<span class="badge">Simulated Shopify OAuth 2.0 Consent</span>
<h2>Install DisputeDesk on <code>{shop}</code></h2>
<p>DisputeDesk requests only the least-privilege scopes required for dispute evidence preparation:</p>
<ul>{"".join(f"<li>{html.escape(s.strip())}</li>" for s in scope.split(",") if s.strip())}</ul>
<p style="font-size:13px;color:#4f566b">Note: DisputeDesk never requests product catalog write access or raw payment card data, and cannot auto-submit disputes in Shopify Admin.</p>
<a class="btn primary" href="{approve_url}">Approve &amp; Install App</a>
<a class="btn warn" href="{bad_scope_url}">Simulate Missing Scope</a>
<a class="btn danger" href="{bad_state_url}">Simulate Tampered State</a>
</div></body></html>"""
            self._send_bytes(200, "text/html; charset=utf-8", page.encode("utf-8"), is_api=False)

        def _handle_oauth_callback(self, query: dict[str, list[str]]) -> None:
            state = (query.get("state") or [""])[0]
            shop = (query.get("shop") or [""])[0]
            code = (query.get("code") or [""])[0]
            scope = (query.get("scope") or [None])[0]
            cb_hmac = (query.get("hmac") or [None])[0]
            wants_json = (
                "application/json" in (self.headers.get("Accept") or "")
                or (query.get("format") or [""])[0] == "json"
            )
            with db_session(config) as conn:
                shop_row = complete_oauth_callback(
                    conn,
                    config,
                    state_token=state,
                    shop_domain=shop,
                    code=code,
                    granted_scopes=scope,
                    callback_hmac=cb_hmac,
                    require_hmac=True,
                )
            if wants_json:
                self._send_json(200, {"status": "connected", "shop": _sanitize_shop_view(shop_row)})
                return
            self._send_redirect(f"/?connected={shop_row['shop_domain']}")

        # ------------------------------------------------------------------
        # Main API Dispatcher
        # ------------------------------------------------------------------
        def _dispatch_api(self, method: str, path: str, query: dict[str, list[str]]) -> None:
            with db_session(config) as conn:
                # ---- Auth endpoints (public or session-check) ----
                if method == "POST" and path == "/api/auth/register":
                    body = self._read_json_body()
                    email = (body.get("email") or "").strip().lower()
                    full_name = (body.get("full_name") or "").strip()
                    tenant_name = (body.get("tenant_name") or "").strip()
                    password = body.get("password") or ""
                    if not email or not full_name or not tenant_name:
                        raise HTTPError(400, "email, full_name, tenant_name, and password are required")
                    if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
                        raise HTTPError(409, "An account with that email already exists")

                    now_iso = utc_now_iso()
                    tid = f"ten_{uuid.uuid4().hex[:12]}"
                    slug = re.sub(r"[^a-z0-9]+", "-", tenant_name.lower()).strip("-")[:32] + "-" + uuid.uuid4().hex[:4]
                    uid = f"usr_{uuid.uuid4().hex[:12]}"
                    ver_tok = generate_token(16)
                    pw_hash = hash_password(password, iterations=config.pbkdf2_iterations)

                    conn.execute(
                        "INSERT INTO tenants (id, name, slug, plan, retention_days, created_at) VALUES (?, ?, ?, 'starter', 90, ?)",
                        (tid, tenant_name, slug, now_iso),
                    )
                    conn.execute(
                        """
                        INSERT INTO users (id, email, full_name, password_hash, email_verified, verification_token, mfa_enabled, created_at)
                        VALUES (?, ?, ?, ?, 0, ?, 0, ?)
                        """,
                        (uid, email, full_name, pw_hash, ver_tok, now_iso),
                    )
                    conn.execute(
                        "INSERT INTO tenant_user_roles (id, tenant_id, user_id, role, created_at) VALUES (?, ?, ?, 'owner', ?)",
                        (f"tur_{uuid.uuid4().hex[:12]}", tid, uid, now_iso),
                    )
                    conn.execute(
                        """
                        INSERT INTO email_outbox (id, tenant_id, recipient_email, subject, body_text, email_type, sent_at)
                        VALUES (?, ?, ?, ?, ?, 'email_verification', ?)
                        """,
                        (
                            f"eml_{uuid.uuid4().hex[:14]}",
                            tid,
                            email,
                            "Verify your DisputeDesk email address",
                            f"Verification token: {ver_tok}\nVerify via POST /api/auth/verify-email",
                            now_iso,
                        ),
                    )
                    record_audit_event(
                        conn,
                        tenant_id=tid,
                        actor_user_id=uid,
                        actor_email=email,
                        action="tenant.registered",
                        resource_type="tenant",
                        resource_id=tid,
                        details={"email_verified": False},
                    )
                    raw_tok, csrf_tok = self._create_session(conn, user_id=uid, tenant_id=tid)
                    cookie_hdr = self._build_session_cookie_header(raw_tok, config.session_ttl_hours * 3600)
                    self._send_json(
                        201,
                        {
                            "user": {
                                "id": uid,
                                "email": email,
                                "full_name": full_name,
                                "role": "owner",
                                "email_verified": False,
                                "verification_token_preview": ver_tok,
                                "mfa_enabled": False,
                            },
                            "tenant": {"id": tid, "name": tenant_name, "slug": slug},
                            "csrf_token": csrf_tok,
                        },
                        extra_headers=[("Set-Cookie", cookie_hdr)],
                    )
                    return

                if method == "POST" and path == "/api/auth/verify-email":
                    body = self._read_json_body()
                    tok = (body.get("token") or "").strip()
                    u = conn.execute("SELECT * FROM users WHERE verification_token = ?", (tok,)).fetchone()
                    if not u:
                        raise HTTPError(400, "Invalid email verification token")
                    conn.execute(
                        "UPDATE users SET email_verified = 1, verification_token = NULL WHERE id = ?",
                        (u["id"],),
                    )
                    self._send_json(200, {"status": "verified", "email": u["email"]})
                    return

                if method == "POST" and path == "/api/auth/login":
                    body = self._read_json_body()
                    email = (body.get("email") or "").strip().lower()
                    password = body.get("password") or ""
                    totp_code = (body.get("totp_code") or "").strip()
                    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
                    if not user or not verify_password(password, user["password_hash"]):
                        raise HTTPError(401, "Invalid email or password")

                    if user["mfa_enabled"]:
                        if not totp_code:
                            raise HTTPError(401, "MFA TOTP code required", {"mfa_required": True})
                        secret = decrypt_secret(
                            config.master_key, user["mfa_secret_encrypted"], aad=f"mfa:{user['id']}"
                        )
                        if not verify_totp(secret, totp_code):
                            raise HTTPError(401, "Invalid MFA TOTP code", {"mfa_required": True})

                    role_row = conn.execute(
                        """
                        SELECT tur.tenant_id, tur.role, t.name AS tenant_name, t.slug AS tenant_slug
                        FROM tenant_user_roles tur
                        JOIN tenants t ON t.id = tur.tenant_id
                        WHERE tur.user_id = ?
                        ORDER BY tur.created_at ASC LIMIT 1
                        """,
                        (user["id"],),
                    ).fetchone()
                    if not role_row:
                        raise HTTPError(403, "User has no assigned tenant workspace")

                    raw_tok, csrf_tok = self._create_session(
                        conn, user_id=user["id"], tenant_id=role_row["tenant_id"]
                    )
                    record_audit_event(
                        conn,
                        tenant_id=role_row["tenant_id"],
                        actor_user_id=user["id"],
                        actor_email=user["email"],
                        action="auth.login",
                        resource_type="user",
                        resource_id=user["id"],
                        details={"mfa_used": bool(user["mfa_enabled"])},
                    )
                    cookie_hdr = self._build_session_cookie_header(raw_tok, config.session_ttl_hours * 3600)
                    self._send_json(
                        200,
                        {
                            "user": {
                                "id": user["id"],
                                "email": user["email"],
                                "full_name": user["full_name"],
                                "role": role_row["role"],
                                "email_verified": bool(user["email_verified"]),
                                "mfa_enabled": bool(user["mfa_enabled"]),
                            },
                            "tenant": {
                                "id": role_row["tenant_id"],
                                "name": role_row["tenant_name"],
                                "slug": role_row["tenant_slug"],
                            },
                            "csrf_token": csrf_tok,
                        },
                        extra_headers=[("Set-Cookie", cookie_hdr)],
                    )
                    return

                if method == "POST" and path == "/api/auth/logout":
                    sess = self._require_auth(conn, check_csrf=True)
                    conn.execute(
                        "UPDATE sessions SET revoked_at = ? WHERE id = ?",
                        (utc_now_iso(), sess["id"]),
                    )
                    clear_cookie = self._build_session_cookie_header("", 0)
                    self._send_json(200, {"status": "logged_out"}, extra_headers=[("Set-Cookie", clear_cookie)])
                    return

                if method == "GET" and path == "/api/auth/me":
                    sess = self._require_auth(conn)
                    self._send_json(
                        200,
                        {
                            "user": {
                                "id": sess["user_id"],
                                "email": sess["email"],
                                "full_name": sess["full_name"],
                                "role": sess["role"],
                                "email_verified": bool(sess["email_verified"]),
                                "mfa_enabled": bool(sess["mfa_enabled"]),
                            },
                            "tenant": {
                                "id": sess["tenant_id"],
                                "name": sess["tenant_name"],
                                "slug": sess["tenant_slug"],
                            },
                            "csrf_token": sess["csrf_token"],
                            "permissions": sorted(list(
                                __import__("app.security", fromlist=["ROLE_PERMISSIONS"]).ROLE_PERMISSIONS[sess["role"]]
                            )),
                        },
                    )
                    return

                if method == "POST" and path == "/api/auth/mfa/setup":
                    sess = self._require_auth(conn, check_csrf=True)
                    secret = generate_totp_secret()
                    enc_secret = encrypt_secret(config.master_key, secret, aad=f"mfa:{sess['user_id']}")
                    conn.execute(
                        "UPDATE users SET mfa_secret_encrypted = ? WHERE id = ?",
                        (enc_secret, sess["user_id"]),
                    )
                    self._send_json(
                        200,
                        {
                            "secret": secret,
                            "current_code_preview": compute_totp(secret),
                            "otpauth_uri": f"otpauth://totp/DisputeDesk:{sess['email']}?secret={secret}&issuer=DisputeDesk",
                        },
                    )
                    return

                if method == "POST" and path == "/api/auth/mfa/enable":
                    sess = self._require_auth(conn, check_csrf=True)
                    body = self._read_json_body()
                    code = (body.get("code") or "").strip()
                    u = conn.execute("SELECT mfa_secret_encrypted FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
                    if not u or not u["mfa_secret_encrypted"]:
                        raise HTTPError(400, "Call /api/auth/mfa/setup first")
                    secret = decrypt_secret(config.master_key, u["mfa_secret_encrypted"], aad=f"mfa:{sess['user_id']}")
                    if not verify_totp(secret, code):
                        raise HTTPError(422, "Invalid TOTP verification code")
                    conn.execute("UPDATE users SET mfa_enabled = 1 WHERE id = ?", (sess["user_id"],))
                    record_audit_event(
                        conn,
                        tenant_id=sess["tenant_id"],
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                        action="auth.mfa_enabled",
                        resource_type="user",
                        resource_id=sess["user_id"],
                    )
                    self._send_json(200, {"mfa_enabled": True})
                    return

                if method == "POST" and path == "/api/auth/mfa/disable":
                    sess = self._require_auth(conn, check_csrf=True)
                    conn.execute("UPDATE users SET mfa_enabled = 0, mfa_secret_encrypted = NULL WHERE id = ?", (sess["user_id"],))
                    self._send_json(200, {"mfa_enabled": False})
                    return

                # ---- Signed file download (requires BOTH valid signed token + matching tenant session) ----
                if method == "GET" and path == "/api/files/download":
                    sess = self._require_auth(conn, permission="evidence:read")
                    token = (query.get("token") or [""])[0]
                    if not token:
                        raise HTTPError(400, "Missing signed download token")
                    file_meta, content = resolve_signed_file_download(
                        conn,
                        config,
                        token=token,
                        requesting_tenant_id=sess["tenant_id"],
                        requesting_user_id=sess["user_id"],
                        requesting_user_email=sess["email"],
                    )
                    self._send_bytes(
                        200,
                        file_meta["mime_type"],
                        content,
                        is_api=True,
                        extra_headers=[
                            (
                                "Content-Disposition",
                                f'attachment; filename="{file_meta["original_filename"]}"',
                            )
                        ],
                    )
                    return

                # ---- Disputes Inbox & Workspace ----
                if method == "GET" and path == "/api/disputes":
                    sess = self._require_auth(conn, permission="dispute:read")
                    tid = sess["tenant_id"]
                    rows = conn.execute(
                        "SELECT * FROM disputes WHERE tenant_id = ? ORDER BY due_at_utc ASC",
                        (tid,),
                    ).fetchall()
                    enriched = [_enrich_dispute_summary(conn, dict(r)) for r in rows]

                    kpis = {
                        "total_disputes": len(enriched),
                        "open_needs_action": sum(
                            1 for d in enriched if d["workflow_state"] != "submitted_in_shopify_admin"
                        ),
                        "due_within_48h": sum(
                            1
                            for d in enriched
                            if d["workflow_state"] != "submitted_in_shopify_admin"
                            and d["countdown"]["hours_remaining"] <= 48
                        ),
                        "unresolved_orders": sum(
                            1 for d in enriched if d["link_status"] == "unresolved_order"
                        ),
                        "prepared_count": sum(1 for d in enriched if d["workflow_state"] == "prepared"),
                        "updated_in_shopify_count": sum(
                            1 for d in enriched if d["workflow_state"] == "updated_in_shopify"
                        ),
                        "submitted_in_admin_count": sum(
                            1 for d in enriched if d["workflow_state"] == "submitted_in_shopify_admin"
                        ),
                        "total_amount_at_risk_cents": sum(
                            d["amount_cents"]
                            for d in enriched
                            if d["workflow_state"] != "submitted_in_shopify_admin"
                        ),
                    }
                    self._send_json(200, {"disputes": enriched, "kpis": kpis})
                    return

                m = re.fullmatch(r"/api/disputes/([^/]+)", path)
                if method == "GET" and m:
                    sess = self._require_auth(conn, permission="dispute:read")
                    tid = sess["tenant_id"]
                    dispute_id = m.group(1)
                    tdb = TenantScopedDB(conn, tid)
                    dispute = dict(tdb.require_by_id("disputes", dispute_id))
                    shop = _sanitize_shop_view(dict(tdb.require_by_id("shops", dispute["shop_id"])))
                    summary = summarize_dispute_evidence(conn, tenant_id=tid, dispute_id=dispute_id)

                    order_detail = None
                    fulfillments_detail: list[dict[str, Any]] = []
                    if dispute.get("order_id"):
                        ord_row = tdb.get_by_id("orders", dispute["order_id"])
                        if ord_row:
                            order_detail = dict(ord_row)
                            order_detail["line_items"] = parse_json_field(order_detail["line_items_json"], [])
                            order_detail["refunds"] = parse_json_field(order_detail["refunds_json"], [])
                            order_detail["created_dual_tz"] = format_dual_timezone(
                                order_detail["order_created_at"], dispute["store_timezone"]
                            )
                            ful_rows = conn.execute(
                                "SELECT * FROM fulfillments WHERE tenant_id = ? AND order_id = ? ORDER BY created_at ASC",
                                (tid, order_detail["id"]),
                            ).fetchall()
                            for fr in ful_rows:
                                fdict = dict(fr)
                                evs = conn.execute(
                                    "SELECT * FROM tracking_events WHERE tenant_id = ? AND fulfillment_id = ? ORDER BY happened_at ASC",
                                    (tid, fr["id"]),
                                ).fetchall()
                                fdict["tracking_events"] = [
                                    {
                                        **dict(ev),
                                        "dual_tz": format_dual_timezone(ev["happened_at"], dispute["store_timezone"]),
                                    }
                                    for ev in evs
                                ]
                                fulfillments_detail.append(fdict)

                    files = [
                        {
                            "id": f["id"],
                            "original_filename": f["original_filename"],
                            "mime_type": f["mime_type"],
                            "size_bytes": f["size_bytes"],
                            "sha256_checksum": f["sha256_checksum"],
                            "source_label": f["source_label"],
                            "malware_scan_status": f["malware_scan_status"],
                            "uploaded_by_user_id": f["uploaded_by_user_id"],
                            "uploaded_at": f["uploaded_at"],
                            "retention_until": f["retention_until"],
                        }
                        for f in conn.execute(
                            "SELECT * FROM evidence_files WHERE tenant_id = ? AND dispute_id = ? AND deleted_at IS NULL ORDER BY uploaded_at DESC",
                            (tid, dispute_id),
                        ).fetchall()
                    ]

                    policies = [
                        dict(p)
                        for p in conn.execute(
                            "SELECT * FROM policy_snapshots WHERE tenant_id = ? AND shop_id = ? ORDER BY effective_from DESC",
                            (tid, dispute["shop_id"]),
                        ).fetchall()
                    ]

                    packets = [
                        {
                            "id": p["id"],
                            "version": p["version"],
                            "pdf_sha256": p["pdf_sha256"],
                            "completeness_score": p["completeness_score"],
                            "reviewer_user_id": p["reviewer_user_id"],
                            "reviewer_state": p["reviewer_state"],
                            "generated_at": p["generated_at"],
                        }
                        for p in conn.execute(
                            "SELECT * FROM evidence_packets WHERE tenant_id = ? AND dispute_id = ? ORDER BY version DESC",
                            (tid, dispute_id),
                        ).fetchall()
                    ]

                    reminders = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT * FROM reminders WHERE tenant_id = ? AND dispute_id = ? ORDER BY scheduled_for_utc ASC",
                            (tid, dispute_id),
                        ).fetchall()
                    ]

                    shopify_preview = build_shopify_evidence_preview(conn, tenant_id=tid, dispute_id=dispute_id)
                    detail = _enrich_dispute_summary(conn, dispute)
                    detail.update(
                        {
                            "shop": shop,
                            "order": order_detail,
                            "fulfillments": fulfillments_detail,
                            "evidence": summary,
                            "files": files,
                            "policies": policies,
                            "packets": packets,
                            "reminders": reminders,
                            "shopify_evidence_preview": shopify_preview,
                            "shopify_last_response": parse_json_field(
                                dispute.get("shopify_last_response_json"), None
                            ),
                            "submission_boundary_notice": (
                                "DisputeDesk updates supported Shopify evidence fields only. "
                                "Final submission MUST be completed and confirmed by the merchant in Shopify Admin."
                            ),
                        }
                    )
                    self._send_json(200, detail)
                    return

                m = re.fullmatch(r"/api/disputes/([^/]+)/link-order", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="dispute:link_order", check_csrf=True)
                    body = self._read_json_body()
                    shopify_order_id = (body.get("shopify_order_id") or "").strip()
                    if not shopify_order_id:
                        raise HTTPError(400, "shopify_order_id is required")
                    summary = link_unresolved_order_manually(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        dispute_id=m.group(1),
                        shopify_order_id=shopify_order_id,
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                    )
                    self._send_json(200, {"status": "linked", "evidence": summary})
                    return

                m = re.fullmatch(r"/api/disputes/([^/]+)/re-evaluate", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="evidence:tag", check_csrf=True)
                    summary = collect_and_evaluate_dispute_evidence(
                        conn, tenant_id=sess["tenant_id"], dispute_id=m.group(1)
                    )
                    self._send_json(200, {"evidence": summary})
                    return

                # ---- File Uploads & Signed Download Token Creation ----
                m = re.fullmatch(r"/api/disputes/([^/]+)/files", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="evidence:upload", check_csrf=True)
                    dispute_id = m.group(1)
                    ct = self.headers.get("Content-Type") or ""
                    if ct.startswith("multipart/form-data"):
                        raw = self._read_raw_body()
                        fields, files = _parse_multipart(ct, raw)
                        up = files.get("file")
                        if not up:
                            raise HTTPError(400, "Missing 'file' multipart field")
                        filename = up["filename"]
                        mime_type = up["content_type"]
                        content = up["content"]
                        source_label = fields.get("source_label") or "Merchant Upload"
                        category = fields.get("category") or "customer_communication"
                        title = fields.get("title") or f"Uploaded Evidence: {filename}"
                        desc = fields.get("factual_description") or f"Merchant uploaded {filename} ({source_label})."
                        rel = fields.get("relevance_reason") or "Supporting merchant document"
                        obs = fields.get("observed_at_utc") or None
                    else:
                        body = self._read_json_body()
                        filename = body.get("filename") or ""
                        mime_type = body.get("mime_type") or "text/plain"
                        if body.get("content_base64"):
                            content = base64.b64decode(body["content_base64"])
                        elif body.get("content_text") is not None:
                            content = str(body["content_text"]).encode("utf-8")
                        else:
                            raise HTTPError(400, "Provide multipart file or content_base64/content_text")
                        source_label = body.get("source_label") or "Merchant Upload"
                        category = body.get("category") or "customer_communication"
                        title = body.get("title") or f"Uploaded Evidence: {filename}"
                        desc = body.get("factual_description") or f"Merchant uploaded {filename}."
                        rel = body.get("relevance_reason") or "Supporting merchant document"
                        obs = body.get("observed_at_utc") or None

                    ev_file = store_evidence_file(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        dispute_id=dispute_id,
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                        filename=filename,
                        mime_type=mime_type,
                        content=content,
                        source_label=source_label,
                    )
                    ev_item = add_uploaded_evidence_item(
                        conn,
                        tenant_id=sess["tenant_id"],
                        dispute_id=dispute_id,
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                        category=category,
                        title=title,
                        factual_description=desc,
                        relevance_reason=rel,
                        evidence_file_row=ev_file,
                        observed_at_utc=obs,
                    )
                    self._send_json(201, {"file": ev_file, "evidence_item": ev_item})
                    return

                m = re.fullmatch(r"/api/disputes/([^/]+)/items/([^/]+)", path)
                if method == "PATCH" and m:
                    sess = self._require_auth(conn, permission="evidence:tag", check_csrf=True)
                    body = self._read_json_body()
                    updated = update_evidence_item(
                        conn,
                        tenant_id=sess["tenant_id"],
                        dispute_id=m.group(1),
                        item_id=m.group(2),
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                        include_in_packet=body.get("include_in_packet"),
                        included_for_shopify_update=body.get("included_for_shopify_update"),
                        status=body.get("status"),
                        factual_description=body.get("factual_description"),
                    )
                    self._send_json(200, {"item": updated})
                    return

                m = re.fullmatch(r"/api/files/([^/]+)/signed-url", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="evidence:read", check_csrf=True)
                    body = self._read_json_body()
                    ttl = body.get("ttl_seconds")
                    res = generate_signed_file_url(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        file_id=m.group(1),
                        user_id=sess["user_id"],
                        ttl_seconds=ttl,
                    )
                    self._send_json(200, res)
                    return

                # ---- Policy Snapshots ----
                if method == "GET" and path == "/api/policies":
                    sess = self._require_auth(conn, permission="dispute:read")
                    rows = conn.execute(
                        "SELECT * FROM policy_snapshots WHERE tenant_id = ? ORDER BY effective_from DESC",
                        (sess["tenant_id"],),
                    ).fetchall()
                    self._send_json(200, {"policies": [dict(r) for r in rows]})
                    return

                if method == "POST" and path == "/api/policies":
                    sess = self._require_auth(conn, permission="policy:manage", check_csrf=True)
                    body = self._read_json_body()
                    pol = create_policy_snapshot(
                        conn,
                        tenant_id=sess["tenant_id"],
                        shop_id=body.get("shop_id") or "",
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                        policy_type=body.get("policy_type") or "refund",
                        version_label=body.get("version_label") or "v1",
                        title=body.get("title") or "Store Policy",
                        content_text=body.get("content_text") or "",
                        source_url=body.get("source_url") or "",
                        effective_from=body.get("effective_from") or utc_now_iso(),
                        customer_acceptance_recorded=bool(body.get("customer_acceptance_recorded", False)),
                        acceptance_evidence_note=body.get("acceptance_evidence_note") or "",
                    )
                    self._send_json(201, {"policy": pol})
                    return

                # ---- Immutable Packets ----
                m = re.fullmatch(r"/api/disputes/([^/]+)/packets", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="packet:generate", check_csrf=True)
                    body = self._read_json_body()
                    pkt = generate_evidence_packet(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        dispute_id=m.group(1),
                        reviewer_user_id=sess["user_id"],
                        reviewer_email=sess["email"],
                        reviewer_state=body.get("reviewer_state") or "reviewed",
                    )
                    self._send_json(201, {"packet": pkt})
                    return

                m = re.fullmatch(r"/api/packets/([^/]+)/pdf", path)
                if method == "GET" and m:
                    sess = self._require_auth(conn, permission="packet:read")
                    pkt, pdf_bytes = read_packet_pdf(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        packet_id=m.group(1),
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                    )
                    self._send_bytes(
                        200,
                        "application/pdf",
                        pdf_bytes,
                        is_api=True,
                        extra_headers=[
                            (
                                "Content-Disposition",
                                f'attachment; filename="disputedesk_packet_v{pkt["version"]}_{pkt["dispute_id"]}.pdf"',
                            )
                        ],
                    )
                    return

                m = re.fullmatch(r"/api/packets/([^/]+)/manifest", path)
                if method == "GET" and m:
                    sess = self._require_auth(conn, permission="packet:read")
                    tdb = TenantScopedDB(conn, sess["tenant_id"])
                    pkt = dict(tdb.require_by_id("evidence_packets", m.group(1)))
                    self._send_json(200, json.loads(pkt["manifest_json"]))
                    return

                # ---- Explicit Shopify Evidence Update & Manual Submission Boundary ----
                m = re.fullmatch(r"/api/disputes/([^/]+)/shopify-update", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="shopify:update_evidence", check_csrf=True)
                    body = self._read_json_body()
                    res = confirm_and_push_shopify_evidence_update(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        dispute_id=m.group(1),
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                        selected_fields=body.get("selected_fields") or {},
                        confirm_reviewed=bool(body.get("confirm_reviewed", False)),
                        fault_override=body.get("fault_override"),
                    )
                    self._send_json(200, res)
                    return

                m = re.fullmatch(r"/api/disputes/([^/]+)/confirm-submission", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="shopify:confirm_submission", check_csrf=True)
                    body = self._read_json_body()
                    dispute = confirm_manual_shopify_admin_submission(
                        conn,
                        tenant_id=sess["tenant_id"],
                        dispute_id=m.group(1),
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                        confirm_submitted_in_shopify_admin=bool(
                            body.get("confirm_submitted_in_shopify_admin", False)
                        ),
                        reference_note=body.get("reference_note") or "",
                    )
                    self._send_json(200, {"dispute": _enrich_dispute_summary(conn, dispute)})
                    return

                # ---- Shops, OAuth, Sync, Uninstall ----
                if method == "GET" and path == "/api/shops":
                    sess = self._require_auth(conn, permission="dispute:read")
                    rows = conn.execute(
                        "SELECT * FROM shops WHERE tenant_id = ? ORDER BY installed_at DESC",
                        (sess["tenant_id"],),
                    ).fetchall()
                    self._send_json(200, {"shops": [_sanitize_shop_view(dict(r)) for r in rows]})
                    return

                if method == "POST" and path == "/api/shopify/oauth/start":
                    sess = self._require_auth(conn, permission="shop:connect", check_csrf=True)
                    body = self._read_json_body()
                    res = start_oauth_install(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                        shop_domain=body.get("shop_domain") or "",
                    )
                    self._send_json(200, res)
                    return

                m = re.fullmatch(r"/api/shops/([^/]+)/sync", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="shop:sync", check_csrf=True)
                    body = self._read_json_body()
                    res = sync_shop_disputes(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        shop_id=m.group(1),
                        fault_override=body.get("fault_override"),
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                    )
                    self._send_json(200, res)
                    return

                m = re.fullmatch(r"/api/shops/([^/]+)/uninstall", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="shop:uninstall", check_csrf=True)
                    body = self._read_json_body()
                    shop = revoke_or_uninstall_shop(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        shop_id=m.group(1),
                        reason=body.get("reason") or "merchant_uninstalled",
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                        purge_immediately=bool(body.get("purge_immediately", False)),
                    )
                    self._send_json(200, {"shop": _sanitize_shop_view(shop)})
                    return

                # ---- Webhooks & Simulator ----
                if method == "GET" and path == "/api/webhooks":
                    sess = self._require_auth(conn, permission="dispute:read")
                    rows = conn.execute(
                        """
                        SELECT id, shop_id, webhook_event_id, topic, hmac_valid, payload_sha256,
                               event_timestamp_utc, status, error_message, received_at, processed_at
                        FROM webhook_events
                        WHERE tenant_id = ?
                        ORDER BY received_at DESC LIMIT 50
                        """,
                        (sess["tenant_id"],),
                    ).fetchall()
                    self._send_json(200, {"webhooks": [dict(r) for r in rows]})
                    return

                if method == "POST" and path == "/api/simulator/webhook":
                    sess = self._require_auth(conn, permission="simulator:run", check_csrf=True)
                    body = self._read_json_body()
                    res = simulate_webhook_scenario(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        shop_id=body.get("shop_id") or "",
                        scenario=body.get("scenario") or "new_dispute_with_order",
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                        custom_event_id=body.get("custom_event_id"),
                        custom_order_id=body.get("custom_order_id"),
                    )
                    self._send_json(200, res)
                    return

                if method == "POST" and path == "/api/simulator/graphql-fault":
                    sess = self._require_auth(conn, permission="simulator:run", check_csrf=True)
                    body = self._read_json_body()
                    shop_id = body.get("shop_id") or ""
                    fault_mode = body.get("fault_mode") or "rate_limit_once"
                    tdb = TenantScopedDB(conn, sess["tenant_id"])
                    shop = dict(tdb.require_by_id("shops", shop_id))

                    if fault_mode == "dead_letter_exhausted":
                        job_id = enqueue_job(
                            conn,
                            tenant_id=sess["tenant_id"],
                            shop_id=shop_id,
                            job_type="sync_shop",
                            payload={"fault_override": "timeout_always"},
                            max_attempts=1,
                        )
                        qres = process_job_queue(conn, config, tenant_id=sess["tenant_id"])
                        self._send_json(
                            200,
                            {
                                "mode": fault_mode,
                                "job_id": job_id,
                                "queue_result": qres,
                                "note": "Job exhausted max attempts and was moved to dead_letter_jobs.",
                            },
                        )
                        return

                    if fault_mode in {"rate_limit_once", "timeout_once"}:
                        conn.execute(
                            "UPDATE sim_shopify_stores SET fault_mode = ? WHERE shop_domain = ?",
                            (fault_mode, shop["shop_domain"]),
                        )
                        res = sync_shop_disputes(
                            conn,
                            config,
                            tenant_id=sess["tenant_id"],
                            shop_id=shop_id,
                            actor_user_id=sess["user_id"],
                            actor_email=sess["email"],
                        )
                        self._send_json(
                            200,
                            {
                                "mode": fault_mode,
                                "recovered_after_backoff": True,
                                "sync_result": res,
                            },
                        )
                        return

                    res = sync_shop_disputes(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        shop_id=shop_id,
                        fault_override=fault_mode,
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                    )
                    self._send_json(200, {"mode": fault_mode, "sync_result": res})
                    return

                # ---- Operations: Reminders, Outbox, Queues, Settings, Team, Audit, Backup ----
                if method == "GET" and path == "/api/operations":
                    sess = self._require_auth(conn, permission="dispute:read")
                    tid = sess["tenant_id"]
                    tenant = dict(conn.execute("SELECT * FROM tenants WHERE id = ?", (tid,)).fetchone())
                    reminders = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT r.*, d.shopify_dispute_id
                            FROM reminders r
                            JOIN disputes d ON d.id = r.dispute_id
                            WHERE r.tenant_id = ?
                            ORDER BY r.scheduled_for_utc ASC LIMIT 100
                            """,
                            (tid,),
                        ).fetchall()
                    ]
                    outbox = [
                        dict(e)
                        for e in conn.execute(
                            "SELECT * FROM email_outbox WHERE tenant_id = ? ORDER BY sent_at DESC LIMIT 50",
                            (tid,),
                        ).fetchall()
                    ]
                    jobs = [
                        dict(j)
                        for j in conn.execute(
                            "SELECT * FROM job_queue WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 40",
                            (tid,),
                        ).fetchall()
                    ]
                    dlq = [
                        dict(d)
                        for d in conn.execute(
                            "SELECT * FROM dead_letter_jobs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 40",
                            (tid,),
                        ).fetchall()
                    ]
                    self._send_json(
                        200,
                        {
                            "tenant_settings": {
                                "retention_days": tenant["retention_days"],
                                "reminder_intervals": parse_json_field(
                                    tenant["reminder_intervals_json"], ["168h", "72h", "24h", "4h"]
                                ),
                            },
                            "reminders": reminders,
                            "email_outbox": outbox,
                            "job_queue": jobs,
                            "dead_letter_jobs": dlq,
                        },
                    )
                    return

                if method == "POST" and path == "/api/operations/run-tick":
                    sess = self._require_auth(conn, permission="settings:manage", check_csrf=True)
                    res = run_scheduled_reconciliation_tick(
                        conn, config, tenant_id=sess["tenant_id"], sync_connected_shops=True
                    )
                    self._send_json(200, res)
                    return

                m = re.fullmatch(r"/api/operations/dlq/([^/]+)/retry", path)
                if method == "POST" and m:
                    sess = self._require_auth(conn, permission="settings:manage", check_csrf=True)
                    res = retry_dead_letter_job(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        dlq_id=m.group(1),
                        user_id=sess["user_id"],
                        user_email=sess["email"],
                    )
                    self._send_json(200, res)
                    return

                if method == "POST" and path == "/api/settings":
                    sess = self._require_auth(conn, permission="settings:manage", check_csrf=True)
                    body = self._read_json_body()
                    retention_days = max(7, min(3650, int(body.get("retention_days", 90))))
                    intervals = body.get("reminder_intervals") or ["168h", "72h", "24h", "4h"]
                    if not isinstance(intervals, list) or not intervals:
                        raise HTTPError(400, "reminder_intervals must be a non-empty list")
                    conn.execute(
                        "UPDATE tenants SET retention_days = ?, reminder_intervals_json = ? WHERE id = ?",
                        (retention_days, json.dumps([str(i) for i in intervals]), sess["tenant_id"]),
                    )
                    for d in conn.execute(
                        "SELECT id FROM disputes WHERE tenant_id = ?", (sess["tenant_id"],)
                    ).fetchall():
                        schedule_dispute_reminders(conn, tenant_id=sess["tenant_id"], dispute_id=d["id"])
                    record_audit_event(
                        conn,
                        tenant_id=sess["tenant_id"],
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                        action="settings.updated",
                        resource_type="tenant",
                        resource_id=sess["tenant_id"],
                        details={"retention_days": retention_days, "reminder_intervals": intervals},
                    )
                    self._send_json(
                        200,
                        {"retention_days": retention_days, "reminder_intervals": intervals},
                    )
                    return

                if method == "GET" and path == "/api/team":
                    sess = self._require_auth(conn, permission="dispute:read")
                    rows = conn.execute(
                        """
                        SELECT u.id, u.email, u.full_name, u.email_verified, u.mfa_enabled, tur.role, tur.created_at
                        FROM users u
                        JOIN tenant_user_roles tur ON tur.user_id = u.id
                        WHERE tur.tenant_id = ?
                        ORDER BY tur.created_at ASC
                        """,
                        (sess["tenant_id"],),
                    ).fetchall()
                    self._send_json(200, {"members": [dict(r) for r in rows]})
                    return

                if method == "POST" and path == "/api/team/invite":
                    sess = self._require_auth(conn, permission="team:manage", check_csrf=True)
                    body = self._read_json_body()
                    email = (body.get("email") or "").strip().lower()
                    full_name = (body.get("full_name") or "").strip()
                    role = (body.get("role") or "support_agent").strip()
                    password = body.get("password") or "DisputeDesk2026!"
                    if role not in {"owner", "ops_finance_lead", "support_agent"}:
                        raise HTTPError(400, "Invalid role")
                    if not email or not full_name:
                        raise HTTPError(400, "email and full_name required")
                    now_iso = utc_now_iso()
                    existing_u = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
                    if existing_u:
                        uid = existing_u["id"]
                        # Only update role if already member of THIS tenant; never steal users from other tenants
                        mem = conn.execute(
                            "SELECT id FROM tenant_user_roles WHERE tenant_id = ? AND user_id = ?",
                            (sess["tenant_id"], uid),
                        ).fetchone()
                        if not mem:
                            raise HTTPError(409, "Email already registered in another workspace")
                        conn.execute("UPDATE tenant_user_roles SET role = ? WHERE id = ?", (role, mem["id"]))
                    else:
                        uid = f"usr_{uuid.uuid4().hex[:12]}"
                        conn.execute(
                            "INSERT INTO users (id, email, full_name, password_hash, email_verified, mfa_enabled, created_at) VALUES (?, ?, ?, ?, 1, 0, ?)",
                            (uid, email, full_name, hash_password(password, iterations=config.pbkdf2_iterations), now_iso),
                        )
                        conn.execute(
                            "INSERT INTO tenant_user_roles (id, tenant_id, user_id, role, created_at) VALUES (?, ?, ?, ?, ?)",
                            (f"tur_{uuid.uuid4().hex[:12]}", sess["tenant_id"], uid, role, now_iso),
                        )
                    record_audit_event(
                        conn,
                        tenant_id=sess["tenant_id"],
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                        action="team.member_saved",
                        resource_type="user",
                        resource_id=uid,
                        details={"email": email, "role": role},
                    )
                    self._send_json(201, {"user_id": uid, "email": email, "role": role})
                    return

                if method == "GET" and path == "/api/audit":
                    sess = self._require_auth(conn, permission="audit:read")
                    action_filter = (query.get("action") or [None])[0]
                    events = list_audit_events(
                        conn, tenant_id=sess["tenant_id"], action_filter=action_filter, limit=120
                    )
                    self._send_json(200, {"audit_events": events})
                    return

                if method == "POST" and path == "/api/backups/create":
                    sess = self._require_auth(conn, permission="backup:manage", check_csrf=True)
                    info = create_encrypted_backup(config, label=sess["tenant_slug"])
                    record_audit_event(
                        conn,
                        tenant_id=sess["tenant_id"],
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                        action="backup.created",
                        resource_type="backup",
                        resource_id=info["backup_id"],
                        details={"filename": info["filename"], "encrypted_bytes": info["encrypted_bytes"]},
                    )
                    self._send_json(201, info)
                    return

                if method == "POST" and path == "/api/retention/purge":
                    sess = self._require_auth(conn, permission="backup:manage", check_csrf=True)
                    body = self._read_json_body()
                    purged = purge_expired_evidence_files(
                        conn,
                        config,
                        tenant_id=sess["tenant_id"],
                        actor_user_id=sess["user_id"],
                        actor_email=sess["email"],
                        now_iso=body.get("as_of_utc"),
                    )
                    self._send_json(200, {"purged_files": purged})
                    return

                raise HTTPError(404, f"Endpoint not found: {method} {path}")

    return DisputeDeskHandler


class BackgroundScheduler:
    """Lightweight daemon thread executing periodic reconciliation, reminders, and retention sweeps."""

    def __init__(self, config: AppConfig, interval_seconds: int = 20) -> None:
        self.config = config
        self.interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run_loop, name="disputedesk-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def _run_loop(self) -> None:
        while not self._stop.wait(self.interval_seconds):
            try:
                with db_session(self.config) as conn:
                    # Process queue, dispatch due reminders, and purge expired retention files
                    process_job_queue(conn, self.config)
                    dispatch_due_reminders(conn)
                    purge_expired_evidence_files(conn, self.config)
            except Exception:
                pass


def create_server(config: AppConfig, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    handler_cls = make_handler(config)
    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((host, config.port), handler_cls)
