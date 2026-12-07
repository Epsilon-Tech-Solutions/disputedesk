"""Simulated Shopify OAuth handler and GraphQL Admin API adapter (version 2026-07)."""

from __future__ import annotations

import hashlib
import hmac
import json
import random
import re
import sqlite3
import time
import uuid
from datetime import timedelta
from typing import Any, Callable

from app.audit import record_audit_event
from app.config import REQUIRED_SHOPIFY_SCOPES, AppConfig
from app.db import TenantScopedDB, parse_json_field
from app.files import purge_expired_evidence_files
from app.security import decrypt_secret, encrypt_secret, generate_token, mask_token_fingerprint
from app.timezone_utils import to_utc_iso, utc_now, utc_now_iso

SHOP_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\.myshopify\.com$")

SUPPORTED_DISPUTE_EVIDENCE_FIELDS = (
    "uncategorizedText",
    "shippingTrackingNumber",
    "shippingCarrier",
    "shippingDate",
    "shippingAddress",
    "customerEmailAddress",
    "customerFirstName",
    "customerLastName",
    "refundPolicyDisclosure",
    "cancellationPolicyDisclosure",
    "cancellationRebuttal",
    "customerCommunication",
)


class ShopifyAdapterError(RuntimeError):
    """Base error from the Shopify adapter."""


class OAuthValidationError(ShopifyAdapterError):
    """Invalid OAuth state, callback, domain, or scope."""


class ShopAccessRevokedError(ShopifyAdapterError):
    """Shop uninstalled or access token revoked."""


class MissingScopeError(ShopifyAdapterError):
    """Granted scopes do not include required least-privilege scope."""


class ShopifyTransientError(ShopifyAdapterError):
    """Transient Shopify API error eligible for retry with exponential backoff."""


class ShopifyRateLimitError(ShopifyTransientError):
    """Shopify GraphQL cost throttle / 429 rate limit."""


class ShopifyTimeoutError(ShopifyTransientError):
    """API timeout; state is ambiguous and must be reconciled before repeating mutation."""


def validate_shop_domain(shop_domain: str) -> str:
    cleaned = (shop_domain or "").strip().lower()
    if not SHOP_DOMAIN_RE.match(cleaned):
        raise OAuthValidationError(
            f"Invalid Shopify store domain '{shop_domain}'. Expected '<store>.myshopify.com'."
        )
    return cleaned


def validate_least_privilege_scopes(granted_scopes: str | list[str]) -> list[str]:
    """Validate that granted scopes cover required permissions without unrelated excess."""
    if isinstance(granted_scopes, str):
        scopes = [s.strip() for s in granted_scopes.split(",") if s.strip()]
    else:
        scopes = [s.strip() for s in granted_scopes if s.strip()]
    scope_set = set(scopes)
    required_set = set(REQUIRED_SHOPIFY_SCOPES)
    missing = required_set - scope_set
    if missing:
        raise MissingScopeError(f"Missing required Shopify scopes: {', '.join(sorted(missing))}")
    extra = scope_set - required_set
    if extra:
        raise OAuthValidationError(
            f"Unnecessary broad scopes requested/granted ({', '.join(sorted(extra))}); least-privilege check failed"
        )
    return sorted(required_set)


def compute_oauth_callback_hmac(secret: str, shop_domain: str, code: str, state: str) -> str:
    msg = f"code={code}&shop={shop_domain}&state={state}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_oauth_callback_hmac(secret: str, shop_domain: str, code: str, state: str, provided_hmac: str | None) -> bool:
    if not provided_hmac:
        return False
    expected = compute_oauth_callback_hmac(secret, shop_domain, code, state)
    return hmac.compare_digest(expected, provided_hmac.strip())


def start_oauth_install(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    user_id: str,
    user_email: str,
    shop_domain: str,
) -> dict[str, Any]:
    """Generate single-use OAuth state and simulated Shopify authorization URL."""
    domain = validate_shop_domain(shop_domain)

    # Ensure shop is not actively connected to a DIFFERENT tenant
    existing = conn.execute(
        "SELECT id, tenant_id, status FROM shops WHERE shop_domain = ?", (domain,)
    ).fetchone()
    if existing and existing["tenant_id"] != tenant_id and existing["status"] == "connected":
        raise OAuthValidationError(
            f"Store '{domain}' is already connected to another DisputeDesk workspace."
        )

    state_token = generate_token(24)
    now_dt = utc_now()
    expires_at = to_utc_iso(now_dt + timedelta(minutes=10))
    state_id = f"ost_{uuid.uuid4().hex[:14]}"
    scopes_csv = ",".join(REQUIRED_SHOPIFY_SCOPES)

    conn.execute(
        """
        INSERT INTO oauth_states (
            id, tenant_id, user_id, state_token, shop_domain, requested_scopes, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (state_id, tenant_id, user_id, state_token, domain, scopes_csv, expires_at, to_utc_iso(now_dt)),
    )

    # Ensure simulated upstream store exists so test installs work seamlessly
    sim_row = conn.execute(
        "SELECT shop_domain FROM sim_shopify_stores WHERE shop_domain = ?", (domain,)
    ).fetchone()
    if not sim_row:
        store_label = domain.split(".")[0].replace("-", " ").title()
        conn.execute(
            """
            INSERT INTO sim_shopify_stores (
                shop_domain, shop_name, timezone, currency, active_token,
                granted_scopes, webhook_secret, is_revoked, fault_mode
            ) VALUES (?, ?, 'America/New_York', 'USD', ?, ?, ?, 0, 'none')
            """,
            (
                domain,
                store_label,
                f"shpat_sim_{uuid.uuid4().hex[:16]}",
                scopes_csv,
                config.shopify_client_secret,
            ),
        )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="shop.oauth_started",
        resource_type="oauth_state",
        resource_id=state_id,
        details={"shop_domain": domain, "requested_scopes": list(REQUIRED_SHOPIFY_SCOPES)},
    )

    auth_url = (
        f"/oauth/shopify/authorize?client_id={config.shopify_client_id}"
        f"&shop={domain}&scope={scopes_csv}&state={state_token}"
    )
    return {
        "state_token": state_token,
        "shop_domain": domain,
        "requested_scopes": list(REQUIRED_SHOPIFY_SCOPES),
        "expires_at": expires_at,
        "authorize_url": auth_url,
    }


def complete_oauth_callback(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    state_token: str,
    shop_domain: str,
    code: str,
    granted_scopes: str | None = None,
    callback_hmac: str | None = None,
    require_hmac: bool = True,
) -> dict[str, Any]:
    """Validate OAuth state, exchange authorization code, encrypt token, and test connection."""
    domain = validate_shop_domain(shop_domain)
    if not state_token or not code:
        raise OAuthValidationError("Missing OAuth state or authorization code")

    state_row = conn.execute(
        "SELECT * FROM oauth_states WHERE state_token = ?", (state_token,)
    ).fetchone()
    if not state_row:
        raise OAuthValidationError("Invalid or unknown OAuth state token")
    if state_row["used_at"] is not None:
        raise OAuthValidationError("OAuth state token has already been used")
    if state_row["shop_domain"] != domain:
        raise OAuthValidationError("OAuth state shop_domain mismatch")
    if utc_now_iso() > state_row["expires_at"]:
        raise OAuthValidationError("OAuth state token has expired")

    if require_hmac and not verify_oauth_callback_hmac(
        config.shopify_client_secret, domain, code, state_token, callback_hmac
    ):
        raise OAuthValidationError("Invalid Shopify OAuth callback HMAC signature")

    # Mark state single-use immediately
    now_iso = utc_now_iso()
    conn.execute("UPDATE oauth_states SET used_at = ? WHERE id = ?", (now_iso, state_row["id"]))

    scopes_list = validate_least_privilege_scopes(granted_scopes or state_row["requested_scopes"])
    scopes_csv = ",".join(scopes_list)

    # Simulated token exchange against sim_shopify_stores
    sim_store = conn.execute(
        "SELECT * FROM sim_shopify_stores WHERE shop_domain = ?", (domain,)
    ).fetchone()
    if not sim_store:
        raise OAuthValidationError(f"Simulated Shopify store '{domain}' not found")

    raw_access_token = f"shpat_live_{uuid.uuid4().hex}"
    conn.execute(
        """
        UPDATE sim_shopify_stores
        SET active_token = ?, granted_scopes = ?, is_revoked = 0
        WHERE shop_domain = ?
        """,
        (raw_access_token, scopes_csv, domain),
    )

    # Minimal connection test via GraphQL adapter before activating shop
    shop_info = test_store_connection_with_token(
        conn, config, shop_domain=domain, raw_token=raw_access_token
    )

    tenant_id = state_row["tenant_id"]
    user_id = state_row["user_id"]
    user_row = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
    user_email = user_row["email"] if user_row else "system"

    enc_token = encrypt_secret(config.master_key, raw_access_token, aad=f"shop:{domain}")
    enc_wh_secret = encrypt_secret(
        config.master_key, sim_store["webhook_secret"], aad=f"wh:{domain}"
    )
    fingerprint = mask_token_fingerprint(raw_access_token)

    existing = conn.execute("SELECT * FROM shops WHERE shop_domain = ?", (domain,)).fetchone()
    if existing:
        if existing["tenant_id"] != tenant_id and existing["status"] == "connected":
            raise OAuthValidationError("Store belongs to another active tenant")
        shop_id = existing["id"]
        conn.execute(
            """
            UPDATE shops
            SET tenant_id = ?, shop_name = ?, timezone = ?, currency = ?, scopes = ?,
                access_token_encrypted = ?, token_fingerprint = ?, webhook_secret_encrypted = ?,
                api_version = ?, status = 'connected', last_sync_at = ?, last_sync_status = 'connected',
                last_error = NULL, installed_at = ?, revoked_at = NULL,
                retention_purge_due_at = NULL, retention_purged_at = NULL
            WHERE id = ?
            """,
            (
                tenant_id,
                shop_info["name"],
                shop_info["ianaTimezone"],
                shop_info["currencyCode"],
                scopes_csv,
                enc_token,
                fingerprint,
                enc_wh_secret,
                config.shopify_api_version,
                now_iso,
                now_iso,
                shop_id,
            ),
        )
    else:
        shop_id = f"shp_{uuid.uuid4().hex[:14]}"
        conn.execute(
            """
            INSERT INTO shops (
                id, tenant_id, shop_domain, shop_name, timezone, currency, scopes,
                access_token_encrypted, token_fingerprint, webhook_secret_encrypted,
                api_version, status, last_sync_at, last_sync_status, installed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?, 'connected', ?)
            """,
            (
                shop_id,
                tenant_id,
                domain,
                shop_info["name"],
                shop_info["ianaTimezone"],
                shop_info["currencyCode"],
                scopes_csv,
                enc_token,
                fingerprint,
                enc_wh_secret,
                config.shopify_api_version,
                now_iso,
                now_iso,
            ),
        )

    conn.execute(
        """
        INSERT INTO shopify_sync_cursors (id, tenant_id, shop_id, resource_type, cursor_value, last_synced_at, last_status)
        VALUES (?, ?, ?, 'disputes', NULL, ?, 'ready')
        ON CONFLICT(shop_id, resource_type) DO UPDATE SET last_status = 'ready'
        """,
        (f"cur_{uuid.uuid4().hex[:12]}", tenant_id, shop_id, now_iso),
    )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        actor_email=user_email,
        action="shop.connected",
        resource_type="shop",
        resource_id=shop_id,
        details={
            "shop_domain": domain,
            "scopes": scopes_list,
            "token_fingerprint": fingerprint,
            "connection_test": shop_info,
        },
    )
    return dict(conn.execute("SELECT * FROM shops WHERE id = ?", (shop_id,)).fetchone())


def revoke_or_uninstall_shop(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    shop_id: str,
    reason: str = "app_uninstalled",
    actor_user_id: str | None = None,
    actor_email: str | None = None,
    purge_immediately: bool = False,
) -> dict[str, Any]:
    """Immediately block API access, clear active token, queue retention purge, and alert merchant."""
    tdb = TenantScopedDB(conn, tenant_id)
    shop = dict(tdb.require_by_id("shops", shop_id))
    now_dt = utc_now()
    now_iso = to_utc_iso(now_dt)
    new_status = "uninstalled" if "uninstall" in reason else "revoked"
    purge_due = now_iso if purge_immediately else to_utc_iso(now_dt + timedelta(days=30))

    conn.execute(
        """
        UPDATE shops
        SET status = ?, access_token_encrypted = NULL, token_fingerprint = NULL,
            revoked_at = ?, retention_purge_due_at = ?, last_error = ?
        WHERE id = ? AND tenant_id = ?
        """,
        (new_status, now_iso, purge_due, f"Access disabled ({reason})", shop_id, tenant_id),
    )
    conn.execute(
        "UPDATE sim_shopify_stores SET is_revoked = 1, active_token = NULL WHERE shop_domain = ?",
        (shop["shop_domain"],),
    )
    # Cancel pending reminders for this shop's disputes
    conn.execute(
        """
        UPDATE reminders SET status = 'cancelled'
        WHERE tenant_id = ? AND status = 'pending'
          AND dispute_id IN (SELECT id FROM disputes WHERE shop_id = ? AND tenant_id = ?)
        """,
        (tenant_id, shop_id, tenant_id),
    )

    purged_files = 0
    if purge_immediately:
        purged_files = purge_expired_evidence_files(
            conn,
            config,
            tenant_id=tenant_id,
            force_shop_id=shop_id,
            reason=f"shop_{new_status}_retention_purge",
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            now_iso=now_iso,
        )
        conn.execute(
            "UPDATE shops SET retention_purged_at = ? WHERE id = ?",
            (now_iso, shop_id),
        )

    # Alert owners/ops in simulated email outbox
    owners = conn.execute(
        """
        SELECT u.email FROM users u
        JOIN tenant_user_roles r ON r.user_id = u.id
        WHERE r.tenant_id = ? AND r.role IN ('owner', 'ops_finance_lead')
        """,
        (tenant_id,),
    ).fetchall()
    for owner in owners:
        conn.execute(
            """
            INSERT INTO email_outbox (
                id, tenant_id, recipient_email, subject, body_text, email_type, sent_at
            ) VALUES (?, ?, ?, ?, ?, 'shop_revoked_alert', ?)
            """,
            (
                f"eml_{uuid.uuid4().hex[:14]}",
                tenant_id,
                owner["email"],
                f"[DisputeDesk Alert] Shopify access {new_status} for {shop['shop_domain']}",
                (
                    f"Store {shop['shop_domain']} authorization was {new_status} ({reason}) at {now_iso}.\n"
                    f"All Shopify API access is immediately blocked. Retention deletion scheduled for {purge_due}."
                ),
                now_iso,
            ),
        )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email or "shopify_webhook",
        action=f"shop.{new_status}",
        resource_type="shop",
        resource_id=shop_id,
        details={
            "shop_domain": shop["shop_domain"],
            "reason": reason,
            "retention_purge_due_at": purge_due,
            "purged_files_immediately": purged_files,
        },
    )
    return dict(tdb.require_by_id("shops", shop_id))


def _require_active_shop_token(
    conn: sqlite3.Connection, config: AppConfig, shop: dict[str, Any], required_scope: str
) -> tuple[str, sqlite3.Row]:
    if shop["status"] in {"uninstalled", "revoked"} or not shop.get("access_token_encrypted"):
        raise ShopAccessRevokedError(
            f"Shop '{shop['shop_domain']}' access is {shop['status']}; API calls are blocked."
        )
    token = decrypt_secret(config.master_key, shop["access_token_encrypted"], aad=f"shop:{shop['shop_domain']}")
    sim_store = conn.execute(
        "SELECT * FROM sim_shopify_stores WHERE shop_domain = ?", (shop["shop_domain"],)
    ).fetchone()
    if not sim_store or sim_store["is_revoked"] or sim_store["active_token"] != token:
        conn.execute(
            "UPDATE shops SET status = 'revoked', last_error = 'Token revoked upstream' WHERE id = ?",
            (shop["id"],),
        )
        raise ShopAccessRevokedError(
            f"Shopify token for '{shop['shop_domain']}' was revoked or expired upstream."
        )
    granted = {s.strip() for s in sim_store["granted_scopes"].split(",") if s.strip()}
    if required_scope not in granted:
        conn.execute(
            "UPDATE shops SET last_error = ? WHERE id = ?",
            (f"Missing required scope: {required_scope}", shop["id"]),
        )
        raise MissingScopeError(f"Shop lacks required Shopify scope: {required_scope}")
    return token, sim_store


def test_store_connection_with_token(
    conn: sqlite3.Connection, config: AppConfig, *, shop_domain: str, raw_token: str
) -> dict[str, Any]:
    """Perform minimal GraphQL connection check { shop { name ianaTimezone currencyCode } }."""
    sim_store = conn.execute(
        "SELECT * FROM sim_shopify_stores WHERE shop_domain = ?", (shop_domain,)
    ).fetchone()
    if not sim_store or sim_store["is_revoked"] or sim_store["active_token"] != raw_token:
        raise ShopAccessRevokedError("Shopify connection test failed: invalid or revoked token")
    return {
        "name": sim_store["shop_name"],
        "ianaTimezone": sim_store["timezone"],
        "currencyCode": sim_store["currency"],
        "apiVersion": config.shopify_api_version,
    }


def _consume_fault_mode(conn: sqlite3.Connection, sim_store: sqlite3.Row, override_fault: str | None) -> str:
    mode = override_fault or sim_store["fault_mode"] or "none"
    if mode.endswith("_once") and override_fault is None:
        conn.execute(
            "UPDATE sim_shopify_stores SET fault_mode = 'none' WHERE shop_domain = ?",
            (sim_store["shop_domain"],),
        )
    return mode


def run_with_retry_backoff(
    fn: Callable[[int], Any],
    *,
    max_attempts: int = 3,
    base_delay_sec: float = 0.01,
) -> tuple[Any, int]:
    """Execute a Shopify API call with exponential backoff and jitter on transient errors."""
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn(attempt), attempt
        except ShopifyTransientError:
            if attempt >= max_attempts:
                raise
            delay = base_delay_sec * (2 ** (attempt - 1)) + random.uniform(0.0, base_delay_sec)
            time.sleep(delay)


class ShopifyGraphQLAdapter:
    """Versioned GraphQL Admin API adapter isolating pagination, rate limits, timeouts, and evidence updates."""

    def __init__(self, conn: sqlite3.Connection, config: AppConfig) -> None:
        self.conn = conn
        self.config = config

    def _query_cost_meta(self, actual_cost: int = 24, available: int = 976) -> dict[str, Any]:
        return {
            "requestedQueryCost": actual_cost,
            "actualQueryCost": actual_cost,
            "throttleStatus": {
                "maximumAvailable": 1000.0,
                "currentlyAvailable": float(available),
                "restoreRate": 50.0,
            },
        }

    def fetch_disputes_page(
        self,
        shop: dict[str, Any],
        *,
        first: int = 2,
        after: str | None = None,
        fault_override: str | None = None,
    ) -> dict[str, Any]:
        """Paginated GraphQL disputes query with rate-limit/timeout simulation."""
        _, sim_store = _require_active_shop_token(
            self.conn, self.config, shop, "read_shopify_payments_disputes"
        )
        mode = _consume_fault_mode(self.conn, sim_store, fault_override)
        if mode in {"rate_limit_once", "rate_limit_always"}:
            raise ShopifyRateLimitError("GraphQL THROTTLED (429): Query cost exceeded available bucket")
        if mode in {"timeout_once", "timeout_always"}:
            raise ShopifyTimeoutError("Shopify GraphQL Admin API request timed out")
        if mode == "missing_scope":
            raise MissingScopeError("Missing read_shopify_payments_disputes scope")
        if mode == "revoked_token":
            raise ShopAccessRevokedError("Shopify token revoked during API call")

        rows = self.conn.execute(
            """
            SELECT * FROM sim_shopify_disputes
            WHERE shop_domain = ?
            ORDER BY updated_at ASC, id ASC
            """,
            (shop["shop_domain"],),
        ).fetchall()

        start_idx = 0
        if after is not None:
            try:
                start_idx = int(after)
            except ValueError:
                start_idx = 0
        slice_rows = rows[start_idx : start_idx + first]
        has_next = (start_idx + first) < len(rows)
        end_cursor = str(start_idx + len(slice_rows)) if slice_rows else after

        nodes = []
        for r in slice_rows:
            payload = parse_json_field(r["payload_json"], {})
            if mode == "partial_data":
                # Simulate partial GraphQL payload (missing optional order or tracking summary)
                payload = dict(payload)
                payload.pop("order_payload", None)
            nodes.append(payload)

        return {
            "data": {
                "shopifyPaymentsAccount": {
                    "disputes": {
                        "edges": [{"cursor": str(start_idx + i + 1), "node": n} for i, n in enumerate(nodes)],
                        "pageInfo": {"hasNextPage": has_next, "endCursor": end_cursor},
                    }
                }
            },
            "extensions": {"cost": self._query_cost_meta(actual_cost=10 + len(nodes) * 4)},
        }

    def fetch_all_disputes_paginated(
        self,
        shop: dict[str, Any],
        *,
        page_size: int = 2,
        fault_override: str | None = None,
        max_attempts: int = 3,
    ) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]]]:
        """Iterate GraphQL cursor pages using exponential backoff for transient errors."""
        all_nodes: list[dict[str, Any]] = []
        cost_history: list[dict[str, Any]] = []
        cursor: str | None = None
        total_attempts = 0
        pages = 0

        while True:
            pages += 1
            resp, attempts = run_with_retry_backoff(
                lambda _att, c=cursor: self.fetch_disputes_page(
                    shop, first=page_size, after=c, fault_override=fault_override
                ),
                max_attempts=max_attempts,
            )
            total_attempts += attempts
            disputes_conn = resp["data"]["shopifyPaymentsAccount"]["disputes"]
            for edge in disputes_conn["edges"]:
                all_nodes.append(edge["node"])
            cost_history.append(resp["extensions"]["cost"])
            page_info = disputes_conn["pageInfo"]
            if not page_info["hasNextPage"]:
                break
            cursor = page_info["endCursor"]
            if pages > 50:
                break

        return all_nodes, total_attempts, cost_history

    def fetch_order_by_id(
        self,
        shop: dict[str, Any],
        shopify_order_id: str,
        *,
        fault_override: str | None = None,
    ) -> dict[str, Any] | None:
        """Query single Shopify order via GraphQL."""
        _, sim_store = _require_active_shop_token(self.conn, self.config, shop, "read_orders")
        mode = _consume_fault_mode(self.conn, sim_store, fault_override)
        if mode in {"timeout_once", "timeout_always"}:
            raise ShopifyTimeoutError("Timeout retrieving order from Shopify GraphQL")
        if mode in {"rate_limit_once", "rate_limit_always"}:
            raise ShopifyRateLimitError("Throttled retrieving order from Shopify GraphQL")

        row = self.conn.execute(
            "SELECT * FROM sim_shopify_orders WHERE shop_domain = ? AND shopify_order_id = ?",
            (shop["shop_domain"], shopify_order_id),
        ).fetchone()
        if not row:
            return None
        payload = parse_json_field(row["payload_json"], {})
        if mode == "partial_data":
            payload = dict(payload)
            payload["fulfillments"] = []
        return payload

    def fetch_single_dispute(
        self, shop: dict[str, Any], shopify_dispute_id: str
    ) -> dict[str, Any] | None:
        """Reconcile a single dispute directly from Shopify GraphQL."""
        _require_active_shop_token(
            self.conn, self.config, shop, "read_shopify_payments_disputes"
        )
        row = self.conn.execute(
            "SELECT * FROM sim_shopify_disputes WHERE shop_domain = ? AND shopify_dispute_id = ?",
            (shop["shop_domain"], shopify_dispute_id),
        ).fetchone()
        return parse_json_field(row["payload_json"], None) if row else None

    def dispute_evidence_update(
        self,
        shop: dict[str, Any],
        dispute: dict[str, Any],
        *,
        evidence_input: dict[str, str],
        fault_override: str | None = None,
    ) -> dict[str, Any]:
        """Simulate Shopify GraphQL `disputeEvidenceUpdate` mutation.

        IMPORTANT: Never performs final dispute submission; merchant confirmation in Shopify Admin
        is mandatory. If a timeout occurs, reconciles current upstream state first.
        """
        _, sim_store = _require_active_shop_token(
            self.conn, self.config, shop, "write_shopify_payments_dispute_evidence"
        )

        # Restrict strictly to supported Shopify evidence fields
        filtered_input = {
            k: str(v)
            for k, v in evidence_input.items()
            if k in SUPPORTED_DISPUTE_EVIDENCE_FIELDS and str(v).strip()
        }
        if not filtered_input:
            raise ValueError("At least one supported Shopify evidence field must be selected")

        mode = _consume_fault_mode(self.conn, sim_store, fault_override)
        if mode in {"rate_limit_once", "rate_limit_always"}:
            raise ShopifyRateLimitError("Shopify disputeEvidenceUpdate throttled (429)")
        if mode == "missing_scope":
            raise MissingScopeError("Missing write_shopify_payments_dispute_evidence scope")

        if mode in {"timeout_once", "timeout_always"}:
            # Timeout means outcome is UNKNOWN -> reconcile with Shopify before repeating mutation!
            reconciled = self.fetch_single_dispute(shop, dispute["shopify_dispute_id"])
            return {
                "status": "ambiguous_timeout_reconciled",
                "mutation": "disputeEvidenceUpdate",
                "submitted_to_card_network": False,
                "message": (
                    "Shopify GraphQL mutation timed out; outcome was unknown. "
                    "DisputeDesk reconciled current upstream state instead of blindly repeating or submitting."
                ),
                "reconciled_dispute": reconciled,
                "userErrors": [
                    {
                        "field": None,
                        "message": "Upstream timeout occurred; reconciled upstream state. Review and retry update if fields are missing.",
                    }
                ],
            }

        now_iso = utc_now_iso()
        sim_row = self.conn.execute(
            "SELECT * FROM sim_shopify_disputes WHERE shop_domain = ? AND shopify_dispute_id = ?",
            (shop["shop_domain"], dispute["shopify_dispute_id"]),
        ).fetchone()
        if sim_row:
            payload = parse_json_field(sim_row["payload_json"], {})
            existing_ev = payload.get("evidence_fields") or {}
            existing_ev.update(filtered_input)
            payload["evidence_fields"] = existing_ev
            payload["evidence_updated_at"] = now_iso
            payload["updated_at"] = now_iso
            self.conn.execute(
                "UPDATE sim_shopify_disputes SET payload_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(payload), now_iso, sim_row["id"]),
            )

        evidence_gid = (
            dispute.get("shopify_evidence_gid")
            or f"gid://shopify/ShopifyPaymentsDisputeEvidence/{dispute['shopify_dispute_id']}"
        )
        return {
            "status": "updated_in_shopify",
            "mutation": "disputeEvidenceUpdate",
            "apiVersion": self.config.shopify_api_version,
            "submitted_to_card_network": False,
            "requires_manual_shopify_admin_submission": True,
            "data": {
                "disputeEvidenceUpdate": {
                    "disputeEvidence": {
                        "id": evidence_gid,
                        "submitted": False,
                        "updatedFields": sorted(filtered_input.keys()),
                        "updatedAt": now_iso,
                    },
                    "userErrors": [],
                }
            },
            "extensions": {"cost": self._query_cost_meta(actual_cost=15)},
        }
