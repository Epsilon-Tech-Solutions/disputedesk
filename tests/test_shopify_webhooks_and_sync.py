"""Tests for Shopify OAuth, revocation/uninstall, HMAC webhooks, dedup/replay, GraphQL adapter, and order linking."""

from __future__ import annotations

import json
import unittest
from datetime import timedelta

from app.config import REQUIRED_SHOPIFY_SCOPES
from app.db import db_session
from app.security import compute_shopify_webhook_hmac
from app.shopify_adapter import (
    MissingScopeError,
    OAuthValidationError,
    ShopAccessRevokedError,
    ShopifyGraphQLAdapter,
    complete_oauth_callback,
    compute_oauth_callback_hmac,
    revoke_or_uninstall_shop,
    start_oauth_install,
)
from app.timezone_utils import to_utc_iso, utc_now
from app.workflows import (
    confirm_and_push_shopify_evidence_update,
    enqueue_job,
    link_unresolved_order_manually,
    process_job_queue,
    sync_shop_disputes,
    upsert_dispute_from_shopify_payload,
    upsert_order_from_shopify_payload,
)
from tests.helpers import TestAppContext, TestHttpClient


class ShopifyWebhooksAndSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = TestAppContext(start_http=True)

    def tearDown(self) -> None:
        self.ctx.close()

    def test_oauth_state_scope_callback_and_single_use(self) -> None:
        with db_session(self.ctx.config) as conn:
            started = start_oauth_install(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                user_id="usr_hp_owner",
                user_email="owner@harborpine.example",
                shop_domain="coastal-roasters.myshopify.com",
            )
            state = started["state_token"]
            code = "authcode_991"
            cb_hmac = compute_oauth_callback_hmac(
                self.ctx.config.shopify_client_secret,
                "coastal-roasters.myshopify.com",
                code,
                state,
            )

            # Tampered state fails
            with self.assertRaises(OAuthValidationError):
                complete_oauth_callback(
                    conn,
                    self.ctx.config,
                    state_token="wrong_state",
                    shop_domain="coastal-roasters.myshopify.com",
                    code=code,
                    callback_hmac=cb_hmac,
                )

            # Invalid HMAC fails
            with self.assertRaises(OAuthValidationError):
                complete_oauth_callback(
                    conn,
                    self.ctx.config,
                    state_token=state,
                    shop_domain="coastal-roasters.myshopify.com",
                    code=code,
                    callback_hmac="bad_hmac",
                )

            # Insufficient scopes rejected (note: state was marked used? wait - state check runs before HMAC/scopes!)
            # Start a fresh state to test missing/overbroad scopes cleanly
            st2 = start_oauth_install(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                user_id="usr_hp_owner",
                user_email="owner@harborpine.example",
                shop_domain="coastal-roasters.myshopify.com",
            )["state_token"]
            hmac2 = compute_oauth_callback_hmac(
                self.ctx.config.shopify_client_secret, "coastal-roasters.myshopify.com", code, st2
            )
            with self.assertRaises(MissingScopeError):
                complete_oauth_callback(
                    conn,
                    self.ctx.config,
                    state_token=st2,
                    shop_domain="coastal-roasters.myshopify.com",
                    code=code,
                    granted_scopes="read_orders",
                    callback_hmac=hmac2,
                )

            # Overbroad unrelated scopes rejected (least privilege)
            st3 = start_oauth_install(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                user_id="usr_hp_owner",
                user_email="owner@harborpine.example",
                shop_domain="coastal-roasters.myshopify.com",
            )["state_token"]
            hmac3 = compute_oauth_callback_hmac(
                self.ctx.config.shopify_client_secret, "coastal-roasters.myshopify.com", code, st3
            )
            with self.assertRaises(OAuthValidationError):
                complete_oauth_callback(
                    conn,
                    self.ctx.config,
                    state_token=st3,
                    shop_domain="coastal-roasters.myshopify.com",
                    code=code,
                    granted_scopes=",".join(REQUIRED_SHOPIFY_SCOPES) + ",write_products",
                    callback_hmac=hmac3,
                )

            # Valid callback succeeds and marks state used
            shop = complete_oauth_callback(
                conn,
                self.ctx.config,
                state_token=state,
                shop_domain="coastal-roasters.myshopify.com",
                code=code,
                granted_scopes=",".join(REQUIRED_SHOPIFY_SCOPES),
                callback_hmac=cb_hmac,
            )
            self.assertEqual(shop["status"], "connected")
            self.assertEqual(shop["shop_domain"], "coastal-roasters.myshopify.com")
            self.assertTrue(shop["access_token_encrypted"].startswith("v1:"))

            # Reusing same OAuth state fails
            with self.assertRaises(OAuthValidationError):
                complete_oauth_callback(
                    conn,
                    self.ctx.config,
                    state_token=state,
                    shop_domain="coastal-roasters.myshopify.com",
                    code=code,
                    callback_hmac=cb_hmac,
                )

    def test_shop_uninstall_blocks_api_and_triggers_retention_purge(self) -> None:
        with db_session(self.ctx.config) as conn:
            kg_file_id = self.ctx.seed_ids["kg_file_id"]
            file_before = conn.execute("SELECT object_key FROM evidence_files WHERE id = ?", (kg_file_id,)).fetchone()
            obj_path = self.ctx.config.objects_dir / file_before["object_key"]
            self.assertTrue(obj_path.exists())

            revoke_or_uninstall_shop(
                conn,
                self.ctx.config,
                tenant_id="ten_kestrel_gear",
                shop_id="shp_kestrel_main",
                reason="app_uninstalled",
                actor_user_id="usr_kg_owner",
                actor_email="owner@kestrelgear.example",
                purge_immediately=True,
            )

            # File deleted on disk & marked deleted in DB
            self.assertFalse(obj_path.exists())
            file_after = conn.execute("SELECT deleted_at FROM evidence_files WHERE id = ?", (kg_file_id,)).fetchone()
            self.assertIsNotNone(file_after["deleted_at"])

            # Alert email queued in outbox
            alert = conn.execute(
                "SELECT * FROM email_outbox WHERE tenant_id = 'ten_kestrel_gear' AND email_type = 'shop_revoked_alert'"
            ).fetchone()
            self.assertIsNotNone(alert)

            # Subsequent API calls immediately raise ShopAccessRevokedError
            with self.assertRaises(ShopAccessRevokedError):
                sync_shop_disputes(
                    conn, self.ctx.config, tenant_id="ten_kestrel_gear", shop_id="shp_kestrel_main"
                )

    def test_webhook_hmac_dedup_replay_and_out_of_order(self) -> None:
        client = TestHttpClient(self.ctx.port)
        now = utc_now()
        payload = {
            "shopify_dispute_id": "dp_wh_test_1",
            "shopify_order_id": "5500101",
            "amount_cents": 24800,
            "currency": "USD",
            "reason": "PRODUCT_NOT_RECEIVED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=5)),
            "initiated_at_utc": to_utc_iso(now - timedelta(hours=3)),
            "updated_at": to_utc_iso(now),
        }
        raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        valid_hmac = compute_shopify_webhook_hmac(self.ctx.config.shopify_client_secret, raw_bytes)
        base_headers = {
            "X-Shopify-Topic": "disputes/create",
            "X-Shopify-Shop-Domain": "harbor-pine-goods.myshopify.com",
            "X-Shopify-Webhook-Id": "wh_evt_unique_100",
            "X-Shopify-Triggered-At": to_utc_iso(now),
            "Content-Type": "application/json",
        }

        # 1. Invalid HMAC -> 401
        st_bad, _, raw_bad = client.request(
            "POST",
            "/webhooks/shopify",
            raw_body=raw_bytes,
            headers={**base_headers, "X-Shopify-Hmac-Sha256": "wrong_hmac=="},
            send_csrf=False,
        )
        self.assertEqual(st_bad, 401)
        self.assertEqual(json.loads(raw_bad)["status"], "rejected_invalid_hmac")

        # 2. Valid HMAC -> 200 processed
        st_ok, _, raw_ok = client.request(
            "POST",
            "/webhooks/shopify",
            raw_body=raw_bytes,
            headers={**base_headers, "X-Shopify-Hmac-Sha256": valid_hmac},
            send_csrf=False,
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(json.loads(raw_ok)["status"], "processed")

        # 3. Duplicate webhook_event_id -> 200 duplicate_ignored, no duplicate dispute row
        st_dup, _, raw_dup = client.request(
            "POST",
            "/webhooks/shopify",
            raw_body=raw_bytes,
            headers={**base_headers, "X-Shopify-Hmac-Sha256": valid_hmac},
            send_csrf=False,
        )
        self.assertEqual(st_dup, 200)
        self.assertEqual(json.loads(raw_dup)["status"], "duplicate_ignored")

        with db_session(self.ctx.config) as conn:
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM disputes WHERE shopify_dispute_id = 'dp_wh_test_1'"
            ).fetchone()["c"]
            self.assertEqual(cnt, 1)

        # 4. Stale timestamp replay -> 409 rejected_replay
        stale_headers = {
            **base_headers,
            "X-Shopify-Webhook-Id": "wh_evt_stale_101",
            "X-Shopify-Triggered-At": to_utc_iso(now - timedelta(minutes=20)),
            "X-Shopify-Hmac-Sha256": valid_hmac,
        }
        st_rep, _, raw_rep = client.request(
            "POST", "/webhooks/shopify", raw_body=raw_bytes, headers=stale_headers, send_csrf=False
        )
        self.assertEqual(st_rep, 409)
        self.assertEqual(json.loads(raw_rep)["status"], "rejected_replay")

        # 5. Out-of-order: disputes/update arrives with newer timestamp, then older disputes/create arrives late
        newer_payload = {
            **payload,
            "shopify_dispute_id": "dp_ooo_test_2",
            "status": "under_review",
            "updated_at": to_utc_iso(now),
        }
        newer_raw = json.dumps(newer_payload).encode("utf-8")
        newer_hmac = compute_shopify_webhook_hmac(self.ctx.config.shopify_client_secret, newer_raw)
        st_u, _, _ = client.request(
            "POST",
            "/webhooks/shopify",
            raw_body=newer_raw,
            headers={
                "X-Shopify-Topic": "disputes/update",
                "X-Shopify-Shop-Domain": "harbor-pine-goods.myshopify.com",
                "X-Shopify-Webhook-Id": "wh_evt_ooo_newer",
                "X-Shopify-Triggered-At": to_utc_iso(now),
                "X-Shopify-Hmac-Sha256": newer_hmac,
            },
            send_csrf=False,
        )
        self.assertEqual(st_u, 200)

        older_payload = {
            **payload,
            "shopify_dispute_id": "dp_ooo_test_2",
            "status": "needs_response",
            "updated_at": to_utc_iso(now - timedelta(hours=2)),
        }
        older_raw = json.dumps(older_payload).encode("utf-8")
        older_hmac = compute_shopify_webhook_hmac(self.ctx.config.shopify_client_secret, older_raw)
        st_c, _, _ = client.request(
            "POST",
            "/webhooks/shopify",
            raw_body=older_raw,
            headers={
                "X-Shopify-Topic": "disputes/create",
                "X-Shopify-Shop-Domain": "harbor-pine-goods.myshopify.com",
                "X-Shopify-Webhook-Id": "wh_evt_ooo_older",
                "X-Shopify-Triggered-At": to_utc_iso(now),
                "X-Shopify-Hmac-Sha256": older_hmac,
            },
            send_csrf=False,
        )
        self.assertEqual(st_c, 200)
        with db_session(self.ctx.config) as conn:
            d = conn.execute(
                "SELECT status FROM disputes WHERE shopify_dispute_id = 'dp_ooo_test_2'"
            ).fetchone()
            # Must retain newer 'under_review' status instead of regressing to 'needs_response'
            self.assertEqual(d["status"], "under_review")

    def test_graphql_pagination_rate_limit_timeout_partial_and_dlq(self) -> None:
        with db_session(self.ctx.config) as conn:
            # 1. Paginated sync across 5 seeded disputes with page_size=2 -> 3 cost pages
            res = sync_shop_disputes(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                shop_id="shp_harbor_main",
                page_size=2,
            )
            self.assertEqual(res["disputes_synced"], 5)
            self.assertEqual(len(res["cost_history"]), 3)

            # 2. Rate-limit transient once -> automatic exponential backoff retry recovers cleanly
            conn.execute(
                "UPDATE sim_shopify_stores SET fault_mode = 'rate_limit_once' WHERE shop_domain = 'harbor-pine-goods.myshopify.com'"
            )
            res_rl = sync_shop_disputes(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                shop_id="shp_harbor_main",
                page_size=5,
            )
            self.assertGreaterEqual(res_rl["attempts"], 2)

            # 3. Missing scope error distinctly raised (not masked as transient outage)
            with self.assertRaises(MissingScopeError):
                sync_shop_disputes(
                    conn,
                    self.ctx.config,
                    tenant_id="ten_harbor_pine",
                    shop_id="shp_harbor_main",
                    fault_override="missing_scope",
                )

            # 4. Timeout on disputeEvidenceUpdate -> treated as unknown, reconciled, NEVER auto-submitted
            hp_inr = self.ctx.seed_ids["hp_inr_dispute_id"]
            mut_res = confirm_and_push_shopify_evidence_update(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                dispute_id=hp_inr,
                user_id="usr_hp_ops",
                user_email="ops@harborpine.example",
                selected_fields={"shippingCarrier": "UPS"},
                confirm_reviewed=True,
                fault_override="timeout_once",
            )
            self.assertEqual(mut_res["status"], "ambiguous_timeout_reconciled")
            self.assertFalse(mut_res["submitted_to_card_network"])
            self.assertIsNotNone(mut_res["reconciled_dispute"])

            # 5. Exhausted retries move job to Dead-Letter Queue
            enqueue_job(
                conn,
                tenant_id="ten_harbor_pine",
                shop_id="shp_harbor_main",
                job_type="sync_shop",
                payload={"fault_override": "timeout_always"},
                max_attempts=1,
            )
            qres = process_job_queue(conn, self.ctx.config, tenant_id="ten_harbor_pine")
            self.assertEqual(qres["dead_lettered"], 1)
            dlq_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM dead_letter_jobs WHERE tenant_id = 'ten_harbor_pine'"
            ).fetchone()["c"]
            self.assertEqual(dlq_cnt, 1)

    def test_missing_order_unresolved_state_manual_link_and_multiple_fulfillments(self) -> None:
        with db_session(self.ctx.config) as conn:
            hp_shop = dict(conn.execute("SELECT * FROM shops WHERE id = 'shp_harbor_main'").fetchone())
            now = utc_now()

            # Dispute whose order does not exist in Shopify yet -> MUST NOT discard dispute
            d = upsert_dispute_from_shopify_payload(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                shop=hp_shop,
                payload={
                    "shopify_dispute_id": "dp_missing_order_99",
                    "shopify_order_id": "88887777",
                    "amount_cents": 7500,
                    "currency": "USD",
                    "reason": "PRODUCT_NOT_RECEIVED",
                    "status": "needs_response",
                    "due_at_utc": to_utc_iso(now + timedelta(days=4)),
                    "initiated_at_utc": to_utc_iso(now - timedelta(hours=2)),
                },
                fetch_order_via_api=True,
            )
            self.assertEqual(d["link_status"], "unresolved_order")

            # Add order with MULTIPLE fulfillments & tracking events into local DB and link manually
            upsert_order_from_shopify_payload(
                conn,
                tenant_id="ten_harbor_pine",
                shop_id="shp_harbor_main",
                order_payload={
                    "shopify_order_id": "88887777",
                    "order_name": "#HP-MULTI",
                    "customer_name": "Multi Ship Customer",
                    "customer_email": "multi@example.com",
                    "total_amount_cents": 7500,
                    "currency": "USD",
                    "financial_status": "paid",
                    "fulfillment_status": "fulfilled",
                    "order_created_at": to_utc_iso(now - timedelta(days=10)),
                    "line_items": [{"title": "Split Box Item", "quantity": 2, "sku": "SPL-1"}],
                    "fulfillments": [
                        {
                            "shopify_fulfillment_id": "ful_m1",
                            "status": "success",
                            "tracking_company": "UPS",
                            "tracking_number": "1Z_SPLIT_1",
                            "shipped_at": to_utc_iso(now - timedelta(days=9)),
                            "delivered_at": to_utc_iso(now - timedelta(days=6)),
                            "tracking_events": [
                                {
                                    "shopify_event_id": "ev_m1",
                                    "status": "delivered",
                                    "message": "Parcel 1 delivered",
                                    "happened_at": to_utc_iso(now - timedelta(days=6)),
                                }
                            ],
                        },
                        {
                            "shopify_fulfillment_id": "ful_m2",
                            "status": "success",
                            "tracking_company": "FedEx",
                            "tracking_number": "FDX_SPLIT_2",
                            "shipped_at": to_utc_iso(now - timedelta(days=8)),
                            "delivered_at": to_utc_iso(now - timedelta(days=5)),
                            "tracking_events": [
                                {
                                    "shopify_event_id": "ev_m2",
                                    "status": "delivered",
                                    "message": "Parcel 2 delivered",
                                    "happened_at": to_utc_iso(now - timedelta(days=5)),
                                }
                            ],
                        },
                    ],
                },
            )
            summary = link_unresolved_order_manually(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                dispute_id=d["id"],
                shopify_order_id="88887777",
                user_id="usr_hp_ops",
                user_email="ops@harborpine.example",
            )
            linked = conn.execute("SELECT link_status FROM disputes WHERE id = ?", (d["id"],)).fetchone()
            self.assertEqual(linked["link_status"], "linked")
            ful_items = [it for it in summary["items"] if it["category"] == "fulfillment_record"]
            del_items = [it for it in summary["items"] if it["category"] == "delivery_confirmation"]
            self.assertEqual(len(ful_items), 2)
            self.assertEqual(len(del_items), 2)


if __name__ == "__main__":
    unittest.main()
