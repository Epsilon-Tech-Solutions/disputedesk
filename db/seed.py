"""Deterministic realistic seed data for DisputeDesk (2 merchant tenants, RBAC roles, disputes, files, packets)."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import uuid
from datetime import timedelta

from app.config import REQUIRED_SHOPIFY_SCOPES, AppConfig
from app.db import get_connection, init_db
from app.evidence import add_uploaded_evidence_item, collect_and_evaluate_dispute_evidence, create_policy_snapshot
from app.files import store_evidence_file
from app.packets import generate_evidence_packet
from app.reminders import dispatch_due_reminders, schedule_dispute_reminders
from app.security import encrypt_secret, hash_password, mask_token_fingerprint
from app.timezone_utils import to_utc_iso, utc_now
from app.workflows import upsert_dispute_from_shopify_payload, upsert_order_from_shopify_payload

DEMO_PASSWORD = "DisputeDesk2026!"


def reset_and_seed_database(config: AppConfig) -> dict[str, str]:
    """Wipe existing SQLite DB + private storage artifacts and re-seed deterministic demo state."""
    for folder in (config.objects_dir, config.packets_dir):
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True, exist_ok=True)

    for suffix in ("", "-wal", "-shm"):
        p = config.db_path.parent / (config.db_path.name + suffix)
        if p.exists():
            p.unlink()

    init_db(config)
    conn = get_connection(config)
    try:
        result = seed_initial_data(conn, config)
        conn.commit()
        return result
    finally:
        conn.close()


def seed_initial_data(conn: sqlite3.Connection, config: AppConfig) -> dict[str, str]:
    """Populate 2 distinct merchant tenants, users, shops, orders, disputes, policies, files, and packets."""
    now = utc_now()
    now_iso = to_utc_iso(now)
    scopes_csv = ",".join(REQUIRED_SHOPIFY_SCOPES)
    pw_hash = hash_password(DEMO_PASSWORD, iterations=config.pbkdf2_iterations)

    # 1. Tenants
    tenants = [
        ("ten_harbor_pine", "Harbor & Pine Goods", "harbor-pine", "growth", 90, '["168h","72h","24h","4h"]'),
        ("ten_kestrel_gear", "Kestrel Outdoor Gear", "kestrel-gear", "business", 120, '["168h","72h","24h","4h"]'),
    ]
    for tid, name, slug, plan, ret_days, intervals in tenants:
        conn.execute(
            """
            INSERT INTO tenants (id, name, slug, plan, retention_days, reminder_intervals_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (tid, name, slug, plan, ret_days, intervals, now_iso),
        )

    # 2. Users & Roles
    users = [
        ("usr_hp_owner", "owner@harborpine.example", "Maya Lin", "ten_harbor_pine", "owner"),
        ("usr_hp_ops", "ops@harborpine.example", "Devon Brooks", "ten_harbor_pine", "ops_finance_lead"),
        ("usr_hp_support", "support@harborpine.example", "Chloe Patel", "ten_harbor_pine", "support_agent"),
        ("usr_kg_owner", "owner@kestrelgear.example", "Liam Vance", "ten_kestrel_gear", "owner"),
        ("usr_kg_ops", "ops@kestrelgear.example", "Priya Nair", "ten_kestrel_gear", "ops_finance_lead"),
        ("usr_kg_support", "support@kestrelgear.example", "Tom Hargreaves", "ten_kestrel_gear", "support_agent"),
    ]
    for uid, email, full_name, tid, role in users:
        conn.execute(
            """
            INSERT INTO users (id, email, full_name, password_hash, email_verified, mfa_enabled, created_at)
            VALUES (?, ?, ?, ?, 1, 0, ?)
            """,
            (uid, email, full_name, pw_hash, now_iso),
        )
        conn.execute(
            """
            INSERT INTO tenant_user_roles (id, tenant_id, user_id, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (f"tur_{uid}", tid, uid, role, now_iso),
        )

    # 3. Shops + Simulated Upstream Stores
    hp_domain = "harbor-pine-goods.myshopify.com"
    kg_domain = "kestrel-outdoor-gear.myshopify.com"
    hp_token = "shpat_seed_harbor_pine_token_2026"
    kg_token = "shpat_seed_kestrel_gear_token_2026"

    shops_spec = [
        ("shp_harbor_main", "ten_harbor_pine", hp_domain, "Harbor & Pine Goods", "America/New_York", "USD", hp_token),
        ("shp_kestrel_main", "ten_kestrel_gear", kg_domain, "Kestrel Outdoor Gear", "Europe/London", "GBP", kg_token),
    ]
    for sid, tid, domain, sname, tz, curr, tok in shops_spec:
        conn.execute(
            """
            INSERT INTO sim_shopify_stores (
                shop_domain, shop_name, timezone, currency, active_token,
                granted_scopes, webhook_secret, is_revoked, fault_mode
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'none')
            """,
            (domain, sname, tz, curr, tok, scopes_csv, config.shopify_client_secret),
        )
        conn.execute(
            """
            INSERT INTO shops (
                id, tenant_id, shop_domain, shop_name, timezone, currency, scopes,
                access_token_encrypted, token_fingerprint, webhook_secret_encrypted,
                api_version, status, last_sync_at, last_sync_status, installed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?, 'ok', ?)
            """,
            (
                sid,
                tid,
                domain,
                sname,
                tz,
                curr,
                scopes_csv,
                encrypt_secret(config.master_key, tok, aad=f"shop:{domain}"),
                mask_token_fingerprint(tok),
                encrypt_secret(config.master_key, config.shopify_client_secret, aad=f"wh:{domain}"),
                config.shopify_api_version,
                now_iso,
                now_iso,
            ),
        )
        conn.execute(
            """
            INSERT INTO shopify_sync_cursors (id, tenant_id, shop_id, resource_type, cursor_value, last_synced_at, last_status)
            VALUES (?, ?, ?, 'disputes', '5', ?, 'ok')
            """,
            (f"cur_{sid}", tid, sid, now_iso),
        )

    # 4. Policy Snapshots (showing both absent acceptance & recorded acceptance)
    create_policy_snapshot(
        conn,
        tenant_id="ten_harbor_pine",
        shop_id="shp_harbor_main",
        user_id="usr_hp_owner",
        user_email="owner@harborpine.example",
        policy_type="shipping",
        version_label="v2026.1",
        title="Harbor & Pine Standard Shipping Policy",
        content_text=(
            "Orders ship within 2 business days via UPS or USPS with tracking. "
            "Carrier delivery scan to the checkout address constitutes fulfillment."
        ),
        source_url="https://harbor-pine-goods.myshopify.com/policies/shipping-policy",
        effective_from=to_utc_iso(now - timedelta(days=90)),
        customer_acceptance_recorded=False,
    )
    create_policy_snapshot(
        conn,
        tenant_id="ten_harbor_pine",
        shop_id="shp_harbor_main",
        user_id="usr_hp_owner",
        user_email="owner@harborpine.example",
        policy_type="refund",
        version_label="v2026.2",
        title="Harbor & Pine Refund & Return Policy",
        content_text=(
            "Unworn merchandise may be returned within 30 days of delivery. "
            "Approved refunds process back to the original payment method within 5 business days."
        ),
        source_url="https://harbor-pine-goods.myshopify.com/policies/refund-policy",
        effective_from=to_utc_iso(now - timedelta(days=90)),
        customer_acceptance_recorded=False,
    )
    create_policy_snapshot(
        conn,
        tenant_id="ten_kestrel_gear",
        shop_id="shp_kestrel_main",
        user_id="usr_kg_owner",
        user_email="owner@kestrelgear.example",
        policy_type="cancellation",
        version_label="v2026.3",
        title="Kestrel Membership & Gear Cancellation Terms",
        content_text=(
            "Seasonal kit subscriptions renew quarterly unless cancelled 48 hours prior to dispatch via account portal."
        ),
        source_url="https://kestrel-outdoor-gear.myshopify.com/policies/terms-of-service",
        effective_from=to_utc_iso(now - timedelta(days=120)),
        customer_acceptance_recorded=True,
        acceptance_evidence_note="Checkout Terms Checkbox accepted at checkout (Shopify order consent metadata)",
    )

    # 5. Seed Orders & Disputes for Harbor & Pine (Tenant 1)
    hp_orders = [
        {
            "shopify_order_id": "5500101",
            "order_name": "#HP-10421",
            "customer_name": "Elena Rostova",
            "customer_email": "elena.rostova@example.com",
            "shipping_address_summary": "742 Evergreen Terrace, Brooklyn, NY 11215, US",
            "billing_address_summary": "742 Evergreen Terrace, Brooklyn, NY 11215, US",
            "avs_result_code": "Y",
            "cvv_match_code": "M",
            "total_amount_cents": 24800,
            "currency": "USD",
            "financial_status": "paid",
            "fulfillment_status": "fulfilled",
            "order_created_at": to_utc_iso(now - timedelta(days=14)),
            "line_items": [
                {"title": "Waxed Canvas Weekender Bag", "quantity": 1, "sku": "HP-WCB-01", "price_cents": 24800}
            ],
            "refunds": [],
            "fulfillments": [
                {
                    "shopify_fulfillment_id": "ful_hp_101",
                    "status": "success",
                    "tracking_company": "UPS",
                    "tracking_number": "1Z999AA10123456784",
                    "tracking_url": "https://www.ups.com/track?tracknum=1Z999AA10123456784",
                    "shipped_at": to_utc_iso(now - timedelta(days=13)),
                    "delivered_at": to_utc_iso(now - timedelta(days=9)),
                    "tracking_events": [
                        {
                            "shopify_event_id": "evt_hp_1",
                            "status": "in_transit",
                            "message": "Origin Scan - Newark Hub",
                            "location": "Newark, NJ",
                            "happened_at": to_utc_iso(now - timedelta(days=12)),
                        },
                        {
                            "shopify_event_id": "evt_hp_2",
                            "status": "out_for_delivery",
                            "message": "Out for Delivery",
                            "location": "Brooklyn, NY",
                            "happened_at": to_utc_iso(now - timedelta(days=9, hours=4)),
                        },
                        {
                            "shopify_event_id": "evt_hp_3",
                            "status": "delivered",
                            "message": "Delivered - Signed by E. ROSTOVA at Front Desk",
                            "location": "Brooklyn, NY",
                            "happened_at": to_utc_iso(now - timedelta(days=9)),
                        },
                    ],
                }
            ],
        },
        {
            "shopify_order_id": "5500102",
            "order_name": "#HP-10488",
            "customer_name": "Marcus Thorne",
            "customer_email": "m.thorne@example.com",
            "shipping_address_summary": "188 Market St, San Francisco, CA 94105, US",
            "billing_address_summary": "188 Market St, San Francisco, CA 94105, US",
            "avs_result_code": "Y",
            "cvv_match_code": "M",
            "total_amount_cents": 16500,
            "currency": "USD",
            "financial_status": "partially_refunded",
            "fulfillment_status": "fulfilled",
            "order_created_at": to_utc_iso(now - timedelta(days=18)),
            "line_items": [
                {"title": "Merino Crewneck Sweater", "quantity": 1, "sku": "HP-MCS-M", "price_cents": 16500}
            ],
            "refunds": [
                {
                    "shopify_refund_id": "ref_hp_88",
                    "amount_cents": 8500,
                    "created_at": to_utc_iso(now - timedelta(days=6)),
                    "note": "Partial restocking refund only ($85 of $165)",
                }
            ],
            "fulfillments": [
                {
                    "shopify_fulfillment_id": "ful_hp_102",
                    "status": "success",
                    "tracking_company": "USPS",
                    "tracking_number": "9400111899223344556677",
                    "shipped_at": to_utc_iso(now - timedelta(days=17)),
                    "delivered_at": to_utc_iso(now - timedelta(days=14)),
                    "tracking_events": [
                        {
                            "shopify_event_id": "evt_hp_102_1",
                            "status": "delivered",
                            "message": "Delivered, In/At Mailbox",
                            "location": "San Francisco, CA",
                            "happened_at": to_utc_iso(now - timedelta(days=14)),
                        }
                    ],
                }
            ],
        },
        {
            "shopify_order_id": "5500103",
            "order_name": "#HP-10519",
            "customer_name": "Claire Donovan",
            "customer_email": "claire.donovan@example.com",
            "shipping_address_summary": "910 West Peachtree St, Atlanta, GA 30309, US",
            "billing_address_summary": "45 Oak Ave, Tampa, FL 33602, US",
            "avs_result_code": "N",
            "cvv_match_code": "M",
            "total_amount_cents": 31250,
            "currency": "USD",
            "financial_status": "paid",
            "fulfillment_status": "unfulfilled",
            "order_created_at": to_utc_iso(now - timedelta(days=5)),
            "line_items": [
                {"title": "Cedar Watch Valet Box", "quantity": 1, "sku": "HP-CWV-02", "price_cents": 31250}
            ],
            "refunds": [],
            "fulfillments": [],
        },
        {
            "shopify_order_id": "5500105",
            "order_name": "#HP-10390",
            "customer_name": "Nadia Al-Mansoor",
            "customer_email": "nadia.m@example.com",
            "shipping_address_summary": "205 Newbury St, Boston, MA 02116, US",
            "billing_address_summary": "205 Newbury St, Boston, MA 02116, US",
            "avs_result_code": "Y",
            "cvv_match_code": "M",
            "total_amount_cents": 12900,
            "currency": "USD",
            "financial_status": "paid",
            "fulfillment_status": "fulfilled",
            "order_created_at": to_utc_iso(now - timedelta(days=25)),
            "line_items": [
                {"title": "Brass Desk Lamp", "quantity": 1, "sku": "HP-BDL-01", "price_cents": 12900}
            ],
            "refunds": [],
            "fulfillments": [
                {
                    "shopify_fulfillment_id": "ful_hp_105",
                    "status": "success",
                    "tracking_company": "FedEx",
                    "tracking_number": "774499112233",
                    "shipped_at": to_utc_iso(now - timedelta(days=24)),
                    "delivered_at": to_utc_iso(now - timedelta(days=21)),
                    "tracking_events": [
                        {
                            "shopify_event_id": "evt_hp_105_1",
                            "status": "delivered",
                            "message": "Delivered to recipient",
                            "location": "Boston, MA",
                            "happened_at": to_utc_iso(now - timedelta(days=21)),
                        }
                    ],
                }
            ],
        },
    ]
    for op in hp_orders:
        upsert_order_from_shopify_payload(
            conn, tenant_id="ten_harbor_pine", shop_id="shp_harbor_main", order_payload=op
        )
        conn.execute(
            "INSERT INTO sim_shopify_orders (id, shop_domain, shopify_order_id, payload_json, updated_at) VALUES (?, ?, ?, ?, ?)",
            (f"simo_{op['shopify_order_id']}", hp_domain, op["shopify_order_id"], json.dumps(op), now_iso),
        )

    # Also put unresolved order 99004411 into sim_shopify_orders ONLY (not local DB) so manual resolution can fetch it!
    sim_unresolved_order = {
        "shopify_order_id": "99004411",
        "order_name": "#HP-10540",
        "customer_name": "Samira Chen",
        "customer_email": "samira.chen@example.com",
        "shipping_address_summary": "520 Pike St, Seattle, WA 98101, US",
        "billing_address_summary": "520 Pike St, Seattle, WA 98101, US",
        "avs_result_code": "Y",
        "cvv_match_code": "M",
        "total_amount_cents": 9400,
        "currency": "USD",
        "financial_status": "paid",
        "fulfillment_status": "fulfilled",
        "order_created_at": to_utc_iso(now - timedelta(days=8)),
        "line_items": [{"title": "Linen Throw Blanket", "quantity": 1, "sku": "HP-LTB-04", "price_cents": 9400}],
        "refunds": [],
        "fulfillments": [
            {
                "shopify_fulfillment_id": "ful_hp_4411",
                "status": "success",
                "tracking_company": "UPS",
                "tracking_number": "1Z999AA1099004411",
                "shipped_at": to_utc_iso(now - timedelta(days=7)),
                "delivered_at": to_utc_iso(now - timedelta(days=3)),
                "tracking_events": [
                    {
                        "shopify_event_id": "evt_4411_1",
                        "status": "delivered",
                        "message": "Delivered to Seattle porch",
                        "location": "Seattle, WA",
                        "happened_at": to_utc_iso(now - timedelta(days=3)),
                    }
                ],
            }
        ],
    }
    conn.execute(
        "INSERT INTO sim_shopify_orders (id, shop_domain, shopify_order_id, payload_json, updated_at) VALUES (?, ?, ?, ?, ?)",
        ("simo_99004411", hp_domain, "99004411", json.dumps(sim_unresolved_order), now_iso),
    )

    hp_shop = dict(conn.execute("SELECT * FROM shops WHERE id = 'shp_harbor_main'").fetchone())
    hp_disputes = [
        {
            "shopify_dispute_id": "dp_hp_1001",
            "shopify_order_id": "5500101",
            "amount_cents": 24800,
            "currency": "USD",
            "reason": "PRODUCT_NOT_RECEIVED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=2, hours=5)),
            "initiated_at_utc": to_utc_iso(now - timedelta(days=2)),
            "updated_at": to_utc_iso(now - timedelta(hours=6)),
        },
        {
            "shopify_dispute_id": "dp_hp_1002",
            "shopify_order_id": "5500102",
            "amount_cents": 16500,
            "currency": "USD",
            "reason": "CREDIT_NOT_PROCESSED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=4)),
            "initiated_at_utc": to_utc_iso(now - timedelta(days=1)),
            "updated_at": to_utc_iso(now - timedelta(hours=4)),
        },
        {
            "shopify_dispute_id": "dp_hp_1003",
            "shopify_order_id": "5500103",
            "amount_cents": 31250,
            "currency": "USD",
            "reason": "FRAUDULENT",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(hours=18)),
            "initiated_at_utc": to_utc_iso(now - timedelta(days=1, hours=6)),
            "updated_at": to_utc_iso(now - timedelta(hours=2)),
        },
        {
            "shopify_dispute_id": "dp_hp_1004",
            "shopify_order_id": "99004411",
            "amount_cents": 9400,
            "currency": "USD",
            "reason": "PRODUCT_NOT_RECEIVED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=6)),
            "initiated_at_utc": to_utc_iso(now - timedelta(hours=10)),
            "updated_at": to_utc_iso(now - timedelta(hours=1)),
        },
        {
            "shopify_dispute_id": "dp_hp_1005",
            "shopify_order_id": "5500105",
            "amount_cents": 12900,
            "currency": "USD",
            "reason": "PRODUCT_UNACCEPTABLE",
            "status": "under_review",
            "due_at_utc": to_utc_iso(now + timedelta(days=10)),
            "initiated_at_utc": to_utc_iso(now - timedelta(days=8)),
            "updated_at": to_utc_iso(now - timedelta(days=3)),
            "submitted_in_admin_upstream": True,
        },
    ]

    hp_dispute_ids = {}
    for dp in hp_disputes:
        # Leave 99004411 intentionally unresolved on initial seed so unresolved_order workflow is visible immediately
        fetch_api = dp["shopify_order_id"] != "99004411"
        drow = upsert_dispute_from_shopify_payload(
            conn,
            config,
            tenant_id="ten_harbor_pine",
            shop=hp_shop,
            payload=dp,
            fetch_order_via_api=fetch_api,
        )
        hp_dispute_ids[dp["shopify_dispute_id"]] = drow["id"]
        conn.execute(
            "INSERT INTO sim_shopify_disputes (id, shop_domain, shopify_dispute_id, payload_json, updated_at) VALUES (?, ?, ?, ?, ?)",
            (f"simd_{dp['shopify_dispute_id']}", hp_domain, dp["shopify_dispute_id"], json.dumps(dp), dp["updated_at"]),
        )

    # Set manual submission attribution on dp_hp_1005
    conn.execute(
        """
        UPDATE disputes
        SET submitted_in_admin_at = ?, submitted_confirmed_by_user_id = 'usr_hp_ops',
            submission_reference_note = 'Confirmed in Shopify Admin #SHP-ADM-88412'
        WHERE id = ?
        """,
        (to_utc_iso(now - timedelta(days=3)), hp_dispute_ids["dp_hp_1005"]),
    )

    # Upload a realistic customer support email onto dp_hp_1001 and generate Packet v1
    eml_bytes = (
        "From: elena.rostova@example.com\n"
        "To: support@harborpine.example\n"
        "Subject: Re: Order #HP-10421 Delivery\n"
        "Date: 2026-12-01 14:22:00 -0500\n\n"
        "Hi team, thanks for sending the UPS tracking 1Z999AA10123456784. "
        "My building concierge confirmed the box arrived.\n"
    ).encode("utf-8")
    ev_file = store_evidence_file(
        conn,
        config,
        tenant_id="ten_harbor_pine",
        dispute_id=hp_dispute_ids["dp_hp_1001"],
        user_id="usr_hp_support",
        user_email="support@harborpine.example",
        filename="elena_delivery_confirmation.eml",
        mime_type="message/rfc822",
        content=eml_bytes,
        source_label="Customer Support Inbox Export",
    )
    add_uploaded_evidence_item(
        conn,
        tenant_id="ten_harbor_pine",
        dispute_id=hp_dispute_ids["dp_hp_1001"],
        user_id="usr_hp_support",
        user_email="support@harborpine.example",
        category="customer_communication",
        title="Customer Email Confirming Building Concierge Delivery",
        factual_description="Customer replied via email acknowledging UPS tracking 1Z999AA10123456784 arrived at building concierge.",
        relevance_reason="Direct written acknowledgment from cardholder contradicting non-receipt claim.",
        evidence_file_row=ev_file,
        observed_at_utc=to_utc_iso(now - timedelta(days=8)),
    )
    generate_evidence_packet(
        conn,
        config,
        tenant_id="ten_harbor_pine",
        dispute_id=hp_dispute_ids["dp_hp_1001"],
        reviewer_user_id="usr_hp_ops",
        reviewer_email="ops@harborpine.example",
        reviewer_state="reviewed",
    )

    # 6. Seed Orders & Disputes for Kestrel Outdoor Gear (Tenant 2)
    kg_orders = [
        {
            "shopify_order_id": "7700201",
            "order_name": "#KG-8812",
            "customer_name": "Oliver Grant",
            "customer_email": "oliver.grant@example.co.uk",
            "shipping_address_summary": "14 King's Road, Chelsea, London SW3 4ND, GB",
            "billing_address_summary": "14 King's Road, Chelsea, London SW3 4ND, GB",
            "avs_result_code": "Y",
            "cvv_match_code": "M",
            "total_amount_cents": 18900,
            "currency": "GBP",
            "financial_status": "paid",
            "fulfillment_status": "fulfilled",
            "order_created_at": to_utc_iso(now - timedelta(days=10)),
            "line_items": [
                {"title": "Alpine Gore-Tex Shell", "quantity": 1, "sku": "KG-AGS-L", "price_cents": 18900}
            ],
            "refunds": [],
            "fulfillments": [
                {
                    "shopify_fulfillment_id": "ful_kg_201",
                    "status": "success",
                    "tracking_company": "DHL Express",
                    "tracking_number": "DHLGB88129901",
                    "shipped_at": to_utc_iso(now - timedelta(days=9)),
                    # Delivered AFTER dispute was initiated -> triggers CONTRADICTORY diagnostic!
                    "delivered_at": to_utc_iso(now - timedelta(hours=4)),
                    "tracking_events": [
                        {
                            "shopify_event_id": "evt_kg_201_1",
                            "status": "delivered",
                            "message": "Delivered to reception",
                            "location": "London, GB",
                            "happened_at": to_utc_iso(now - timedelta(hours=4)),
                        }
                    ],
                }
            ],
        },
        {
            "shopify_order_id": "7700202",
            "order_name": "#KG-8840",
            "customer_name": "Fiona Campbell",
            "customer_email": "fiona.campbell@example.co.uk",
            "shipping_address_summary": "28 Princes St, Edinburgh EH2 2AN, GB",
            "billing_address_summary": "28 Princes St, Edinburgh EH2 2AN, GB",
            "avs_result_code": "Y",
            "cvv_match_code": "M",
            "total_amount_cents": 7900,
            "currency": "GBP",
            "financial_status": "paid",
            "fulfillment_status": "fulfilled",
            "order_created_at": to_utc_iso(now - timedelta(days=20)),
            "policy_accepted_at": to_utc_iso(now - timedelta(days=20)),
            "policy_acceptance_source": "Shopify Checkout Subscription Consent Checkbox",
            "line_items": [
                {"title": "Trail Hydration Quarterly Pack", "quantity": 1, "sku": "KG-THQ-01", "price_cents": 7900}
            ],
            "refunds": [],
            "fulfillments": [
                {
                    "shopify_fulfillment_id": "ful_kg_202",
                    "status": "success",
                    "tracking_company": "Royal Mail",
                    "tracking_number": "RM992200118GB",
                    "shipped_at": to_utc_iso(now - timedelta(days=18)),
                    "delivered_at": to_utc_iso(now - timedelta(days=15)),
                    "tracking_events": [
                        {
                            "shopify_event_id": "evt_kg_202_1",
                            "status": "delivered",
                            "message": "Delivered by Royal Mail Tracked 48",
                            "location": "Edinburgh, GB",
                            "happened_at": to_utc_iso(now - timedelta(days=15)),
                        }
                    ],
                }
            ],
        },
    ]
    for op in kg_orders:
        upsert_order_from_shopify_payload(
            conn, tenant_id="ten_kestrel_gear", shop_id="shp_kestrel_main", order_payload=op
        )
        conn.execute(
            "INSERT INTO sim_shopify_orders (id, shop_domain, shopify_order_id, payload_json, updated_at) VALUES (?, ?, ?, ?, ?)",
            (f"simo_{op['shopify_order_id']}", kg_domain, op["shopify_order_id"], json.dumps(op), now_iso),
        )

    kg_shop = dict(conn.execute("SELECT * FROM shops WHERE id = 'shp_kestrel_main'").fetchone())
    kg_disputes = [
        {
            "shopify_dispute_id": "dp_kg_2001",
            "shopify_order_id": "7700201",
            "amount_cents": 18900,
            "currency": "GBP",
            "reason": "PRODUCT_NOT_RECEIVED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=3)),
            "initiated_at_utc": to_utc_iso(now - timedelta(days=2)),
            "updated_at": to_utc_iso(now - timedelta(hours=3)),
        },
        {
            "shopify_dispute_id": "dp_kg_2002",
            "shopify_order_id": "7700202",
            "amount_cents": 7900,
            "currency": "GBP",
            "reason": "SUBSCRIPTION_CANCELED",
            "status": "needs_response",
            "due_at_utc": to_utc_iso(now + timedelta(days=5)),
            "initiated_at_utc": to_utc_iso(now - timedelta(days=1)),
            "updated_at": to_utc_iso(now - timedelta(hours=5)),
        },
    ]
    kg_dispute_ids = {}
    for dp in kg_disputes:
        drow = upsert_dispute_from_shopify_payload(
            conn, config, tenant_id="ten_kestrel_gear", shop=kg_shop, payload=dp, fetch_order_via_api=True
        )
        kg_dispute_ids[dp["shopify_dispute_id"]] = drow["id"]
        conn.execute(
            "INSERT INTO sim_shopify_disputes (id, shop_domain, shopify_dispute_id, payload_json, updated_at) VALUES (?, ?, ?, ?, ?)",
            (f"simd_{dp['shopify_dispute_id']}", kg_domain, dp["shopify_dispute_id"], json.dumps(dp), dp["updated_at"]),
        )

    kg_pod_bytes = (
        "DHL Express Proof of Delivery\n"
        "Waybill: DHLGB88129901\n"
        "Recipient: Oliver Grant, 14 King's Road, London\n"
        "Signed: Reception Desk\n"
    ).encode("utf-8")
    kg_file = store_evidence_file(
        conn,
        config,
        tenant_id="ten_kestrel_gear",
        dispute_id=kg_dispute_ids["dp_kg_2001"],
        user_id="usr_kg_ops",
        user_email="ops@kestrelgear.example",
        filename="kestrel_dhl_pod_8812.txt",
        mime_type="text/plain",
        content=kg_pod_bytes,
        source_label="DHL Express Courier POD",
    )
    add_uploaded_evidence_item(
        conn,
        tenant_id="ten_kestrel_gear",
        dispute_id=kg_dispute_ids["dp_kg_2001"],
        user_id="usr_kg_ops",
        user_email="ops@kestrelgear.example",
        category="delivery_confirmation",
        title="Courier Signed POD Note (DHLGB88129901)",
        factual_description="Uploaded DHL delivery confirmation note for waybill DHLGB88129901.",
        relevance_reason="Supports delivery verification alongside Shopify tracking.",
        evidence_file_row=kg_file,
    )

    # Trigger any already-due reminders so Outbox has realistic initial messages
    dispatch_due_reminders(conn)

    return {
        "harbor_pine_tenant_id": "ten_harbor_pine",
        "kestrel_gear_tenant_id": "ten_kestrel_gear",
        "hp_inr_dispute_id": hp_dispute_ids["dp_hp_1001"],
        "hp_credit_dispute_id": hp_dispute_ids["dp_hp_1002"],
        "hp_fraud_dispute_id": hp_dispute_ids["dp_hp_1003"],
        "hp_unresolved_dispute_id": hp_dispute_ids["dp_hp_1004"],
        "hp_submitted_dispute_id": hp_dispute_ids["dp_hp_1005"],
        "kg_inr_dispute_id": kg_dispute_ids["dp_kg_2001"],
        "kg_sub_dispute_id": kg_dispute_ids["dp_kg_2002"],
        "hp_file_id": ev_file["id"],
        "kg_file_id": kg_file["id"],
    }
