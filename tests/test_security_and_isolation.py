"""Tests for password hashing, encryption at rest, CSRF, MFA, RBAC, tenant isolation, audit triggers, and backup/restore."""

from __future__ import annotations

import sqlite3
import unittest
from pathlib import Path

from app.db import (
    TenantAccessError,
    TenantScopedDB,
    create_encrypted_backup,
    db_session,
    restore_encrypted_backup,
)
from app.security import (
    compute_totp,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    verify_password,
)
from db.seed import DEMO_PASSWORD
from tests.helpers import TestAppContext, TestHttpClient


class SecurityAndIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = TestAppContext(start_http=True)

    def tearDown(self) -> None:
        self.ctx.close()

    def test_pbkdf2_password_hashing_and_aead_token_encryption(self) -> None:
        pw_hash = hash_password("StrongPass123!", iterations=5000)
        self.assertTrue(pw_hash.startswith("pbkdf2_sha256$5000$"))
        self.assertTrue(verify_password("StrongPass123!", pw_hash))
        self.assertFalse(verify_password("WrongPass!", pw_hash))

        token = "shpat_secret_12345"
        ct = encrypt_secret(self.ctx.config.master_key, token, aad="shop:harbor.myshopify.com")
        self.assertNotIn(token, ct)
        self.assertEqual(
            decrypt_secret(self.ctx.config.master_key, ct, aad="shop:harbor.myshopify.com"),
            token,
        )
        # Wrong AAD must fail authentication
        with self.assertRaises(ValueError):
            decrypt_secret(self.ctx.config.master_key, ct, aad="shop:other.myshopify.com")

        # Verify DB stores encrypted token (never plaintext) and key is outside DB
        with db_session(self.ctx.config) as conn:
            row = conn.execute("SELECT access_token_encrypted, token_fingerprint FROM shops WHERE id = 'shp_harbor_main'").fetchone()
            self.assertTrue(row["access_token_encrypted"].startswith("v1:"))
            self.assertNotIn("shpat_seed_harbor_pine_token_2026", row["access_token_encrypted"])
            self.assertTrue(row["token_fingerprint"].startswith("sha256:"))

    def test_security_headers_cookie_flags_and_csrf_protection(self) -> None:
        client = TestHttpClient(self.ctx.port)
        status, hdrs, _ = client.request(
            "POST",
            "/api/auth/login",
            json_body={"email": "owner@harborpine.example", "password": DEMO_PASSWORD},
            send_csrf=False,
        )
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertIn("HttpOnly", hdrs.get("set-cookie", ""))
        self.assertIn("SameSite=Lax", hdrs.get("set-cookie", ""))

        # Mutating call WITHOUT CSRF header must be rejected (403)
        me_status, me_data = client.json("GET", "/api/auth/me")
        self.assertEqual(me_status, 200)
        client.csrf_token = me_data["csrf_token"]

        st_no_csrf, err_no_csrf = client.json(
            "POST",
            "/api/settings",
            json_body={"retention_days": 60, "reminder_intervals": ["24h"]},
            send_csrf=False,
        )
        self.assertEqual(st_no_csrf, 403)
        self.assertIn("CSRF", err_no_csrf["error"])

        # Valid CSRF succeeds
        st_ok, ok_data = client.json(
            "POST",
            "/api/settings",
            json_body={"retention_days": 60, "reminder_intervals": ["24h"]},
            send_csrf=True,
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(ok_data["retention_days"], 60)

    def test_totp_mfa_setup_and_login_enforcement(self) -> None:
        client = TestHttpClient(self.ctx.port)
        client.login("ops@harborpine.example")
        st, setup = client.json("POST", "/api/auth/mfa/setup", json_body={})
        self.assertEqual(st, 200)
        code = compute_totp(setup["secret"])

        st_en, en = client.json("POST", "/api/auth/mfa/enable", json_body={"code": code})
        self.assertEqual(st_en, 200)
        self.assertTrue(en["mfa_enabled"])

        # New login without TOTP code must be rejected with mfa_required
        client2 = TestHttpClient(self.ctx.port)
        st_req, data_req = client2.json(
            "POST",
            "/api/auth/login",
            json_body={"email": "ops@harborpine.example", "password": DEMO_PASSWORD},
            send_csrf=False,
        )
        self.assertEqual(st_req, 401)
        self.assertTrue(data_req.get("mfa_required"))

        # Valid TOTP completes login
        login_ok = client2.login("ops@harborpine.example", DEMO_PASSWORD, totp_code=compute_totp(setup["secret"]))
        self.assertTrue(login_ok["user"]["mfa_enabled"])

    def test_cross_tenant_isolation_api_and_db_layer(self) -> None:
        hp_client = TestHttpClient(self.ctx.port)
        kg_client = TestHttpClient(self.ctx.port)
        hp_client.login("owner@harborpine.example")
        kg_client.login("owner@kestrelgear.example")

        # Harbor & Pine cannot see Kestrel's dispute, packet, shop, or file
        kg_dispute_id = self.ctx.seed_ids["kg_inr_dispute_id"]
        kg_file_id = self.ctx.seed_ids["kg_file_id"]

        st_dsp, _ = hp_client.json("GET", f"/api/disputes/{kg_dispute_id}")
        self.assertEqual(st_dsp, 404)

        st_sync, _ = hp_client.json("POST", "/api/shops/shp_kestrel_main/sync", json_body={})
        self.assertEqual(st_sync, 404)

        # Even if Tenant 2 generates a valid signed URL for its file, Tenant 1 MUST get 403
        st_sig, sig_data = kg_client.json(
            "POST", f"/api/files/{kg_file_id}/signed-url", json_body={"ttl_seconds": 60}
        )
        self.assertEqual(st_sig, 200)
        st_dl_cross, _, _ = hp_client.request("GET", sig_data["download_url"])
        self.assertEqual(st_dl_cross, 403)

        # Unauthenticated download of signed URL must also fail (401)
        anon_client = TestHttpClient(self.ctx.port)
        st_anon, _, _ = anon_client.request("GET", sig_data["download_url"])
        self.assertEqual(st_anon, 401)

        # DB-layer tenant isolation guard
        with db_session(self.ctx.config) as conn:
            tdb_hp = TenantScopedDB(conn, "ten_harbor_pine")
            self.assertIsNone(tdb_hp.get_by_id("disputes", kg_dispute_id))
            with self.assertRaises(TenantAccessError):
                tdb_hp.require_by_id("evidence_files", kg_file_id)

    def test_rbac_enforcement_across_owner_ops_and_support_agent(self) -> None:
        support = TestHttpClient(self.ctx.port)
        ops = TestHttpClient(self.ctx.port)
        owner = TestHttpClient(self.ctx.port)

        support.login("support@harborpine.example")
        ops.login("ops@harborpine.example")
        owner.login("owner@harborpine.example")

        hp_dispute = self.ctx.seed_ids["hp_inr_dispute_id"]

        # Support Agent CAN view dispute and generate draft packets
        self.assertEqual(support.json("GET", f"/api/disputes/{hp_dispute}")[0], 200)
        self.assertEqual(support.json("POST", f"/api/disputes/{hp_dispute}/packets", json_body={"reviewer_state": "draft"})[0], 201)

        # Support Agent CANNOT push Shopify evidence update, confirm Admin submission, start OAuth, uninstall, or invite team
        self.assertEqual(
            support.json(
                "POST",
                f"/api/disputes/{hp_dispute}/shopify-update",
                json_body={"selected_fields": {"uncategorizedText": "test"}, "confirm_reviewed": True},
            )[0],
            403,
        )
        self.assertEqual(
            support.json(
                "POST",
                f"/api/disputes/{hp_dispute}/confirm-submission",
                json_body={"confirm_submitted_in_shopify_admin": True},
            )[0],
            403,
        )
        self.assertEqual(
            support.json("POST", "/api/shopify/oauth/start", json_body={"shop_domain": "x.myshopify.com"})[0],
            403,
        )

        # Ops Lead CAN push Shopify evidence update and confirm submission, CANNOT uninstall store or create backups
        self.assertEqual(
            ops.json(
                "POST",
                f"/api/disputes/{hp_dispute}/shopify-update",
                json_body={"selected_fields": {"shippingCarrier": "UPS"}, "confirm_reviewed": True},
            )[0],
            200,
        )
        self.assertEqual(
            ops.json("POST", "/api/shops/shp_harbor_main/uninstall", json_body={})[0],
            403,
        )
        self.assertEqual(ops.json("POST", "/api/backups/create", json_body={})[0], 403)

        # Owner CAN create encrypted backup
        st_bkp, bkp = owner.json("POST", "/api/backups/create", json_body={})
        self.assertEqual(st_bkp, 201)
        self.assertTrue(Path(bkp["path"]).exists())

    def test_append_only_audit_log_and_encrypted_backup_restore(self) -> None:
        with db_session(self.ctx.config) as conn:
            row = conn.execute("SELECT id FROM audit_events LIMIT 1").fetchone()
            self.assertIsNotNone(row)
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE audit_events SET action = 'tampered' WHERE id = ?", (row["id"],))
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM audit_events WHERE id = ?", (row["id"],))

        # Encrypted backup + restore into clean target DB
        bkp = create_encrypted_backup(self.ctx.config, label="test")
        bkp_path = Path(bkp["path"])
        raw_blob = bkp_path.read_bytes()
        self.assertTrue(raw_blob.startswith(b"DDB1"))
        self.assertNotIn(b"SQLite format 3", raw_blob)

        restored_db = self.ctx.tmp_path / "restored.db"
        restore_encrypted_backup(self.ctx.config, bkp_path, target_db_path=restored_db)
        rconn = sqlite3.connect(str(restored_db))
        try:
            tenants = rconn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0]
            disputes = rconn.execute("SELECT COUNT(*) FROM disputes").fetchone()[0]
            self.assertEqual(tenants, 2)
            self.assertGreaterEqual(disputes, 7)
        finally:
            rconn.close()


if __name__ == "__main__":
    unittest.main()
