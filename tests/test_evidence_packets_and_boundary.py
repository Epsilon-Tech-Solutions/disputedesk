"""Tests for DST timezone deadlines, evidence quality, file security, PDF packets, and manual submission boundary."""

from __future__ import annotations

import ast
import json
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.config import ROOT_DIR
from app.db import db_session
from app.evidence import (
    create_policy_snapshot,
    summarize_dispute_evidence,
    update_evidence_item,
)
from app.files import (
    EICAR_SIGNATURE,
    FileValidationError,
    generate_signed_file_url,
    purge_expired_evidence_files,
    resolve_signed_file_download,
    store_evidence_file,
)
from app.packets import generate_evidence_packet, read_packet_pdf
from app.reminders import dispatch_due_reminders
from app.timezone_utils import compute_reminder_scheduled_utc, format_dual_timezone
from app.workflows import (
    confirm_and_push_shopify_evidence_update,
    confirm_manual_shopify_admin_submission,
)
from tests.helpers import TestAppContext, TestHttpClient


class EvidencePacketsAndBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = TestAppContext(start_http=True)

    def tearDown(self) -> None:
        self.ctx.close()

    def test_dst_timezone_and_deadline_calculations(self) -> None:
        # 2026-03-08 02:00 AM US/Eastern springs forward (23-hour day in America/New_York)
        # Due at 2026-03-09 14:00:00 UTC == 2026-03-09 10:00:00 EDT (UTC-04:00)
        due_spring = datetime(2026, 3, 9, 14, 0, tzinfo=timezone.utc)
        dual = format_dual_timezone(due_spring, "America/New_York")
        self.assertTrue(dual["is_dst"])
        self.assertEqual(dual["utc_offset"], "-04:00")
        self.assertIn("EDT", dual["store_display"])

        # '24h' reminder subtracts exact 24 UTC hours -> 2026-03-08 14:00 UTC (10:00 EDT)
        rem_24h = compute_reminder_scheduled_utc(due_spring, "24h", "America/New_York")
        self.assertEqual(rem_24h, datetime(2026, 3, 8, 14, 0, tzinfo=timezone.utc))

        # '2d' calendar reminder shifts 2 local wall days back across spring-forward (from EDT -04:00 to EST -05:00!)
        # 2026-03-09 10:00 EDT minus 2 local days -> 2026-03-07 10:00 EST == 2026-03-07 15:00 UTC
        rem_2d = compute_reminder_scheduled_utc(due_spring, "2d", "America/New_York")
        self.assertEqual(rem_2d, datetime(2026, 3, 7, 15, 0, tzinfo=timezone.utc))

        # Fall-back transition: 2026-11-01 02:00 AM US/Eastern (25-hour local day)
        # Due 2026-11-02 15:00 UTC == 10:00 EST (-05:00) -> 2 days prior 10:00 EDT (-04:00) == 14:00 UTC
        due_fall = datetime(2026, 11, 2, 15, 0, tzinfo=timezone.utc)
        rem_fall_2d = compute_reminder_scheduled_utc(due_fall, "2d", "America/New_York")
        self.assertEqual(rem_fall_2d, datetime(2026, 10, 31, 14, 0, tzinfo=timezone.utc))

    def test_evidence_ordering_contradictions_and_policy_honesty(self) -> None:
        with db_session(self.ctx.config) as conn:
            # PRODUCT_NOT_RECEIVED puts delivery_confirmation before order_context
            inr_sum = summarize_dispute_evidence(
                conn, tenant_id="ten_harbor_pine", dispute_id=self.ctx.seed_ids["hp_inr_dispute_id"]
            )
            cats = [it["category"] for it in inr_sum["items"]]
            self.assertLess(cats.index("delivery_confirmation"), cats.index("order_context"))

            # Absent checkout acceptance policy must NEVER claim customer acceptance
            pol_items = [it for it in inr_sum["items"] if it["category"] == "policy_disclosure"]
            self.assertEqual(pol_items[0]["status"], "needs_review")
            self.assertIn("NOT claim customer acceptance", pol_items[0]["factual_description"])

            # CREDIT_NOT_PROCESSED with partial refund detects contradiction and puts refund_record first
            cred_sum = summarize_dispute_evidence(
                conn, tenant_id="ten_harbor_pine", dispute_id=self.ctx.seed_ids["hp_credit_dispute_id"]
            )
            self.assertEqual(cred_sum["items"][0]["category"], "refund_record")
            self.assertEqual(cred_sum["items"][0]["status"], "contradictory")
            self.assertGreaterEqual(cred_sum["counts"]["contradictory"], 1)

            # FRAUDULENT with unfulfilled order puts order_context first and flags missing delivery
            frd_sum = summarize_dispute_evidence(
                conn, tenant_id="ten_harbor_pine", dispute_id=self.ctx.seed_ids["hp_fraud_dispute_id"]
            )
            self.assertEqual(frd_sum["items"][0]["category"], "order_context")
            self.assertGreaterEqual(frd_sum["counts"]["missing"], 1)

            # Merchant upload cannot be promoted to verified_source
            upload_item = next(it for it in inr_sum["items"] if it["source_type"] == "merchant_upload")
            with self.assertRaises(ValueError):
                update_evidence_item(
                    conn,
                    tenant_id="ten_harbor_pine",
                    dispute_id=self.ctx.seed_ids["hp_inr_dispute_id"],
                    item_id=upload_item["id"],
                    user_id="usr_hp_ops",
                    user_email="ops@harborpine.example",
                    status="verified_source",
                )

            # Policy snapshot cannot claim acceptance without verifiable note
            with self.assertRaises(ValueError):
                create_policy_snapshot(
                    conn,
                    tenant_id="ten_harbor_pine",
                    shop_id="shp_harbor_main",
                    user_id="usr_hp_owner",
                    user_email="owner@harborpine.example",
                    policy_type="refund",
                    version_label="v_bad",
                    title="Bad Policy",
                    content_text="No refunds.",
                    source_url="https://example.com",
                    effective_from="2026-01-01T00:00:00Z",
                    customer_acceptance_recorded=True,
                    acceptance_evidence_note="",
                )

    def test_file_upload_validation_malware_signed_expiry_and_retention(self) -> None:
        with db_session(self.ctx.config) as conn:
            dsp = self.ctx.seed_ids["hp_inr_dispute_id"]

            # Disallowed extension
            with self.assertRaises(FileValidationError):
                store_evidence_file(
                    conn,
                    self.ctx.config,
                    tenant_id="ten_harbor_pine",
                    dispute_id=dsp,
                    user_id="usr_hp_ops",
                    user_email="ops@harborpine.example",
                    filename="evil.exe",
                    mime_type="application/octet-stream",
                    content=b"MZ\x90\x00",
                    source_label="Test",
                )

            # Double extension rejected
            with self.assertRaises(FileValidationError):
                store_evidence_file(
                    conn,
                    self.ctx.config,
                    tenant_id="ten_harbor_pine",
                    dispute_id=dsp,
                    user_id="usr_hp_ops",
                    user_email="ops@harborpine.example",
                    filename="receipt.exe.txt",
                    mime_type="text/plain",
                    content=b"harmless text",
                    source_label="Test",
                )

            # Magic-byte mismatch (pretends PDF, actually plain text)
            with self.assertRaises(FileValidationError):
                store_evidence_file(
                    conn,
                    self.ctx.config,
                    tenant_id="ten_harbor_pine",
                    dispute_id=dsp,
                    user_id="usr_hp_ops",
                    user_email="ops@harborpine.example",
                    filename="fake.pdf",
                    mime_type="application/pdf",
                    content=b"Not actually a PDF",
                    source_label="Test",
                )

            # EICAR malware test signature rejected
            with self.assertRaises(FileValidationError):
                store_evidence_file(
                    conn,
                    self.ctx.config,
                    tenant_id="ten_harbor_pine",
                    dispute_id=dsp,
                    user_id="usr_hp_ops",
                    user_email="ops@harborpine.example",
                    filename="infected.txt",
                    mime_type="text/plain",
                    content=EICAR_SIGNATURE,
                    source_label="Test",
                )

            # Valid PNG upload + signed link + expiry check + retention purge
            png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRtest_png_payload"
            fmeta = store_evidence_file(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                dispute_id=dsp,
                user_id="usr_hp_ops",
                user_email="ops@harborpine.example",
                filename="delivery_photo.png",
                mime_type="image/png",
                content=png_bytes,
                source_label="Carrier Photo Proof",
                retention_days=1,
            )
            now_ts = int(time.time())
            signed = generate_signed_file_url(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                file_id=fmeta["id"],
                user_id="usr_hp_ops",
                ttl_seconds=5,
                now_ts=now_ts,
            )
            # Valid within TTL
            _, downloaded = resolve_signed_file_download(
                conn,
                self.ctx.config,
                token=signed["token"],
                requesting_tenant_id="ten_harbor_pine",
                requesting_user_id="usr_hp_ops",
                requesting_user_email="ops@harborpine.example",
                now_ts=now_ts + 2,
            )
            self.assertEqual(downloaded, png_bytes)

            # Expired after TTL
            with self.assertRaises(PermissionError):
                resolve_signed_file_download(
                    conn,
                    self.ctx.config,
                    token=signed["token"],
                    requesting_tenant_id="ten_harbor_pine",
                    requesting_user_id="usr_hp_ops",
                    requesting_user_email="ops@harborpine.example",
                    now_ts=now_ts + 10,
                )

            # Retention purge after expiry deletes object from disk
            obj_path = self.ctx.config.objects_dir / fmeta["object_key"]
            self.assertTrue(obj_path.exists())
            purged = purge_expired_evidence_files(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                now_iso="2099-01-01T00:00:00Z",
            )
            self.assertGreaterEqual(purged, 1)
            self.assertFalse(obj_path.exists())

    def test_packet_versioning_pdf_content_and_source_manifest(self) -> None:
        with db_session(self.ctx.config) as conn:
            dsp = self.ctx.seed_ids["hp_inr_dispute_id"]
            # Seed already created v1; generating again must create immutable v2 without replacing v1
            pkt_v2 = generate_evidence_packet(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                dispute_id=dsp,
                reviewer_user_id="usr_hp_ops",
                reviewer_email="ops@harborpine.example",
                reviewer_state="approved_for_shopify_update",
            )
            self.assertEqual(pkt_v2["version"], 2)

            v1_row = conn.execute(
                "SELECT * FROM evidence_packets WHERE dispute_id = ? AND version = 1", (dsp,)
            ).fetchone()
            self.assertIsNotNone(v1_row)

            _, pdf_bytes = read_packet_pdf(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                packet_id=pkt_v2["id"],
                actor_user_id="usr_hp_ops",
                actor_email="ops@harborpine.example",
            )
            self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
            self.assertIn(b"xref", pdf_bytes)
            self.assertIn(b"%%EOF", pdf_bytes)
            # Check selectable text content in PDF stream
            self.assertIn(b"DisputeDesk Evidence Packet v2", pdf_bytes)
            self.assertIn(b"SUBMISSION BOUNDARY NOTICE", pdf_bytes)
            self.assertIn(b"1Z999AA10123456784", pdf_bytes)
            self.assertIn(b"shopify:order:5500101", pdf_bytes)

            manifest = json.loads(pkt_v2["manifest_json"])
            self.assertEqual(manifest["packet_version"], 2)
            self.assertTrue(len(manifest["evidence_items"]) >= 4)
            for item in manifest["evidence_items"]:
                self.assertTrue(bool(item["source_ref"]))

    def test_explicit_shopify_update_manual_submission_and_reminders(self) -> None:
        with db_session(self.ctx.config) as conn:
            dsp = self.ctx.seed_ids["hp_fraud_dispute_id"]  # due in 18h (24h reminder sent on seed)
            # Advance due date into the 4h window and reschedule to verify fresh reminder dispatch
            from datetime import timedelta
            from app.reminders import schedule_dispute_reminders
            from app.timezone_utils import to_utc_iso, utc_now

            conn.execute(
                "UPDATE disputes SET due_at_utc = ? WHERE id = ?",
                (to_utc_iso(utc_now() + timedelta(hours=3)), dsp),
            )
            schedule_dispute_reminders(conn, tenant_id="ten_harbor_pine", dispute_id=dsp)
            sent = dispatch_due_reminders(conn, tenant_id="ten_harbor_pine")
            self.assertGreaterEqual(len(sent), 1)
            self.assertIn("Shopify Admin", sent[0]["body_text"])

            # Cannot update Shopify without explicit review confirmation
            with self.assertRaises(ValueError):
                confirm_and_push_shopify_evidence_update(
                    conn,
                    self.ctx.config,
                    tenant_id="ten_harbor_pine",
                    dispute_id=dsp,
                    user_id="usr_hp_ops",
                    user_email="ops@harborpine.example",
                    selected_fields={"customerEmailAddress": "claire.donovan@example.com"},
                    confirm_reviewed=False,
                )

            # Pushing reviewed fields transitions to 'updated_in_shopify', NOT 'submitted_in_shopify_admin'
            resp = confirm_and_push_shopify_evidence_update(
                conn,
                self.ctx.config,
                tenant_id="ten_harbor_pine",
                dispute_id=dsp,
                user_id="usr_hp_ops",
                user_email="ops@harborpine.example",
                selected_fields={"customerEmailAddress": "claire.donovan@example.com"},
                confirm_reviewed=True,
            )
            self.assertEqual(resp["status"], "updated_in_shopify")
            self.assertFalse(resp["submitted_to_card_network"])
            d_after_update = conn.execute("SELECT workflow_state FROM disputes WHERE id = ?", (dsp,)).fetchone()
            self.assertEqual(d_after_update["workflow_state"], "updated_in_shopify")

            # Manual confirmation requires explicit flag and attributes user
            with self.assertRaises(ValueError):
                confirm_manual_shopify_admin_submission(
                    conn,
                    tenant_id="ten_harbor_pine",
                    dispute_id=dsp,
                    user_id="usr_hp_ops",
                    user_email="ops@harborpine.example",
                    confirm_submitted_in_shopify_admin=False,
                )

            d_final = confirm_manual_shopify_admin_submission(
                conn,
                tenant_id="ten_harbor_pine",
                dispute_id=dsp,
                user_id="usr_hp_ops",
                user_email="ops@harborpine.example",
                confirm_submitted_in_shopify_admin=True,
                reference_note="Confirmed in Shopify Admin #9910",
            )
            self.assertEqual(d_final["workflow_state"], "submitted_in_shopify_admin")
            self.assertEqual(d_final["submitted_confirmed_by_user_id"], "usr_hp_ops")

    def test_static_verification_zero_auto_submit_and_no_raw_card_storage(self) -> None:
        """Verify statically that NO code path auto-submits disputes or stores PAN/CVV."""
        app_dir = ROOT_DIR / "app"
        forbidden_tokens = ("disputeEvidenceSubmit", "submitEvidence", "auto_submit_dispute")
        for py_file in app_dir.glob("*.py"):
            source = py_file.read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                self.assertNotIn(tok, source, f"Forbidden auto-submit token '{tok}' found in {py_file}")
            # Parse AST to ensure no function named submit_dispute or auto_submit exists
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    self.assertNotIn("auto_submit", node.name.lower())

        schema_sql = (ROOT_DIR / "db" / "schema.sql").read_text(encoding="utf-8").lower()
        for bad_col in ("card_number", "pan_number", "raw_cvv", "cvv_number", "payment_credentials"):
            self.assertNotIn(bad_col, schema_sql)

    def test_http_end_to_end_upload_packet_pdf_and_boundary(self) -> None:
        client = TestHttpClient(self.ctx.port)
        client.login("ops@harborpine.example")
        dsp = self.ctx.seed_ids["hp_inr_dispute_id"]

        # 1. Multipart upload via HTTP
        boundary = "----DisputeDeskTestBoundary77"
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="category"\r\n\r\ncustomer_communication\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="source_label"\r\n\r\nSupport Portal Chat\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="title"\r\n\r\nLive Chat Export\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="factual_description"\r\n\r\nCustomer confirmed receipt.\r\n'
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="chat_export.txt"\r\n'
            f"Content-Type: text/plain\r\n\r\n"
            f"Customer: Received my package today!\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")

        st_up, _, raw_up = client.request(
            "POST",
            f"/api/disputes/{dsp}/files",
            raw_body=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        self.assertEqual(st_up, 201)
        up_data = json.loads(raw_up)
        file_id = up_data["file"]["id"]

        # 2. Signed link download
        st_sig, sig = client.json("POST", f"/api/files/{file_id}/signed-url", json_body={"ttl_seconds": 30})
        self.assertEqual(st_sig, 200)
        st_dl, dl_hdrs, dl_bytes = client.request("GET", sig["download_url"])
        self.assertEqual(st_dl, 200)
        self.assertEqual(dl_bytes, b"Customer: Received my package today!")
        self.assertIn("attachment;", dl_hdrs.get("content-disposition", ""))

        # 3. Generate Packet v2 & download PDF + JSON manifest via HTTP
        st_pkt, pkt_data = client.json(
            "POST", f"/api/disputes/{dsp}/packets", json_body={"reviewer_state": "approved_for_shopify_update"}
        )
        self.assertEqual(st_pkt, 201)
        pkt_id = pkt_data["packet"]["id"]

        st_pdf, pdf_hdrs, pdf_bytes = client.request("GET", f"/api/packets/{pkt_id}/pdf")
        self.assertEqual(st_pdf, 200)
        self.assertEqual(pdf_hdrs.get("content-type"), "application/pdf")
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertIn(b"Live Chat Export", pdf_bytes)

        st_mf, mf_data = client.json("GET", f"/api/packets/{pkt_id}/manifest")
        self.assertEqual(st_mf, 200)
        self.assertEqual(mf_data["packet_version"], 2)

        # 4. Simulator webhook scenario via HTTP
        st_sim, sim_data = client.json(
            "POST",
            "/api/simulator/webhook",
            json_body={"shop_id": "shp_harbor_main", "scenario": "missing_order_dispute"},
        )
        self.assertEqual(st_sim, 200)
        self.assertEqual(sim_data["response"]["status"], "processed")

        # 5. Explicit Shopify evidence update & manual submission confirmation via HTTP
        st_su, su_data = client.json(
            "POST",
            f"/api/disputes/{dsp}/shopify-update",
            json_body={"selected_fields": {"shippingCarrier": "UPS"}, "confirm_reviewed": True},
        )
        self.assertEqual(st_su, 200)
        self.assertFalse(su_data["submitted_to_card_network"])

        st_cs, cs_data = client.json(
            "POST",
            f"/api/disputes/{dsp}/confirm-submission",
            json_body={"confirm_submitted_in_shopify_admin": True, "reference_note": "Admin #123"},
        )
        self.assertEqual(st_cs, 200)
        self.assertEqual(cs_data["dispute"]["workflow_state"], "submitted_in_shopify_admin")


if __name__ == "__main__":
    unittest.main()
