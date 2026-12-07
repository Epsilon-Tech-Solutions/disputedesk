"""Immutable versioned pure-Python PDF evidence packet and JSON source manifest builder."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import textwrap
import uuid
from typing import Any

from app.audit import record_audit_event
from app.config import AppConfig
from app.db import TenantScopedDB, parse_json_field
from app.evidence import summarize_dispute_evidence
from app.timezone_utils import format_dual_timezone, utc_now_iso


def _sanitize_pdf_text(text: str) -> str:
    """Normalize text to printable WinAnsi/ASCII and escape PDF string literals."""
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u00a0": " ",
        "\u20ac": "EUR ",
        "\u00a3": "GBP ",
    }
    out = text or ""
    for k, v in replacements.items():
        out = out.replace(k, v)
    out = out.encode("latin-1", errors="replace").decode("latin-1")
    out = out.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in out)


class SimplePDFBuilder:
    """Pure-Python multi-page PDF 1.4 writer with selectable text and clean pagination."""

    PAGE_WIDTH = 612   # US Letter width in pt
    PAGE_HEIGHT = 792  # US Letter height in pt
    MARGIN_LEFT = 48
    MARGIN_RIGHT = 48
    TOP_Y = 742
    BOTTOM_Y = 56

    def __init__(self, doc_title: str, footer_label: str) -> None:
        self.doc_title = doc_title
        self.footer_label = footer_label
        self.pages: list[list[str]] = []
        self.y = self.TOP_Y
        self._start_new_page()

    def _start_new_page(self) -> None:
        self.pages.append([])
        self.y = self.TOP_Y
        # Subtle top header bar
        self.pages[-1].append("0.94 0.96 0.99 rg 44 756 524 22 re f 0 0 0 rg")
        self._draw_text(
            52,
            763,
            self.doc_title,
            font="F2",
            size=9,
            color=(0.12, 0.2, 0.35),
        )

    def _ensure_space(self, needed_pt: float) -> None:
        if self.y - needed_pt < self.BOTTOM_Y:
            self._start_new_page()

    def _draw_text(
        self,
        x: float,
        y: float,
        text: str,
        *,
        font: str = "F1",
        size: int = 10,
        color: tuple[float, float, float] = (0.1, 0.12, 0.16),
    ) -> None:
        r, g, b = color
        safe = _sanitize_pdf_text(text)
        self.pages[-1].append(
            f"BT {r:.2f} {g:.2f} {b:.2f} rg /{font} {size} Tf 1 0 0 1 {x:.1f} {y:.1f} Tm ({safe}) Tj ET"
        )

    def add_heading(self, title: str, size: int = 13) -> None:
        self._ensure_space(28)
        self.y -= 8
        self._draw_text(self.MARGIN_LEFT, self.y, title, font="F2", size=size, color=(0.08, 0.16, 0.32))
        self.y -= 6
        self.pages[-1].append(f"0.78 0.82 0.88 RG 0.7 w {self.MARGIN_LEFT} {self.y:.1f} m 564 {self.y:.1f} l S")
        self.y -= 14

    def add_banner(self, lines: list[str], fill_rgb: tuple[float, float, float] = (1.0, 0.96, 0.88)) -> None:
        wrapped: list[str] = []
        for ln in lines:
            wrapped.extend(textwrap.wrap(ln, width=88) or [""])
        box_h = len(wrapped) * 13 + 14
        self._ensure_space(box_h + 8)
        bottom = self.y - box_h + 6
        r, g, b = fill_rgb
        self.pages[-1].append(
            f"{r:.2f} {g:.2f} {b:.2f} rg {self.MARGIN_LEFT} {bottom:.1f} 516 {box_h:.1f} re f "
            f"0.85 0.65 0.25 RG 0.8 w {self.MARGIN_LEFT} {bottom:.1f} 516 {box_h:.1f} re S"
        )
        cy = self.y - 10
        for line in wrapped:
            self._draw_text(self.MARGIN_LEFT + 8, cy, line, font="F2", size=9, color=(0.35, 0.2, 0.02))
            cy -= 13
        self.y = bottom - 10

    def add_kv(self, key: str, value: str) -> None:
        wrapped = textwrap.wrap(f"{key}: {value}", width=92) or [f"{key}: "]
        self._ensure_space(len(wrapped) * 13 + 4)
        for idx, line in enumerate(wrapped):
            font = "F2" if idx == 0 else "F1"
            self._draw_text(self.MARGIN_LEFT, self.y, line, font=font, size=9.5)
            self.y -= 13

    def add_paragraph(self, text: str, *, font: str = "F1", size: int = 9.5, indent: int = 0) -> None:
        width = 92 - int(indent / 5)
        lines = []
        for raw_ln in (text or "").splitlines() or [""]:
            lines.extend(textwrap.wrap(raw_ln, width=max(40, width)) or [""])
        for line in lines:
            self._ensure_space(14)
            self._draw_text(self.MARGIN_LEFT + indent, self.y, line, font=font, size=size)
            self.y -= 13
        self.y -= 3

    def add_spacer(self, pts: float = 8) -> None:
        self.y -= pts

    def build(self) -> bytes:
        total_pages = len(self.pages)
        # Add footers with page X of Y
        for idx, ops in enumerate(self.pages, start=1):
            ops.append(f"0.82 0.85 0.90 RG 0.5 w {self.MARGIN_LEFT} 42 m 564 42 l S")
            footer = _sanitize_pdf_text(f"{self.footer_label}   |   Page {idx} of {total_pages}")
            ops.append(f"BT 0.35 0.38 0.45 rg /F1 8 Tf 1 0 0 1 {self.MARGIN_LEFT} 28 Tm ({footer}) Tj ET")

        objects: list[bytes] = []
        # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
        page_obj_nums = [6 + i * 2 for i in range(total_pages)]
        kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)

        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {total_pages} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        for i, ops in enumerate(self.pages):
            page_num = page_obj_nums[i]
            content_num = page_num + 1
            stream_bytes = ("\n".join(ops) + "\n").encode("latin-1", errors="replace")
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_WIDTH} {self.PAGE_HEIGHT}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_num} 0 R >>"
            ).encode("ascii")
            content_obj = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"endstream"
            )
            objects.append(page_dict)
            objects.append(content_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for idx, obj_body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj_body)
            out.extend(b"\nendobj\n")

        xref_offset = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_offset}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def generate_evidence_packet(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    dispute_id: str,
    reviewer_user_id: str,
    reviewer_email: str,
    reviewer_state: str = "reviewed",
) -> dict[str, Any]:
    """Build an immutable versioned PDF packet and source-linked JSON manifest."""
    if reviewer_state not in {"draft", "reviewed", "approved_for_shopify_update"}:
        raise ValueError(f"Invalid reviewer_state: {reviewer_state}")

    tdb = TenantScopedDB(conn, tenant_id)
    dispute = dict(tdb.require_by_id("disputes", dispute_id))
    shop = dict(tdb.require_by_id("shops", dispute["shop_id"]))
    tenant = dict(conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone())

    order = None
    if dispute.get("order_id"):
        order_row = tdb.get_by_id("orders", dispute["order_id"])
        order = dict(order_row) if order_row else None

    summary = summarize_dispute_evidence(conn, tenant_id=tenant_id, dispute_id=dispute_id)
    items = [it for it in summary["items"] if it.get("include_in_packet", 1)]

    files = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM evidence_files WHERE tenant_id = ? AND dispute_id = ? AND deleted_at IS NULL ORDER BY uploaded_at ASC",
            (tenant_id, dispute_id),
        ).fetchall()
    ]
    policies = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM policy_snapshots WHERE tenant_id = ? AND shop_id = ? ORDER BY effective_from DESC",
            (tenant_id, dispute["shop_id"]),
        ).fetchall()
    ]

    max_ver_row = conn.execute(
        "SELECT COALESCE(MAX(version), 0) AS max_ver FROM evidence_packets WHERE tenant_id = ? AND dispute_id = ?",
        (tenant_id, dispute_id),
    ).fetchone()
    next_version = int(max_ver_row["max_ver"]) + 1
    generated_at = utc_now_iso()
    store_tz = dispute["store_timezone"] or shop["timezone"] or "UTC"
    due_dual = format_dual_timezone(dispute["due_at_utc"], store_tz)
    gen_dual = format_dual_timezone(generated_at, store_tz)

    # Build structured source manifest linking every item back to a source record or file
    manifest_items = []
    for idx, it in enumerate(items, start=1):
        manifest_items.append(
            {
                "sequence": idx,
                "evidence_item_id": it["id"],
                "category": it["category"],
                "title": it["title"],
                "status": it["status"],
                "source_type": it["source_type"],
                "source_ref": it["source_ref"],
                "evidence_file_id": it.get("evidence_file_id"),
                "policy_snapshot_id": it.get("policy_snapshot_id"),
                "observed_at_utc": it.get("observed_at_utc"),
                "observed_store_tz": it["observed_dual_tz"]["store_display"],
                "factual_description": it["factual_description"],
                "relevance_reason": it["relevance_reason"],
                "shopify_field_name": it.get("shopify_field_name"),
            }
        )

    manifest = {
        "schema_version": "disputedesk.packet.v1",
        "packet_version": next_version,
        "generated_at_utc": generated_at,
        "generated_at_store_tz": gen_dual["store_display"],
        "submission_boundary_notice": (
            "PREPARATION PACKET ONLY: DisputeDesk never performs automatic final submission. "
            "Merchant must review and confirm final submission in Shopify Admin."
        ),
        "tenant": {"id": tenant["id"], "name": tenant["name"]},
        "shop": {"id": shop["id"], "shop_domain": shop["shop_domain"], "timezone": store_tz},
        "dispute": {
            "id": dispute["id"],
            "shopify_dispute_id": dispute["shopify_dispute_id"],
            "shopify_dispute_gid": dispute["shopify_dispute_gid"],
            "reason": dispute["reason"],
            "amount_cents": dispute["amount_cents"],
            "currency": dispute["currency"],
            "status": dispute["status"],
            "workflow_state": dispute["workflow_state"],
            "link_status": dispute["link_status"],
            "due_at_utc": due_dual["utc_iso"],
            "due_at_store_tz": due_dual["store_display"],
        },
        "order_ref": order["raw_source_ref"] if order else None,
        "completeness_score": summary["completeness_score"],
        "quality_counts": summary["counts"],
        "contradictions": summary["contradictions"],
        "missing_items": summary["missing_items"],
        "evidence_items": manifest_items,
        "uploaded_files": [
            {
                "evidence_file_id": f["id"],
                "original_filename": f["original_filename"],
                "mime_type": f["mime_type"],
                "size_bytes": f["size_bytes"],
                "sha256_checksum": f["sha256_checksum"],
                "source_label": f["source_label"],
                "uploaded_by_user_id": f["uploaded_by_user_id"],
                "uploaded_at": f["uploaded_at"],
            }
            for f in files
        ],
        "policy_snapshots": [
            {
                "policy_snapshot_id": p["id"],
                "policy_type": p["policy_type"],
                "version_label": p["version_label"],
                "content_sha256": p["content_sha256"],
                "effective_from": p["effective_from"],
                "captured_at": p["captured_at"],
                "customer_acceptance_recorded": bool(p["customer_acceptance_recorded"]),
                "acceptance_evidence_note": p["acceptance_evidence_note"],
            }
            for p in policies
        ],
        "reviewer": {"user_id": reviewer_user_id, "email": reviewer_email, "state": reviewer_state},
    }

    # Build multi-page PDF
    pdf = SimplePDFBuilder(
        doc_title=f"DisputeDesk Evidence Packet v{next_version} | {dispute['shopify_dispute_id']} | {shop['shop_domain']}",
        footer_label=f"DisputeDesk Packet v{next_version} ({dispute['shopify_dispute_id']})",
    )

    pdf.add_banner(
        [
            "SUBMISSION BOUNDARY NOTICE: This packet was prepared by DisputeDesk for merchant review.",
            "It has NOT been automatically submitted to Shopify Admin or the card network.",
            "Final evidence submission MUST be reviewed and confirmed by the merchant in Shopify Admin.",
        ]
    )

    pdf.add_heading("1. Dispute & Deadline Summary")
    pdf.add_kv("Merchant Tenant", f"{tenant['name']} ({shop['shop_domain']})")
    pdf.add_kv("Dispute ID / GID", f"{dispute['shopify_dispute_id']} / {dispute['shopify_dispute_gid']}")
    pdf.add_kv("Dispute Reason", dispute["reason"])
    pdf.add_kv("Disputed Amount", f"{dispute['amount_cents'] / 100:.2f} {dispute['currency']}")
    pdf.add_kv("Workflow Boundary State", dispute["workflow_state"])
    pdf.add_kv("Due Date (Store TZ)", due_dual["store_display"])
    pdf.add_kv("Due Date (UTC)", due_dual["utc_display"])
    pdf.add_kv("Generated At", f"{gen_dual['store_display']} / {gen_dual['utc_display']}")
    pdf.add_kv("Reviewed By", f"{reviewer_email} (state: {reviewer_state})")
    if order:
        pdf.add_kv(
            "Linked Order",
            f"{order['order_name']} ({order['raw_source_ref']}) | Customer: {order['customer_name']} <{order['customer_email']}>",
        )
        items_str = ", ".join(
            f"{li.get('quantity', 1)}x {li.get('title', '')}"
            for li in parse_json_field(order["line_items_json"], [])
        )
        pdf.add_kv("Order Line Items", items_str or "None")
    else:
        pdf.add_kv("Linked Order", f"UNRESOLVED ORDER LINK (Shopify Order ID: {dispute.get('shopify_order_id') or 'none'})")

    pdf.add_heading("2. Evidence Completeness & Integrity Check")
    c = summary["counts"]
    pdf.add_kv("Completeness Score", f"{summary['completeness_score']}%")
    pdf.add_kv(
        "Item Quality Breakdown",
        f"verified_source={c['verified_source']}, merchant_uploaded={c['merchant_uploaded']}, "
        f"needs_review={c['needs_review']}, missing={c['missing']}, contradictory={c['contradictory']}",
    )
    if summary["contradictions"]:
        pdf.add_paragraph("Contradictions Detected (Must Address Before Updating Shopify):", font="F2", size=9.5)
        for con in summary["contradictions"]:
            pdf.add_paragraph(f"- [{con['category']}] {con['title']}: {con['detail']}", indent=10)
    if summary["missing_items"]:
        pdf.add_paragraph("Missing Evidence Slots (Not Fabricated):", font="F2", size=9.5)
        for mis in summary["missing_items"]:
            pdf.add_paragraph(f"- [{mis['category']}] {mis['title']}: {mis['detail']}", indent=10)

    pdf.add_heading("3. Chronological Source-Linked Evidence Timeline (Ordered by Reason)")
    for idx, it in enumerate(items, start=1):
        status_tag = it["status"].upper()
        obs_str = (
            f"{it['observed_dual_tz']['store_display']} / {it['observed_dual_tz']['utc_display']}"
            if it.get("observed_at_utc")
            else "No timestamp"
        )
        pdf.add_paragraph(
            f"{idx}. [{status_tag}] {it['title']} ({it['category']})",
            font="F2",
            size=10,
        )
        pdf.add_paragraph(f"Source: {it['source_type']} -> {it['source_ref']}", font="F3", size=8.5, indent=12)
        pdf.add_paragraph(f"Observed: {obs_str}", size=8.5, indent=12)
        pdf.add_paragraph(f"Facts: {it['factual_description']}", size=9, indent=12)
        pdf.add_paragraph(f"Relevance: {it['relevance_reason']}", size=8.5, indent=12)
        pdf.add_spacer(4)

    pdf.add_heading("4. Merchant Policy Snapshots & Acceptance Integrity")
    if not policies:
        pdf.add_paragraph("No policy snapshots captured for this store.")
    else:
        for p in policies:
            acc_str = "YES" if p["customer_acceptance_recorded"] else "NO (absent in order data; not claimed)"
            pdf.add_paragraph(
                f"- {p['policy_type'].upper()} | {p['title']} ({p['version_label']}) | "
                f"Effective: {p['effective_from']} | SHA-256: {p['content_sha256'][:16]}... | "
                f"Customer Acceptance Recorded: {acc_str}",
                size=9,
            )
            pdf.add_paragraph(f"  Evidence Note: {p['acceptance_evidence_note']}", size=8.5, indent=10)

    pdf.add_heading("5. Uploaded External Evidence Files Appendix")
    if not files:
        pdf.add_paragraph("No external files uploaded for this dispute.")
    else:
        for f in files:
            pdf.add_paragraph(
                f"- {f['id']} | {f['original_filename']} ({f['mime_type']}, {f['size_bytes']} bytes) | "
                f"Source: {f['source_label']} | Uploaded: {f['uploaded_at']} | SHA-256: {f['sha256_checksum']}",
                font="F3",
                size=8,
            )

    pdf_bytes = pdf.build()
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
    packet_id = f"pkt_{uuid.uuid4().hex[:14]}"
    pdf_object_key = f"{tenant_id}/{dispute_id}_v{next_version}_{packet_id}.pdf"
    pdf_path = (config.packets_dir / pdf_object_key).resolve()
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    pdf_path.write_bytes(pdf_bytes)
    try:
        os.chmod(pdf_path, 0o600)
    except OSError:
        pass

    conn.execute(
        """
        INSERT INTO evidence_packets (
            id, tenant_id, dispute_id, version, pdf_object_key, pdf_sha256,
            manifest_json, completeness_score, reviewer_user_id, reviewer_state, generated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            packet_id,
            tenant_id,
            dispute_id,
            next_version,
            pdf_object_key,
            pdf_sha,
            json.dumps(manifest, sort_keys=True),
            summary["completeness_score"],
            reviewer_user_id,
            reviewer_state,
            generated_at,
        ),
    )

    # Advance dispute workflow_state from needs_review -> prepared if not yet updated/submitted
    if dispute["workflow_state"] == "needs_review":
        conn.execute(
            "UPDATE disputes SET workflow_state = 'prepared', updated_at = ? WHERE id = ? AND tenant_id = ?",
            (generated_at, dispute_id, tenant_id),
        )

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=reviewer_user_id,
        actor_email=reviewer_email,
        action="packet.generated",
        resource_type="evidence_packet",
        resource_id=packet_id,
        details={
            "dispute_id": dispute_id,
            "version": next_version,
            "pdf_sha256": pdf_sha,
            "completeness_score": summary["completeness_score"],
            "reviewer_state": reviewer_state,
        },
    )

    row = conn.execute("SELECT * FROM evidence_packets WHERE id = ?", (packet_id,)).fetchone()
    res = dict(row)
    res["manifest"] = manifest
    return res


def read_packet_pdf(
    conn: sqlite3.Connection,
    config: AppConfig,
    *,
    tenant_id: str,
    packet_id: str,
    actor_user_id: str,
    actor_email: str,
) -> tuple[dict[str, Any], bytes]:
    """Read an immutable PDF packet ensuring strict tenant isolation and audit logging."""
    tdb = TenantScopedDB(conn, tenant_id)
    row = dict(tdb.require_by_id("evidence_packets", packet_id))
    pdf_path = (config.packets_dir / row["pdf_object_key"]).resolve()
    if not str(pdf_path).startswith(str(config.packets_dir.resolve())) or not pdf_path.exists():
        raise FileNotFoundError("Packet PDF file missing on disk")
    pdf_bytes = pdf_path.read_bytes()
    actual_sha = hashlib.sha256(pdf_bytes).hexdigest()
    if actual_sha != row["pdf_sha256"]:
        raise RuntimeError("Packet PDF integrity checksum mismatch")

    record_audit_event(
        conn,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action="packet.exported",
        resource_type="evidence_packet",
        resource_id=packet_id,
        details={"dispute_id": row["dispute_id"], "version": row["version"]},
    )
    return row, pdf_bytes
