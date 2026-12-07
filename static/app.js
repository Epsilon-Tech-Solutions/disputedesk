(() => {
  const state = {
    user: null,
    tenant: null,
    csrfToken: null,
    permissions: new Set(),
    activeView: "inbox",
    disputes: [],
    kpis: {},
    activeDisputeId: null,
    activeDispute: null,
    shops: [],
    policies: [],
    webhooks: [],
    operations: null,
    team: [],
    auditEvents: [],
    lastSimResult: null,
  };

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtMoney(cents, currency) {
    const val = (Number(cents || 0) / 100).toFixed(2);
    return `${val} ${currency || "USD"}`;
  }

  function hasPerm(perm) {
    return state.permissions.has(perm);
  }

  function toast(msg, kind = "info") {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function api(url, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();
    const headers = Object.assign({}, opts.headers || {});
    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    let body = opts.body;
    if (body && !(body instanceof FormData) && typeof body !== "string") {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    const resp = await fetch(url, { method, headers, body, credentials: "same-origin" });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const err = new Error(data.error || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function showModal(title, contentObj) {
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-body").textContent =
      typeof contentObj === "string" ? contentObj : JSON.stringify(contentObj, null, 2);
    document.getElementById("modal-backdrop").classList.remove("hidden");
  }

  function closeModal() {
    document.getElementById("modal-backdrop").classList.add("hidden");
  }

  // ------------------------------------------------------------------
  // Auth & Boot
  // ------------------------------------------------------------------
  async function boot() {
    bindStaticControls();
    const urlParams = new URLSearchParams(window.location.search);
    const connectedShop = urlParams.get("connected");
    if (connectedShop) {
      toast(`Shopify store connected: ${connectedShop}`, "success");
      window.history.replaceState({}, "", "/");
    }

    try {
      const me = await api("/api/auth/me");
      applySession(me);
      showAppShell();
      await loadInbox();
    } catch {
      showAuthView();
    }
  }

  function applySession(data) {
    state.user = data.user;
    state.tenant = data.tenant;
    state.csrfToken = data.csrf_token;
    state.permissions = new Set(data.permissions || []);
  }

  function showAuthView() {
    document.getElementById("auth-view").classList.remove("hidden");
    document.getElementById("app-shell").classList.add("hidden");
  }

  function showAppShell() {
    document.getElementById("auth-view").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    document.getElementById("top-tenant-name").textContent = state.tenant.name;
    document.getElementById("top-user-info").textContent = `${state.user.full_name} (${state.user.role})`;
    const vBadge = document.getElementById("top-verify-badge");
    if (!state.user.email_verified) {
      vBadge.classList.remove("hidden");
    } else {
      vBadge.classList.add("hidden");
    }
  }

  function bindStaticControls() {
    document.getElementById("modal-close").addEventListener("click", closeModal);
    document.getElementById("modal-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "modal-backdrop") closeModal();
    });

    // Auth tabs
    document.getElementById("tab-login").addEventListener("click", () => {
      document.getElementById("tab-login").classList.add("active");
      document.getElementById("tab-register").classList.remove("active");
      document.getElementById("login-form").classList.remove("hidden");
      document.getElementById("register-form").classList.add("hidden");
    });
    document.getElementById("tab-register").addEventListener("click", () => {
      document.getElementById("tab-register").classList.add("active");
      document.getElementById("tab-login").classList.remove("active");
      document.getElementById("register-form").classList.remove("hidden");
      document.getElementById("login-form").classList.add("hidden");
    });

    // Demo credential quick fill
    document.querySelectorAll(".demo-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("login-email").value = btn.dataset.email;
        document.getElementById("login-password").value = "DisputeDesk2026!";
        document.getElementById("tab-login").click();
      });
    });

    document.getElementById("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: {
            email: document.getElementById("login-email").value,
            password: document.getElementById("login-password").value,
            totp_code: document.getElementById("login-totp").value,
          },
        });
        const me = await api("/api/auth/me");
        applySession(me);
        document.getElementById("login-mfa-row").classList.add("hidden");
        document.getElementById("login-totp").value = "";
        showAppShell();
        await switchView("inbox");
        toast(`Signed in as ${res.user.email}`, "success");
      } catch (err) {
        if (err.data && err.data.mfa_required) {
          document.getElementById("login-mfa-row").classList.remove("hidden");
          toast("Enter your 6-digit MFA TOTP code to continue", "info");
        } else {
          toast(err.message, "error");
        }
      }
    });

    document.getElementById("register-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/auth/register", {
          method: "POST",
          body: {
            tenant_name: document.getElementById("reg-tenant").value,
            full_name: document.getElementById("reg-name").value,
            email: document.getElementById("reg-email").value,
            password: document.getElementById("reg-password").value,
          },
        });
        const me = await api("/api/auth/me");
        applySession(me);
        showAppShell();
        await switchView("stores");
        toast(
          `Workspace created! Verification email sent (token: ${res.user.verification_token_preview})`,
          "success"
        );
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-logout").addEventListener("click", async () => {
      try {
        await api("/api/auth/logout", { method: "POST" });
      } catch {}
      state.user = null;
      state.csrfToken = null;
      showAuthView();
    });

    // Sidebar nav
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    // Inbox filters
    document.getElementById("btn-refresh-inbox").addEventListener("click", loadInbox);
    ["filter-search", "filter-state", "filter-reason"].forEach((id) => {
      document.getElementById(id).addEventListener("input", renderInboxTable);
    });
  }

  async function switchView(viewName, disputeId = null) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName || (viewName === "dispute" && b.dataset.view === "inbox"));
    });
    document.querySelectorAll(".view-section").forEach((s) => s.classList.add("hidden"));
    document.getElementById(`view-${viewName}`).classList.remove("hidden");

    if (viewName === "inbox") await loadInbox();
    else if (viewName === "dispute" && disputeId) await loadDisputeWorkspace(disputeId);
    else if (viewName === "stores") await loadStoresView();
    else if (viewName === "policies") await loadPoliciesView();
    else if (viewName === "simulator") await loadSimulatorView();
    else if (viewName === "operations") await loadOperationsView();
    else if (viewName === "security") await loadSecurityView();
  }

  // ------------------------------------------------------------------
  // Inbox
  // ------------------------------------------------------------------
  async function loadInbox() {
    const data = await api("/api/disputes");
    state.disputes = data.disputes;
    state.kpis = data.kpis;
    document.getElementById("nav-open-count").textContent = String(data.kpis.open_needs_action || 0);
    renderKpis();
    renderInboxTable();
  }

  function renderKpis() {
    const k = state.kpis;
    const html = [
      { label: "Open / Action Needed", val: k.open_needs_action || 0, sub: `${k.total_disputes || 0} total disputes` },
      { label: "Due Within 48h", val: k.due_within_48h || 0, sub: "Priority deadlines" },
      { label: "Unresolved Order Links", val: k.unresolved_orders || 0, sub: "Require manual linking" },
      { label: "Prepared / Updated API", val: `${k.prepared_count || 0} / ${k.updated_in_shopify_count || 0}`, sub: "Awaiting Shopify Admin submit" },
      { label: "Submitted in Admin", val: k.submitted_in_admin_count || 0, sub: "Merchant confirmed" },
      { label: "Open Amount at Risk", val: fmtMoney(k.total_amount_at_risk_cents || 0, state.disputes[0]?.currency || "USD"), sub: "Across non-submitted cases" },
    ]
      .map(
        (c) => `<div class="kpi-card">
          <div class="kpi-label">${esc(c.label)}</div>
          <div class="kpi-val">${esc(c.val)}</div>
          <div class="kpi-sub">${esc(c.sub)}</div>
        </div>`
      )
      .join("");
    document.getElementById("kpi-grid").innerHTML = html;
  }

  function renderInboxTable() {
    const q = (document.getElementById("filter-search").value || "").toLowerCase();
    const st = document.getElementById("filter-state").value;
    const rs = document.getElementById("filter-reason").value;

    const filtered = state.disputes.filter((d) => {
      if (st && d.workflow_state !== st) return false;
      if (rs && d.reason !== rs) return false;
      if (q) {
        const hay = [
          d.shopify_dispute_id,
          d.shopify_order_id,
          d.order_summary?.order_name,
          d.order_summary?.customer_name,
          d.order_summary?.customer_email,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const tbody = document.getElementById("disputes-tbody");
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted">No disputes match current filters.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((d) => {
        const ordHtml =
          d.link_status === "unresolved_order"
            ? `<span class="badge unresolved_order">UNRESOLVED ORDER (${esc(d.shopify_order_id || "none")})</span>`
            : `<strong>${esc(d.order_summary?.order_name || d.shopify_order_id)}</strong><div class="muted small">${esc(d.order_summary?.customer_name || "")}</div>`;
        const contra = d.quality_counts?.contradictory || 0;
        const missing = d.quality_counts?.missing || 0;
        const diagText = contra
          ? `<span class="badge contradictory">${contra} contradiction(s)</span>`
          : missing
          ? `<span class="muted small">${missing} missing</span>`
          : `<span class="muted small">Complete</span>`;

        return `<tr class="clickable" data-dispute-id="${esc(d.id)}">
          <td>
            <strong>${esc(d.shopify_dispute_id)}</strong>
            <div class="muted small">${esc(d.shop?.shop_domain || "")}</div>
          </td>
          <td>${ordHtml}</td>
          <td><span class="mono small">${esc(d.reason)}</span></td>
          <td><strong>${esc(fmtMoney(d.amount_cents, d.currency))}</strong></td>
          <td>
            <div><span class="score-bar"><span class="score-fill" style="width:${d.completeness_score}%"></span></span><strong>${d.completeness_score}%</strong></div>
            <div>${diagText}</div>
          </td>
          <td>
            <div><strong>${esc(d.due_dual_tz.store_display)}</strong></div>
            <div class="muted small">${esc(d.due_dual_tz.utc_display)} · ${esc(d.countdown.label)}</div>
          </td>
          <td><span class="badge ${esc(d.workflow_state)}">${esc(d.workflow_state)}</span></td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-dispute-id]").forEach((tr) => {
      tr.addEventListener("click", () => switchView("dispute", tr.dataset.disputeId));
    });
  }

  // ------------------------------------------------------------------
  // Dispute Evidence Workspace
  // ------------------------------------------------------------------
  async function loadDisputeWorkspace(disputeId) {
    state.activeDisputeId = disputeId;
    const d = await api(`/api/disputes/${encodeURIComponent(disputeId)}`);
    state.activeDispute = d;
    renderDisputeWorkspace(d);
  }

  function renderDisputeWorkspace(d) {
    const root = document.getElementById("dispute-workspace-root");
    const ev = d.evidence;
    const wf = d.workflow_state;
    const step1Class = wf === "prepared" ? "active" : wf === "updated_in_shopify" || wf === "submitted_in_shopify_admin" ? "done" : "";
    const step2Class = wf === "updated_in_shopify" ? "active" : wf === "submitted_in_shopify_admin" ? "done" : "";
    const step3Class = wf === "submitted_in_shopify_admin" ? "done" : "";

    const canUpdateShopify = hasPerm("shopify:update_evidence");
    const canConfirmAdmin = hasPerm("shopify:confirm_submission");

    const previewFields = d.shopify_evidence_preview || {};
    const previewKeys = Object.keys(previewFields);

    root.innerHTML = `
      <div class="page-head">
        <div>
          <button id="btn-back-inbox" class="btn ghost small" type="button">&larr; Back to Inbox</button>
          <h2 style="margin-top:8px;">Dispute ${esc(d.shopify_dispute_id)} — ${esc(fmtMoney(d.amount_cents, d.currency))}</h2>
          <p class="muted">
            Reason: <strong>${esc(d.reason)}</strong> · Store: <strong>${esc(d.shop.shop_domain)}</strong> (${esc(d.store_timezone)})
            · Due: <strong>${esc(d.due_dual_tz.store_display)}</strong> / <span>${esc(d.due_dual_tz.utc_display)}</span> (${esc(d.countdown.label)})
          </p>
        </div>
        <div class="row-gap">
          <button id="btn-reeval" class="btn secondary small" type="button">Re-run Quality Checks</button>
          <span class="badge ${esc(wf)}">${esc(wf)}</span>
        </div>
      </div>

      <div class="stepper">
        <div class="step-box ${step1Class}">
          <div class="step-title">1. Prepared in DisputeDesk</div>
          <div class="muted small">Source records gathered, quality checked &amp; PDF packet built.</div>
        </div>
        <div class="step-box ${step2Class}">
          <div class="step-title">2. Updated in Shopify (API)</div>
          <div class="muted small">${d.shopify_last_updated_at ? `Updated ${esc(d.shopify_last_updated_at)}` : "Pending operator field review & confirmation."}</div>
        </div>
        <div class="step-box ${step3Class}">
          <div class="step-title">3. Submitted in Shopify Admin (Manual)</div>
          <div class="muted small">${d.submitted_in_admin_at ? `Confirmed by ${esc(d.submitted_confirmed_by?.email || "Shopify Admin")} at ${esc(d.submitted_in_admin_at)}` : "Merchant must confirm final submission in Shopify Admin."}</div>
        </div>
      </div>

      <div class="alert info">
        <strong>Submission Boundary Notice:</strong> ${esc(d.submission_boundary_notice)}
      </div>

      ${d.link_status === "unresolved_order" ? `
        <div class="alert danger">
          <strong>Unresolved Order Link:</strong> Order lookup for <code>${esc(d.shopify_order_id || "unknown")}</code> did not resolve automatically. Dispute was preserved safely.
          ${hasPerm("dispute:link_order") ? `
            <form id="form-link-order" class="row-gap" style="margin-top:8px;">
              <input id="input-link-order-id" type="text" style="max-width:260px;" value="${esc(d.shopify_order_id || "")}" placeholder="Shopify Order ID (e.g. 99004411)" required />
              <button class="btn primary small" type="submit">Link &amp; Fetch Order from Shopify</button>
            </form>
          ` : ""}
        </div>
      ` : ""}

      ${ev.contradictions.length ? `
        <div class="alert danger">
          <strong>Contradictions Detected (${ev.contradictions.length}):</strong>
          <ul style="margin:6px 0 0 18px;">
            ${ev.contradictions.map((c) => `<li><strong>${esc(c.title)}:</strong> ${esc(c.detail)}</li>`).join("")}
          </ul>
        </div>
      ` : ""}

      ${ev.missing_items.length ? `
        <div class="alert warn">
          <strong>Missing Evidence Slots (${ev.missing_items.length} — Not Fabricated):</strong>
          <ul style="margin:6px 0 0 18px;">
            ${ev.missing_items.map((m) => `<li><strong>${esc(m.title)}:</strong> ${esc(m.detail)}</li>`).join("")}
          </ul>
        </div>
      ` : ""}

      <div class="two-col">
        <div>
          <div class="card">
            <div class="row-gap" style="justify-content:space-between;margin-bottom:10px;">
              <h3 style="margin:0;">Chronological Evidence Timeline (Ordered by ${esc(d.reason)})</h3>
              <span>Completeness: <strong>${ev.completeness_score}%</strong></span>
            </div>
            ${ev.items.map((it) => `
              <div class="ev-item status-${esc(it.status)}">
                <div class="ev-top">
                  <div>
                    <strong>${esc(it.title)}</strong>
                    <div class="muted small">Category: <code>${esc(it.category)}</code> · Priority #${it.priority_rank} · Shopify Field: <code>${esc(it.shopify_field_name || "uncategorizedText")}</code></div>
                  </div>
                  <span class="badge ${esc(it.status)}">${esc(it.status)}</span>
                </div>
                <p style="margin:6px 0;">${esc(it.factual_description)}</p>
                <div class="muted small" style="margin-bottom:6px;">Relevance: ${esc(it.relevance_reason)}</div>
                <div class="row-gap" style="justify-content:space-between;">
                  <span class="source-chip">${esc(it.source_type)} :: ${esc(it.source_ref)}</span>
                  <span class="muted small">${it.observed_at_utc ? `${esc(it.observed_dual_tz.store_display)} (${esc(it.observed_dual_tz.utc_display)})` : "No timestamp"}</span>
                </div>
                ${hasPerm("evidence:tag") && it.status !== "missing" ? `
                  <div class="row-gap" style="margin-top:8px;padding-top:8px;border-top:1px solid #eef2f6;">
                    <label class="small row-gap" style="gap:4px;">
                      <input type="checkbox" class="chk-pkt" data-item-id="${esc(it.id)}" ${it.include_in_packet ? "checked" : ""} /> Include in Packet
                    </label>
                    <label class="small row-gap" style="gap:4px;">
                      <input type="checkbox" class="chk-shp" data-item-id="${esc(it.id)}" ${it.included_for_shopify_update ? "checked" : ""} /> Include in Shopify Update
                    </label>
                  </div>
                ` : ""}
              </div>
            `).join("")}
          </div>

          <div class="card">
            <h3>Linked Order, Line Items &amp; Carrier Tracking Timeline</h3>
            ${d.order ? `
              <div class="grid-2" style="margin-bottom:10px;">
                <div>
                  <div><strong>Order:</strong> ${esc(d.order.order_name)} (<span class="mono small">${esc(d.order.raw_source_ref)}</span>)</div>
                  <div><strong>Customer:</strong> ${esc(d.order.customer_name)} &lt;${esc(d.order.customer_email)}&gt;</div>
                  <div class="small muted">Created: ${esc(d.order.created_dual_tz.store_display)}</div>
                </div>
                <div>
                  <div><strong>Shipping:</strong> ${esc(d.order.shipping_address_summary || "N/A")}</div>
                  <div><strong>Financial / Fulfillment:</strong> ${esc(d.order.financial_status)} / ${esc(d.order.fulfillment_status)}</div>
                  <div class="small muted">Risk Signals: AVS=${esc(d.order.avs_result_code || "N/A")}, CVV=${esc(d.order.cvv_match_code || "N/A")} (No raw card/CVV stored)</div>
                </div>
              </div>
              <table class="data-table" style="margin-bottom:12px;">
                <thead><tr><th>Item</th><th>SKU</th><th>Qty</th></tr></thead>
                <tbody>
                  ${(d.order.line_items || []).map((li) => `<tr><td>${esc(li.title)}</td><td class="mono small">${esc(li.sku || "-")}</td><td>${esc(li.quantity || 1)}</td></tr>`).join("")}
                </tbody>
              </table>
              ${d.fulfillments.length ? d.fulfillments.map((f) => `
                <div style="border:1px solid var(--border);border-radius:8px;padding:10px;margin-top:8px;">
                  <strong>${esc(f.tracking_company || "Carrier")} · ${esc(f.tracking_number || "No tracking")}</strong>
                  <span class="muted small"> (Status: ${esc(f.status)})</span>
                  <ul style="margin:6px 0 0 18px;">
                    ${(f.tracking_events || []).map((ev) => `<li class="small"><strong>${esc(ev.dual_tz.store_display)}</strong> [${esc(ev.status)}] ${esc(ev.message)} ${ev.location ? `(${esc(ev.location)})` : ""}</li>`).join("") || "<li class='small muted'>No tracking scans recorded</li>"}
                  </ul>
                </div>
              `).join("") : `<p class="muted small">No fulfillments recorded for this order.</p>`}
            ` : `<p class="muted">No linked order record yet.</p>`}
          </div>
        </div>

        <div>
          <!-- External Upload -->
          <div class="card">
            <h3>External Evidence Files (Private Storage)</h3>
            ${hasPerm("evidence:upload") ? `
              <form id="form-upload-file" class="stack" style="margin-bottom:12px;">
                <label class="field"><span>File (.pdf, .png, .jpg, .txt, .csv, .eml)</span><input id="up-file" type="file" required /></label>
                <div class="grid-2">
                  <label class="field"><span>Category</span>
                    <select id="up-cat">
                      <option value="customer_communication">Customer Communication</option>
                      <option value="delivery_confirmation">Delivery Proof / POD</option>
                      <option value="refund_record">Refund / Credit Proof</option>
                      <option value="policy_disclosure">Policy Acceptance Record</option>
                      <option value="order_context">Order / Invoice Context</option>
                    </select>
                  </label>
                  <label class="field"><span>Source Label</span><input id="up-source" type="text" value="Customer Support Email Export" required /></label>
                </div>
                <label class="field"><span>Evidence Title</span><input id="up-title" type="text" placeholder="e.g. Support thread confirming receipt" required /></label>
                <label class="field"><span>Factual Description</span><textarea id="up-desc" placeholder="Describe objective facts shown in the file..." required></textarea></label>
                <button class="btn primary small" type="submit">Upload, Scan &amp; Attach Evidence</button>
              </form>
            ` : ""}
            ${d.files.length ? d.files.map((f) => `
              <div style="border:1px solid var(--border);border-radius:8px;padding:9px;margin-top:8px;">
                <div class="row-gap" style="justify-content:space-between;">
                  <strong class="small">${esc(f.original_filename)}</strong>
                  <span class="badge clean">${esc(f.malware_scan_status)}</span>
                </div>
                <div class="muted small">${esc(f.source_label)} · ${f.size_bytes} bytes</div>
                <div class="mono small muted" style="word-break:break-all;">SHA-256: ${esc(f.sha256_checksum.slice(0, 24))}...</div>
                <div class="row-gap" style="margin-top:6px;">
                  <button class="btn secondary small btn-signed-dl" data-file-id="${esc(f.id)}" type="button">Download (Signed Link)</button>
                  <span class="muted small">Retain until ${esc(f.retention_until.slice(0, 10))}</span>
                </div>
              </div>
            `).join("") : `<p class="muted small">No external evidence files uploaded yet.</p>`}
          </div>

          <!-- Immutable Versioned Packets -->
          <div class="card">
            <h3>Immutable Evidence Packets (PDF + Source Manifest)</h3>
            <p class="muted small">Regenerating creates a new immutable version (v1, v2, ...) without overwriting prior snapshots.</p>
            ${hasPerm("packet:generate") ? `
              <div class="row-gap" style="margin-bottom:10px;">
                <button id="btn-gen-packet" class="btn primary small" type="button">Generate New Packet (v${(d.packets[0]?.version || 0) + 1})</button>
              </div>
            ` : ""}
            ${d.packets.length ? d.packets.map((p) => `
              <div style="border:1px solid var(--border);border-radius:8px;padding:9px;margin-top:8px;">
                <div class="row-gap" style="justify-content:space-between;">
                  <strong>Packet v${p.version}</strong>
                  <span class="muted small">Score: ${p.completeness_score}%</span>
                </div>
                <div class="mono small muted">PDF SHA-256: ${esc(p.pdf_sha256.slice(0, 20))}...</div>
                <div class="row-gap" style="margin-top:6px;">
                  <a class="btn secondary small" href="/api/packets/${esc(p.id)}/pdf" target="_blank">Download PDF</a>
                  <button class="btn ghost small btn-view-manifest" data-packet-id="${esc(p.id)}" type="button">Inspect JSON Manifest</button>
                </div>
              </div>
            `).join("") : `<p class="muted small">No packets generated yet.</p>`}
          </div>

          <!-- Workflow C Step 1: Shopify Evidence Update -->
          <div class="card">
            <h3>Workflow C (1/2): Push Reviewed Fields to Shopify</h3>
            <p class="muted small">Calls GraphQL <code>disputeEvidenceUpdate</code> for selected fields only. Does NOT submit the dispute.</p>
            ${!canUpdateShopify ? `
              <div class="alert warn">RBAC: Role <strong>${esc(state.user.role)}</strong> cannot push evidence updates to Shopify (Owner or Ops/Finance Lead required).</div>
            ` : `
              <form id="form-shopify-update" class="stack">
                ${previewKeys.map((k) => `
                  <label style="border:1px solid var(--border);border-radius:6px;padding:8px;font-size:12px;">
                    <div class="row-gap" style="justify-content:space-between;">
                      <span><input type="checkbox" class="chk-shopify-field" data-field="${esc(k)}" checked /> <strong>${esc(k)}</strong></span>
                    </div>
                    <textarea class="txt-shopify-field" data-field="${esc(k)}" style="margin-top:6px;min-height:48px;font-size:12px;">${esc(previewFields[k])}</textarea>
                  </label>
                `).join("")}
                <label class="row-gap small">
                  <input id="chk-confirm-reviewed" type="checkbox" required />
                  <span>I reviewed each selected field and its source reference above.</span>
                </label>
                <button class="btn shopify" type="submit" ${wf === "submitted_in_shopify_admin" ? "disabled" : ""}>Update Selected Fields in Shopify</button>
              </form>
            `}
          </div>

          <!-- Workflow C Step 2: Manual Submission Confirmation -->
          <div class="card">
            <h3>Workflow C (2/2): Final Submission in Shopify Admin</h3>
            ${wf === "submitted_in_shopify_admin" ? `
              <div class="alert success">
                <strong>Submitted in Shopify Admin</strong><br/>
                Confirmed by: <strong>${esc(d.submitted_confirmed_by?.email || "Shopify Admin")}</strong><br/>
                Timestamp: ${esc(d.submitted_in_admin_at)}<br/>
                Note: ${esc(d.submission_reference_note || "None")}
              </div>
            ` : !canConfirmAdmin ? `
              <div class="alert warn">RBAC: Only Owner or Ops/Finance Lead can confirm final Shopify Admin submission.</div>
            ` : `
              <p class="muted small">Open Shopify Admin, inspect the updated dispute evidence, click Submit there, and then record your confirmation below.</p>
              <form id="form-confirm-submit" class="stack">
                <label class="field">
                  <span>Shopify Admin Reference Note (Optional)</span>
                  <input id="txt-admin-ref" type="text" placeholder="e.g. Submitted in Shopify Admin #SHP-9910" />
                </label>
                <label class="row-gap small">
                  <input id="chk-confirm-admin" type="checkbox" required />
                  <span><strong>I confirm</strong> I manually inspected and submitted this dispute in Shopify Admin.</span>
                </label>
                <button class="btn primary" type="submit">Confirm Submitted in Shopify Admin</button>
              </form>
            `}
          </div>
        </div>
      </div>
    `;

    // Bind Workspace Handlers
    document.getElementById("btn-back-inbox").addEventListener("click", () => switchView("inbox"));
    document.getElementById("btn-reeval").addEventListener("click", async () => {
      await api(`/api/disputes/${encodeURIComponent(d.id)}/re-evaluate`, { method: "POST" });
      await loadDisputeWorkspace(d.id);
      toast("Evidence quality checks refreshed", "success");
    });

    const linkForm = document.getElementById("form-link-order");
    if (linkForm) {
      linkForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api(`/api/disputes/${encodeURIComponent(d.id)}/link-order`, {
            method: "POST",
            body: { shopify_order_id: document.getElementById("input-link-order-id").value },
          });
          await loadDisputeWorkspace(d.id);
          toast("Order linked and evidence collected", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }

    root.querySelectorAll(".chk-pkt, .chk-shp").forEach((chk) => {
      chk.addEventListener("change", async () => {
        const itemId = chk.dataset.itemId;
        const field = chk.classList.contains("chk-pkt") ? "include_in_packet" : "included_for_shopify_update";
        try {
          await api(`/api/disputes/${encodeURIComponent(d.id)}/items/${encodeURIComponent(itemId)}`, {
            method: "PATCH",
            body: { [field]: chk.checked },
          });
          await loadDisputeWorkspace(d.id);
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });

    const uploadForm = document.getElementById("form-upload-file");
    if (uploadForm) {
      uploadForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fileInput = document.getElementById("up-file");
        if (!fileInput.files.length) return;
        const fd = new FormData();
        fd.append("file", fileInput.files[0]);
        fd.append("category", document.getElementById("up-cat").value);
        fd.append("source_label", document.getElementById("up-source").value);
        fd.append("title", document.getElementById("up-title").value);
        fd.append("factual_description", document.getElementById("up-desc").value);
        try {
          await api(`/api/disputes/${encodeURIComponent(d.id)}/files`, { method: "POST", body: fd });
          await loadDisputeWorkspace(d.id);
          toast("Evidence file validated, scanned & attached", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }

    root.querySelectorAll(".btn-signed-dl").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const res = await api(`/api/files/${encodeURIComponent(btn.dataset.fileId)}/signed-url`, {
            method: "POST",
            body: { ttl_seconds: 60 },
          });
          window.open(res.download_url, "_blank");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });

    const genPktBtn = document.getElementById("btn-gen-packet");
    if (genPktBtn) {
      genPktBtn.addEventListener("click", async () => {
        try {
          const res = await api(`/api/disputes/${encodeURIComponent(d.id)}/packets`, {
            method: "POST",
            body: { reviewer_state: "reviewed" },
          });
          await loadDisputeWorkspace(d.id);
          toast(`Generated immutable Packet v${res.packet.version}`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }

    root.querySelectorAll(".btn-view-manifest").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mf = await api(`/api/packets/${encodeURIComponent(btn.dataset.packetId)}/manifest`);
        showModal("Packet Source-Linked JSON Manifest", mf);
      });
    });

    const shopifyForm = document.getElementById("form-shopify-update");
    if (shopifyForm) {
      shopifyForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const selected = {};
        shopifyForm.querySelectorAll(".chk-shopify-field").forEach((chk) => {
          if (chk.checked) {
            const fname = chk.dataset.field;
            const txt = shopifyForm.querySelector(`.txt-shopify-field[data-field="${fname}"]`);
            if (txt && txt.value.trim()) selected[fname] = txt.value.trim();
          }
        });
        try {
          const res = await api(`/api/disputes/${encodeURIComponent(d.id)}/shopify-update`, {
            method: "POST",
            body: {
              selected_fields: selected,
              confirm_reviewed: document.getElementById("chk-confirm-reviewed").checked,
            },
          });
          await loadDisputeWorkspace(d.id);
          toast("Updated supported fields in Shopify. Complete final submission in Shopify Admin.", "success");
          showModal("Shopify disputeEvidenceUpdate Response", res);
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }

    const submitForm = document.getElementById("form-confirm-submit");
    if (submitForm) {
      submitForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api(`/api/disputes/${encodeURIComponent(d.id)}/confirm-submission`, {
            method: "POST",
            body: {
              confirm_submitted_in_shopify_admin: document.getElementById("chk-confirm-admin").checked,
              reference_note: document.getElementById("txt-admin-ref").value,
            },
          });
          await loadDisputeWorkspace(d.id);
          toast("Manual Shopify Admin submission confirmed & attributed", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }
  }

  // ------------------------------------------------------------------
  // Stores & OAuth
  // ------------------------------------------------------------------
  async function loadStoresView() {
    const data = await api("/api/shops");
    state.shops = data.shops;
    const root = document.getElementById("stores-root");
    const canConnect = hasPerm("shop:connect");
    const canSync = hasPerm("shop:sync");
    const canUninstall = hasPerm("shop:uninstall");

    root.innerHTML = `
      ${canConnect ? `
        <div class="card">
          <h3>Connect a Shopify Store (Simulated OAuth 2.0 + Least-Privilege Scopes)</h3>
          <form id="form-oauth-start" class="row-gap">
            <input id="oauth-shop-domain" type="text" style="max-width:340px;" placeholder="new-pilot-store.myshopify.com" required />
            <button class="btn shopify" type="submit">Start Shopify OAuth Install</button>
          </form>
        </div>
      ` : ""}
      <div class="card">
        <h3>Workspace Stores</h3>
        ${state.shops.map((s) => `
          <div style="border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:10px;">
            <div class="row-gap" style="justify-content:space-between;">
              <div>
                <strong>${esc(s.shop_name)}</strong> (<code>${esc(s.shop_domain)}</code>)
                <div class="muted small">TZ: ${esc(s.timezone)} · Currency: ${esc(s.currency)} · API: ${esc(s.api_version)} · Token Fingerprint: <code>${esc(s.token_fingerprint || "revoked")}</code></div>
              </div>
              <span class="badge ${esc(s.status)}">${esc(s.status)}</span>
            </div>
            <div class="muted small" style="margin-top:6px;">Scopes: <code>${esc(s.scopes.join(", "))}</code></div>
            <div class="muted small">Last Sync: ${esc(s.last_sync_at || "Never")} (${esc(s.last_sync_status || "n/a")}) ${s.last_error ? `· Error: ${esc(s.last_error)}` : ""}</div>
            <div class="row-gap" style="margin-top:10px;">
              ${canSync ? `<button class="btn secondary small btn-sync-shop" data-shop-id="${esc(s.id)}" type="button">Sync via GraphQL</button>` : ""}
              ${canUninstall && s.status === "connected" ? `<button class="btn danger small btn-uninstall-shop" data-shop-id="${esc(s.id)}" type="button">Revoke / Uninstall Store</button>` : ""}
            </div>
          </div>
        `).join("")}
      </div>
    `;

    const oauthForm = document.getElementById("form-oauth-start");
    if (oauthForm) {
      oauthForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const res = await api("/api/shopify/oauth/start", {
            method: "POST",
            body: { shop_domain: document.getElementById("oauth-shop-domain").value },
          });
          window.location.href = res.authorize_url;
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }

    root.querySelectorAll(".btn-sync-shop").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const res = await api(`/api/shops/${encodeURIComponent(b.dataset.shopId)}/sync`, { method: "POST" });
          await loadStoresView();
          toast(`Synced ${res.disputes_synced} dispute(s)`, "success");
        } catch (err) {
          await loadStoresView();
          toast(err.message, "error");
        }
      });
    });

    root.querySelectorAll(".btn-uninstall-shop").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api(`/api/shops/${encodeURIComponent(b.dataset.shopId)}/uninstall`, {
            method: "POST",
            body: { reason: "merchant_revoked_in_ui", purge_immediately: false },
          });
          await loadStoresView();
          toast("Store revoked/uninstalled; API access immediately blocked", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  }

  // ------------------------------------------------------------------
  // Policy Snapshots
  // ------------------------------------------------------------------
  async function loadPoliciesView() {
    const [polData, shopsData] = await Promise.all([api("/api/policies"), api("/api/shops")]);
    state.policies = polData.policies;
    state.shops = shopsData.shops;
    const root = document.getElementById("policies-root");
    const canManage = hasPerm("policy:manage");

    root.innerHTML = `
      ${canManage ? `
        <div class="card">
          <h3>Capture Versioned Policy Snapshot</h3>
          <form id="form-policy" class="stack">
            <div class="grid-2">
              <label class="field"><span>Store</span>
                <select id="pol-shop">
                  ${state.shops.map((s) => `<option value="${esc(s.id)}">${esc(s.shop_domain)}</option>`).join("")}
                </select>
              </label>
              <label class="field"><span>Policy Type</span>
                <select id="pol-type">
                  <option value="refund">refund</option>
                  <option value="shipping">shipping</option>
                  <option value="cancellation">cancellation</option>
                  <option value="terms">terms</option>
                </select>
              </label>
            </div>
            <div class="grid-2">
              <label class="field"><span>Title</span><input id="pol-title" type="text" required placeholder="Updated 2026 Refund Policy" /></label>
              <label class="field"><span>Version Label</span><input id="pol-ver" type="text" required placeholder="v2026.4" /></label>
            </div>
            <div class="grid-2">
              <label class="field"><span>Source URL</span><input id="pol-url" type="text" placeholder="https://store.myshopify.com/policies/refund-policy" /></label>
              <label class="field"><span>Effective From (UTC ISO)</span><input id="pol-eff" type="text" value="${esc(new Date(Date.now() - 86400000 * 30).toISOString())}" required /></label>
            </div>
            <label class="field"><span>Policy Text Snapshot</span><textarea id="pol-text" required></textarea></label>
            <label class="row-gap small">
              <input id="pol-acc" type="checkbox" />
              <span>Customer checkout acceptance explicitly recorded by Shopify (leave unchecked if absent!)</span>
            </label>
            <label id="pol-acc-note-wrap" class="field hidden">
              <span>Acceptance Verification Source</span>
              <input id="pol-acc-note" type="text" placeholder="e.g. Shopify checkout consent timestamp metadata" />
            </label>
            <button class="btn primary small" type="submit">Save Versioned Snapshot</button>
          </form>
        </div>
      ` : ""}
      <div class="card">
        <h3>Captured Policy Snapshots</h3>
        <table class="data-table">
          <thead><tr><th>Type / Version</th><th>Title</th><th>Effective</th><th>SHA-256</th><th>Customer Acceptance</th></tr></thead>
          <tbody>
            ${state.policies.map((p) => `
              <tr>
                <td><strong>${esc(p.policy_type)}</strong> · <code>${esc(p.version_label)}</code></td>
                <td>${esc(p.title)}<div class="muted small">${esc(p.content_text.slice(0, 110))}...</div></td>
                <td class="small">${esc(p.effective_from)}</td>
                <td class="mono small">${esc(p.content_sha256.slice(0, 16))}...</td>
                <td>${p.customer_acceptance_recorded ? `<span class="badge verified_source">Recorded</span>` : `<span class="badge needs_review">Absent (Not Claimed)</span>`}<div class="muted small">${esc(p.acceptance_evidence_note)}</div></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    const accChk = document.getElementById("pol-acc");
    if (accChk) {
      accChk.addEventListener("change", () => {
        document.getElementById("pol-acc-note-wrap").classList.toggle("hidden", !accChk.checked);
      });
    }
    const pForm = document.getElementById("form-policy");
    if (pForm) {
      pForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api("/api/policies", {
            method: "POST",
            body: {
              shop_id: document.getElementById("pol-shop").value,
              policy_type: document.getElementById("pol-type").value,
              title: document.getElementById("pol-title").value,
              version_label: document.getElementById("pol-ver").value,
              source_url: document.getElementById("pol-url").value,
              effective_from: document.getElementById("pol-eff").value,
              content_text: document.getElementById("pol-text").value,
              customer_acceptance_recorded: document.getElementById("pol-acc").checked,
              acceptance_evidence_note: document.getElementById("pol-acc-note").value,
            },
          });
          await loadPoliciesView();
          toast("Policy snapshot saved & disputes re-evaluated", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }
  }

  // ------------------------------------------------------------------
  // Webhook & GraphQL Sync Simulator
  // ------------------------------------------------------------------
  async function loadSimulatorView() {
    const [whData, shopsData] = await Promise.all([api("/api/webhooks"), api("/api/shops")]);
    state.webhooks = whData.webhooks;
    state.shops = shopsData.shops;
    const root = document.getElementById("simulator-root");
    const canSim = hasPerm("simulator:run");

    root.innerHTML = `
      ${!canSim ? `<div class="alert warn">RBAC: Only Owner or Ops/Finance Lead can run simulator triggers.</div>` : `
        <div class="grid-2">
          <div class="card">
            <h3>Webhook Receiver Simulator (HMAC, Dedup, Replay, Missing Order, Out-of-Order)</h3>
            <label class="field" style="margin-bottom:10px;"><span>Target Store</span>
              <select id="sim-shop-id">
                ${state.shops.map((s) => `<option value="${esc(s.id)}">${esc(s.shop_domain)} (${esc(s.status)})</option>`).join("")}
              </select>
            </label>
            <div class="row-gap">
              <button class="btn primary small sim-wh-btn" data-scenario="new_dispute_with_order" type="button">New Signed Dispute + Order</button>
              <button class="btn secondary small sim-wh-btn" data-scenario="missing_order_dispute" type="button">Dispute w/ Missing Order</button>
              <button class="btn secondary small sim-wh-btn" data-scenario="duplicate_last_event" type="button">Duplicate Last Event ID</button>
              <button class="btn secondary small sim-wh-btn" data-scenario="stale_replay" type="button">Stale Timestamp Replay</button>
              <button class="btn danger small sim-wh-btn" data-scenario="invalid_hmac" type="button">Invalid HMAC Signature</button>
              <button class="btn secondary small sim-wh-btn" data-scenario="out_of_order_update" type="button">Out-of-Order disputes/update</button>
            </div>
          </div>

          <div class="card">
            <h3>GraphQL Sync &amp; Fault Recovery Simulator</h3>
            <div class="row-gap">
              <button class="btn secondary small sim-gql-btn" data-fault="rate_limit_once" type="button">Rate Limit (429) + Backoff Retry</button>
              <button class="btn secondary small sim-gql-btn" data-fault="timeout_once" type="button">Transient Timeout + Recover</button>
              <button class="btn secondary small sim-gql-btn" data-fault="partial_data" type="button">Partial GraphQL Data</button>
              <button class="btn danger small sim-gql-btn" data-fault="dead_letter_exhausted" type="button">Exhaust Retries &rarr; Dead-Letter Queue</button>
            </div>
          </div>
        </div>
      `}

      ${state.lastSimResult ? `
        <div class="card">
          <h3>Last Simulator Execution Result</h3>
          <pre class="code-box">${esc(JSON.stringify(state.lastSimResult, null, 2))}</pre>
        </div>
      ` : ""}

      <div class="card">
        <h3>Recent Webhook Delivery Log (HMAC &amp; Deduplication Status)</h3>
        <table class="data-table">
          <thead><tr><th>Received</th><th>Topic</th><th>Webhook Event ID</th><th>HMAC Valid</th><th>Status</th><th>Detail</th></tr></thead>
          <tbody>
            ${state.webhooks.map((w) => `
              <tr>
                <td class="small">${esc(w.received_at)}</td>
                <td><code>${esc(w.topic)}</code></td>
                <td class="mono small">${esc(w.webhook_event_id)}</td>
                <td>${w.hmac_valid ? `<span class="badge clean">VALID</span>` : `<span class="badge rejected_invalid_hmac">INVALID</span>`}</td>
                <td><span class="badge ${esc(w.status)}">${esc(w.status)}</span></td>
                <td class="small muted">${esc(w.error_message || (w.processed_at ? `Processed ${w.processed_at}` : ""))}</td>
              </tr>
            `).join("") || `<tr><td colspan="6" class="muted">No webhooks recorded yet. Use buttons above to simulate!</td></tr>`}
          </tbody>
        </table>
      </div>
    `;

    root.querySelectorAll(".sim-wh-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const res = await api("/api/simulator/webhook", {
            method: "POST",
            body: {
              shop_id: document.getElementById("sim-shop-id").value,
              scenario: b.dataset.scenario,
            },
          });
          state.lastSimResult = res;
          await loadSimulatorView();
          toast(`Webhook scenario '${b.dataset.scenario}' -> HTTP ${res.http_status} (${res.response.status})`, res.http_status >= 400 ? "error" : "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });

    root.querySelectorAll(".sim-gql-btn").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          const res = await api("/api/simulator/graphql-fault", {
            method: "POST",
            body: {
              shop_id: document.getElementById("sim-shop-id").value,
              fault_mode: b.dataset.fault,
            },
          });
          state.lastSimResult = res;
          await loadSimulatorView();
          toast(`GraphQL fault test '${b.dataset.fault}' completed`, "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  }

  // ------------------------------------------------------------------
  // Reminders, Outbox & Queues
  // ------------------------------------------------------------------
  async function loadOperationsView() {
    const data = await api("/api/operations");
    state.operations = data;
    const root = document.getElementById("operations-root");
    const canManage = hasPerm("settings:manage");

    root.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <h3>Reminder &amp; Retention Configuration</h3>
          <form id="form-settings" class="stack">
            <label class="field">
              <span>Reminder Lead Intervals (comma-separated, e.g. 168h,72h,24h,4h)</span>
              <input id="set-intervals" type="text" value="${esc(data.tenant_settings.reminder_intervals.join(","))}" ${canManage ? "" : "disabled"} />
            </label>
            <label class="field">
              <span>Evidence Retention Days</span>
              <input id="set-retention" type="number" min="7" max="3650" value="${data.tenant_settings.retention_days}" ${canManage ? "" : "disabled"} />
            </label>
            ${canManage ? `
              <div class="row-gap">
                <button class="btn primary small" type="submit">Save Settings</button>
                <button id="btn-run-tick" class="btn secondary small" type="button">Run Scheduler Tick Now</button>
              </div>
            ` : ""}
          </form>
        </div>

        <div class="card">
          <h3>Dead-Letter Queue (${data.dead_letter_jobs.length})</h3>
          ${data.dead_letter_jobs.length ? data.dead_letter_jobs.map((d) => `
            <div style="border:1px solid #fecaca;background:#fff5f5;border-radius:8px;padding:10px;margin-bottom:8px;">
              <div class="row-gap" style="justify-content:space-between;">
                <strong>${esc(d.job_type)}</strong>
                <span class="badge ${d.resolved_at ? "clean" : "dead_letter"}">${d.resolved_at ? "resolved" : "dead_letter"}</span>
              </div>
              <div class="small muted">${esc(d.error_message)}</div>
              ${!d.resolved_at && canManage ? `<button class="btn secondary small btn-dlq-retry" data-dlq-id="${esc(d.id)}" style="margin-top:6px;" type="button">Retry Job</button>` : ""}
            </div>
          `).join("") : `<p class="muted small">No exhausted dead-letter jobs.</p>`}
        </div>
      </div>

      <div class="card">
        <h3>Simulated Email Outbox (${data.email_outbox.length})</h3>
        ${data.email_outbox.map((m) => `
          <div style="border:1px solid var(--border);border-radius:8px;padding:10px;margin-bottom:8px;">
            <div class="row-gap" style="justify-content:space-between;">
              <strong>${esc(m.subject)}</strong>
              <span class="muted small">${esc(m.sent_at)}</span>
            </div>
            <div class="small muted">To: ${esc(m.recipient_email)} · Type: <code>${esc(m.email_type)}</code></div>
            <pre class="small" style="white-space:pre-wrap;margin:6px 0 0 0;background:var(--surface-alt);padding:8px;border-radius:6px;">${esc(m.body_text)}</pre>
          </div>
        `).join("") || `<p class="muted small">No outbox emails yet.</p>`}
      </div>

      <div class="card">
        <h3>Scheduled Reminders (${data.reminders.length})</h3>
        <table class="data-table">
          <thead><tr><th>Dispute</th><th>Interval</th><th>Scheduled (UTC)</th><th>Status</th><th>Sent At</th></tr></thead>
          <tbody>
            ${data.reminders.map((r) => `
              <tr>
                <td><strong>${esc(r.shopify_dispute_id)}</strong></td>
                <td><code>${esc(r.interval_label)}</code></td>
                <td class="small">${esc(r.scheduled_for_utc)}</td>
                <td><span class="badge ${esc(r.status)}">${esc(r.status)}</span></td>
                <td class="small">${esc(r.sent_at || "-")}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    const sForm = document.getElementById("form-settings");
    if (sForm && canManage) {
      sForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const intervals = document.getElementById("set-intervals").value.split(",").map((x) => x.trim()).filter(Boolean);
        await api("/api/settings", {
          method: "POST",
          body: {
            reminder_intervals: intervals,
            retention_days: Number(document.getElementById("set-retention").value),
          },
        });
        await loadOperationsView();
        toast("Settings saved & reminders recalculated", "success");
      });
    }

    const tickBtn = document.getElementById("btn-run-tick");
    if (tickBtn) {
      tickBtn.addEventListener("click", async () => {
        const res = await api("/api/operations/run-tick", { method: "POST" });
        await loadOperationsView();
        toast(`Scheduler tick: ${res.reminders_sent} reminder(s) sent, ${res.synced_shops} shop(s) synced`, "success");
      });
    }

    root.querySelectorAll(".btn-dlq-retry").forEach((b) => {
      b.addEventListener("click", async () => {
        await api(`/api/operations/dlq/${encodeURIComponent(b.dataset.dlqId)}/retry`, { method: "POST" });
        await loadOperationsView();
        toast("Dead-letter job retried", "success");
      });
    });
  }

  // ------------------------------------------------------------------
  // Team, Security & Audit
  // ------------------------------------------------------------------
  async function loadSecurityView() {
    const [teamData, auditData] = await Promise.all([api("/api/team"), api("/api/audit")]);
    state.team = teamData.members;
    state.auditEvents = auditData.audit_events;
    const root = document.getElementById("security-root");
    const canTeam = hasPerm("team:manage");
    const canBackup = hasPerm("backup:manage");

    root.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <h3>Team Members &amp; RBAC</h3>
          <table class="data-table" style="margin-bottom:12px;">
            <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>MFA</th></tr></thead>
            <tbody>
              ${state.team.map((m) => `
                <tr>
                  <td>${esc(m.full_name)}</td>
                  <td class="small">${esc(m.email)}</td>
                  <td><span class="badge prepared">${esc(m.role)}</span></td>
                  <td class="small">${m.mfa_enabled ? "Enabled" : "Off"}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
          ${canTeam ? `
            <form id="form-team-invite" class="stack">
              <div class="grid-2">
                <input id="tm-name" type="text" placeholder="Member Full Name" required />
                <input id="tm-email" type="email" placeholder="member@merchant.example" required />
              </div>
              <div class="row-gap">
                <select id="tm-role" style="max-width:220px;">
                  <option value="support_agent">support_agent</option>
                  <option value="ops_finance_lead">ops_finance_lead</option>
                  <option value="owner">owner</option>
                </select>
                <button class="btn primary small" type="submit">Add / Update Member Role</button>
              </div>
            </form>
          ` : ""}
        </div>

        <div class="card">
          <h3>Account MFA (TOTP) &amp; Backup / Retention Controls</h3>
          <div style="margin-bottom:14px;">
            <p class="small">Your MFA status: <strong>${state.user.mfa_enabled ? "Enabled" : "Disabled"}</strong></p>
            ${state.user.mfa_enabled ? `
              <button id="btn-mfa-disable" class="btn danger small" type="button">Disable TOTP MFA</button>
            ` : `
              <button id="btn-mfa-setup" class="btn secondary small" type="button">Configure TOTP MFA</button>
              <div id="mfa-setup-box" class="hidden" style="margin-top:10px;padding:10px;background:var(--surface-alt);border-radius:8px;">
                <div class="small">Secret: <code id="mfa-secret"></code> · Current code: <code id="mfa-preview"></code></div>
                <div class="row-gap" style="margin-top:8px;">
                  <input id="mfa-verify-code" type="text" maxlength="6" placeholder="6-digit code" style="max-width:140px;" />
                  <button id="btn-mfa-enable" class="btn primary small" type="button">Verify &amp; Enable</button>
                </div>
              </div>
            `}
          </div>
          ${canBackup ? `
            <div style="border-top:1px solid var(--border);padding-top:12px;">
              <div class="row-gap">
                <button id="btn-backup" class="btn secondary small" type="button">Create Encrypted SQLite Backup</button>
                <button id="btn-purge" class="btn secondary small" type="button">Run Retention Purge Sweep</button>
              </div>
            </div>
          ` : ""}
        </div>
      </div>

      <div class="card">
        <h3>Append-Only Audit Trail (${state.auditEvents.length} events)</h3>
        <table class="data-table">
          <thead><tr><th>Timestamp (UTC)</th><th>Actor</th><th>Action</th><th>Resource</th><th>Details</th></tr></thead>
          <tbody>
            ${state.auditEvents.map((a) => `
              <tr>
                <td class="small">${esc(a.created_at)}</td>
                <td class="small">${esc(a.actor_email || "system")}</td>
                <td><code>${esc(a.action)}</code></td>
                <td class="small">${esc(a.resource_type)}:${esc(a.resource_id)}</td>
                <td class="mono small">${esc(JSON.stringify(a.details))}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    const invForm = document.getElementById("form-team-invite");
    if (invForm) {
      invForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api("/api/team/invite", {
            method: "POST",
            body: {
              full_name: document.getElementById("tm-name").value,
              email: document.getElementById("tm-email").value,
              role: document.getElementById("tm-role").value,
            },
          });
          await loadSecurityView();
          toast("Team member saved", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }

    const setupBtn = document.getElementById("btn-mfa-setup");
    if (setupBtn) {
      setupBtn.addEventListener("click", async () => {
        const res = await api("/api/auth/mfa/setup", { method: "POST" });
        document.getElementById("mfa-secret").textContent = res.secret;
        document.getElementById("mfa-preview").textContent = res.current_code_preview;
        document.getElementById("mfa-setup-box").classList.remove("hidden");
      });
    }
    const enableBtn = document.getElementById("btn-mfa-enable");
    if (enableBtn) {
      enableBtn.addEventListener("click", async () => {
        try {
          await api("/api/auth/mfa/enable", {
            method: "POST",
            body: { code: document.getElementById("mfa-verify-code").value },
          });
          const me = await api("/api/auth/me");
          applySession(me);
          await loadSecurityView();
          toast("TOTP MFA enabled", "success");
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }
    const disBtn = document.getElementById("btn-mfa-disable");
    if (disBtn) {
      disBtn.addEventListener("click", async () => {
        await api("/api/auth/mfa/disable", { method: "POST" });
        const me = await api("/api/auth/me");
        applySession(me);
        await loadSecurityView();
        toast("MFA disabled", "info");
      });
    }
    const bkpBtn = document.getElementById("btn-backup");
    if (bkpBtn) {
      bkpBtn.addEventListener("click", async () => {
        const res = await api("/api/backups/create", { method: "POST" });
        await loadSecurityView();
        toast(`Encrypted backup created: ${res.filename}`, "success");
      });
    }
    const purgeBtn = document.getElementById("btn-purge");
    if (purgeBtn) {
      purgeBtn.addEventListener("click", async () => {
        const res = await api("/api/retention/purge", { method: "POST", body: {} });
        await loadSecurityView();
        toast(`Retention purge swept ${res.purged_files} expired file(s)`, "success");
      });
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
