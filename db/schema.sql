PRAGMA foreign_keys = ON;

-- 1. Tenants & Auth
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL DEFAULT 'growth',
    retention_days INTEGER NOT NULL DEFAULT 90,
    reminder_intervals_json TEXT NOT NULL DEFAULT '["168h","72h","24h","4h"]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 0,
    verification_token TEXT,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret_encrypted TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_user_roles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'ops_finance_lead', 'support_agent')),
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    mfa_verified INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS oauth_states (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    state_token TEXT NOT NULL UNIQUE,
    shop_domain TEXT NOT NULL,
    requested_scopes TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

-- 2. Shops & Sync Cursors
CREATE TABLE IF NOT EXISTS shops (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_domain TEXT NOT NULL UNIQUE,
    shop_name TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    currency TEXT NOT NULL DEFAULT 'USD',
    scopes TEXT NOT NULL,
    access_token_encrypted TEXT,
    token_fingerprint TEXT,
    webhook_secret_encrypted TEXT NOT NULL,
    api_version TEXT NOT NULL DEFAULT '2026-07',
    status TEXT NOT NULL CHECK (status IN ('connected', 'revoked', 'uninstalled', 'error')),
    last_sync_at TEXT,
    last_sync_status TEXT,
    last_error TEXT,
    installed_at TEXT NOT NULL,
    revoked_at TEXT,
    retention_purge_due_at TEXT,
    retention_purged_at TEXT
);

CREATE TABLE IF NOT EXISTS shopify_sync_cursors (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    resource_type TEXT NOT NULL,
    cursor_value TEXT,
    last_synced_at TEXT,
    last_status TEXT,
    UNIQUE (shop_id, resource_type)
);

-- 3. Orders, Fulfillments, Tracking (NO PAN/CVV/raw payment credentials)
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    shopify_order_id TEXT NOT NULL,
    order_name TEXT NOT NULL,
    customer_name TEXT NOT NULL,
    customer_email TEXT NOT NULL,
    shipping_address_summary TEXT,
    billing_address_summary TEXT,
    avs_result_code TEXT,
    cvv_match_code TEXT,
    total_amount_cents INTEGER NOT NULL,
    currency TEXT NOT NULL,
    financial_status TEXT NOT NULL,
    fulfillment_status TEXT NOT NULL,
    line_items_json TEXT NOT NULL,
    refunds_json TEXT NOT NULL DEFAULT '[]',
    order_created_at TEXT NOT NULL,
    policy_accepted_at TEXT,
    policy_acceptance_source TEXT,
    raw_source_ref TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (shop_id, shopify_order_id)
);

CREATE TABLE IF NOT EXISTS fulfillments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    shopify_fulfillment_id TEXT NOT NULL,
    status TEXT NOT NULL,
    tracking_company TEXT,
    tracking_number TEXT,
    tracking_url TEXT,
    shipped_at TEXT,
    delivered_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (shop_id, shopify_fulfillment_id)
);

CREATE TABLE IF NOT EXISTS tracking_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    fulfillment_id TEXT NOT NULL REFERENCES fulfillments(id) ON DELETE CASCADE,
    shopify_event_id TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT NOT NULL,
    location TEXT,
    happened_at TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    source TEXT NOT NULL,
    UNIQUE (fulfillment_id, shopify_event_id)
);

-- 4. Disputes
CREATE TABLE IF NOT EXISTS disputes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    shopify_dispute_id TEXT NOT NULL,
    shopify_dispute_gid TEXT NOT NULL,
    shopify_order_id TEXT,
    order_id TEXT REFERENCES orders(id) ON DELETE SET NULL,
    link_status TEXT NOT NULL CHECK (link_status IN ('linked', 'unresolved_order')),
    amount_cents INTEGER NOT NULL,
    currency TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    workflow_state TEXT NOT NULL CHECK (
        workflow_state IN ('needs_review', 'prepared', 'updated_in_shopify', 'submitted_in_shopify_admin')
    ),
    due_at_utc TEXT NOT NULL,
    store_timezone TEXT NOT NULL DEFAULT 'UTC',
    initiated_at_utc TEXT NOT NULL,
    shopify_evidence_gid TEXT,
    shopify_last_updated_at TEXT,
    shopify_last_response_json TEXT,
    submitted_in_admin_at TEXT,
    submitted_confirmed_by_user_id TEXT REFERENCES users(id),
    submission_reference_note TEXT,
    finalized_at TEXT,
    last_event_updated_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (shop_id, shopify_dispute_id)
);

-- 5. Evidence Files, Policy Snapshots, Evidence Items, Packets
CREATE TABLE IF NOT EXISTS evidence_files (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dispute_id TEXT NOT NULL REFERENCES disputes(id) ON DELETE CASCADE,
    object_key TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    extension TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256_checksum TEXT NOT NULL,
    source_label TEXT NOT NULL,
    malware_scan_status TEXT NOT NULL CHECK (malware_scan_status IN ('clean', 'rejected', 'pending')),
    uploaded_by_user_id TEXT NOT NULL REFERENCES users(id),
    uploaded_at TEXT NOT NULL,
    retention_until TEXT NOT NULL,
    deleted_at TEXT,
    deletion_reason TEXT
);

CREATE TABLE IF NOT EXISTS policy_snapshots (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    policy_type TEXT NOT NULL CHECK (policy_type IN ('refund', 'shipping', 'cancellation', 'terms')),
    version_label TEXT NOT NULL,
    title TEXT NOT NULL,
    content_text TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    source_url TEXT,
    captured_at TEXT NOT NULL,
    effective_from TEXT NOT NULL,
    customer_acceptance_recorded INTEGER NOT NULL DEFAULT 0,
    acceptance_evidence_note TEXT NOT NULL,
    created_by_user_id TEXT REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS evidence_items (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dispute_id TEXT NOT NULL REFERENCES disputes(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    priority_rank INTEGER NOT NULL DEFAULT 50,
    title TEXT NOT NULL,
    factual_description TEXT NOT NULL,
    relevance_reason TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    evidence_file_id TEXT REFERENCES evidence_files(id) ON DELETE SET NULL,
    policy_snapshot_id TEXT REFERENCES policy_snapshots(id) ON DELETE SET NULL,
    observed_at_utc TEXT,
    observed_timezone TEXT DEFAULT 'UTC',
    status TEXT NOT NULL CHECK (
        status IN ('verified_source', 'merchant_uploaded', 'needs_review', 'missing', 'contradictory')
    ),
    shopify_field_name TEXT,
    include_in_packet INTEGER NOT NULL DEFAULT 1,
    included_for_shopify_update INTEGER NOT NULL DEFAULT 1,
    is_auto_collected INTEGER NOT NULL DEFAULT 1,
    created_by_user_id TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_packets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dispute_id TEXT NOT NULL REFERENCES disputes(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    pdf_object_key TEXT NOT NULL,
    pdf_sha256 TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    completeness_score INTEGER NOT NULL,
    reviewer_user_id TEXT NOT NULL REFERENCES users(id),
    reviewer_state TEXT NOT NULL CHECK (reviewer_state IN ('draft', 'reviewed', 'approved_for_shopify_update')),
    generated_at TEXT NOT NULL,
    UNIQUE (dispute_id, version)
);

-- 6. Webhooks, Reminders, Outbox, Queues, Audit Trail
CREATE TABLE IF NOT EXISTS webhook_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT REFERENCES shops(id) ON DELETE CASCADE,
    webhook_event_id TEXT NOT NULL UNIQUE,
    topic TEXT NOT NULL,
    hmac_valid INTEGER NOT NULL,
    payload_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    event_timestamp_utc TEXT,
    status TEXT NOT NULL CHECK (
        status IN ('queued', 'processed', 'duplicate_ignored', 'rejected_invalid_hmac', 'rejected_replay', 'dead_letter')
    ),
    error_message TEXT,
    received_at TEXT NOT NULL,
    processed_at TEXT
);

CREATE TABLE IF NOT EXISTS reminders (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    dispute_id TEXT NOT NULL REFERENCES disputes(id) ON DELETE CASCADE,
    interval_label TEXT NOT NULL,
    scheduled_for_utc TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'cancelled', 'skipped')),
    sent_at TEXT,
    outbox_email_id TEXT,
    UNIQUE (dispute_id, interval_label)
);

CREATE TABLE IF NOT EXISTS email_outbox (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    email_type TEXT NOT NULL,
    related_dispute_id TEXT,
    sent_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_queue (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT REFERENCES shops(id) ON DELETE CASCADE,
    job_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'dead_letter')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_run_at TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dead_letter_jobs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    shop_id TEXT REFERENCES shops(id) ON DELETE CASCADE,
    original_job_id TEXT NOT NULL,
    job_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    error_message TEXT NOT NULL,
    resolved_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_user_id TEXT,
    actor_email TEXT,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    ip_address TEXT,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS prevent_audit_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

-- 7. Simulated Upstream Shopify Store State (for OAuth, GraphQL Adapter & Simulator)
CREATE TABLE IF NOT EXISTS sim_shopify_stores (
    shop_domain TEXT PRIMARY KEY,
    shop_name TEXT NOT NULL,
    timezone TEXT NOT NULL,
    currency TEXT NOT NULL,
    active_token TEXT,
    granted_scopes TEXT NOT NULL,
    webhook_secret TEXT NOT NULL,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    fault_mode TEXT NOT NULL DEFAULT 'none'
);

CREATE TABLE IF NOT EXISTS sim_shopify_orders (
    id TEXT PRIMARY KEY,
    shop_domain TEXT NOT NULL REFERENCES sim_shopify_stores(shop_domain) ON DELETE CASCADE,
    shopify_order_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (shop_domain, shopify_order_id)
);

CREATE TABLE IF NOT EXISTS sim_shopify_disputes (
    id TEXT PRIMARY KEY,
    shop_domain TEXT NOT NULL REFERENCES sim_shopify_stores(shop_domain) ON DELETE CASCADE,
    shopify_dispute_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (shop_domain, shopify_dispute_id)
);

-- Indexes for tenant-scoped queries
CREATE INDEX IF NOT EXISTS idx_disputes_tenant_due ON disputes(tenant_id, due_at_utc);
CREATE INDEX IF NOT EXISTS idx_orders_tenant_shop ON orders(tenant_id, shop_id);
CREATE INDEX IF NOT EXISTS idx_evidence_items_tenant_dispute ON evidence_items(tenant_id, dispute_id);
CREATE INDEX IF NOT EXISTS idx_evidence_files_tenant_dispute ON evidence_files(tenant_id, dispute_id);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_events(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_webhooks_shop ON webhook_events(shop_id, received_at);
CREATE INDEX IF NOT EXISTS idx_jobs_pending ON job_queue(status, next_run_at);
