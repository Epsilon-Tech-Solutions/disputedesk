# DisputeDesk — Quickstart & Verification Guide

DisputeDesk is a self-contained, zero-dependency **Python 3.9+ standard-library + SQLite3 + vanilla HTML/CSS/JS** web application implementing the pilot specification in [README.md](./README.md).

## 1. Prerequisites & Runtime

- **Python 3.9+** (tested on Python 3.9.6)
- **SQLite 3** (tested on SQLite 3.43.2)
- Zero external `pip` or `npm` packages required.

## 2. Launching, Resetting, and Testing

Run all commands from `/Users/lycht/Documents/Epsilon/projects/disputedesk/`:

```bash
# Start the HTTP server on default port 8102 (auto-initializes & seeds SQLite DB on first run)
./bin/start

# Override port if needed:
PORT=8200 ./bin/start

# Wipe and re-seed the SQLite database + private object storage with fresh realistic fixtures
./bin/reset-db

# Run the automated unittest suite (security, tenant isolation, Shopify OAuth/webhooks/GraphQL, DST, PDF, boundaries)
./bin/test
```

Open **http://127.0.0.1:8102** in your browser after running `./bin/start`.

## 3. Seeded Multi-Tenant Demo Accounts

All seeded demo accounts use password: **`DisputeDesk2026!`**

### Tenant 1 — Harbor & Pine Goods (`America/New_York` · `USD` · `harbor-pine-goods.myshopify.com`)
| Role | Name | Email | Capabilities |
|---|---|---|---|
| `owner` | Maya Lin | `owner@harborpine.example` | Full access: OAuth store connect/uninstall, team RBAC, backups/retention, evidence upload, packets, Shopify API updates, manual submission confirmation |
| `ops_finance_lead` | Devon Brooks | `ops@harborpine.example` | Daily operations: sync stores, link unresolved orders, upload evidence, policies, packets, Shopify `disputeEvidenceUpdate`, manual submission confirmation, simulator |
| `support_agent` | Chloe Patel | `support@harborpine.example` | Support preparation: view disputes, upload external files, tag items, generate draft packets (blocked from Shopify `disputeEvidenceUpdate`, Admin submit confirmation, and store admin actions) |

### Tenant 2 — Kestrel Outdoor Gear (`Europe/London` · `GBP` · `kestrel-outdoor-gear.myshopify.com`)
| Role | Name | Email | Capabilities |
|---|---|---|---|
| `owner` | Liam Vance | `owner@kestrelgear.example` | Full Tenant 2 access (strictly isolated from Tenant 1) |
| `ops_finance_lead` | Priya Nair | `ops@kestrelgear.example` | Tenant 2 daily operations |
| `support_agent` | Tom Hargreaves | `support@kestrelgear.example` | Tenant 2 support agent |

## 4. Seeded Scenarios to Explore in the UI

1. **`dp_hp_1001` (`PRODUCT_NOT_RECEIVED`, `$248.00 USD`, Harbor & Pine):**
   - Complete UPS tracking & delivery scan prior to dispute initiation, pre-uploaded customer support email (`.eml`), shipping policy snapshot where checkout acceptance was **not** recorded by Shopify (explicitly marked `needs_review` and never fabricated), plus pre-generated **Packet v1**.
   - Test uploading another file, generating **Packet v2** (immutable versioning), downloading the PDF, inspecting the JSON Source Manifest, pushing reviewed fields via `disputeEvidenceUpdate` (`updated_in_shopify`), and recording manual Shopify Admin confirmation (`submitted_in_shopify_admin`).
2. **`dp_hp_1002` (`CREDIT_NOT_PROCESSED`, `$165.00 USD`, Harbor & Pine):**
   - Demonstrates deterministic contradiction detection: partial refund of `$85.00` recorded vs `$165.00` disputed (`contradictory` warning).
3. **`dp_hp_1003` (`FRAUDULENT`, `$312.50 USD`, Harbor & Pine):**
   - Unfulfilled order flagging `missing` fulfillment/tracking evidence and imminent deadline reminder (`due_date_reminder` in **Reminders & Outbox**).
4. **`dp_hp_1004` (`PRODUCT_NOT_RECEIVED`, `$94.00 USD`, Harbor & Pine):**
   - Demonstrates `unresolved_order` state (never discards the dispute when an order lookup fails). Enter `99004411` in the workspace's **Link & Fetch Order from Shopify** form to resolve it from the simulated Shopify store.
5. **`dp_hp_1005` (`PRODUCT_UNACCEPTABLE`, `$129.00 USD`, Harbor & Pine):**
   - Shows the `submitted_in_shopify_admin` boundary state attributed to `ops@harborpine.example`.
6. **`dp_kg_2001` & `dp_kg_2002` (Kestrel Outdoor Gear):**
   - Sign in as `owner@kestrelgear.example` to observe strict tenant isolation, `Europe/London` dual-timezone display, a delivery-after-dispute contradiction (`dp_kg_2001`), and a verified policy checkout acceptance record (`dp_kg_2002`).

## 5. Testing Webhooks, OAuth & Fault Recovery

- **Stores & OAuth:** Connect a new `<store>.myshopify.com` via the simulated Shopify OAuth consent screen (enforcing single-use `state`, callback HMAC, and least-privilege scopes) or test uninstall/revocation blocking API calls immediately.
- **Webhook & Sync Simulator:** Test valid raw-body HMAC-SHA256 webhooks, invalid HMAC rejection (`401`), duplicate `webhook_event_id` idempotency, stale-timestamp replay protection (`409`), missing-order disputes, out-of-order `disputes/update` deliveries, GraphQL rate-limit backoff recovery, and dead-letter queue retries.
- **Security & Audit:** Enable optional RFC 6238 TOTP MFA under **Team, Security & Audit**, create encrypted SQLite backups, and inspect the append-only `audit_events` log (protected against `UPDATE`/`DELETE` via SQLite triggers).

## 6. Explicit Submission Boundary

DisputeDesk **never** auto-submits evidence to Shopify Admin or card networks. Supported fields are updated via simulated GraphQL `disputeEvidenceUpdate` (`2026-07`) only after explicit operator review confirmation, and final submission remains a manual merchant action confirmed in Shopify Admin.
