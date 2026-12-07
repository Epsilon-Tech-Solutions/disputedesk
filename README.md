# DisputeDesk — Chargeback Evidence Automation for Shopify

> **Delivery target:** production pilot in 30 calendar days from project kickoff  
> **Initial market:** global Shopify merchants using Shopify Payments  
> **Primary buyer:** e-commerce owner, finance/operations lead or head of customer support  
> **Release boundary:** collect and organize dispute evidence, prepare a clear response package and update available evidence fields. The merchant performs the final submission in Shopify Admin.

## 1. Product brief

DisputeDesk reduces the time merchants spend assembling chargeback evidence. When a dispute arrives, it retrieves the relevant Shopify order and fulfillment details, gathers available delivery information, helps the merchant attach supporting documents, checks for missing evidence and prepares a structured response package.

The product is an evidence-preparation and workflow tool. It does not guarantee dispute wins, decide legal rights, fabricate evidence, or submit final evidence without the merchant's explicit review and confirmation.

### Outcome promised to customers

For each supported dispute, an operator should be able to:

- See the dispute amount, reason, status and evidence deadline.
- Open the related order and view a chronological evidence timeline.
- Collect available order, fulfillment, tracking and policy information.
- Attach relevant customer communications and external evidence files.
- See which required or helpful evidence is missing.
- Generate a readable, source-linked evidence packet.
- Review and update supported evidence fields, then complete final submission in Shopify Admin.

## 2. Market research and why the product is needed

### 2.1 Direct merchant pain from forum discussions

1. In r/AiAutomations on **1 September 2026**, an e-commerce operator processing **15,000–20,000 orders per month** said the chargeback workload was time-consuming because staff had to locate orders, verify shipment, gather customer emails and retrieve tracking details. The operator had already tried several chargeback-automation products but was unsure whether they automated real work or mostly provided dashboards. This is a strong workflow and existing-tool-spend signal, but the poster did not disclose vendor prices. [Forum thread: What chargeback automations are actually worth paying for?](https://www.reddit.com/r/AiAutomations/comments/1w4cb0k/what_chargeback_automations_are_actually_worth/).
2. In r/shopify on **15 August 2026**, a merchant described receiving a first chargeback after 472 orders and manually submitting the evidence they could assemble. The discussion centered on delivery tracking, customer communication and what to include in a response. [Forum thread: First chargeback](https://www.reddit.com/r/shopify/comments/1vont9p/first_chargeback/).
3. In r/shopify on **29 January 2026**, a store owner described repeated low-value fraudulent orders and a chargeback fee that made each incident cost roughly $25 beyond the item value. They said they uploaded refund evidence and still lost the dispute. [Forum thread: Repeated, low-cost order chargeback scamming](https://www.reddit.com/r/shopify/comments/1qqhfjx/is_it_possible_to_prevent_this_repeated_low_cost/).

The strongest willingness-to-pay indicator is the first operator's statement that they had already tried several chargeback automation products. Other discussions show manual labour and direct chargeback fees. These are self-reported examples, not a representative survey or proof that merchants will buy this specific product.

### 2.2 Platform documentation confirms the evidence workflow

Shopify says merchants may use transaction records the bank does not have, including order confirmations, delivery tracking, customer emails and policy agreements. Shopify advises merchants to put the strongest evidence first.

The Shopify Admin GraphQL API exposes dispute and dispute-evidence resources. The evidence update mutation can update evidence fields. However, Shopify's documentation states that the API cannot perform final evidence submission: the merchant must confirm submission in Shopify Admin. The product must respect this boundary.

Official sources:

- [Shopify Help — responding to chargebacks and inquiries](https://help.shopify.com/en/manual/payments/chargebacks/chargeback-process)
- [Shopify GraphQL Admin API — dispute query](https://shopify.dev/docs/api/admin-graphql/latest/queries/dispute)
- [Shopify GraphQL Admin API — dispute evidence update](https://shopify.dev/docs/api/admin-graphql/2026-07/mutations/disputeEvidenceUpdate)
- [Shopify — dispute evidence API notes](https://shopify.dev/docs/api/admin-rest/latest/resources/dispute-evidence)

### 2.3 Why the product is needed

The necessary evidence is scattered across the store, fulfillment/tracking systems, merchant policies and customer communications. The operator must assemble an accurate timeline under a deadline. The core value is not a promise to “win chargebacks”; it is to cut retrieval and formatting time, reduce missed evidence and make the merchant's review more consistent.

## 3. Target customer and buyer

### Ideal customer profile

- Shopify store using Shopify Payments.
- Regular order activity and at least several disputes per month, or a high enough average order value that one dispute justifies the workflow.
- Operations or customer-support staff currently collect delivery proof and customer communications manually.
- Has accessible fulfillment/tracking data and a clear refund/cancellation policy.
- Willing to grant limited Shopify permissions and test using its own dispute records.

### Buying committee

| Role | Need | Influence |
|---|---|---|
| Store owner / founder | Reduce money and staff time lost to disputes | Economic buyer |
| Operations / finance lead | Deadline visibility and accurate evidence | Champion / daily user |
| Customer support lead | Retrieve emails, chats and customer history quickly | Daily user |
| E-commerce agency / consultant | Deliver repeatable dispute operations for clients | Referral / channel partner |

### Not for the first release

- Merchants using only non-Shopify payment processors.
- Merchants who expect the app to guarantee dispute reversals.
- Merchants who require automated filing across Stripe, Adyen, PayPal and multiple marketplaces immediately.
- Merchants needing the product to make legal conclusions or invent missing records.

## 4. Product scope for the 30-day delivery

### Included in production pilot

1. **Shopify installation and authorization:** install a private/custom pilot app or approved distribution path using the current Shopify app requirements and least-privilege scopes.
2. **Store connection:** securely associate one Shopify store with one DisputeDesk tenant.
3. **Dispute ingestion:** ingest supported Shopify Payments disputes and due dates from the GraphQL Admin API/webhooks where available; maintain a scheduled reconciliation job.
4. **Order retrieval:** obtain the linked order, line items, customer contact details available to the app, fulfillment events and tracking data available in Shopify.
5. **Evidence workspace:** show dispute facts, source records, evidence categories, deadlines and current completeness.
6. **External evidence upload:** merchant can upload relevant emails, chat exports, delivery documents and screenshots. Each file records uploader, timestamp, source and checksum.
7. **Policy evidence:** capture a versioned snapshot or reference of refund, shipping, cancellation and terms policies used at the time of the order where available. Do not retroactively claim that a customer accepted a policy if the record is absent.
8. **Evidence packet generation:** produce a human-readable PDF and structured evidence checklist with a chronological timeline and source references.
9. **Evidence quality checks:** flag missing, contradictory or unsupported details. The system must not create evidence that does not exist.
10. **Shopify evidence update:** update supported fields only after a user reviews and confirms them.
11. **Final submission handoff:** clearly direct the merchant to Shopify Admin to inspect and submit the dispute. Show “prepared” separately from “submitted”.
12. **Deadline notifications:** email reminders at configurable intervals; display due date in the store's timezone and UTC internally.
13. **Audit trail:** capture file uploads, edits, exports, Shopify updates, reviewer and submission confirmation recorded by the user.

### Explicitly out of scope for the first release

- Direct submission of evidence to the card network or bank.
- Automatic Shopify Admin submission, browser automation or credential sharing.
- A claim that a particular case will win or that DisputeDesk improves win rate by a specified percentage.
- Stripe, PayPal, WooCommerce, Amazon and other commerce/payment connectors.
- Automatic Gmail/Outlook/WhatsApp/3PL integration. Provide secure manual uploads for the pilot.
- Fraud scoring, identity verification or automated customer contact.
- AI-generated factual claims. If optional text assistance is added, the user must review it and every factual statement must be traceable to a source record.

## 5. Core user workflows and acceptance criteria

### Workflow A — connect a store

1. Merchant creates an account and verifies email.
2. Merchant installs/authorizes the Shopify app.
3. DisputeDesk validates the required scopes and performs a minimal store connection test.
4. The store appears in the tenant workspace with connection status and last successful sync.

**Acceptance:** token is encrypted at rest; revoked authorization disables access and triggers an alert; the app requests no unrelated permissions.

### Workflow B — prepare a dispute

1. A new dispute is received or discovered during sync.
2. The system links the dispute to the Shopify order.
3. Background jobs retrieve order, customer, fulfillment and tracking details available from the store.
4. The evidence workspace groups records by category and time.
5. Operator uploads external messages or documents and confirms which records are relevant.
6. The system runs deterministic completeness checks and builds a draft response package.

**Acceptance:** every generated item identifies its source; missing information is shown as missing, not silently inferred; a packet can be regenerated and versioned after edits.

### Workflow C — update and submit

1. Operator reviews each evidence field and its source.
2. Operator confirms selected supported fields for update through Shopify's API.
3. DisputeDesk records the response from Shopify.
4. The interface displays that final submission must be completed and confirmed in Shopify Admin.
5. Operator records the final submission status/time in DisputeDesk, or the system reconciles it from Shopify when the API exposes the updated state.

**Acceptance:** no background job or service account can submit on the merchant's behalf; the product never labels a draft as submitted; all manual confirmations are attributed to a user.

## 6. Technical architecture

### Recommended implementation stack

- **Backend:** Laravel on the current supported stable PHP/Laravel release at kickoff.
- **Frontend:** React + TypeScript.
- **Database:** PostgreSQL.
- **Queue/cache:** Redis-backed queues for webhooks, sync, PDF generation and reminders.
- **Object storage:** private S3-compatible storage for evidence files and rendered PDFs.
- **PDF generation:** server-side HTML-to-PDF or a maintained PDF library; preserve selectable text and readable page breaks.
- **Deployment:** managed application runtime or hardened Linux VPS with separate web, queue-worker and scheduler processes.
- **Observability:** structured logs, exception monitoring, API error metrics, queue-lag monitoring and uptime checks.

Pin dependency and runtime versions in lockfiles. Use Shopify's current supported GraphQL Admin API version and review version changes before upgrades.

### Main components

- **Tenant application:** merchant workspace, stores, disputes, evidence and audit log.
- **Shopify OAuth / installation handler:** validates callback state, exchanges authorization code, stores encrypted token and handles uninstall/revoke events.
- **Webhook receiver:** validates HMAC signatures, deduplicates event IDs and queues processing.
- **Shopify GraphQL adapter:** isolates API versioning, scopes, pagination, rate limits and error normalization.
- **Dispute synchronizer:** ingests and reconciles disputes and due dates.
- **Evidence collector:** maps store/order/fulfillment data into evidence categories.
- **Evidence file service:** validates, malware-scans where supported, stores and hashes uploaded files.
- **Packet builder:** creates immutable versioned PDFs and source manifests.
- **Reminder service:** schedules and sends due-date notifications.

### Data model requirements

At minimum, persist:

- `tenants`, `users`, `tenant_user_roles`
- `shops` (Shopify domain, scopes, encrypted access token, install/revoke state)
- `disputes` (Shopify ID, order ID, amount/currency, reason, status, due date, submitted/finalized timestamps)
- `orders`, `fulfillments`, `tracking_events` (only the data required for evidence)
- `evidence_items` (type, source, content reference, observed time, confidence/status)
- `evidence_files` (private object key, checksum, MIME type, size, uploader, retention date)
- `policy_snapshots` (policy type, content/hash, captured date, source)
- `evidence_packets` (version, generated file, source manifest, reviewer state)
- `shopify_sync_cursors`, `webhook_events`, `reminders`, `audit_events`

All tenant-owned records must have a tenant key. Enforce tenant filters for web requests, exports, file downloads and background jobs. Use unique constraints for shop domain + provider IDs and webhook event IDs.

### Shopify integration rules

- Build on the GraphQL Admin API for a new app; Shopify marks the REST Admin API as legacy and requires new public apps to use GraphQL.
- Request the narrowest possible permissions. Verify the exact current scopes for orders, disputes and evidence with Shopify's app documentation before implementation.
- Verify webhook HMAC using the raw request body and constant-time comparison.
- Handle duplicate and out-of-order webhook deliveries idempotently.
- Paginate GraphQL queries and respect API cost/rate-limit metadata.
- Treat API timeouts as unknown results; reconcile with Shopify before repeating a mutation.
- The current Shopify evidence documentation states that evidence can be updated through the API but final evidence submission requires merchant confirmation in Shopify Admin. Keep this boundary explicit in the UI and support materials.
- Do not store or process card numbers, CVV or raw payment credentials. The app is not a payment processor.

## 7. Evidence quality and content rules

A useful evidence pack is a structured chronology, not a bulk dump of screenshots. The first version should order evidence based on the dispute reason and available source records:

1. Direct proof relevant to the reason (delivery confirmation, signed receipt, refund record or equivalent).
2. Customer acknowledgment or relevant communication.
3. Policy and checkout disclosure records, only where they can be substantiated.
4. Supporting context such as order history and fulfillment timeline.

Every evidence item should have:

- A source system or uploaded file reference.
- Captured/created timestamp and timezone where known.
- A short factual description.
- A category and relevance reason.
- A clear state: verified source, merchant-uploaded, needs review, missing or contradictory.

The system must never forge delivery confirmations, fabricate customer statements, alter timestamps, or represent an uploaded screenshot as a verified system event.

## 8. Security, privacy and retention

Production launch is blocked until:

- TLS, secure session cookies, CSRF protection and security headers are enabled.
- Password hashing, email verification, role-based access and optional MFA are implemented.
- Shopify tokens and sensitive evidence metadata are encrypted at rest; key material is outside the database and source control.
- File uploads enforce size/type allowlists, content validation and malware scanning where available. Files are never served from a public bucket.
- Download links are short-lived and tenant-authorized.
- Staff access to evidence is limited and audited.
- Webhook signatures are verified and replayed events rejected/deduplicated.
- Per-tenant data isolation is tested at the application and database access layers.
- Store uninstall/revocation immediately blocks further API access and starts the documented retention/deletion workflow.
- Retention defaults are short and configurable. Merchant contracts must state how long disputes, files and audit records are retained.
- Backup encryption and restoration tests are completed.
- Applicable privacy obligations (including GDPR/UK GDPR where relevant and Kenya's Data Protection Act if processing Kenyan data) are reviewed with qualified counsel.

Do not use customer evidence to train models. Do not send order details, customer emails or uploaded evidence to third-party AI services in the first release.

## 9. Operational requirements

### Reliability targets for the pilot

- 99.5% monthly application availability target, excluding Shopify platform outages and announced maintenance.
- 99% of supported webhook events durably queued within 5 seconds.
- New disputes visible within 5 minutes under normal Shopify API conditions, using webhooks plus scheduled reconciliation.
- Due-date reminders sent within 5 minutes of their scheduled time under normal mail-provider conditions.
- No public evidence file URLs and no cross-tenant access.
- 100% of generated factual evidence references trace to a Shopify record or merchant-uploaded file.

### Error handling

- Retry transient API/network errors with exponential backoff and jitter.
- Move exhausted jobs to a dead-letter queue with an operator-visible error.
- Never discard a dispute because an order lookup failed; create an unresolved-link state for manual resolution.
- Surface missing scopes and revoked access distinctly from provider outages.
- Never auto-submit when an evidence update or synchronization response is ambiguous.

## 10. Testing and release gates

### Required automated tests

- Shopify OAuth state validation, invalid callback and token revocation.
- Webhook HMAC valid/invalid cases, duplicate events and replay protection.
- GraphQL pagination, rate-limit handling, timeout and partial-data responses.
- Dispute/order linking including missing orders and multiple fulfillment events.
- Timezone and deadline calculations, including daylight-saving transitions.
- Evidence categorization and source traceability.
- File upload validation, authorization, signed-link expiry and retention deletion.
- Packet generation, versioning and PDF content checks.
- Shopify evidence update mutation and error handling using a development store.
- Confirmation that no code path invokes final submission automatically.
- Tenant isolation and role-based access.
- Backup restoration and uninstall/deletion behavior.

### Manual pilot acceptance

Use one merchant's development/test store and then a carefully approved live store. Test at least: an item-not-received dispute, a refund-related case, a dispute with missing tracking, an uploaded email/screenshot, an expired token, a webhook replay and a due-date reminder. Merchant must confirm the final submission step in Shopify Admin.

### Go-live checklist

- Shopify app authorization and required permissions approved for the intended distribution model.
- Merchant consent and privacy/data-processing terms complete.
- Production webhook endpoint, HMAC verification and uninstall handling tested.
- Private evidence storage, backup and retention settings configured.
- Email delivery, domain authentication and reminders tested.
- Merchant has approved the generated evidence packet and understands manual final submission.
- Monitoring, error alerting, support contact and incident process operational.

## 11. 30-day delivery plan

| Days | Deliverable | Exit condition |
|---|---|---|
| 1–3 | Confirm target merchant, Shopify app type/distribution, API scopes, sample dispute records and installation access | At least one merchant grants test-store access and the required app path is feasible. |
| 4–8 | Tenant/authentication, Shopify OAuth, token vault, webhook verification and store sync | Test store connects and a dispute event is safely recorded. |
| 9–14 | Dispute inbox, order/fulfillment retrieval, deadline display and evidence workspace | Operator can trace a dispute to source order and available delivery records. |
| 15–19 | Uploads, policy snapshots, completeness checks, PDF packet generation and versioning | Reproducible evidence packet with every item linked to its source. |
| 20–23 | Supported Shopify evidence updates, submission handoff, reminders and audit trail | Merchant can update evidence and is required to submit in Shopify Admin. |
| 24–27 | Security, privacy, performance, automated tests, backup/restore and merchant UAT | No critical/high issues; merchant signs pilot acceptance. |
| 28–30 | Production deployment, monitored pilot, onboarding and handover | First live merchant completes a dispute workflow end-to-end. |

### Critical schedule risk

Shopify app review, protected-data approval or permission approval may take longer than the development schedule. Confirm the app distribution path and exact permissions by day 3. If public distribution cannot be approved within the month, use a permitted custom distribution for the named design partner; do not bypass Shopify review requirements or misrepresent a private pilot as publicly available.

## 12. Pricing hypothesis

Prices below are test points, not verified competitor benchmarks:

| Plan | Suggested price | Intended account |
|---|---:|---|
| Starter | $49/month | Lower dispute volume, one store |
| Growth | $149/month | Regular disputes and multiple operators |
| Business | $299/month | Higher volume, advanced audit/export needs |
| Extra usage | Per additional prepared dispute or volume band | Customers with variable volume |

Use a clear included-dispute allowance. Do not charge a percentage of recovered revenue in the initial offer; predictable subscription pricing is easier to evaluate against labour savings. Validate willingness to pay with actual paid pilots.

## 13. Marketing and sales plan

### Positioning

**“Build a complete, source-backed dispute response without hunting through five systems.”**

Lead with time saved per dispute, deadline visibility and evidence completeness. Do not claim a higher win rate without controlled, credible outcome data.

### First acquisition channels

1. Direct outreach to Shopify merchants with visible operational teams and recurring dispute volume.
2. Partnerships with Shopify agencies, fulfillment providers and e-commerce operations consultants.
3. Participation in Shopify/e-commerce communities with educational content, not unsolicited promotional posts.
4. Search-focused content and a free dispute-workflow time calculator.
5. Product demos using synthetic data, followed by a secure pilot using a merchant's own records.

### Sales motion

- Qualify monthly dispute count, average dispute value, current evidence workflow and existing software spend.
- Measure how many minutes staff spend gathering records for a typical dispute.
- Run a paid or deposit-backed pilot for 10–20 eligible disputes.
- Compare time-to-prepare, missing-evidence rate and operator satisfaction before/after.
- Convert to a subscription only if the merchant sees repeatable savings.

### Validation measures

- Five qualified Shopify merchant interviews.
- Two paid pilot accounts.
- At least 50% reduction in median evidence-collection time for the pilot workflow, measured against the merchant's baseline.
- Every item in a generated packet has a traceable source.
- Zero automatic final submissions.
- No critical privacy, authorization or tenant-isolation defect.

## 14. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Shopify permission or app review delay | Confirm distribution path and scopes in first three days; maintain an approved design-partner pilot route. |
| Shopify evidence API cannot submit final response | Keep final submission in Shopify Admin; clearly differentiate prepared, updated and submitted states. |
| Missing delivery or email data | Display missing data; support merchant uploads; never fabricate facts. |
| Merchant assumes a win is guaranteed | Clear terms, UI disclaimers and sales messaging; sell preparation efficiency, not outcomes. |
| Sensitive customer evidence leak | Private storage, strict access, encryption, audit logs, signed URLs and short retention. |
| API changes or webhook loss | Versioned GraphQL adapter, webhook deduplication and scheduled reconciliation. |

## 15. Definition of done

The first production merchant can install/authorize the app, view supported Shopify Payments disputes, inspect the linked order and fulfillment evidence, upload external documents, generate a traceable evidence packet, update supported Shopify evidence fields, receive deadline reminders and complete final submission manually in Shopify Admin. Security, retention, monitoring, backup and support procedures must be active.

## 16. Research and technical references

- [Reddit — What chargeback automations are actually worth paying for? (1 September 2026)](https://www.reddit.com/r/AiAutomations/comments/1w4cb0k/what_chargeback_automations_are_actually_worth/)
- [Reddit — First chargeback (15 August 2026)](https://www.reddit.com/r/shopify/comments/1vont9p/first_chargeback/)
- [Reddit — Repeated, low-cost order chargeback scamming (29 January 2026)](https://www.reddit.com/r/shopify/comments/1qqhfjx/is_it_possible_to_prevent_this_repeated_low_cost/)
- [Shopify Help — Responding to chargebacks and inquiries](https://help.shopify.com/en/manual/payments/chargebacks/chargeback-process)
- [Shopify GraphQL Admin API — Dispute](https://shopify.dev/docs/api/admin-graphql/latest/queries/dispute)
- [Shopify GraphQL Admin API — Dispute evidence update](https://shopify.dev/docs/api/admin-graphql/2026-07/mutations/disputeEvidenceUpdate)
- [Shopify — Dispute evidence API limitations](https://shopify.dev/docs/api/admin-rest/latest/resources/dispute-evidence)

---

**Document owner:** Engineering / Product  
**Status:** Implementation specification for a 30-day production pilot  
**Important:** This README is a delivery specification; it is not evidence that an app has been approved by Shopify, installed by a merchant or demonstrated to improve dispute outcomes.
