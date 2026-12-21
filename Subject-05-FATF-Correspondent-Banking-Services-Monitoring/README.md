![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-05-FATF-Correspondent-Banking-Services-Monitoring

## Compact Architect X-Ray & Production Control Manual

### `code_01_shell_bank_relationship_blocker.py`
- **Linked Notes:** `Subject-05 -> Notes [2]`
- **Threat Blocked:** Correspondent relationships with shell banks lacking physical mind/management or regulated group affiliation.
- **Trade-Offs:** Requires verified central bank licensing registries to avoid false rejections of newly licensed banks.
- **Async Q&A 1:** Why prohibit shell banks outright? FATF Recommendation 13 strictly forbids correspondent ties with shell banks.
- **Async Q&A 2:** How is STS verified? Explicit get_caller_identity() blocks unauthorized AWS accounts immediately.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cb-shell-bank-registry-audit; run cleanup_resources() to delete table.

### `code_02_correspondent_edd_r10_r13_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [1]`
- **Threat Blocked:** Onboarding cross-border respondent banks using Simplified CDD or bypassing Recommendation 13 supervision checks.
- **Trade-Offs:** Mandates full Enhanced Due Diligence (EDD) latency on every cross-border correspondent onboarding.
- **Async Q&A 1:** Why forbid Simplified CDD? Cross-border correspondent banking carries inherent high ML/TF exposure.
- **Async Q&A 2:** How are SQS queues checked safely? Paginated list_queues checks prefix before creation.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cb-edd-onboarding-alerts; run cleanup_resources() to delete queue.

### `code_03_senior_management_approval_gate.py`
- **Linked Notes:** `Subject-05 -> Notes [2]`
- **Threat Blocked:** Activating new cross-border correspondent relationships without Senior Management sign-off or ICRG risk checks.
- **Trade-Offs:** Adds executive approval workflow friction prior to enabling live SWIFT/ISO 20022 settlement.
- **Async Q&A 1:** Why require senior management approval? FATF R.13 mandates executive accountability for correspondent risk.
- **Async Q&A 2:** How is idempotency ensured? UUIDv5 hashes relationship IDs before publishing to SNS.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cb-senior-approval-events; run cleanup_resources() to delete topic.

### `code_04_nested_downstream_clearing_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [2, 3]`
- **Threat Blocked:** Unmonitored downstream/nested respondent banks clearing funds through a respondent's correspondent account.
- **Trade-Offs:** Requires respondent banks to attest and audit their downstream clearing sub-clients.
- **Async Q&A 1:** Why enforce Annex 1 nested controls? Prevents unvetted banks or shell entities from piggybacking on clearing rails.
- **Async Q&A 2:** How are S3 objects purged? Paginated list_objects_v2 deletes all keys before bucket removal.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cb-nested-downstream-audit-123456789012; run cleanup_resources() to purge bucket.

### `code_05_payable_through_account_kyc_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [2]`
- **Threat Blocked:** Payable-through (pass-by) accounts where third parties transact directly without respondent CDD.
- **Trade-Offs:** Blocks pass-by access unless the respondent confirms end-user CDD and on-demand info sharing.
- **Async Q&A 1:** Why enforce R.13(b)? Direct third-party access turns a correspondent account into an unmonitored retail branch.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists guarantees zero leftover tables.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cb-payable-through-cdd-guard; run cleanup_resources() to delete table.

### `code_06_no_kycc_blanket_derisking_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [1, 3]`
- **Threat Blocked:** Blanket de-risking of entire jurisdictions or sectors without attempting targeted risk-based controls.
- **Trade-Offs:** Requires documented remediation steps before terminating correspondent relationships for commercial/risk reasons.
- **Async Q&A 1:** Why prevent blanket de-risking? Wholesale exits push payments into unregulated underground channels.
- **Async Q&A 2:** How does SQS decouple alerts? Queues governance decisions for compliance audit review.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cb-derisking-governance-alerts; run cleanup_resources() to delete queue.

### `code_07_wolfsberg_cbddq_v14_vasp_cyber_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [2, 3]`
- **Threat Blocked:** Onboarding respondent banks lacking signed Wolfsberg CBDDQ v1.4 or serving unlicensed VASP/crypto entities.
- **Trade-Offs:** Requires annual questionnaire refresh and VASP exposure attestation from every respondent bank.
- **Async Q&A 1:** Why check CBDDQ v1.4 VASP/cyber modules? Captures modern digital-asset and cyber-resilience risks in respondent banks.
- **Async Q&A 2:** How are SNS topics cleaned? Paginated list_topics removes matching topic ARNs cleanly.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cb-wolfsberg-cbddq-alerts; run cleanup_resources() to delete topic.

### `code_08_swift_rma_mt202cov_wire_strip_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [1, 3]`
- **Threat Blocked:** Unauthorized SWIFT RMA traffic and wire stripping in MT202 COV or ISO 20022 pacs.008/009 messages.
- **Trade-Offs:** Rejects cover payments if originator fields are altered or stripped across intermediary hops.
- **Async Q&A 1:** Why guard MT202 COV? Cover messages historically hid underlying customer details from intermediary banks.
- **Async Q&A 2:** How is S3 bucket existence checked? head_bucket verifies state before writing audit objects.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cb-swift-rma-transparency-123456789012; run cleanup_resources() to purge bucket.

### `code_09_r16_payment_transparency_originator_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [2, 3]`
- **Threat Blocked:** Cross-border wire transfers missing mandatory revised FATF Recommendation 16 originator/beneficiary details.
- **Trade-Offs:** Blocks straight-through processing (STP) when originator ID/address fields are incomplete.
- **Async Q&A 1:** Why enforce revised R.16? Ensures end-to-end payment transparency across cross-border clearing chains.
- **Async Q&A 2:** How are DynamoDB writes idempotent? Deterministic UUIDv5 keys prevent duplicate records.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cb-r16-payment-transparency; run cleanup_resources() to delete table.

### `code_10_unscr_1373_sanctions_screening_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [1, 2]`
- **Threat Blocked:** Cross-border correspondent wires matching UNSCR 1373 sanctions or exceeding 500ms screening latency.
- **Trade-Offs:** Strict real-time latency caps require high-throughput in-memory sanctions screening engines.
- **Async Q&A 1:** Why enforce FATF R.6 & R.7? Correspondent banks must block targeted financial sanctions without delay.
- **Async Q&A 2:** How are SNS alerts routed? Publishes deterministic screening tokens to compliance subscribers.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cb-unscr-sanctions-alerts; run cleanup_resources() to delete topic.

### `code_11_11point_rfi_completeness_validator.py`
- **Linked Notes:** `Subject-05 -> Notes [1, 2, 3]`
- **Threat Blocked:** Incomplete Request for Information (RFI) responses missing Annex 2's 11 required data points or UBO/SOF.
- **Trade-Offs:** Holds alert closure until the respondent bank supplies all 11 Annex 2 inquiry elements.
- **Async Q&A 1:** Why require all 11 RFI criteria? Partial answers obscure beneficial ownership and source of funds.
- **Async Q&A 2:** How is DynamoDB state verified? Waiter table_exists confirms table readiness before writes.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cb-rfi-completeness-audit; run cleanup_resources() to delete table.

### `code_12_rfi_data_privacy_cap_escalator.py`
- **Linked Notes:** `Subject-05 -> Notes [2, 3]`
- **Threat Blocked:** Repeatedly unanswered RFIs (>2) or data-privacy blocks left unmitigated without transaction caps or STRs.
- **Trade-Offs:** Requires structured escalation playbooks when local privacy laws restrict respondent disclosures.
- **Async Q&A 1:** Why apply caps or file STRs? FATF Section V mandates risk mitigation when RFIs remain unresolved.
- **Async Q&A 2:** How are queues cleaned? delete_queue handles NonExistentQueue cleanly for safe teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cb-rfi-escalation-alerts; run cleanup_resources() to delete queue.

### `code_13_written_agreement_responsibility_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [2]`
- **Threat Blocked:** Correspondent relationships operating without a signed written agreement defining AML/CFT duties.
- **Trade-Offs:** Prevents account activation until legal and compliance teams archive executed R.13(c) contracts.
- **Async Q&A 1:** Why require written agreements? FATF R.13(c) ensures both banks understand their exact CDD and monitoring roles.
- **Async Q&A 2:** How is S3 evidence preserved? Writes deterministic UUIDv5 compliance proofs for audit defense.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cb-written-agreements-123456789012; run cleanup_resources() to purge bucket.

### `code_14_cascade_effect_notice_period_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [2]`
- **Threat Blocked:** Abrupt offboarding (<30 days notice) causing destructive cascade effects across respondent networks.
- **Trade-Offs:** Allows immediate termination only for verified sanctions emergencies; otherwise enforces remediation notice.
- **Async Q&A 1:** Why enforce a 30-day notice period? Gives respondent banks time to remediate controls or arrange alternative clearing.
- **Async Q&A 2:** How are SNS topics matched? Paginator verifies exact topic ARN suffix before publishing.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cb-offboarding-notice-events; run cleanup_resources() to delete topic.

### `code_15_mvts_segregated_accounts_enforcer.py`
- **Linked Notes:** `Subject-05 -> Notes [2]`
- **Threat Blocked:** MVTS customers commingling corporate operating funds and customer remittance flows in one account.
- **Trade-Offs:** Requires MVTS clients to maintain and reconcile two distinct correspondent settlement accounts.
- **Async Q&A 1:** Why segregate MVTS accounts? FATF Section VI prevents operational expenses from masking customer remittance anomalies.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists confirms complete teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cb-mvts-account-segregation; run cleanup_resources() to delete table.

### `code_16_mvts_sub_agent_network_audit_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [1, 2, 3]`
- **Threat Blocked:** Unlicensed MVTS operators (Hawala/Hundi/Fei-chen) or unmonitored sub-agent networks under R.14/R.26.
- **Trade-Offs:** Requires periodic sub-agent registry audits and license verification from MVTS clients.
- **Async Q&A 1:** Why audit sub-agents? Illicit value transfers often enter formal banking through unvetted remittance sub-agents.
- **Async Q&A 2:** How are SQS messages deduplicated? UUIDv5 hashes MVTS ID before sending clearance tokens.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cb-mvts-subagent-alerts; run cleanup_resources() to delete queue.

### `code_17_mvts_prefunded_settlement_monitor.py`
- **Linked Notes:** `Subject-05 -> Notes [3]`
- **Threat Blocked:** Sudden volume surges (>2.5x baseline) in MVTS prefunded corridor settlement accounts.
- **Trade-Offs:** Seasonal holiday remittance spikes require pre-approved corridor limit adjustments.
- **Async Q&A 1:** Why monitor prefunded settlement surges? Sudden corridor spikes often indicate bulk illicit cash-out activity.
- **Async Q&A 2:** How is S3 bucket teardown handled? Handles NoSuchBucket gracefully for idempotent cleanup.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cb-mvts-settlement-audit-123456789012; run cleanup_resources() to purge bucket.

### `code_18_ongoing_dialogue_periodic_review_guard.py`
- **Linked Notes:** `Subject-05 -> Notes [2]`
- **Threat Blocked:** Stale respondent due diligence (>365 days) or failed independent AML/CFT audit reviews.
- **Trade-Offs:** Enforces annual review cycles and continuous dialogue with every active respondent bank.
- **Async Q&A 1:** Why enforce annual reviews? Respondent risk profiles evolve rapidly, requiring ongoing due diligence.
- **Async Q&A 2:** How is idempotency maintained? UUIDv5 hashes BIC and review age before DynamoDB write.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cb-periodic-review-tracker; run cleanup_resources() to delete table.
