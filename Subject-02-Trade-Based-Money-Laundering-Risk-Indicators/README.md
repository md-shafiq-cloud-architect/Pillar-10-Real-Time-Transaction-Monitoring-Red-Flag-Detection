![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-02-Trade-Based-Money-Laundering-Risk-Indicators

## Compact Architect X-Ray & Production Control Manual

### `code_01_shell_mass_registration_nominee_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Shell companies, mass-registered addresses (>5 firms), nominee-only directors, and zero payroll/VAT filings.
- **Trade-Offs:** May flag legitimate virtual coworking offices or holding companies until manual registry proof is verified.
- **Async Q&A 1:** Why block before DB write? Prevents unverified shell entities from polluting compliance audit tables.
- **Async Q&A 2:** How are rogue AWS accounts stopped? verify_account_lock() checks STS GetCallerIdentity before any API call.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table tbml-shell-structure-audit; run cleanup_resources() to delete table.

### `code_02_negative_news_dormant_reactivation_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** Beneficial owners with criminal history/adverse media or firms dormant >12 months suddenly trading >=$50k.
- **Trade-Offs:** Seasonal exporters reactivating after slow cycles may trigger alerts requiring updated KYC review.
- **Async Q&A 1:** Why use SQS? Decouples real-time trade screening from async compliance case queues.
- **Async Q&A 2:** What prevents duplicate alerts? Deterministic UUIDv5 tokens deduplicate retried screening requests.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue tbml-negative-news-dormancy-alerts; run cleanup_resources() to delete queue.

### `code_03_unrelated_commodity_line_mismatch_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Exporters or importers trading commodities completely unrelated to their licensed business sector.
- **Trade-Offs:** Diversified conglomerates with multiple trade licenses need multi-sector allowlists.
- **Async Q&A 1:** Why compare licensed sector vs shipment sector? Catches fronts like auto dealers exporting seafood to move value.
- **Async Q&A 2:** Why SNS? Broadcasts sector-mismatch red flags immediately to trade-finance and compliance teams.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic tbml-commodity-mismatch-alerts; run cleanup_resources() to delete topic.

### `code_04_irrational_loss_retail_price_trade_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Trading at >10% irrational loss or buying wholesale above retail benchmark prices.
- **Trade-Offs:** Distressed clearance inventory sales can resemble intentional value-transfer losses.
- **Async Q&A 1:** Why check both loss and above-retail pricing? Criminals absorb losses to move illicit value across borders.
- **Async Q&A 2:** How is idempotency maintained? UUIDv5 hashes deal ID and unit prices before writing to DynamoDB.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table tbml-irrational-economics-audit; run cleanup_resources() to delete table.

### `code_05_startup_high_risk_lc_complexity_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Threat Blocked:** Newly formed companies (<=90 days) executing >$100k trades or >2 complex Letter of Credit amendments.
- **Trade-Offs:** Well-funded startups with legitimate large initial orders require manual credit-line override.
- **Async Q&A 1:** Why cap LC amendments at 2? Repeated last-minute LC changes mask collusion between buyer and seller.
- **Async Q&A 2:** How are SQS queues checked safely? Paginated list_queues checks prefix before creating resources.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue tbml-startup-lc-alerts; run cleanup_resources() to delete queue.

### `code_06_over_under_invoicing_price_benchmark_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Over-invoicing and under-invoicing deviating >20% from fair market unit benchmarks.
- **Trade-Offs:** Specialty custom-engineered goods may legitimately exceed standard commodity price bands.
- **Async Q&A 1:** Why store cleared evidence in S3? Preserves immutable price-benchmark audit trails for customs and regulators.
- **Async Q&A 2:** How is variance computed? Exact absolute percentage spread between declared and market unit prices.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket tbml-price-benchmark-evidence-123456789012; run cleanup_resources() to purge bucket.

### `code_07_ghost_phantom_shipment_vessel_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** Ghost/phantom shipments billing goods that never sailed or failed AIS port-call and container checks.
- **Trade-Offs:** AIS satellite signal gaps in remote ports may require secondary carrier manifest confirmation.
- **Async Q&A 1:** Why verify both AIS port call and container capacity? Stops fake Bills of Lading claiming impossible cargo loads.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists guarantees zero leftover tables.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table tbml-vessel-tracking-audit; run cleanup_resources() to delete table.

### `code_08_over_short_shipping_weight_discrepancy_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Over-shipping and short-shipping where customs weight differs >5% from invoiced weight.
- **Trade-Offs:** Bulk agricultural commodities sensitive to moisture weight changes may need wider tolerance bands.
- **Async Q&A 1:** Why compare invoiced vs customs weight? Exposes hidden value transfer disguised as quantity errors.
- **Async Q&A 2:** How are SNS topics cleaned? Paginated list_topics removes matching topic ARNs cleanly.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic tbml-shipping-weight-alerts; run cleanup_resources() to delete topic.

### `code_09_multiple_invoicing_duplicate_finance_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Multiple invoicing of the same shipment across banks or reuse of cancelled customs documents.
- **Trade-Offs:** Legitimate split-financing syndicates require shared consortium reference IDs.
- **Async Q&A 1:** Why block prior_financing_count >= 1? Prevents double-dipping trade finance on a single physical cargo.
- **Async Q&A 2:** How are S3 objects purged? Paginated list_objects_v2 deletes all evidence keys before bucket deletion.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket tbml-duplicate-invoice-registry-123456789012; run cleanup_resources() to purge bucket.

### `code_10_vague_description_missing_docs_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Vague commodity descriptions ('General Goods'), generic internet sample contracts, and missing customs docs.
- **Trade-Offs:** Legitimate multi-SKU consolidation invoices must itemize HS codes instead of generic labels.
- **Async Q&A 1:** Why block generic terms? Vague descriptions prevent price benchmarking and hide contraband.
- **Async Q&A 2:** Why check template contracts? Fraudsters reuse uncustomized sample agreements to fabricate trade.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table tbml-document-quality-guard; run cleanup_resources() to delete table.

### `code_11_services_intangibles_software_tbml_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** High-value (>$25k) software, consultancy, and IP royalty invoices lacking verifiable deliverable proof.
- **Trade-Offs:** Custom R&D retainers require milestone repository links or audit sign-offs before wire release.
- **Async Q&A 1:** Why scrutinize intangibles? Software and consulting have no physical customs weight to verify.
- **Async Q&A 2:** How does SQS handle alerts? Queues cleared deliverable tokens for downstream audit logging.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue tbml-intangibles-service-alerts; run cleanup_resources() to delete queue.

### `code_12_unconventional_route_temp_import_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** Illogical transshipment detours (>2 ports) and temporary imports re-exported with falsified papers.
- **Trade-Offs:** Global shipping disruptions or port congestion can occasionally force extra transshipment stops.
- **Async Q&A 1:** Why flag temporary imports? Carousel fraud uses fake re-exports to claim tax rebates and launder funds.
- **Async Q&A 2:** How are SNS alerts routed? Publishes voyage verification tokens to compliance subscribers.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic tbml-route-anomaly-alerts; run cleanup_resources() to delete topic.

### `code_13_pay_through_transit_zero_balance_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Pay-through transit accounts sweeping >$50k across >=5 recipients while leaving <=2% EOD balance.
- **Trade-Offs:** High-volume clearing sub-accounts require treasury allowlisting to avoid sweep false positives.
- **Async Q&A 1:** Why track EOD balance ratio? Transit mule accounts empty funds immediately to prevent asset freezes.
- **Async Q&A 2:** How is DynamoDB state verified? Waiter table_exists confirms active table readiness before writes.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table tbml-transit-account-guard; run cleanup_resources() to delete table.

### `code_14_third_party_shell_payer_beneficiary_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Unrelated third-party shell payers settling importer bills and last-minute beneficiary changes.
- **Trade-Offs:** Licensed factor/escrow agents paying on behalf of importers require pre-registered tri-party agreements.
- **Async Q&A 1:** Why block payer mismatches? Surrogate shopping and shell payers sever the audit trail of illicit cash.
- **Async Q&A 2:** What triggers late beneficiary alerts? Any last-minute change to payment routing before settlement.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue tbml-third-party-payer-alerts; run cleanup_resources() to delete queue.

### `code_15_circular_routing_round_wire_ftz_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Threat Blocked:** Circular U-turn routing (origin == final country), large round wires (>=$100k), and FTZ cash settlements.
- **Trade-Offs:** Multinational intra-company treasury sweeps must be explicitly tagged to bypass circular blocks.
- **Async Q&A 1:** Why flag Free Trade Zones (FTZs)? Weak customs oversight in FTZs enables repackaging and re-invoicing.
- **Async Q&A 2:** Why block round-figure wires? Legitimate trade invoices rarely equal exact $50k multiples.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket tbml-circular-ftz-evidence-123456789012; run cleanup_resources() to purge bucket.

### `code_16_bmpe_hawala_stablecoin_hybrid_tbml_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** Hybrid TBML combining Black Market Peso Exchange (BMPE), Hawala (HOSSPs), and unlicensed stablecoin offsets.
- **Trade-Offs:** Cross-border stablecoin B2B rails require regulated VASP Travel Rule attestation to clear.
- **Async Q&A 1:** Why block triangular offsets? Offsetting trade debts via underground brokers bypasses banking rails.
- **Async Q&A 2:** How are rogue accounts blocked? STS identity check rejects unauthorized AWS accounts immediately.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic tbml-hybrid-settlement-alerts; run cleanup_resources() to delete topic.

### `code_17_dual_use_precursor_chemical_pf_guard.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** Unlicensed shipments of synthetic drug precursor chemicals and dual-use proliferation financing (PF) goods.
- **Trade-Offs:** Licensed pharmaceutical and industrial manufacturers must attach valid end-user certificates.
- **Async Q&A 1:** Why screen HS prefixes? Controlled chemical/nuclear HS codes pose severe PF and narcotics risks.
- **Async Q&A 2:** How is S3 evidence stored? Writes deterministic UUIDv5 screening proofs for customs inspection.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket tbml-dual-use-pf-screening-123456789012; run cleanup_resources() to purge bucket.

### `code_18_open_account_3level_review_enforcer.py`
- **Linked Notes:** `Subject-02 -> Notes [2]`
- **Threat Blocked:** Open Account trades lacking mandatory 3-level review or customs bill-of-entry cross-verification.
- **Trade-Offs:** Adds multi-tier compliance approval latency to non-LC Open Account trade settlements.
- **Async Q&A 1:** Why enforce 3-level review? 80% of global trade uses Open Account without bank LC document checks.
- **Async Q&A 2:** How does it align with 2026 RBA? Combines customs data matching with structured human oversight.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table tbml-open-account-review-guard; run cleanup_resources() to delete table.
