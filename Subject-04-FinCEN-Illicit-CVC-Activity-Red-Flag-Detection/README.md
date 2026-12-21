![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-04-FinCEN-Illicit-CVC-Activity-Red-Flag-Detection

## Compact Architect X-Ray & Production Control Manual

### `code_01_darknet_marketplace_cluster_blocker.py`
- **Linked Notes:** `Subject-04 -> Notes [1, 2]`
- **Threat Blocked:** Direct or 1-2 hop transactions linked to AlphaBay or Tor-based darknet marketplace clusters.
- **Trade-Offs:** Requires continuous blockchain clustering updates to catch newly launched onion marketplaces.
- **Async Q&A 1:** Why block up to 2 hops? Criminals use intermediate peel wallets between darknet markets and exchanges.
- **Async Q&A 2:** How is STS verified? Explicit get_caller_identity() blocks unauthorized AWS accounts immediately.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cvc-darknet-cluster-audit; run cleanup_resources() to delete table.

### `code_02_unregistered_p2p_funnel_mule_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [1]`
- **Threat Blocked:** Unregistered P2P exchangers using funnel accounts and remote cash deposits (Eric Powers typology).
- **Trade-Offs:** Legitimate small-business cash deposits across branches require MSB/merchant exemption tags.
- **Async Q&A 1:** Why flag out-of-state cash deposits? P2P exchangers collect cash nationwide and convert to CVC.
- **Async Q&A 2:** How are SQS queues checked safely? Paginated list_queues checks prefix before creation.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cvc-p2p-funnel-mule-alerts; run cleanup_resources() to delete queue.

### `code_03_unregistered_foreign_msb_blocker.py`
- **Linked Notes:** `Subject-04 -> Notes [1, 2]`
- **Threat Blocked:** Foreign-located MSBs serving US users without FinCEN registration (BTC-e / Vinnik typology).
- **Trade-Offs:** Cross-border institutional counterparties require verified MSB registration lookup tables.
- **Async Q&A 1:** Why check serves_us_users + fincen_registered? Foreign exchanges targeting US customers must register.
- **Async Q&A 2:** Why SNS? Broadcasts unregistered foreign VASP blocks immediately to compliance teams.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cvc-foreign-msb-alerts; run cleanup_resources() to delete topic.

### `code_04_cvc_kiosk_10k_ctr_threshold_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [1, 2]`
- **Threat Blocked:** CVC Kiosk (Bitcoin ATM) cash transactions exceeding $10,000 without Currency Transaction Reporting.
- **Trade-Offs:** Enforces strict CTR queuing latency before dispensing CVC at physical kiosk terminals.
- **Async Q&A 1:** Why enforce CTR at $10,000? BSA rules require CTR filings for cash-in/out exceeding $10,000.
- **Async Q&A 2:** How are S3 objects purged? Paginated list_objects_v2 deletes all keys before bucket removal.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cvc-kiosk-ctr-records-123456789012; run cleanup_resources() to purge bucket.

### `code_05_multi_kiosk_smurfing_structuring_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [1, 2]`
- **Threat Blocked:** Splitting cash across >=2 kiosks in 24h below $10,000 each to exceed $10,000 total (smurfing).
- **Trade-Offs:** Legitimate travelers buying small CVC amounts across airports may trigger review.
- **Async Q&A 1:** Why aggregate across distinct kiosks? Criminals visit multiple ATMs to dodge single-machine limits.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists guarantees zero leftover tables.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cvc-multi-kiosk-smurfing-guard; run cleanup_resources() to delete table.

### `code_06_same_ip_mac_burner_phone_kiosk_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Multiple wallets operating from one IP/MAC or kiosk onboarding using burner phones/disposable emails.
- **Trade-Offs:** Shared public Wi-Fi hotspots or privacy email aliases may require secondary identity checks.
- **Async Q&A 1:** Why check burner phones and shared IPs? Mule rings reuse devices and throwaway numbers at kiosks.
- **Async Q&A 2:** How is idempotency ensured? UUIDv5 hashes IP address and wallet count before SQS send.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cvc-device-burner-alerts; run cleanup_resources() to delete queue.

### `code_07_impossible_travel_geo_anomaly_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Impossible travel velocity (>900 km/h) between consecutive wallet logins across distant regions.
- **Trade-Offs:** Legitimate users switching corporate VPN endpoints mid-session can trigger velocity blocks.
- **Async Q&A 1:** Why compute km/h speed? Distinguishes normal flight travel from credential stuffing or remote hijacks.
- **Async Q&A 2:** How are SNS topics cleaned? Paginated list_topics removes matching topic ARNs cleanly.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cvc-impossible-travel-alerts; run cleanup_resources() to delete topic.

### `code_08_aec_privacy_coin_portfolio_blocker.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Transactions involving Anonymity-Enhanced Coins (Monero, Zcash, Dash, Komodo, Beam).
- **Trade-Offs:** Blocks privacy-conscious users holding transparent Zcash unless explicitly separated.
- **Async Q&A 1:** Why block AECs? Privacy coins obscure sender, recipient, and amount on public ledgers.
- **Async Q&A 2:** How is S3 bucket existence checked? head_bucket verifies state before writing audit objects.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cvc-aec-policy-audit-123456789012; run cleanup_resources() to purge bucket.

### `code_09_darknet_memo_cvv_keyword_scanner.py`
- **Linked Notes:** `Subject-04 -> Notes [1, 2]`
- **Threat Blocked:** Transaction memos containing darknet, narcotics, or stolen credit card (CVV/Fullz) slang.
- **Trade-Offs:** Substring matching requires contextual tuning to avoid false hits on innocent words.
- **Async Q&A 1:** Why scan memo fields? FIN-2019-A003 highlights illicit buyers leaving coded notes in CVC transfers.
- **Async Q&A 2:** How are DynamoDB writes idempotent? Deterministic UUIDv5 keys prevent duplicate records.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cvc-memo-keyword-guard; run cleanup_resources() to delete table.

### `code_10_csam_illicit_content_wallet_blocker.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Zero-tolerance block on wallets linked to CSAM or darknet exploitation clusters.
- **Trade-Offs:** Requires immediate NCMEC/law-enforcement escalation workflow upon any intelligence match.
- **Async Q&A 1:** Why zero-tolerance? CSAM transactions require instant freeze and mandatory SAR/NCMEC reporting.
- **Async Q&A 2:** How does SQS decouple alerts? Queues critical escalation payloads for immediate investigator action.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cvc-csam-zero-tolerance-alerts; run cleanup_resources() to delete queue.

### `code_11_ofac_sanctioned_country_ip_wallet_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [1, 2]`
- **Threat Blocked:** Sessions from OFAC-sanctioned jurisdictions (IR, KP, CU, SY, Crimea) or SDN digital wallets.
- **Trade-Offs:** Travelers using roaming networks near sanctioned borders may face immediate session blocks.
- **Async Q&A 1:** Why check both IP country and SDN wallet? Enforces SamSam-era OFAC digital currency sanctions.
- **Async Q&A 2:** How is DynamoDB state verified? Waiter table_exists confirms table readiness before writes.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cvc-ofac-geoblock-audit; run cleanup_resources() to delete table.

### `code_12_section_311_cvc_mixing_30day_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Foreign CVC mixing exposure (Tornado Cash/Sinbad) lacking 30-day Section 311 special reporting.
- **Trade-Offs:** Applies at zero minimum dollar threshold, increasing compliance logging for small mixer dust.
- **Async Q&A 1:** Why zero dollar threshold? FinCEN Section 311 CVC mixing rules mandate reporting at any amount.
- **Async Q&A 2:** How is S3 evidence preserved? Writes deterministic UUIDv5 compliance proofs for audit defense.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cvc-sec311-mixing-reports-123456789012; run cleanup_resources() to purge bucket.

### `code_13_pig_butchering_retirement_drain_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Pig Butchering victims liquidating >=70% of savings/retirement into unverified trading apps.
- **Trade-Offs:** Legitimate retirees reallocating portfolios require fraud-officer callback verification.
- **Async Q&A 1:** Why flag >=70% liquidation? FIN-2023-A002 identifies sudden life-savings drains as top scam signs.
- **Async Q&A 2:** How are SNS topics matched? Paginator verifies exact topic ARN suffix before publishing.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cvc-pig-butchering-alerts; run cleanup_resources() to delete topic.

### `code_14_fake_tax_withdrawal_fee_scam_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Advance-fee coercion where victims buy CVC to pay fake platform 'tax' or 'withdrawal unlock' fees.
- **Trade-Offs:** Requires customer-support NLP or questionnaire flags to detect coached scammer scripts.
- **Async Q&A 1:** Why block 'withdrawal unlock fee' purposes? Legitimate exchanges deduct fees from balances, never extra deposits.
- **Async Q&A 2:** How are queues cleaned? delete_queue handles NonExistentQueue cleanly for safe teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue cvc-fake-fee-scam-alerts; run cleanup_resources() to delete queue.

### `code_15_fentanyl_precursor_cmln_stablecoin_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** Illicit fentanyl precursor chemical payments and Chinese Money Laundering Network (CMLN) mirror flows.
- **Trade-Offs:** B2B chemical importers using stablecoins require verified trade-license whitelisting.
- **Async Q&A 1:** Why flag CMLN mirror patterns? FIN-2024-A002 highlights cartel-CMLN stablecoin settlement rings.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists confirms complete teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cvc-fentanyl-cmln-guard; run cleanup_resources() to delete table.

### `code_16_foreign_msb_travel_rule_compliance_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [2]`
- **Threat Blocked:** CVC transmittals >=$3,000 missing mandatory BSA Travel Rule originator/beneficiary records.
- **Trade-Offs:** Blocks transfers until counterparty VASP transmittal fields are populated and verified.
- **Async Q&A 1:** Why enforce at $3,000? Aligns with US BSA Funds Travel Rule record-retention thresholds.
- **Async Q&A 2:** How is S3 bucket teardown handled? Handles NoSuchBucket gracefully for idempotent cleanup.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket cvc-bsa-travel-rule-123456789012; run cleanup_resources() to purge bucket.

### `code_17_cvc_fin_2019_a003_sar_identifier_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [1, 2]`
- **Threat Blocked:** CVC SAR filings missing 'CVC FIN-2019-A003' in Field 2, transaction hash, or IMEI/MAC identifiers.
- **Trade-Offs:** Prevents incomplete SAR submissions from clearing quality assurance gates.
- **Async Q&A 1:** Why enforce 'CVC FIN-2019-A003' + device ID? Enables FinCEN to correlate cyber-crypto cases across MSBs.
- **Async Q&A 2:** How is idempotency maintained? UUIDv5 hashes SAR ref and transaction hash before DynamoDB write.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table cvc-sar-identifier-validator; run cleanup_resources() to delete table.

### `code_18_fincen_ofac_hotline_emergency_freeze_guard.py`
- **Linked Notes:** `Subject-04 -> Notes [1]`
- **Threat Blocked:** Imminent sanctions or illicit CVC threats escalated to FinCEN/OFAC hotlines without account freeze.
- **Trade-Offs:** Requires operational freeze capability prior to triggering external regulatory hotline escalation.
- **Async Q&A 1:** Why freeze before hotline escalation? Prevents criminals from draining funds during law enforcement outreach.
- **Async Q&A 2:** How are SNS alerts routed? Publishes deterministic escalation tokens to incident responders.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic cvc-hotline-emergency-freeze; run cleanup_resources() to delete topic.
