![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01-FATF-Virtual-Asset-Red-Flag-Detection

## Compact Architect X-Ray & Production Control Manual

### `code_01_structuring_smurfing_threshold_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [1, 3]`
- **Threat Blocked:** Splits of large transfers below $10,000 reporting limits (smurfing).
- **Trade-Offs:** Adds a DynamoDB lookup per batch and may flag automated DCA bots near $10k.
- **Async Q&A 1:** Why block before DB write? Prevents tainted state from polluting audit tables.
- **Async Q&A 2:** How is idempotency ensured? Deterministic UUIDv5 keys prevent duplicate writes.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table fatf-structuring-guard-audit; run cleanup_resources() to delete table.

### `code_02_high_velocity_24h_burst_detector.py`
- **Linked Notes:** `Subject-01 -> Notes [1]`
- **Threat Blocked:** Rapid consecutive >$5,000 transfers within 24 hours draining accounts.
- **Trade-Offs:** Strict 24h caps can throttle legitimate institutional market makers.
- **Async Q&A 1:** Why use SQS? Decouples real-time ingestion from async compliance alerts.
- **Async Q&A 2:** How are rogue accounts stopped? verify_account_lock() checks STS identity first.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue fatf-velocity-burst-alerts; run cleanup_resources() to delete queue.

### `code_03_exchange_pass_through_mixer_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [1]`
- **Threat Blocked:** Zero-trade rapid deposits immediately withdrawn to unhosted or weak VASPs.
- **Trade-Offs:** Adds minimum 15-minute hold friction for legitimate arbitrage withdrawals.
- **Async Q&A 1:** Why SNS for STR alerts? Fans out suspicious pass-through events to compliance consumers.
- **Async Q&A 2:** Why check trade_count == 0? Exchanges used without trading act as illicit mixers.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic fatf-pass-through-str-topic; run cleanup_resources() to delete topic.

### `code_04_stolen_tainted_wallet_blocker.py`
- **Linked Notes:** `Subject-01 -> Notes [1, 3]`
- **Threat Blocked:** Incoming funds from hacked, phishing, or DPRK-tainted wallet clusters.
- **Trade-Offs:** High taint thresholds (0.75) require fresh threat-intel feeds to avoid false blocks.
- **Async Q&A 1:** Why S3 for cleared forensics? Immutable object storage preserves compliance audit trails.
- **Async Q&A 2:** How are prefixes matched? Case-insensitive prefix and score checks block heist clusters.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket fatf-tainted-wallet-forensics-123456789012; run cleanup_resources() to purge bucket.

### `code_05_new_account_income_mismatch_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [1, 2]`
- **Threat Blocked:** Newly opened (<30d) accounts depositing >3x annual income and draining >85%.
- **Trade-Offs:** May pause legitimate windfall deposits until manual source verification.
- **Async Q&A 1:** Why combine age, income, and drain ratio? Single metrics miss coordinated money-mule spikes.
- **Async Q&A 2:** What prevents table collisions? Paginated list_tables checks existence before creation.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table fatf-income-mismatch-audit; run cleanup_resources() to delete table.

### `code_06_multi_wallet_dusting_aggregator_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [1, 3]`
- **Threat Blocked:** Fan-in aggregation of >=8 unrelated micro-wallets (<=$250) into one wallet.
- **Trade-Offs:** Can trigger on legitimate merchant micro-payment settlements unless allowlisted.
- **Async Q&A 1:** Why track sender count? Criminals split stolen funds across many wallets to hide origin.
- **Async Q&A 2:** How are retried checks deduplicated? UUIDv5 hashes target wallet and sender count.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue fatf-dusting-fanin-alerts; run cleanup_resources() to delete queue.

### `code_07_high_fee_loss_tolerance_detector.py`
- **Linked Notes:** `Subject-01 -> Notes [1]`
- **Threat Blocked:** Irrational crypto-fiat conversions tolerating >8% fee or value loss.
- **Trade-Offs:** Volatile market slippage during flash crashes can mimic high-fee tolerance.
- **Async Q&A 1:** Why flag high loss tolerance? Launderers prioritize speed over preserving value.
- **Async Q&A 2:** How is loss calculated? Exact percentage spread between gross_usd and net_received_usd.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic fatf-irrational-fee-alerts; run cleanup_resources() to delete topic.

### `code_08_aec_privacy_coin_mixer_blocker.py`
- **Linked Notes:** `Subject-01 -> Notes [1, 2]`
- **Threat Blocked:** Anonymity-Enhanced Coins (Monero/ZEC shielded) and tumbler/mixer hops.
- **Trade-Offs:** Blocks privacy-conscious legitimate users who rely on shielded transactions.
- **Async Q&A 1:** Why reject mixer_hops > 0? Obfuscated transaction graphs break FATF traceability.
- **Async Q&A 2:** How are S3 audit logs cleaned? Paginated list_objects_v2 deletes all keys before removal.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket fatf-aec-mixer-audit-123456789012; run cleanup_resources() to purge bucket.

### `code_09_tor_vpn_shared_device_ip_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [1]`
- **Threat Blocked:** Tor/VPN anonymizers and >2 shell wallets operating from one MAC/IP device.
- **Trade-Offs:** Shared corporate VPNs or household routers may share device fingerprints.
- **Async Q&A 1:** Why check both Tor/VPN and MAC count? Catches mule farms running multiple shell accounts.
- **Async Q&A 2:** What happens on missing MAC? Raises ValueError immediately before AWS API calls.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table fatf-device-fingerprint-guard; run cleanup_resources() to delete table.

### `code_10_forged_kyc_synthetic_id_deepfake_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [2, 3]`
- **Threat Blocked:** Tampered IDs, synthetic identities, and AI deepfake liveness (<0.85) onboarding.
- **Trade-Offs:** Poor camera lighting on mobile devices can lower liveness scores for real users.
- **Async Q&A 1:** Why enforce liveness >= 0.85? Stops AI-generated faces and synthetic mule onboarding.
- **Async Q&A 2:** How is STS verified? Explicit get_caller_identity() blocks cross-account execution.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table fatf-kyc-deepfake-guard; run cleanup_resources() to delete table.

### `code_11_elderly_mule_remote_access_detector.py`
- **Linked Notes:** `Subject-01 -> Notes [2, 3]`
- **Threat Blocked:** Coerced or elderly victims buying crypto while AnyDesk/TeamViewer is active.
- **Trade-Offs:** IT support sessions running during legitimate trades can cause false alerts.
- **Async Q&A 1:** Why combine remote tools with first buy? Scammers guide victims live during first buys.
- **Async Q&A 2:** How are alerts queued? SQS decouples real-time session blocks from fraud-team outreach.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue fatf-remote-mule-alerts; run cleanup_resources() to delete queue.

### `code_12_crypto_plastic_card_shell_source_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [2, 3]`
- **Threat Blocked:** Prepaid crypto card loads >$5,000 or funds from Ponzi/ICO/shell entities.
- **Trade-Offs:** Unverified source-of-funds flags delay card top-ups until documents are reviewed.
- **Async Q&A 1:** Why cap prepaid loads at $5,000? Prepaid cards turn illicit crypto into untraceable spend.
- **Async Q&A 2:** How are topics matched safely? Paginator checks exact topic ARN suffix before publishing.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic fatf-source-of-wealth-alerts; run cleanup_resources() to delete topic.

### `code_13_sanctioned_jurisdiction_vasp_hopping_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [2, 3]`
- **Threat Blocked:** Sanctioned country IPs (KP, IR, MM, SY), unlicensed VASPs, and jurisdiction hopping.
- **Trade-Offs:** Travelers using roaming networks near sanctioned borders may need secondary review.
- **Async Q&A 1:** Why track jurisdiction_shifts? Rogue VASPs hop countries to dodge FATF R.15 supervision.
- **Async Q&A 2:** What protects S3 cleanup? Handles NoSuchBucket gracefully for idempotent teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket fatf-georisk-vasp-audit-123456789012; run cleanup_resources() to purge bucket.

### `code_14_crypto_atm_kiosk_unregistered_p2p_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3]`
- **Threat Blocked:** Crypto ATM/Kiosk cash swaps >$1,000 without CDD and unregistered P2P/OTC brokers.
- **Trade-Offs:** Adds mandatory KYC steps for medium-sized kiosk cash-to-crypto purchases.
- **Async Q&A 1:** Why enforce CDD at $1,000? Aligns with FATF threshold rules for anonymous kiosk cash-ins.
- **Async Q&A 2:** Why block unregistered OTC? OTC brokers are major cash-out channels for ransomware gangs.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table fatf-kiosk-otc-cdd-guard; run cleanup_resources() to delete table.

### `code_15_dormant_wallet_sudden_activation_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3]`
- **Threat Blocked:** Sleeper wallets inactive >=180 days suddenly moving >$5,000 without re-KYC.
- **Trade-Offs:** Long-term HODLers cashing out after 6+ months must complete quick re-verification.
- **Async Q&A 1:** Why require re-KYC on dormant outflows? Sold legacy wallets are used by money mules.
- **Async Q&A 2:** How does SQS ensure delivery? Validates QueueArn attributes before sending cleared events.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SQS queue fatf-dormant-wallet-alerts; run cleanup_resources() to delete queue.

### `code_16_stablecoin_cross_chain_bridge_hopper_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3]`
- **Threat Blocked:** Rapid stablecoin (USDT/USDC) cross-chain bridge hopping (>2 hops/hr) and unverified DeFi.
- **Trade-Offs:** Active DeFi yield farmers bridging stablecoins rapidly may hit the 1-hour hop limit.
- **Async Q&A 1:** Why focus on stablecoins and bridges? DPRK and scam syndicates use bridges to break trail.
- **Async Q&A 2:** Why SNS alerts? Triggers immediate cross-chain tracing workflows on flagged flows.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, SNS topic fatf-chain-hopping-alerts; run cleanup_resources() to delete topic.

### `code_17_travel_rule_unhosted_wallet_enforcer.py`
- **Linked Notes:** `Subject-01 -> Notes [3]`
- **Threat Blocked:** Missing originator/beneficiary Travel Rule (R.15) payloads or unverified unhosted wallets >=$1,000.
- **Trade-Offs:** Requires cryptographic ownership proof before sending >=$1,000 to self-custody wallets.
- **Async Q&A 1:** Why store IVMS101 keys in S3? Preserves verifiable Travel Rule compliance records per transfer.
- **Async Q&A 2:** What triggers R.15 violation? Empty originator/beneficiary names above $1,000 threshold.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, S3 bucket fatf-travel-rule-payloads-123456789012; run cleanup_resources() to purge bucket.

### `code_18_tf_micro_split_rotating_wallet_guard.py`
- **Linked Notes:** `Subject-01 -> Notes [3]`
- **Threat Blocked:** Terrorist financing campaigns rotating >3 wallets/24h with >=10 micro-txns and >=90% cashout.
- **Trade-Offs:** Legitimate disaster-relief crowdfunding with instant payouts may need manual whitelisting.
- **Async Q&A 1:** Why track rotating wallets + micro-splits? Terrorist groups evade alerts via tiny splits.
- **Async Q&A 2:** How is DynamoDB cleaned? Waiter table_not_exists confirms complete teardown.
- **Production Control & Teardown:** AWS_ACCOUNT_ID, DynamoDB table fatf-tf-rotating-wallet-guard; run cleanup_resources() to delete table.
