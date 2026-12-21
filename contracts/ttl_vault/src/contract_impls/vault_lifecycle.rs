#[contractimpl]
impl TtlVaultContract {
    // --- vault lifecycle ---

    /// Creates a new time-locked vault.
    ///
    /// The vault starts with a zero balance and must be funded via `deposit`
    /// or `batch_deposit` before it can hold assets.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `owner` - The address of the vault owner (must authorize)
    /// * `beneficiary` - The address that will receive funds when the vault expires
    /// * `check_in_interval` - Time interval in seconds between required check-ins
    ///
    /// # Returns
    /// The unique vault ID
    ///
    /// # Errors
    /// * `ContractError::AdminCannotOwnVault` - If the owner is the contract admin
    /// * `ContractError::InvalidInterval` - If `check_in_interval` is 0 or outside the
    ///   configured min/max bounds
    /// * `ContractError::InvalidBeneficiary` - If owner and beneficiary are the same
    /// * `ContractError::DuplicateVault` - If an identical vault already exists
    /// * `ContractError::VaultCapacityExceeded` - If the owner's vault capacity is reached
    pub fn create_vault(
        env: Env,
        owner: Address,
        beneficiary: Address,
        check_in_interval: u64,
        token_address: Option<Address>,
    ) -> Result<u64, ContractError> {
        owner.require_auth();
        Self::require_initialized(&env);
        // Issue #811: admin must not own vaults to prevent self-dealing on releases
        if owner == Self::load_admin(&env) {
            return Err(ContractError::AdminCannotOwnVault);
        }
        Self::assert_not_blacklisted(&env, &owner);
        if check_in_interval == 0 {
            return Err(ContractError::InvalidInterval);
        }

        Self::assert_interval_in_bounds(&env, check_in_interval);

        if owner == beneficiary {
            return Err(ContractError::InvalidBeneficiary);
        }
        // Issue #547: screen the beneficiary against AML/sanctions data.
        aml::require_compliant(&env, &beneficiary);

        // Issue #551: owner and beneficiary must pass blacklist/allowlist screening
        Self::assert_compliant(&env, &owner);
        Self::assert_compliant(&env, &beneficiary);

        // Detect duplicate: same (owner, beneficiary, check_in_interval) already Locked
        let dup_key =
            DataKey::VaultDuplicate(owner.clone(), beneficiary.clone(), check_in_interval);
        if env.storage().persistent().has(&dup_key) {
            let existing_id: u64 = env
                .storage()
                .persistent()
                .get(&dup_key)
                .expect("just checked has(&dup_key) above");
            env.events().publish(
                (DUPLICATE_VAULT_TOPIC,),
                (owner, beneficiary, check_in_interval, existing_id),
            );
            return Err(ContractError::DuplicateVault);
        }

        // Issue #470: enforce per-owner vault capacity limit
        let limit: u32 = env
            .storage()
            .instance()
            .get(&DataKey::OwnerVaultCount(env.current_contract_address()))
            .unwrap_or(0u32);
        if limit > 0 {
            let current_count = Self::load_owner_vault_ids(&env, &owner).len() as u32;
            if current_count >= limit {
                return Err(ContractError::VaultCapacityExceeded);
            }
        }

        // Enforce per-beneficiary vault capacity limit
        Self::assert_beneficiary_capacity(&env, &beneficiary);

        // Use provided token or default to contract's XLM token
        let vault_token = match token_address {
            Some(addr) => {
                // Validate token is whitelisted
                Self::assert_token_whitelisted(&env, &addr);
                addr
            }
            None => Self::load_token(&env),
        };

        let vault_id = Self::vault_count(env.clone()) + 1;
        let timestamp = env.ledger().timestamp();
        let metadata = String::from_str(&env, "");
        Self::assert_metadata_len(&env, &metadata);
        let vault = Vault {
            owner: owner.clone(),
            beneficiary: beneficiary.clone(),
            balance: 0,
            check_in_interval,
            last_check_in: timestamp,
            created_at: timestamp,
            status: ReleaseStatus::Locked,
            beneficiaries: Vec::new(&env),
            metadata,
            token_address: vault_token,
            custom_metadata: Bytes::new(&env),
            is_paused: false,
            release_condition: ReleaseCondition::TTLExpiry,
            parent_vault_id: None,
            passkey_hash: None,
            max_deposit_amount: None,
            withdrawal_approval_threshold: None,
            spending_limit: None,
            burn_percentage: 0,
            inactivity_penalty_bps: None,
            penalty_recipient: None,
        };
        Self::save_vault(&env, vault_id, &vault);
        Self::add_owner_vault_id(&env, &owner, vault_id, check_in_interval);
        Self::add_beneficiary_vault_id(&env, &beneficiary, vault_id, check_in_interval);
        // Initialize empty passkeys and backup codes
        let empty_passkeys: Vec<PasskeyHash> = Vec::new(&env);
        let empty_codes: Vec<BackupCode> = Vec::new(&env);
        env.storage()
            .persistent()
            .set(&DataKey::VaultPasskeys(vault_id), &empty_passkeys);
        env.storage()
            .persistent()
            .set(&DataKey::BackupCodes(vault_id), &empty_codes);
        let ttl = vault_ttl_ledgers(check_in_interval);
        env.storage().persistent().extend_ttl(
            &DataKey::VaultPasskeys(vault_id),
            VAULT_TTL_THRESHOLD,
            ttl,
        );
        env.storage().persistent().extend_ttl(
            &DataKey::BackupCodes(vault_id),
            VAULT_TTL_THRESHOLD,
            ttl,
        );
        // VaultCount is an incrementing generation ID and must be updated
        // only after the vault and its owner/beneficiary indexes are persisted.
        //
        // Ordering guarantee:
        //  1) Compute next ID from current vault count
        //  2) Persist the vault and owner/beneficiary indexes
        //  3) Persist VaultCount only after the vault is fully saved
        // If any prior call (save_vault/add_owner_vault_id/add_beneficiary_vault_id)
        // panics, VaultCount remains unchanged and consumers cannot observe
        // a hole in the sequence.
        let key = DataKey::VaultCount;
        env.storage().persistent().set(&key, &vault_id);
        env.storage()
            .persistent()
            .extend_ttl(&key, VAULT_TTL_THRESHOLD, VAULT_TTL_LEDGERS);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);

        Self::append_activity_log(&env, vault_id, "create_vault", &owner, "");
        // Store duplicate key to prevent duplicate creation
        env.storage().persistent().set(&dup_key, &vault_id);
        env.storage().persistent().extend_ttl(
            &dup_key,
            VAULT_TTL_THRESHOLD,
            vault_ttl_ledgers(check_in_interval),
        );
        // Issue #614: mint the vault's NFT proof to the owner.
        vault_nft::mint_for_vault(&env, vault_id, &owner);
        env.events().publish(
            (VAULT_CREATED_TOPIC,),
            (vault_id, owner, beneficiary, check_in_interval, timestamp),
        );
        Ok(vault_id)
    }

    /// Records a check-in to reset the vault's expiry timer.
    ///
    /// The caller must be the vault owner. This function resets the `last_check_in`
    /// timestamp, extending the vault's TTL.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::Paused` - If the contract is paused
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    pub fn check_in(
        env: Env,
        vault_id: u64,
        caller: Address,
        passkey_hash: BytesN<32>,
        nonce: u64,
    ) -> Result<(), ContractError> {
        if Self::load_paused(&env) {
            return Err(ContractError::Paused);
        }
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if vault.is_paused {
            return Err(ContractError::Paused);
        }
        let is_delegate =
            caller != vault.owner && Self::is_check_in_delegate(&env, vault_id, &caller);
        // Issue #557: a caller holding a valid, non-expired delegation for this specific
        // passkey may also check in on the owner's behalf. This is a separate, simpler
        // mechanism than the general check-in delegate list above and is not subject to
        // its nonce-replay protection, since the passkey hash itself is already validated
        // below via `validate_passkey_for_checkin`.
        let is_passkey_delegate = caller != vault.owner
            && !is_delegate
            && Self::is_valid_passkey_delegate(&env, vault_id, &passkey_hash, &caller);
        if caller != vault.owner && !is_delegate && !is_passkey_delegate {
            return Err(ContractError::NotOwner);
        }
        // Enforce per-delegation nonce to prevent replay attacks
        if is_delegate {
            let nonce_key = DataKey::DelegateNonce(vault_id, caller.clone());
            let expected: u64 = env.storage().persistent().get(&nonce_key).unwrap_or(0);
            if nonce != expected {
                return Err(ContractError::InvalidNonce);
            }
            env.storage().persistent().set(&nonce_key, &(expected + 1));
            let ttl = vault_ttl_ledgers(vault.check_in_interval);
            env.storage()
                .persistent()
                .extend_ttl(&nonce_key, VAULT_TTL_THRESHOLD, ttl);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }

        // Save original state for rollback on failure - Issue #391
        let original_last_check_in = vault.last_check_in;

        let now = env.ledger().timestamp();

        // Rate limiting: enforce minimum cooldown between check-ins
        let cooldown: u64 = env
            .storage()
            .instance()
            .get(&DataKey::MinCheckInCooldown)
            .unwrap_or(DEFAULT_MIN_CHECKIN_COOLDOWN);
        if cooldown > 0 {
            if let Some(last) = env
                .storage()
                .persistent()
                .get::<DataKey, u64>(&DataKey::LastCheckInTime(vault_id))
            {
                if now < last + cooldown {
                    return Err(ContractError::InvalidInterval);
                }
            }
        }

        // Issue #549: enforce passkey registration and expiry.
        Self::validate_passkey_for_checkin(&env, vault_id, &vault, &passkey_hash, now)?;

        vault.last_check_in = now;
        // Apply scheduled beneficiary rotation if effective timestamp has passed
        let rot_key = DataKey::BeneficiaryRotationSchedule(vault_id);
        if let Some(schedule) = env
            .storage()
            .persistent()
            .get::<DataKey, Vec<BeneficiaryRotationEntry>>(&rot_key)
        {
            // Find the latest entry whose effective_timestamp <= now
            let mut applied: Option<BeneficiaryRotationEntry> = None;
            for entry in schedule.iter() {
                if entry.effective_timestamp <= now
                    && applied.as_ref().is_none_or(|a: &BeneficiaryRotationEntry| {
                        entry.effective_timestamp > a.effective_timestamp
                    })
                {
                    applied = Some(entry.clone());
                }
            }
            if let Some(rotation) = applied {
                if !rotation.new_beneficiaries.is_empty() {
                    vault.beneficiaries = rotation.new_beneficiaries.clone();
                }
                env.events()
                    .publish((BEN_ROTATION_TOPIC, vault_id), rotation.effective_timestamp);
            }
        }

        // Inactivity penalty: deduct per missed check-in interval
        if let (Some(penalty_bps), Some(recipient)) = (
            vault.inactivity_penalty_bps,
            vault.penalty_recipient.clone(),
        ) {
            let elapsed = now.saturating_sub(original_last_check_in);
            let missed = (elapsed / vault.check_in_interval).saturating_sub(1);
            if missed > 0 && vault.balance > 0 {
                let penalty_per = vault.balance * (penalty_bps as i128) / 10_000;
                let total_penalty = (penalty_per * missed as i128).min(vault.balance);
                if total_penalty > 0 {
                    let token_client = token::Client::new(&env, &vault.token_address);
                    crate::aml::require_compliant(&env, &recipient);
                    token_client.transfer(
                        &env.current_contract_address(),
                        &recipient,
                        &total_penalty,
                    );
                    vault.balance -= total_penalty;
                    env.events().publish(
                        (INACTIVITY_PENALTY_TOPIC, vault_id),
                        (total_penalty, recipient),
                    );
                }
            }
        }

        // Cap TTL at max_ttl_seconds
        let max_ttl = Self::get_max_ttl_seconds(env.clone());
        let deadline = now + vault.check_in_interval;
        let max_deadline = now + max_ttl;
        if deadline > max_deadline {
            // Rollback on failure - Issue #391
            let _ = original_last_check_in;
            return Err(ContractError::MaxTtlExceeded);
        }

        // Attempt to save vault - if this fails, TTL is not extended
        Self::save_vault(&env, vault_id, &vault);
        let owner_ids = Self::load_owner_vault_ids(&env, &vault.owner);
        Self::save_owner_vault_ids(&env, &vault.owner, &owner_ids, vault.check_in_interval);

        // Log passkey usage - Issue #395
        Self::log_passkey_usage(&env, vault_id, &passkey_hash, now);
        // Issue #558: passkey audit trail
        Self::log_passkey_audit_entry(&env, vault_id, "use", &caller, &passkey_hash);

        // Persist last check-in time for rate limiting
        let lci_key = DataKey::LastCheckInTime(vault_id);
        let lci_ttl = vault_ttl_ledgers(vault.check_in_interval);
        env.storage().persistent().set(&lci_key, &now);
        env.storage()
            .persistent()
            .extend_ttl(&lci_key, VAULT_TTL_THRESHOLD, lci_ttl);

        // Issue #478: record history for adaptive interval
        Self::record_check_in_history(&env, vault_id, now);
        // Issue #479: update streak
        Self::update_check_in_streak(&env, vault_id, &vault, now);

        Self::log_audit_entry(&env, vault_id, "check_in", &caller, "");
        Self::append_activity_log(&env, vault_id, "check_in", &caller, "");
        // Reset countdown fired flags so thresholds fire again on the new cycle
        env.storage()
            .persistent()
            .remove(&DataKey::CountdownFired(vault_id));
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((CHECK_IN_TOPIC, vault_id), vault.last_check_in);
        Ok(())
    }
    ///
    /// Transfers tokens from the caller to the contract and increases the vault's balance.
    /// The vault must be in Locked status.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `from` - The address depositing funds (must authorize)
    /// * `amount` - Amount to deposit in stroops (1 XLM = 10,000,000 stroops)
    ///
    /// # Panics
    /// * Panics if the contract is paused
    /// * Panics if `amount` is not positive
    /// * Panics if the vault is not in Locked status
    pub fn deposit(env: Env, vault_id: u64, from: Address, amount: i128) {
        Self::assert_not_paused(&env);
        Self::require_initialized(&env);
        if amount <= 0 {
            panic_with_error!(&env, ContractError::InvalidAmount);
        }
        from.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if from != vault.owner {
            panic_with_error!(&env, ContractError::UnauthorizedDepositor);
        }
        Self::assert_not_blacklisted(&env, &from);
        if vault.is_paused {
            panic_with_error!(&env, ContractError::Paused);
        }
        // Issues #551 / #548: compliance screening and high-value KYC gate
        Self::assert_compliant(&env, &from);
        if let Err(e) = compliance::check_kyc_for_amount(&env, &from, amount) {
            panic_with_error!(&env, e);
        }
        if vault.status != ReleaseStatus::Locked {
            panic_with_error!(&env, ContractError::AlreadyReleased);
        }

        let now = env.ledger().timestamp();
        if now >= vault.last_check_in + vault.check_in_interval {
            panic_with_error!(&env, ContractError::VaultExpired);
        }

        // Check deposit limit - Issue #403
        if let Some(max_deposit) = vault.max_deposit_amount {
            let new_balance = vault
                .balance
                .checked_add(amount)
                .unwrap_or_else(|| panic_with_error!(&env, ContractError::BalanceOverflow));
            if new_balance > max_deposit {
                panic_with_error!(&env, ContractError::DepositLimitExceeded);
            }
        }

        // Use vault's token instead of default XLM
        let token_client = token::Client::new(&env, &vault.token_address);
        token_client.transfer(&from, &env.current_contract_address(), &amount);
        vault.balance = vault
            .balance
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(&env, ContractError::BalanceOverflow));
        Self::save_vault(&env, vault_id, &vault);
        // Issues #549 / #550: record for reporting and run threshold monitoring
        compliance::record_transaction(
            &env,
            compliance::TxKind::Deposit,
            vault_id,
            &from,
            &env.current_contract_address(),
            &vault.token_address,
            amount,
            &from,
        );
        Self::log_audit_entry(&env, vault_id, "deposit", &from, "");
        Self::append_activity_log(&env, vault_id, "deposit", &from, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((DEPOSIT_TOPIC, vault_id), (amount, vault.balance));
    }

    /// Deposits funds into multiple vaults in a single transfer.
    ///
    /// This is more efficient than calling `deposit` multiple times as it only
    /// requires one token transfer. All vaults must be in Locked status and not expired.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `from` - The address depositing funds (must authorize)
    /// * `deposit` - Vector of (vault_id, amount) pairs where amount is in stroops (1 XLM = 10,000,000 stroops)
    ///
    /// # Panics
    /// * Panics if the contract is paused
    /// * Panics if any amount is not positive
    /// * Panics if any vault is not in Locked status
    /// * Panics if any vault has expired
    /// * Panics if any vault uses a non-whitelisted token
    /// * Panics if the total amount overflows
    pub fn batch_deposit(env: Env, from: Address, deposits: Vec<(u64, i128)>) {
        Self::assert_not_paused(&env);
        from.require_auth();

        let mut validated = Vec::new(&env);
        let mut total_amount = 0i128;
        let default_token = Self::load_token(&env);

        for deposit in deposits.iter() {
            let (vault_id, amount) = deposit;
            if amount <= 0 {
                panic_with_error!(&env, ContractError::InvalidAmount);
            }

            let vault = Self::load_vault(&env, vault_id);
            if vault.status != ReleaseStatus::Locked {
                panic_with_error!(&env, ContractError::AlreadyReleased);
            }

            let now = env.ledger().timestamp();
            if now >= vault.last_check_in + vault.check_in_interval {
                panic_with_error!(&env, ContractError::VaultExpired);
            }

            // Issue #582: Validate token whitelist
            Self::assert_token_whitelisted(&env, &vault.token_address);

            total_amount = total_amount
                .checked_add(amount)
                .unwrap_or_else(|| panic_with_error!(&env, ContractError::InvalidAmount));
            validated.push_back((vault_id, vault, amount));
        }

        if total_amount == 0 {
            env.storage()
                .instance()
                .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
            return;
        }

        // Note: batch_deposit now requires all vaults to use the same token (default XLM)
        // For multi-token support, use individual deposit calls
        let token_client = token::Client::new(&env, &default_token);
        token_client.transfer(&from, &env.current_contract_address(), &total_amount);

        for validated_deposit in validated.iter() {
            let (vault_id, mut vault, amount) = validated_deposit;
            // Verify vault uses default token
            if vault.token_address != default_token {
                panic_with_error!(&env, ContractError::InvalidAmount);
            }
            vault.balance = vault
                .balance
                .checked_add(amount)
                .unwrap_or_else(|| panic_with_error!(&env, ContractError::BalanceOverflow));
            Self::save_vault(&env, vault_id, &vault);

            // Issue #582: Emit token whitelist validation event
            env.events().publish(
                (TOKEN_WHITELIST_VALIDATED_TOPIC, vault_id),
                (&vault.token_address, amount),
            );
        }
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
    }

    /// Records a withdrawal attempt (successful or failed) to the per-vault audit
    /// trail and emits the corresponding audit/failure events - Issue #569.
    fn record_withdrawal_audit(
        env: &Env,
        vault_id: u64,
        caller: &Address,
        amount: i128,
        success: bool,
        error_reason: &str,
    ) {
        let timestamp = env.ledger().timestamp();
        let audit_entry = WithdrawalAuditEntry {
            vault_id,
            caller: caller.clone(),
            amount,
            timestamp,
            success,
            error_reason: String::from_str(env, error_reason),
        };

        let key = DataKey::WithdrawalAuditLog(vault_id);
        let mut audit_log: Vec<WithdrawalAuditEntry> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| Vec::new(env));

        audit_log.push_back(audit_entry);

        let ttl = vault_ttl_ledgers(Self::load_vault(env, vault_id).check_in_interval);
        env.storage().persistent().set(&key, &audit_log);
        env.storage()
            .persistent()
            .extend_ttl(&key, VAULT_TTL_THRESHOLD, ttl);

        env.events().publish(
            (WITHDRAWAL_AUDIT_TOPIC, vault_id),
            (caller, amount, success, timestamp),
        );

        if !success {
            env.events().publish(
                (WITHDRAWAL_FAILED_TOPIC, vault_id),
                (caller, amount, String::from_str(env, error_reason)),
            );
        }
    }

    /// Owner withdraws from the vault.
    ///
    /// This function is owner-only and is unaffected by any multi-beneficiary
    /// split configured via `set_beneficiaries`. Beneficiary splits only apply
    /// during `trigger_release` and `partial_release`; `withdraw` always sends
    /// funds directly back to the vault owner regardless of the beneficiaries list.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `amount` - Amount to withdraw in stroops (1 XLM = 10,000,000 stroops)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::Paused` - If the contract is paused
    /// * `ContractError::InvalidAmount` - If amount is not positive
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InsufficientBalance` - If vault balance is less than amount
    pub fn withdraw(
        env: Env,
        vault_id: u64,
        caller: Address,
        amount: i128,
    ) -> Result<(), ContractError> {
        if Self::load_paused(&env) {
            let _timestamp = env.ledger().timestamp();
            Self::record_withdrawal_audit(
                &env,
                vault_id,
                &caller,
                amount,
                false,
                "Contract paused",
            );
            return Err(ContractError::Paused);
        }
        if amount <= 0 {
            let _timestamp = env.ledger().timestamp();
            Self::record_withdrawal_audit(&env, vault_id, &caller, amount, false, "Invalid amount");
            return Err(ContractError::InvalidAmount);
        }
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if vault.is_paused {
            Self::record_withdrawal_audit(&env, vault_id, &caller, amount, false, "Vault paused");
            return Err(ContractError::Paused);
        }
        if caller != vault.owner {
            Self::record_withdrawal_audit(&env, vault_id, &caller, amount, false, "Not owner");
            return Err(ContractError::NotOwner);
        }
        if vault.status == ReleaseStatus::EmergencyFrozen {
            Self::record_withdrawal_audit(&env, vault_id, &caller, amount, false, "Vault frozen");
            return Err(ContractError::VaultFrozen);
        }
        if vault.status != ReleaseStatus::Locked {
            Self::record_withdrawal_audit(
                &env,
                vault_id,
                &caller,
                amount,
                false,
                "Vault already released",
            );
            return Err(ContractError::AlreadyReleased);
        }
        if vault.owner == env.current_contract_address() {
            Self::record_withdrawal_audit(
                &env,
                vault_id,
                &caller,
                amount,
                false,
                "Invalid withdraw destination",
            );
            return Err(ContractError::InvalidWithdrawDestination);
        }
        if vault.balance < amount {
            Self::record_withdrawal_audit(
                &env,
                vault_id,
                &caller,
                amount,
                false,
                "Insufficient balance",
            );
            return Err(ContractError::InsufficientBalance);
        }

        // Check withdrawal approval threshold - Issue #404
        if let Some(threshold) = vault.withdrawal_approval_threshold {
            if amount > threshold {
                Self::record_withdrawal_audit(
                    &env,
                    vault_id,
                    &caller,
                    amount,
                    false,
                    "Withdrawal not approved",
                );
                return Err(ContractError::WithdrawalNotApproved);
            }
        }

        // Check withdrawal limits - Issue #566
        Self::check_withdrawal_limits(&env, vault_id, amount)?;

        // Check whitelist - Issue #567
        if !Self::is_whitelisted(&env, vault_id, &vault.owner) {
            return Err(ContractError::WithdrawalDestinationNotWhitelisted);
        }

        // Issues #551 / #548: compliance screening and high-value KYC gate
        if let Err(e) = compliance::check_address(&env, &vault.owner)
            .and_then(|()| compliance::check_kyc_for_amount(&env, &vault.owner, amount))
        {
            Self::record_withdrawal_audit(
                &env,
                vault_id,
                &caller,
                amount,
                false,
                "Compliance check failed",
            );
            return Err(e);
        }

        let token_client = token::Client::new(&env, &vault.token_address);
        token_client.transfer(&env.current_contract_address(), &vault.owner, &amount);
        vault.balance -= amount;

        // Issues #549 / #550: record for reporting and run threshold monitoring
        compliance::record_transaction(
            &env,
            compliance::TxKind::Withdrawal,
            vault_id,
            &env.current_contract_address(),
            &vault.owner,
            &vault.token_address,
            amount,
            &vault.owner,
        );

        // Record withdrawal for reversal - Issue #568 (grace period: 24 hours)
        Self::record_withdrawal_for_reversal(&env, vault_id, amount, 86_400);

        Self::save_vault(&env, vault_id, &vault);
        Self::log_audit_entry(&env, vault_id, "withdraw", &caller, "");
        Self::append_activity_log(&env, vault_id, "withdraw", &caller, "");

        // Issue #569: Record successful withdrawal in audit trail
        Self::record_withdrawal_audit(&env, vault_id, &caller, amount, true, "");

        // Issue #571: Emit withdrawal notification event
        env.events().publish(
            (WITHDRAWAL_NOTIF_TOPIC, vault_id),
            (&caller, amount, env.ledger().timestamp()),
        );

        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((WITHDRAW_TOPIC, vault_id), (amount, vault.balance));
        Ok(())
    }

    /// Updates the check-in interval for a vault.
    ///
    /// The new interval must be within the configured min/max bounds.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `new_interval` - New interval in seconds (must be > 0)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::Paused` - If the contract is paused
    /// * `ContractError::InvalidInterval` - If new_interval is 0
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::IntervalTooLow` - If new_interval is below minimum
    /// * `ContractError::IntervalTooHigh` - If new_interval exceeds maximum
    pub fn update_check_in_interval(
        env: Env,
        vault_id: u64,
        new_interval: u64,
    ) -> Result<(), ContractError> {
        if Self::load_paused(&env) {
            return Err(ContractError::Paused);
        }
        if new_interval == 0 {
            return Err(ContractError::InvalidInterval);
        }
        Self::assert_interval_in_bounds(&env, new_interval);
        let mut vault = Self::load_vault(&env, vault_id);
        vault.owner.require_auth();
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        let old_interval = vault.check_in_interval;
        vault.check_in_interval = new_interval;
        vault.last_check_in = env.ledger().timestamp();
        Self::save_vault(&env, vault_id, &vault);
        // Explicitly re-extend the vault's persistent TTL using the new (potentially
        // longer) interval so storage outlives the updated check-in deadline.
        let new_ttl = vault_ttl_ledgers(new_interval);
        env.storage().persistent().extend_ttl(
            &DataKey::Vault(vault_id),
            VAULT_TTL_THRESHOLD,
            new_ttl,
        );
        Self::log_audit_entry(&env, vault_id, "update_check_in_interval", &vault.owner, "");
        Self::append_activity_log(&env, vault_id, "update_check_in_interval", &vault.owner, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (UPDATE_INTERVAL_TOPIC, vault_id),
            (old_interval, new_interval),
        );
        Ok(())
    }

    /// Cancels a vault and refunds the balance to the owner.
    ///
    /// This permanently marks the vault as Cancelled and transfers any
    /// remaining balance back to the owner.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::Paused` - If the contract is paused
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    pub fn cancel_vault(env: Env, vault_id: u64, caller: Address) -> Result<(), ContractError> {
        if Self::load_paused(&env) {
            return Err(ContractError::Paused);
        }
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status == ReleaseStatus::EmergencyFrozen {
            return Err(ContractError::VaultFrozen);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        // If multi-sig is configured, require proposal instead
        if env
            .storage()
            .persistent()
            .has(&DataKey::MultiSigConfig(vault_id))
        {
            return Err(ContractError::MultiSigRequired);
        }
        let refund_amount = vault.balance;
        if refund_amount > 0 {
            let token_client = token::Client::new(&env, &vault.token_address);
            token_client.transfer(
                &env.current_contract_address(),
                &vault.owner,
                &refund_amount,
            );
        }
        let mut v = vault.clone();
        v.balance = 0;
        v.status = ReleaseStatus::Cancelled;
        Self::save_vault(&env, vault_id, &v);
        Self::remove_owner_vault_id(&env, &v.owner, vault_id, v.check_in_interval);
        Self::remove_beneficiary_vault_id(&env, &v.beneficiary, vault_id, v.check_in_interval);
        // Remove duplicate key so the same parameters can be reused
        let dup_key =
            DataKey::VaultDuplicate(v.owner.clone(), v.beneficiary.clone(), v.check_in_interval);
        env.storage().persistent().remove(&dup_key);
        Self::record_state_transition(
            &env,
            vault_id,
            ReleaseStatus::Locked,
            ReleaseStatus::Cancelled,
            &caller,
        );
        Self::log_audit_entry(&env, vault_id, "cancel_vault", &caller, "");
        Self::append_activity_log(&env, vault_id, "cancel_vault", &caller, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((CANCEL_TOPIC, vault_id), (v.owner, refund_amount));
        Ok(())
    }

    /// Initiates a vault ownership transfer to a new address.
    ///
    /// This is step 1 of a 2-step ownership transfer with a 24-hour time-lock.
    /// The new owner must call `accept_ownership_transfer` after the time-lock
    /// expires to complete the transfer. The request expires after 7 days if
    /// not accepted.
    ///
    /// Only one pending transfer can exist per vault at a time. Calling this
    /// again replaces any existing pending request.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The current owner (must authorize)
    /// * `new_owner` - The proposed new owner address
    ///
    /// # Returns
    /// `Ok(unlocks_at)` — the timestamp when the new owner may accept
    ///
    /// # Errors
    /// * `ContractError::Paused` - If the contract is paused
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InvalidBeneficiary` - If new_owner equals the vault beneficiary
    pub fn initiate_ownership_transfer(
        env: Env,
        vault_id: u64,
        caller: Address,
        new_owner: Address,
    ) -> Result<u64, ContractError> {
        if Self::load_paused(&env) {
            return Err(ContractError::Paused);
        }
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        if new_owner == vault.beneficiary {
            return Err(ContractError::InvalidBeneficiary);
        }
        if new_owner == vault.owner {
            return Err(ContractError::AlreadyOwner);
        }

        let now = env.ledger().timestamp();
        let unlocks_at = now + OWNERSHIP_TRANSFER_TIMELOCK;
        let expires_at = now + OWNERSHIP_TRANSFER_EXPIRY;

        let request = OwnershipTransferRequest {
            new_owner: new_owner.clone(),
            initiated_at: now,
            unlocks_at,
            expires_at,
        };
        let key = DataKey::PendingOwnership(vault_id);
        env.storage().persistent().set(&key, &request);
        env.storage().persistent().extend_ttl(
            &key,
            VAULT_TTL_THRESHOLD,
            vault_ttl_ledgers(vault.check_in_interval),
        );

        Self::log_audit_entry(&env, vault_id, "initiate_ownership_transfer", &caller, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (OWNERSHIP_INITIATED_TOPIC, vault_id),
            (caller, new_owner, unlocks_at),
        );
        Ok(unlocks_at)
    }

    /// Accepts a pending ownership transfer (step 2).
    ///
    /// The new owner calls this after the 24-hour time-lock has passed.
    /// On success, vault ownership is transferred immediately.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `new_owner` - The new owner accepting the transfer (must authorize)
    ///
    /// # Returns
    /// `Ok(())` on success
    ///
    /// # Errors
    /// * `ContractError::Paused` - If the contract is paused
    /// * `ContractError::NoPendingOwnershipTransfer` - If no pending request exists
    /// * `ContractError::NotOwner` - If caller is not the designated new owner
    /// * `ContractError::OwnershipTransferTimeLocked` - If the time-lock has not yet elapsed
    /// * `ContractError::OwnershipTransferExpired` - If the request has expired
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    pub fn accept_ownership_transfer(
        env: Env,
        vault_id: u64,
        new_owner: Address,
    ) -> Result<(), ContractError> {
        if Self::load_paused(&env) {
            return Err(ContractError::Paused);
        }
        new_owner.require_auth();

        let key = DataKey::PendingOwnership(vault_id);
        let request = env
            .storage()
            .persistent()
            .get::<DataKey, OwnershipTransferRequest>(&key)
            .ok_or(ContractError::NoPendingOwnershipTransfer)?;

        if new_owner != request.new_owner {
            return Err(ContractError::NotOwner);
        }

        let now = env.ledger().timestamp();
        if now < request.unlocks_at {
            return Err(ContractError::OwnershipTransferTimeLocked);
        }
        if now > request.expires_at {
            return Err(ContractError::OwnershipTransferExpired);
        }

        let mut vault = Self::load_vault(&env, vault_id);
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }

        let old_owner = vault.owner.clone();
        if old_owner != new_owner {
            Self::remove_owner_vault_id(&env, &old_owner, vault_id, vault.check_in_interval);
            Self::add_owner_vault_id(&env, &new_owner, vault_id, vault.check_in_interval);
        }
        vault.owner = new_owner.clone();
        Self::save_vault(&env, vault_id, &vault);

        // Clear the pending request
        env.storage().persistent().remove(&key);

        Self::log_audit_entry(&env, vault_id, "accept_ownership_transfer", &new_owner, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (OWNERSHIP_ACCEPTED_TOPIC, vault_id),
            (old_owner.clone(), new_owner.clone()),
        );
        // Backwards-compatible event for consumers watching OWNERSHIP_TOPIC
        env.events()
            .publish((OWNERSHIP_TOPIC, vault_id), (old_owner, new_owner));
        Ok(())
    }

    /// Cancels a pending ownership transfer.
    ///
    /// Only the current vault owner can cancel. This removes the pending request
    /// and the proposed new owner can no longer accept.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The current owner (must authorize)
    ///
    /// # Returns
    /// `Ok(())` on success
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::NoPendingOwnershipTransfer` - If no pending request exists
    pub fn cancel_ownership_transfer(
        env: Env,
        vault_id: u64,
        caller: Address,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);

        let key = DataKey::PendingOwnership(vault_id);
        if !env.storage().persistent().has(&key) {
            return Err(ContractError::NoPendingOwnershipTransfer);
        }
        let request = env
            .storage()
            .persistent()
            .get::<DataKey, OwnershipTransferRequest>(&key)
            .ok_or(ContractError::NoPendingOwnershipTransfer)?;

        let reason = if caller == vault.owner {
            String::from_str(&env, "cancelled")
        } else if caller == request.new_owner {
            String::from_str(&env, "declined")
        } else {
            return Err(ContractError::NotOwner);
        };

        let cancelled_new_owner = request.new_owner.clone();
        env.storage().persistent().remove(&key);

        Self::log_audit_entry(&env, vault_id, "cancel_ownership_transfer", &caller, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (OWNERSHIP_CANCELLED_TOPIC, vault_id),
            (caller, cancelled_new_owner, reason),
        );
        Ok(())
    }

    /// Expires a stale ownership transfer request after the 7-day expiry window.
    ///
    /// Callable by anyone once the request has passed its `expires_at` timestamp.
    /// Emits `OWNERSHIP_TRANSFER_EXPIRED_TOPIC` and removes the pending request.
    pub fn expire_ownership_transfer(env: Env, vault_id: u64) -> Result<(), ContractError> {
        let key = DataKey::PendingOwnership(vault_id);
        let request = env
            .storage()
            .persistent()
            .get::<DataKey, OwnershipTransferRequest>(&key)
            .ok_or(ContractError::NoPendingOwnershipTransfer)?;

        if env.ledger().timestamp() <= request.expires_at {
            return Err(ContractError::NotExpired);
        }

        env.storage().persistent().remove(&key);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (OWNERSHIP_TRANSFER_EXPIRED_TOPIC, vault_id),
            (request.new_owner,),
        );
        Ok(())
    }

    /// Sets custom metadata for a vault (max 2KB).
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    /// * `metadata` - Custom metadata as bytes (max 2KB)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InvalidAmount` - If metadata exceeds 2KB
    pub fn set_vault_metadata(
        env: Env,
        vault_id: u64,
        caller: Address,
        metadata: Bytes,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        if metadata.len() > MAX_CUSTOM_METADATA_LEN {
            return Err(ContractError::InvalidAmount);
        }
        Self::require_utf8_metadata_bytes(&env, &metadata)?;
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        // Append to custom metadata history (limit to last 100 entries)
        let key = DataKey::CustomMetadataHistory(vault_id);
        let mut history: Vec<CustomMetadataEntry> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| Vec::new(&env));

        let now = env.ledger().timestamp();
        history.push_back(CustomMetadataEntry {
            metadata: metadata.clone(),
            timestamp: now,
        });

        // Trim to last 100 entries if necessary
        if history.len() > 100 {
            let total = history.len();
            let start = total - 100;
            let mut trimmed: Vec<CustomMetadataEntry> = Vec::new(&env);
            for i in start..total {
                trimmed.push_back(history.get(i).unwrap());
            }
            let ttl = vault_ttl_ledgers(vault.check_in_interval);
            env.storage().persistent().set(&key, &trimmed);
            env.storage()
                .persistent()
                .extend_ttl(&key, VAULT_TTL_THRESHOLD, ttl);
        } else {
            let ttl = vault_ttl_ledgers(vault.check_in_interval);
            env.storage().persistent().set(&key, &history);
            env.storage()
                .persistent()
                .extend_ttl(&key, VAULT_TTL_THRESHOLD, ttl);
        }

        vault.custom_metadata = metadata.clone();
        Self::save_vault(&env, vault_id, &vault);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((SET_METADATA_TOPIC, vault_id), metadata);
        Ok(())
    }

    /// Pauses a vault, preventing all operations until resumed.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    pub fn pause_vault(env: Env, vault_id: u64, caller: Address) -> Result<(), ContractError> {
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        vault.is_paused = true;
        Self::save_vault(&env, vault_id, &vault);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish((PAUSE_VAULT_TOPIC, vault_id), true);
        Ok(())
    }

    /// Resumes a paused vault, allowing operations to resume.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    pub fn resume_vault(env: Env, vault_id: u64, caller: Address) -> Result<(), ContractError> {
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        vault.is_paused = false;
        Self::save_vault(&env, vault_id, &vault);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish((RESUME_VAULT_TOPIC, vault_id), false);
        Ok(())
    }

    /// Creates a new vault from inherited funds (beneficiary-only).
    ///
    /// The beneficiary of a released vault can create a new vault with the inherited funds,
    /// establishing an inheritance chain for multi-generational wealth transfer.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `parent_vault_id` - The ID of the parent vault (must be released)
    /// * `caller` - The address of the caller (must be the beneficiary of parent vault)
    /// * `new_beneficiary` - The beneficiary for the new vault
    /// * `check_in_interval` - Check-in interval for the new vault
    /// * `token_address` - Optional token address for the new vault
    ///
    /// # Returns
    /// The ID of the newly created vault
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the beneficiary of parent vault
    /// * `ContractError::NotExpired` - If parent vault is not released
    /// * `ContractError::InvalidInterval` - If check_in_interval is invalid
    pub fn create_vault_from_inheritance(
        env: Env,
        parent_vault_id: u64,
        caller: Address,
        new_beneficiary: Address,
        check_in_interval: u64,
        token_address: Option<Address>,
    ) -> u64 {
        caller.require_auth();
        Self::require_initialized(&env);

        let parent_vault = Self::load_vault(&env, parent_vault_id);
        if caller != parent_vault.beneficiary {
            panic_with_error!(&env, ContractError::NotOwner);
        }
        if parent_vault.status != ReleaseStatus::Released {
            panic_with_error!(&env, ContractError::NotExpired);
        }
        if check_in_interval == 0 {
            panic_with_error!(&env, ContractError::InvalidInterval);
        }
        Self::assert_interval_in_bounds(&env, check_in_interval);
        if caller == new_beneficiary {
            panic_with_error!(&env, ContractError::InvalidBeneficiary);
        }

        let vault_token = match token_address {
            Some(addr) => {
                Self::assert_token_whitelisted(&env, &addr);
                addr
            }
            None => Self::load_token(&env),
        };

        let vault_id = Self::vault_count(env.clone()) + 1;
        let timestamp = env.ledger().timestamp();
        let metadata = String::from_str(&env, "");
        let new_vault = Vault {
            owner: caller.clone(),
            beneficiary: new_beneficiary.clone(),
            balance: 0,
            check_in_interval,
            last_check_in: timestamp,
            created_at: timestamp,
            status: ReleaseStatus::Locked,
            beneficiaries: Vec::new(&env),
            metadata,
            token_address: vault_token,
            custom_metadata: Bytes::new(&env),
            is_paused: false,
            release_condition: ReleaseCondition::TTLExpiry,
            parent_vault_id: Some(parent_vault_id),
            passkey_hash: None,
            max_deposit_amount: None,
            withdrawal_approval_threshold: None,
            spending_limit: None,
            burn_percentage: 0,
            inactivity_penalty_bps: None,
            penalty_recipient: None,
        };

        Self::save_vault(&env, vault_id, &new_vault);
        Self::add_owner_vault_id(&env, &caller, vault_id, check_in_interval);
        Self::add_beneficiary_vault_id(&env, &new_beneficiary, vault_id, check_in_interval);

        let key = DataKey::VaultCount;
        env.storage().persistent().set(&key, &vault_id);
        env.storage()
            .persistent()
            .extend_ttl(&key, VAULT_TTL_THRESHOLD, VAULT_TTL_LEDGERS);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);

        env.events().publish(
            (INHERITANCE_TOPIC,),
            (
                parent_vault_id,
                vault_id,
                caller,
                new_beneficiary,
                check_in_interval,
            ),
        );
        vault_id
    }

    /// Restores an archived vault's persistent storage entry by re-extending its TTL.
    ///
    /// Soroban archives persistent entries when their TTL expires. The vault owner
    /// or contract admin can restore the entry directly; `trigger_release` also
    /// attempts restoration internally.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault to restore
    /// * `caller` - Must be the vault owner or contract admin
    ///
    /// # Panics
    /// Panics if the caller is not the vault owner or admin, or the vault does
    /// not exist (was never created or has been permanently deleted).
    pub fn restore_vault(env: Env, vault_id: u64, caller: Address) {
        caller.require_auth();
        let admin = Self::load_admin(&env);
        // Extending TTL on an archived entry restores it. If the entry no longer
        // exists at all, load_vault will panic with VaultNotFound. Re-saving also
        // re-materializes a compressed vault (Issue #558) and extends its TTL.
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner && caller != admin {
            panic_with_error!(&env, ContractError::NotOwner);
        }
        Self::save_vault(&env, vault_id, &vault);
        // Clear any stale archived-info snapshot now that the vault is live again.
        env.storage()
            .persistent()
            .remove(&DataKey::ArchivedVault(vault_id));
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((RESTORE_VAULT_TOPIC, vault_id), vault_id);
    }

    /// Internal helper: if an archived-info snapshot exists for the vault, restore
    /// the vault entry's TTL so `load_vault` can succeed in `trigger_release`.
    fn try_restore_archived_vault(env: &Env, vault_id: u64) {
        // Only attempt restoration if a snapshot is present (vault may be archived).
        if env
            .storage()
            .persistent()
            .has(&DataKey::ArchivedVault(vault_id))
        {
            let key = DataKey::Vault(vault_id);
            if let Some(vault) = env.storage().persistent().get::<DataKey, Vault>(&key) {
                let ttl = vault_ttl_ledgers(vault.check_in_interval);
                env.storage()
                    .persistent()
                    .extend_ttl(&key, VAULT_TTL_THRESHOLD, ttl);
                env.storage()
                    .persistent()
                    .remove(&DataKey::ArchivedVault(vault_id));
                env.events()
                    .publish((RESTORE_VAULT_TOPIC, vault_id), vault_id);
            }
        }
    }

    #[allow(dead_code)]
    fn extend_vault_ttl(env: &Env, vault_id: u64, check_in_interval: u64) {
        let key = DataKey::Vault(vault_id);
        let ttl = vault_ttl_ledgers(check_in_interval);
        env.storage()
            .persistent()
            .extend_ttl(&key, VAULT_TTL_THRESHOLD, ttl);
    }

    /// Transfers vault ownership immediately (single-step, backwards-compatible).
    pub fn transfer_ownership(
        env: Env,
        vault_id: u64,
        caller: Address,
        new_owner: Address,
    ) -> Result<(), ContractError> {
        if Self::load_paused(&env) {
            return Err(ContractError::Paused);
        }
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        if new_owner == vault.beneficiary {
            return Err(ContractError::InvalidBeneficiary);
        }
        let old_owner = vault.owner.clone();
        if old_owner != new_owner {
            Self::remove_owner_vault_id(&env, &old_owner, vault_id, vault.check_in_interval);
            Self::add_owner_vault_id(&env, &new_owner, vault_id, vault.check_in_interval);
        }
        vault.owner = new_owner.clone();
        Self::save_vault(&env, vault_id, &vault);
        Self::log_audit_entry(&env, vault_id, "transfer_ownership", &caller, "");
        Self::append_activity_log(&env, vault_id, "transfer_ownership", &caller, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((OWNERSHIP_TOPIC, vault_id), (old_owner, new_owner));
        Ok(())
    }

    /// Allows the vault owner to accelerate TTL decay, making the vault expire sooner.
    ///
    /// Reduces `last_check_in` by `accelerate_by_seconds`, moving the expiry deadline
    /// forward. Capped at `MAX_ACCELERATE_SECONDS` (30 days) per call. Cannot push
    /// the deadline to the current time or past (must leave ≥ 1 second remaining).
    ///
    /// # Arguments
    /// * `vault_id`              - The vault to accelerate
    /// * `caller`                - Must be the vault owner
    /// * `accelerate_by_seconds` - Seconds to shorten the remaining TTL by
    ///
    /// # Errors
    /// * `Paused`                    - contract is paused
    /// * `NotOwner`                  - caller is not vault owner
    /// * `AlreadyReleased`           - vault is not Locked
    /// * `InvalidAmount`             - accelerate_by_seconds is 0 or exceeds cap
    /// * `InsufficientTtlToAccelerate` - would push expiry to now or past
    pub fn accelerate_ttl_decay(
        env: Env,
        vault_id: u64,
        caller: Address,
        accelerate_by_seconds: u64,
    ) -> Result<(), ContractError> {
        if Self::load_paused(&env) {
            return Err(ContractError::Paused);
        }
        caller.require_auth();
        if accelerate_by_seconds == 0 || accelerate_by_seconds > MAX_ACCELERATE_SECONDS {
            return Err(ContractError::InvalidAmount);
        }
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        let now = env.ledger().timestamp();
        let current_deadline = vault.last_check_in + vault.check_in_interval;
        let remaining = current_deadline.saturating_sub(now);
        // Must leave at least 1 second of TTL remaining
        if remaining <= accelerate_by_seconds {
            return Err(ContractError::InsufficientTtlToAccelerate);
        }
        vault.last_check_in = vault.last_check_in.saturating_sub(accelerate_by_seconds);
        Self::save_vault(&env, vault_id, &vault);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (TTL_ACCELERATE_TOPIC, vault_id),
            (accelerate_by_seconds, remaining - accelerate_by_seconds),
        );
        Ok(())
    }

    /// Legacy API for check-ins that previously accepted geographic metadata.
    ///
    /// Delegates to `check_in` for vault validation. Geographic arguments are
    /// retained for compatibility but ignored because on-chain storage and
    /// events are public.
    ///
    /// # Arguments
    /// * `vault_id`        - The vault to check in
    /// * `caller`          - Must be the vault owner
    /// * `passkey_hash`    - Passkey used for this check-in
    /// * Geographic arguments are ignored and are not stored or emitted.
    ///
    /// # Errors
    /// Same as `check_in`.
    pub fn check_in_with_geo(
        env: Env,
        vault_id: u64,
        caller: Address,
        passkey_hash: BytesN<32>,
        _latitude_micro: i64,
        _longitude_micro: i64,
        _country_code: String,
    ) -> Result<(), ContractError> {
        let actor = caller.clone();
        Self::check_in(env.clone(), vault_id, caller, passkey_hash, 0)?;
        env.storage()
            .persistent()
            .remove(&DataKey::CheckInGeoLog(vault_id));
        crate::state_events::emit_state_changed(&env, Some(vault_id), Some(actor), "geo_checkin_log");
        Ok(())
    }
}
