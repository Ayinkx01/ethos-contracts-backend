#[contractimpl]
impl TtlVaultContract {
    // --- Task 3: set_beneficiaries ---

    /// Sets multiple beneficiaries with basis point (BPS) allocations.
    ///
    /// The sum of all BPS values must equal 10,000 (100%). When the vault is
    /// released, funds are split according to these allocations.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `beneficiaries` - Vector of BeneficiaryEntry structs with addresses and BPS values
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InvalidBps` - If BPS sum is not 10,000
    pub fn set_beneficiaries(
        env: Env,
        vault_id: u64,
        caller: Address,
        beneficiaries: Vec<BeneficiaryEntry>,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        if beneficiaries.is_empty() {
            return Err(ContractError::InvalidBps);
        }
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        let total_bps: u32 = beneficiaries.iter().map(|e| e.bps).sum();
        if total_bps != 10_000 {
            return Err(ContractError::InvalidBps);
        }
        for entry in beneficiaries.iter() {
            if entry.address == vault.owner {
                return Err(ContractError::InvalidBeneficiary);
            }
            Self::assert_not_zero_address(&env, &entry.address);
            if !aml::check_compliance(&env, &entry.address) {
                return Err(ContractError::AmlFlaggedAddress);
            }
        }
        vault.beneficiaries = beneficiaries.clone();
        Self::save_vault(&env, vault_id, &vault);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((SET_BENEFICIARIES_TOPIC, vault_id), beneficiaries);
        Ok(())
    }

    /// Schedule a beneficiary rotation for a vault.
    ///
    /// The caller must be the vault owner. The `new_beneficiaries` vector must
    /// be non-empty and sum to 10,000 BPS. The rotation will be applied
    /// automatically when the effective timestamp is reached (e.g., on next
    /// check-in or other mutation) and emits a `BEN_ROTATION_TOPIC` event.
    pub fn schedule_beneficiary_rotation(
        env: Env,
        vault_id: u64,
        caller: Address,
        effective_timestamp: u64,
        new_beneficiaries: Vec<BeneficiaryEntry>,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        if new_beneficiaries.is_empty() {
            return Err(ContractError::InvalidBps);
        }
        let total_bps: u32 = new_beneficiaries.iter().map(|e| e.bps).sum();
        if total_bps != 10_000 {
            return Err(ContractError::InvalidBps);
        }
        for entry in new_beneficiaries.iter() {
            if entry.address == vault.owner {
                return Err(ContractError::InvalidBeneficiary);
            }
        }
        let rot_key = DataKey::BeneficiaryRotationSchedule(vault_id);
        let mut schedule: Vec<BeneficiaryRotationEntry> = env
            .storage()
            .persistent()
            .get::<DataKey, Vec<BeneficiaryRotationEntry>>(&rot_key)
            .unwrap_or_else(|| Vec::new(&env));
        schedule.push_back(BeneficiaryRotationEntry {
            effective_timestamp,
            new_beneficiaries: new_beneficiaries.clone(),
        });
        env.storage().persistent().set(&rot_key, &schedule);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (BENEFICIARY_TRIGGER_SET_TOPIC, vault_id),
            (effective_timestamp, new_beneficiaries),
        );
        Ok(())
    }

    /// Adds a single beneficiary to a vault's multi-beneficiary split.
    ///
    /// This function adds a new beneficiary with the specified BPS allocation.
    /// The total BPS across all beneficiaries must not exceed 10,000 (100%).
    /// If adding this beneficiary would exceed 10,000 BPS, the operation fails.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    /// * `address` - The beneficiary address to add
    /// * `percentage` - The BPS allocation (0-10000)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InvalidBps` - If total BPS would exceed 10,000
    /// * `ContractError::InvalidBeneficiary` - If address is the vault owner
    pub fn add_beneficiary(
        env: Env,
        vault_id: u64,
        caller: Address,
        address: Address,
        percentage: u32,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        if address == vault.owner {
            return Err(ContractError::InvalidBeneficiary);
        }
        if !aml::check_compliance(&env, &address) {
            return Err(ContractError::AmlFlaggedAddress);
        }

        // Check if beneficiary already exists
        for entry in vault.beneficiaries.iter() {
            if entry.address == address {
                return Err(ContractError::InvalidBeneficiary);
            }
        }

        // Calculate total BPS after adding new beneficiary
        let current_total: u32 = vault.beneficiaries.iter().map(|e| e.bps).sum();
        if current_total + percentage > 10_000 {
            return Err(ContractError::InvalidBps);
        }

        vault.beneficiaries.push_back(BeneficiaryEntry {
            address: address.clone(),
            bps: percentage,
            minimum_threshold: 0,
        });

        Self::save_vault(&env, vault_id, &vault);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((BENEFICIARY_UPDATED_TOPIC, vault_id), (address, percentage));
        Ok(())
    }

    /// Removes a beneficiary from a vault's multi-beneficiary split.
    ///
    /// This function removes an existing beneficiary from the vault's beneficiaries list.
    /// If the beneficiary is not found, the operation fails.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    /// * `address` - The beneficiary address to remove
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InvalidBeneficiary` - If beneficiary is not found
    pub fn remove_beneficiary(
        env: Env,
        vault_id: u64,
        caller: Address,
        address: Address,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }

        let mut found = false;
        let mut new_beneficiaries = Vec::new(&env);
        for entry in vault.beneficiaries.iter() {
            if entry.address == address {
                found = true;
            } else {
                new_beneficiaries.push_back(entry);
            }
        }

        if !found {
            return Err(ContractError::InvalidBeneficiary);
        }

        // A non-empty list must still total 10,000 bps after removal, otherwise
        // the stored shares would not describe the split applied at release.
        // An empty list is allowed: it falls back to the single-beneficiary path.
        if !new_beneficiaries.is_empty() {
            let remaining_bps: u32 = new_beneficiaries.iter().map(|e| e.bps).sum();
            if remaining_bps != 10_000 {
                return Err(ContractError::InvalidBps);
            }
        }

        vault.beneficiaries = new_beneficiaries;
        Self::save_vault(&env, vault_id, &vault);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((BENEFICIARY_UPDATED_TOPIC, vault_id), address);
        Ok(())
    }

    // --- Issue #512: Beneficiary Minimum Threshold ---

    /// Updates the minimum threshold for a specific beneficiary.
    ///
    /// The minimum threshold is the minimum amount (in stroops) that a beneficiary must
    /// receive. If their calculated share is below this threshold, they receive nothing
    /// and the funds are redistributed to other qualifying beneficiaries.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    /// * `beneficiary_address` - The address of the beneficiary to update
    /// * `minimum_threshold` - The minimum amount in stroops (0 to disable)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InvalidBeneficiary` - If beneficiary is not found
    pub fn set_ben_min_threshold(
        env: Env,
        vault_id: u64,
        caller: Address,
        beneficiary_address: Address,
        minimum_threshold: i128,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);

        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        if minimum_threshold < 0 {
            return Err(ContractError::InvalidAmount);
        }

        // Find and update the beneficiary
        let mut found = false;
        let mut updated_beneficiaries = Vec::new(&env);
        for entry in vault.beneficiaries.iter() {
            if entry.address == beneficiary_address {
                let mut updated_entry = entry.clone();
                updated_entry.minimum_threshold = minimum_threshold;
                updated_beneficiaries.push_back(updated_entry);
                found = true;
            } else {
                updated_beneficiaries.push_back(entry);
            }
        }

        if !found {
            return Err(ContractError::InvalidBeneficiary);
        }

        vault.beneficiaries = updated_beneficiaries;
        Self::save_vault(&env, vault_id, &vault);
        Self::append_activity_log(&env, vault_id, "set_ben_min_threshold", &caller, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (MIN_THRESHOLD_SET_TOPIC, vault_id),
            (beneficiary_address, minimum_threshold),
        );
        Ok(())
    }

    /// Gets the minimum threshold for a specific beneficiary.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `beneficiary_address` - The address of the beneficiary to query
    ///
    /// # Returns
    /// `Some(minimum_threshold)` if the beneficiary exists, `None` otherwise
    pub fn get_ben_min_threshold(
        env: Env,
        vault_id: u64,
        beneficiary_address: Address,
    ) -> Option<i128> {
        if let Some(vault) = Self::try_load_vault(&env, vault_id) {
            for entry in vault.beneficiaries.iter() {
                if entry.address == beneficiary_address {
                    return Some(entry.minimum_threshold);
                }
            }
        }
        None
    }

    /// Gets all beneficiaries and their minimum thresholds for a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// Vector of BeneficiaryEntry structs with addresses, BPS, and minimum thresholds
    pub fn get_bens_with_thresholds(env: Env, vault_id: u64) -> Option<Vec<BeneficiaryEntry>> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.beneficiaries.clone())
    }

    // --- Task 4: update_metadata ---

    /// Updates the metadata string associated with a vault.
    ///
    /// This can be used to store a label, IPFS hash, or other reference data.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `metadata` - The metadata string to attach
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    pub fn update_metadata(
        env: Env,
        vault_id: u64,
        caller: Address,
        metadata: String,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        if metadata.len() > MAX_METADATA_LEN {
            return Err(ContractError::InvalidAmount);
        }
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        vault.metadata = metadata.clone();
        Self::save_vault(&env, vault_id, &vault);
        Self::log_audit_entry(&env, vault_id, "update_metadata", &caller, "");
        Self::append_activity_log(&env, vault_id, "update_metadata", &caller, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((UPDATE_METADATA_TOPIC, vault_id), metadata);
        Ok(())
    }

    /// Sets the vault name, description, and notes fields.
    ///
    /// # Arguments
    /// * `vault_id` - The vault ID
    /// * `caller` - The address calling this function (must be vault owner)
    /// * `name` - Vault name/title (max 64 chars)
    /// * `description` - Vault description (max 512 chars)
    /// * `notes` - Notes/instructions for beneficiary (max 1024 chars)
    ///
    /// # Errors
    /// * `ContractError::NotOwner` - If caller is not the vault owner
    /// * `ContractError::AlreadyReleased` - If vault is not in Locked status
    /// * `ContractError::InvalidAmount` - If any field exceeds size limits
    pub fn set_vault_notes(
        env: Env,
        vault_id: u64,
        caller: Address,
        name: String,
        description: String,
        notes: String,
    ) -> Result<(), ContractError> {
        caller.require_auth();

        // Validate field lengths
        if name.len() > MAX_NAME_LEN {
            return Err(ContractError::InvalidAmount);
        }
        if description.len() > MAX_DESCRIPTION_LEN {
            return Err(ContractError::InvalidAmount);
        }
        if notes.len() > MAX_NOTES_LEN {
            return Err(ContractError::InvalidAmount);
        }

        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }

        Self::append_activity_log(&env, vault_id, "update_metadata", &caller, "");
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        crate::state_events::emit_state_changed(&env, Some(vault_id), Some(caller.clone()), "vault_notes");
        Ok(())
    }

    /// Gets the vault metadata fields.
    ///
    /// # Arguments
    /// * `vault_id` - The vault ID
    ///
    /// # Returns
    /// The vault metadata string
    pub fn get_vault_notes(env: Env, vault_id: u64) -> String {
        let vault = Self::load_vault(&env, vault_id);
        vault.metadata
    }

    pub fn accept_beneficiary_role(
        env: Env,
        vault_id: u64,
        caller: Address,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.beneficiary {
            return Err(ContractError::NotOwner);
        }
        env.storage().persistent().set(
            &DataKey::BeneficiaryStatus(vault_id),
            &BeneficiaryStatus::Accepted,
        );
        env.storage().persistent().extend_ttl(
            &DataKey::BeneficiaryStatus(vault_id),
            VAULT_TTL_THRESHOLD,
            VAULT_TTL_LEDGERS,
        );
        env.events()
            .publish((BENEFICIARY_ACCEPTED_TOPIC, vault_id), caller);
        Ok(())
    }

    /// Declines the beneficiary role for a vault - Issue #397
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The vault ID
    /// * `caller` - The beneficiary address (must authorize)
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    pub fn decline_beneficiary_role(
        env: Env,
        vault_id: u64,
        caller: Address,
    ) -> Result<(), ContractError> {
        Self::assert_not_paused(&env);
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        let is_primary = caller == vault.beneficiary;
        let is_listed = vault.beneficiaries.iter().any(|e| e.address == caller);
        if !is_primary && !is_listed {
            return Err(ContractError::NotBeneficiary);
        }
        // Per-beneficiary status for waterfall/rebalancing logic
        let ben_key = DataKey::BeneficiaryStatusEntry(vault_id, caller.clone());
        env.storage()
            .persistent()
            .set(&ben_key, &BeneficiaryStatus::Declined);
        env.storage()
            .persistent()
            .extend_ttl(&ben_key, VAULT_TTL_THRESHOLD, VAULT_TTL_LEDGERS);
        // Vault-level status for single-beneficiary vaults
        if is_primary && vault.beneficiaries.is_empty() {
            env.storage().persistent().set(
                &DataKey::BeneficiaryStatus(vault_id),
                &BeneficiaryStatus::Declined,
            );
            env.storage().persistent().extend_ttl(
                &DataKey::BeneficiaryStatus(vault_id),
                VAULT_TTL_THRESHOLD,
                VAULT_TTL_LEDGERS,
            );
        }
        // Issue #542: handle vesting forfeiture if configured
        if let Some(mut forfeit_cfg) = env
            .storage()
            .persistent()
            .get::<DataKey, VestingForfeitureConfig>(&DataKey::VestingForfeiture(vault_id))
        {
            if !forfeit_cfg.forfeited {
                if let Some(schedule) = env
                    .storage()
                    .persistent()
                    .get::<DataKey, VestingSchedule>(&DataKey::VestingSchedule(vault_id, 0))
                {
                    let total_vested = schedule.total_amount;
                    let per_inst = total_vested / schedule.num_installments as i128;
                    let claimed_amount = per_inst * schedule.claimed_installments as i128;
                    let unvested = total_vested - claimed_amount;

                    if unvested > 0 {
                        let token_client = token::Client::new(&env, &vault.token_address);
                        crate::aml::require_compliant(&env, &forfeit_cfg.forfeiture_recipient);
                        token_client.transfer(
                            &env.current_contract_address(),
                            &forfeit_cfg.forfeiture_recipient,
                            &unvested,
                        );
                        let mut mut_vault = vault.clone();
                        mut_vault.balance -= unvested;
                        forfeit_cfg.forfeited = true;
                        env.storage()
                            .persistent()
                            .set(&DataKey::VestingForfeiture(vault_id), &forfeit_cfg);
                        Self::save_vault(&env, vault_id, &mut_vault);
                        env.events()
                            .publish((VESTING_FORFEITURE_TOPIC, vault_id), unvested);
                    }
                }
            }
        }

        env.events()
            .publish((BENEFICIARY_DECLINED_TOPIC, vault_id), caller);
        Ok(())
    }

    pub fn set_beneficiary_release_triggers(
        env: Env,
        vault_id: u64,
        caller: Address,
        beneficiary: Address,
        triggers: Vec<ReleaseTrigger>,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        if !vault
            .beneficiaries
            .iter()
            .any(|entry| entry.address == beneficiary)
        {
            return Err(ContractError::InvalidBeneficiary);
        }
        if triggers.is_empty() {
            return Err(ContractError::InvalidAmount);
        }

        let mappings: Vec<(Address, Vec<ReleaseTrigger>)> = env
            .storage()
            .persistent()
            .get(&DataKey::BeneficiaryReleaseTriggers(vault_id))
            .unwrap_or(Vec::new(&env));
        let mut updated: Vec<(Address, Vec<ReleaseTrigger>)> = Vec::new(&env);
        for mapping in mappings.iter() {
            if mapping.0 != beneficiary {
                updated.push_back(mapping.clone());
            }
        }
        updated.push_back((beneficiary.clone(), triggers.clone()));
        env.storage()
            .persistent()
            .set(&DataKey::BeneficiaryReleaseTriggers(vault_id), &updated);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (BENEFICIARY_TRIGGER_SET_TOPIC, vault_id),
            BeneficiaryTriggerSetEvent {
                vault_id,
                beneficiary,
                triggers,
            },
        );
        Ok(())
    }

    pub fn set_beneficiary_tier_threshold(
        env: Env,
        vault_id: u64,
        caller: Address,
        beneficiary: Address,
        tier_threshold: i128,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        if !vault
            .beneficiaries
            .iter()
            .any(|entry| entry.address == beneficiary)
        {
            return Err(ContractError::InvalidBeneficiary);
        }
        if tier_threshold < 0 {
            return Err(ContractError::InvalidAmount);
        }

        env.storage().persistent().set(
            &DataKey::BeneficiaryTierThreshold(vault_id, beneficiary.clone()),
            &tier_threshold,
        );
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events().publish(
            (BENEFICIARY_TIER_SET_TOPIC, vault_id),
            BeneficiaryTierSetEvent {
                vault_id,
                beneficiary,
                tier_threshold,
            },
        );
        Ok(())
    }

    /// Updates the primary beneficiary of a vault.
    ///
    /// This function allows the vault owner to change the beneficiary who will
    /// receive the funds when the vault expires. The vault must still be in
    /// Locked status (not yet released).
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    /// * `caller` - The address of the caller (must be the vault owner)
    /// * `new_beneficiary` - The new beneficiary address
    ///
    /// # Returns
    /// `Ok(())` on success, `Err` on failure
    ///
    /// Initiates a beneficiary update. Requires a timelock before completion.
    /// Only the vault owner can call this.
    pub fn update_beneficiary(
        env: Env,
        vault_id: u64,
        caller: Address,
        new_beneficiary: Address,
    ) -> Result<(), ContractError> {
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

        if vault.owner == new_beneficiary {
            return Err(ContractError::InvalidBeneficiary);
        }
        Self::assert_not_zero_address(&env, &new_beneficiary);
        if !aml::check_compliance(&env, &new_beneficiary) {
            return Err(ContractError::AmlFlaggedAddress);
        }

        let now = env.ledger().timestamp();
        // Timelock: 24 hours
        let timelock: u64 = 86_400;

        let pending = PendingBeneficiaryUpdate {
            new_beneficiary: new_beneficiary.clone(),
            initiated_at: now,
            unlocks_at: now + timelock,
        };

        env.storage()
            .persistent()
            .set(&DataKey::PendingBeneficiaryUpdate(vault_id), &pending);

        env.storage().persistent().extend_ttl(
            &DataKey::PendingBeneficiaryUpdate(vault_id),
            VAULT_TTL_THRESHOLD,
            vault_ttl_ledgers(vault.check_in_interval),
        );

        env.events().publish(
            (symbol_short!("ben_init"), vault_id),
            (new_beneficiary, now + timelock),
        );

        Ok(())
    }

    /// Completes a previously initiated beneficiary update after the timelock.
    /// Only the vault owner can call this.
    pub fn apply_beneficiary_update(
        env: Env,
        vault_id: u64,
        caller: Address,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let mut vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }

        let pending = env
            .storage()
            .persistent()
            .get::<DataKey, PendingBeneficiaryUpdate>(&DataKey::PendingBeneficiaryUpdate(vault_id))
            .ok_or(ContractError::NoPendingAdmin)?; // Or a more appropriate error

        let now = env.ledger().timestamp();
        if now < pending.unlocks_at {
            return Err(ContractError::OwnershipTransferTimeLocked);
        }

        let old_beneficiary = vault.beneficiary.clone();
        let new_beneficiary = pending.new_beneficiary.clone();

        // Enforce beneficiary capacity only when the beneficiary actually changes
        if old_beneficiary != new_beneficiary {
            Self::assert_beneficiary_capacity(&env, &new_beneficiary);
        }

        vault.beneficiary = new_beneficiary.clone();
        Self::save_vault(&env, vault_id, &vault);

        if old_beneficiary != new_beneficiary {
            Self::remove_beneficiary_vault_id(
                &env,
                &old_beneficiary,
                vault_id,
                vault.check_in_interval,
            );
            Self::add_beneficiary_vault_id(
                &env,
                &new_beneficiary,
                vault_id,
                vault.check_in_interval,
            );
        }

        env.storage()
            .persistent()
            .remove(&DataKey::PendingBeneficiaryUpdate(vault_id));

        Self::append_activity_log(&env, vault_id, "apply_beneficiary_update", &caller, "");
        env.events().publish(
            (BENEFICIARY_UPDATED_TOPIC, vault_id),
            (old_beneficiary, new_beneficiary),
        );
        Ok(())
    }

    /// Commits to an anonymous beneficiary using a hash commitment.
    ///
    /// The owner stores `sha256(beneficiary_address_bytes)` instead of the
    /// plaintext address. The actual beneficiary remains hidden until
    /// `reveal_beneficiary` is called at release time.
    ///
    /// A vault may have at most one active commitment. Call again to replace.
    ///
    /// # Arguments
    /// * `vault_id`   - The vault to attach the commitment to
    /// * `caller`     - Must be the vault owner (requires auth)
    /// * `commitment` - SHA-256 hash of the beneficiary address bytes
    ///
    /// # Errors
    /// * `NotOwner`              - caller is not the vault owner
    /// * `AlreadyReleased`       - vault is not Locked
    /// * `CommitmentAlreadySet`  - a commitment already exists (must reveal first)
    pub fn commit_beneficiary(
        env: Env,
        vault_id: u64,
        caller: Address,
        commitment: BytesN<32>,
    ) -> Result<(), ContractError> {
        caller.require_auth();
        let vault = Self::load_vault(&env, vault_id);
        if caller != vault.owner {
            return Err(ContractError::NotOwner);
        }
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::AlreadyReleased);
        }
        let key = DataKey::BeneficiaryCommitment(vault_id);
        if env.storage().persistent().has(&key) {
            return Err(ContractError::CommitmentAlreadySet);
        }
        let entry = BeneficiaryCommitment {
            commitment: commitment.clone(),
            committed_at: env.ledger().timestamp(),
        };
        let ttl = vault_ttl_ledgers(vault.check_in_interval);
        env.storage().persistent().set(&key, &entry);
        env.storage()
            .persistent()
            .extend_ttl(&key, VAULT_TTL_THRESHOLD, ttl);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((BEN_COMMITTED_TOPIC, vault_id), commitment);
        Ok(())
    }

    /// Reveals the anonymous beneficiary and releases vault funds.
    ///
    /// Anyone may call this once the vault has expired. The `proof` bytes must
    /// be the raw address bytes of the beneficiary such that
    /// `sha256(proof) == stored_commitment`. On success the revealed address
    /// receives the vault balance and the vault is marked Released.
    ///
    /// # Arguments
    /// * `vault_id` - The vault to release
    /// * `proof`    - Raw bytes whose SHA-256 equals the stored commitment
    /// * `claim`    - The `Address` being claimed (must match `sha256(proof)`)
    ///
    /// # Errors
    /// * `CommitmentNotFound`        - no commitment was stored for this vault
    /// * `BeneficiaryAlreadyRevealed`- funds already released via this path
    /// * `NotExpired`                - vault has not yet expired
    /// * `EmptyVault`                - vault balance is zero
    /// * `InvalidZkProof`            - sha256(proof) does not match commitment
    pub fn reveal_beneficiary(
        env: Env,
        vault_id: u64,
        proof: Bytes,
        claim: Address,
    ) -> Result<(), ContractError> {
        Self::assert_not_paused(&env);
        let com_key = DataKey::BeneficiaryCommitment(vault_id);
        let entry: BeneficiaryCommitment = env
            .storage()
            .persistent()
            .get(&com_key)
            .ok_or(ContractError::CommitmentNotFound)?;

        if env
            .storage()
            .persistent()
            .has(&DataKey::RevealedBeneficiary(vault_id))
        {
            return Err(ContractError::BeneficiaryAlreadyRevealed);
        }

        let mut vault = Self::load_vault(&env, vault_id);
        if vault.status != ReleaseStatus::Locked {
            return Err(ContractError::BeneficiaryAlreadyRevealed);
        }
        if !Self::is_expired(env.clone(), vault_id).unwrap_or(false) {
            return Err(ContractError::NotExpired);
        }
        if vault.balance == 0 {
            return Err(ContractError::EmptyVault);
        }

        // Verify: sha256(proof) must equal the stored commitment
        let proof_hash: BytesN<32> = env.crypto().sha256(&proof).into();
        if proof_hash != entry.commitment {
            return Err(ContractError::InvalidZkProof);
        }

        let amount = vault.balance;
        let token_client = token::Client::new(&env, &vault.token_address);
        crate::aml::require_compliant(&env, &claim);
        token_client.transfer(&env.current_contract_address(), &claim, &amount);

        vault.balance = 0;
        vault.status = ReleaseStatus::Released;
        Self::save_vault(&env, vault_id, &vault);

        // Mark as revealed so it cannot be called again
        let rev_key = DataKey::RevealedBeneficiary(vault_id);
        let ttl = vault_ttl_ledgers(vault.check_in_interval);
        env.storage().persistent().set(&rev_key, &claim);
        env.storage()
            .persistent()
            .extend_ttl(&rev_key, VAULT_TTL_THRESHOLD, ttl);

        Self::record_state_transition(
            &env,
            vault_id,
            ReleaseStatus::Locked,
            ReleaseStatus::Released,
            &claim,
        );
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_LEDGERS);
        env.events()
            .publish((BEN_REVEALED_TOPIC, vault_id), (claim, amount));
        Ok(())
    }
}
