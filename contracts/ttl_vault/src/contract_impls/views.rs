#[contractimpl]
impl TtlVaultContract {
    // --- views ---

    /// Checks if a vault has expired based on the check-in interval.
    ///
    /// A vault is considered expired when the current timestamp is greater than
    /// or equal to the deadline (last_check_in + check_in_interval).
    ///
    /// # Ledger time monotonicity assumption
    /// This function relies on `env.ledger().timestamp()` being monotonically
    /// non-decreasing across ledger closes. The Stellar consensus protocol
    /// guarantees this property: each ledger's close time must be strictly
    /// greater than the previous ledger's close time. Clock skew between
    /// individual validators does not affect this guarantee because the
    /// agreed-upon close time is determined by consensus, not by any single
    /// node's wall clock. Therefore the comparison `now >= deadline` is
    /// reliable and will never produce a false expiry due to time going
    /// backwards.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(true)` if the vault has expired, `Some(false)` otherwise,
    /// `None` if the vault does not exist
    pub fn is_expired(env: Env, vault_id: u64) -> Option<bool> {
        let vault = Self::try_load_vault(&env, vault_id)?;
        let now = env.ledger().timestamp();
        // Compute how many seconds of hibernation have elapsed (capped at duration).
        let hibernated = if let Some(h) = env
            .storage()
            .persistent()
            .get::<DataKey, HibernationEntry>(&DataKey::Hibernation(vault_id))
        {
            let elapsed = now.saturating_sub(h.started_at).min(h.duration_seconds);
            // If still inside the hibernation window, vault cannot expire.
            if elapsed < h.duration_seconds {
                return Some(false);
            }
            h.duration_seconds
        } else {
            0u64
        };
        Some(now >= vault.last_check_in + vault.check_in_interval + hibernated)
    }

    /// Retrieves a vault by its unique identifier.
    ///
    /// This is a pure read-only function. It does **not** extend the vault's
    /// persistent storage TTL. Extending TTL on every read would introduce
    /// unintended side effects: callers (including off-chain indexers) would
    /// inadvertently pay storage fees and mutate ledger state. TTL extension
    /// is intentionally reserved for state-mutating operations such as
    /// `check_in`, `deposit`, and `withdraw`. If a vault is only ever read
    /// and never written to, its storage TTL will eventually lapse and the
    /// entry will be archived by the network.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(Vault)` containing all vault data, or `None` if the vault does not exist
    pub fn get_vault(env: Env, vault_id: u64) -> Option<Vault> {
        Self::try_load_vault(&env, vault_id)
    }


    /// Retrieves a captured vault state at a specific timestamp.
    ///
    /// # Returns
    /// `Some(Vault)` if a snapshot exists at `timestamp`, `None` otherwise
    pub fn get_vault_snapshot(env: Env, vault_id: u64, timestamp: u64) -> Option<Vault> {
        env.storage()
            .persistent()
            .get::<DataKey, VaultSnapshot>(&DataKey::VaultSnapshot(vault_id, timestamp))
            .map(|snapshot| snapshot.vault)
    }

    /// Returns the last check-in timestamp for a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(timestamp)` of the last check-in, or `None` if the vault does not exist
    pub fn get_vault_last_check_in(env: Env, vault_id: u64) -> Option<u64> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.last_check_in)
    }

    /// Returns the balance of a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(balance)` in stroops, or `None` if the vault does not exist
    pub fn get_vault_balance(env: Env, vault_id: u64) -> Option<i128> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.balance)
    }

    /// Returns the owner address of a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(owner)` address, or `None` if the vault does not exist
    pub fn get_vault_owner(env: Env, vault_id: u64) -> Option<Address> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.owner)
    }

    /// Returns the creation timestamp of a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(timestamp)` when the vault was created, or `None` if the vault does not exist
    pub fn get_vault_created_at(env: Env, vault_id: u64) -> Option<u64> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.created_at)
    }

    /// Returns the unconditional release time for a vault.
    ///
    /// This is the earliest time the vault will automatically release funds
    /// if no further check-ins occur. Computed as last_check_in + check_in_interval.
    /// Returns 0 if vault is already expired or released, or `None` if the
    /// vault does not exist.
    pub fn get_unconditional_release_time(env: Env, vault_id: u64) -> Option<u64> {
        let vault = Self::try_load_vault(&env, vault_id)?;
        if vault.status != ReleaseStatus::Locked {
            return Some(0);
        }
        Some(vault.last_check_in + vault.check_in_interval)
    }


    /// Checks if a vault exists.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `true` if the vault exists, `false` otherwise
    pub fn vault_exists(env: Env, vault_id: u64) -> bool {
        Self::try_load_vault(&env, vault_id).is_some()
    }

    /// Returns a paginated slice of vault IDs owned by a specific address.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `owner` - The owner address
    /// * `status_filter` - Optional status filter (None returns all vaults, Some(status) returns only vaults with that status)
    /// * `page` - Zero-based page index
    /// * `page_size` - Number of items per page
    ///
    /// # Returns
    /// A vector of vault IDs for the requested page
    pub fn get_vaults_by_owner(
        env: Env,
        owner: Address,
        status_filter: Option<ReleaseStatus>,
        page: u32,
        page_size: u32,
    ) -> Vec<u64> {
        let all = Self::load_owner_vault_ids(&env, &owner);
        let filtered = if let Some(status) = status_filter {
            let mut result = Vec::new(&env);
            for vault_id in all.iter() {
                if let Some(vault) = Self::try_load_vault(&env, vault_id) {
                    if vault.status == status {
                        result.push_back(vault_id);
                    }
                }
            }
            result
        } else {
            all
        };
        Self::paginate(&env, filtered, page, page_size)
    }

    /// Returns a paginated slice of vault IDs where a specific address is the beneficiary.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `beneficiary` - The beneficiary address
    /// * `status_filter` - Optional status filter (None returns all vaults, Some(status) returns only vaults with that status)
    /// * `page` - Zero-based page index
    /// * `page_size` - Number of items per page
    /// Returns all vault IDs associated with a beneficiary, including released and cancelled vaults.
    /// Use `get_active_vaults_by_beneficiary` to retrieve only locked (active) vaults.
    ///
    /// # Returns
    /// A vector of vault IDs for the requested page
    pub fn get_vaults_by_beneficiary(
        env: Env,
        beneficiary: Address,
        status_filter: Option<ReleaseStatus>,
        page: u32,
        page_size: u32,
    ) -> Vec<u64> {
        let all = Self::load_beneficiary_vault_ids(&env, &beneficiary);
        let filtered = if let Some(status) = status_filter {
            let mut result = Vec::new(&env);
            for vault_id in all.iter() {
                if let Some(vault) = Self::try_load_vault(&env, vault_id) {
                    if vault.status == status {
                        result.push_back(vault_id);
                    }
                }
            }
            result
        } else {
            all
        };
        Self::paginate(&env, filtered, page, page_size)
    }

    /// Returns only active (Locked) vault IDs for a beneficiary, excluding released and cancelled vaults.
    pub fn get_active_vaults_by_beneficiary(
        env: Env,
        beneficiary: Address,
        page: u32,
        page_size: u32,
    ) -> Vec<u64> {
        let all = Self::load_beneficiary_vault_ids(&env, &beneficiary);
        let mut active = Vec::new(&env);
        for id in all.iter() {
            if let Some(v) = Self::try_load_vault(&env, id) {
                if v.status == ReleaseStatus::Locked {
                    active.push_back(id);
                }
            }
        }
        Self::paginate(&env, active, page, page_size)
    }

    /// Returns the remaining time-to-live (TTL) for a vault in seconds.
    ///
    /// The TTL is calculated as the time remaining until the vault expires
    /// based on the last check-in time and the check-in interval.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(seconds)` with the remaining time in seconds if the vault exists and has not expired,
    /// `None` if the vault does not exist or the TTL has already lapsed.
    pub fn get_ttl_remaining(env: Env, vault_id: u64) -> Option<u64> {
        let vault = Self::try_load_vault(&env, vault_id)?;
        let deadline = vault.last_check_in + vault.check_in_interval;
        let now = env.ledger().timestamp();
        if now >= deadline {
            None
        } else {
            Some(deadline - now)
        }
    }

    /// Returns the current release status of a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(ReleaseStatus)` enum value (Locked, Released, or Cancelled),
    /// or `None` if the vault does not exist
    pub fn get_release_status(env: Env, vault_id: u64) -> Option<ReleaseStatus> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.status)
    }

    /// Returns the total number of vaults created.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    ///
    /// # Returns
    /// The total vault count
    pub fn vault_count(env: Env) -> u64 {
        env.storage()
            .persistent()
            .get(&DataKey::VaultCount)
            .unwrap_or(0u64)
    }

    /// Returns the address of the XLM token used by this contract.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    ///
    /// # Returns
    /// The token contract address
    pub fn get_contract_token(env: Env) -> Address {
        Self::load_token(&env)
    }

    /// Returns up to 50 vault IDs where the given address is a beneficiary.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `beneficiary` - The beneficiary address
    ///
    /// # Returns
    /// The first page of vault IDs where the address is a beneficiary
    #[deprecated(note = "Use get_vaults_as_beneficiary_page to paginate beneficiary vault IDs")]
    pub fn get_vaults_as_beneficiary(env: Env, beneficiary: Address) -> Vec<u64> {
        Self::get_vaults_as_beneficiary_page(env, beneficiary, 0, 50)
    }

    /// Returns passkey usage history for a vault - Issue #395
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The vault ID
    ///
    /// # Returns
    /// A vector of PasskeyUsageEntry records
    pub fn get_passkey_usage(env: Env, vault_id: u64) -> Vec<PasskeyUsageEntry> {
        env.storage()
            .persistent()
            .get(&DataKey::PasskeyUsage(vault_id))
            .unwrap_or(Vec::new(&env))
    }


    pub fn get_veto_release_condition(env: Env, vault_id: u64) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::BeneficiaryReleaseConditionVeto(vault_id))
            .unwrap_or(false)
    }


    /// Gets the beneficiary status for a vault - Issue #397
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The vault ID
    ///
    /// # Returns
    /// The BeneficiaryStatus (defaults to Pending if not set)
    pub fn get_beneficiary_status(env: Env, vault_id: u64) -> BeneficiaryStatus {
        env.storage()
            .persistent()
            .get(&DataKey::BeneficiaryStatus(vault_id))
            .unwrap_or(BeneficiaryStatus::Pending)
    }


    pub fn get_beneficiary_release_triggers(
        env: Env,
        vault_id: u64,
        beneficiary: Address,
    ) -> Vec<ReleaseTrigger> {
        let mappings: Vec<(Address, Vec<ReleaseTrigger>)> = env
            .storage()
            .persistent()
            .get(&DataKey::BeneficiaryReleaseTriggers(vault_id))
            .unwrap_or(Vec::new(&env));
        for mapping in mappings.iter() {
            if mapping.0 == beneficiary {
                return mapping.1.clone();
            }
        }
        let mut default_triggers = Vec::new(&env);
        default_triggers.push_back(ReleaseTrigger::Expiry);
        default_triggers.push_back(ReleaseTrigger::Manual);
        default_triggers
    }


    pub fn get_beneficiary_tier_threshold(env: Env, vault_id: u64, beneficiary: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::BeneficiaryTierThreshold(vault_id, beneficiary))
            .unwrap_or(0)
    }


    /// Get beneficiary-specific vesting schedule - Issue #525
    pub fn get_beneficiary_vesting(
        env: Env,
        vault_id: u64,
        beneficiary: Address,
    ) -> Option<BeneficiaryVestingSchedule> {
        env.storage()
            .persistent()
            .get(&DataKey::BeneficiaryVestingSchedule(vault_id, beneficiary))
    }


    /// Get beneficiary auction - Issue #527
    pub fn get_beneficiary_auction(env: Env, vault_id: u64) -> Option<BeneficiaryAuction> {
        env.storage()
            .persistent()
            .get(&DataKey::BeneficiaryAuction(vault_id))
    }

    /// Get auction bids - Issue #527
    pub fn get_beneficiary_auction_bids(env: Env, vault_id: u64) -> Vec<BeneficiaryAuctionBid> {
        env.storage()
            .persistent()
            .get::<_, BeneficiaryAuction>(&DataKey::BeneficiaryAuction(vault_id))
            .map_or_else(|| vec![&env], |a| a.bids)
    }


    /// Gets passkey expiry timestamp - Issue #396
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The vault ID
    /// * `passkey_hash` - The passkey hash
    ///
    /// # Returns
    /// The expiry timestamp, or None if not set
    pub fn get_passkey_expiry(env: Env, vault_id: u64, passkey_hash: BytesN<32>) -> Option<u64> {
        env.storage()
            .persistent()
            .get(&DataKey::PasskeyExpiry(vault_id, passkey_hash))
    }


    /// Returns the pending ownership transfer request for a vault, if any.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(OwnershipTransferRequest)` if a pending transfer exists, `None` otherwise
    pub fn get_pending_ownership_transfer(
        env: Env,
        vault_id: u64,
    ) -> Option<OwnershipTransferRequest> {
        env.storage()
            .persistent()
            .get::<DataKey, OwnershipTransferRequest>(&DataKey::PendingOwnership(vault_id))
    }

    // --- Issue #378: Vault Metadata ---


    /// Returns the custom metadata history (bytes + timestamp) for a vault.
    pub fn get_custom_metadata_history(env: Env, vault_id: u64) -> Vec<CustomMetadataEntry> {
        env.storage()
            .persistent()
            .get(&DataKey::CustomMetadataHistory(vault_id))
            .unwrap_or_else(|| Vec::new(&env))
    }

    /// Gets custom metadata for a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(metadata)` bytes, or `None` if the vault does not exist
    pub fn get_vault_metadata(env: Env, vault_id: u64) -> Option<Bytes> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.custom_metadata)
    }

    // --- Issue #380: Vault Pause/Freeze ---


    /// Checks if a vault is paused.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `true` if the vault is paused, `false` otherwise
    pub fn is_vault_paused(env: Env, vault_id: u64) -> bool {
        if let Some(vault) = Self::try_load_vault(&env, vault_id) {
            vault.is_paused
        } else {
            false
        }
    }

    // --- Issue #379: Conditional Release Logic ---


    /// Gets the release condition for a vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(ReleaseCondition)`, or `None` if the vault does not exist
    pub fn get_release_condition(env: Env, vault_id: u64) -> Option<ReleaseCondition> {
        Self::try_load_vault(&env, vault_id).map(|vault| vault.release_condition)
    }


    /// Helper to retrieve stored release conditions.
    ///
    /// Falls back to the vault's single `release_condition` field when no explicit
    /// multi-condition set has been configured via `set_release_conditions`, so vaults
    /// created before (or without ever using) the multi-condition feature keep releasing
    /// under their original single condition.
    fn get_release_conditions(env: &Env, vault_id: u64) -> Vec<ReleaseCondition> {
        env.storage()
            .persistent()
            .get(&DataKey::ReleaseConditions(vault_id))
            .unwrap_or_else(|| {
                let mut conditions = Vec::new(env);
                if let Some(vault) = Self::try_load_vault(env, vault_id) {
                    conditions.push_back(vault.release_condition);
                }
                conditions
            })
    }


    // --- Issue #381: Vault Inheritance Chain ---


    /// Gets the parent vault ID for an inherited vault.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(parent_vault_id)` if this is an inherited vault, `None` otherwise
    pub fn get_parent_vault(env: Env, vault_id: u64) -> Option<u64> {
        if let Some(vault) = Self::try_load_vault(&env, vault_id) {
            vault.parent_vault_id
        } else {
            None
        }
    }

    // --- Issue #443: Vault Archival and Restoration API ---


    /// Returns archived vault metadata if a snapshot was saved before archival.
    ///
    /// When a vault's TTL is about to lapse, operators can snapshot its state via
    /// off-chain tooling. This function queries that snapshot. Returns `None` if no
    /// snapshot exists (vault is live or was never snapshotted).
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `vault_id` - The unique identifier of the vault
    ///
    /// # Returns
    /// `Some(ArchivedVaultInfo)` if a snapshot exists, `None` otherwise
    pub fn get_archived_vault_info(env: Env, vault_id: u64) -> Option<ArchivedVaultInfo> {
        env.storage()
            .persistent()
            .get(&DataKey::ArchivedVault(vault_id))
    }


    // ── Beneficiary Anonymity (ZK commitment) ────────────────────────────────


    /// Returns the beneficiary commitment for a vault, if one exists.
    pub fn get_beneficiary_commitment(env: Env, vault_id: u64) -> Option<BeneficiaryCommitment> {
        env.storage()
            .persistent()
            .get(&DataKey::BeneficiaryCommitment(vault_id))
    }

    /// Returns the revealed beneficiary address for a vault, if already revealed.
    pub fn get_revealed_beneficiary(env: Env, vault_id: u64) -> Option<Address> {
        env.storage()
            .persistent()
            .get(&DataKey::RevealedBeneficiary(vault_id))
    }

    // --- helpers ---


    /// Returns the first page of the vault activity log.
    pub fn get_vault_activity_log(env: Env, vault_id: u64) -> Vec<AuditEntry> {
        Self::get_vault_audit_log_page(env, vault_id, 0, Self::AUDIT_LOG_PAGE_SIZE)
    }


    // ── Issue: TTL Borrowing ──────────────────────────────────────────────────


    /// Returns the active TTL borrow record for a vault, if any.
    pub fn get_ttl_borrow(env: Env, borrower_vault_id: u64) -> Option<TtlBorrowRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::TtlBorrow(borrower_vault_id))
    }

    // ── Issue: Check-in Rate Limiting ─────────────────────────────────────────


    /// Returns the configured minimum check-in cooldown in seconds.
    /// Defaults to `DEFAULT_MIN_CHECKIN_COOLDOWN` (60s) if not set.
    pub fn get_min_checkin_cooldown(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::MinCheckInCooldown)
            .unwrap_or(DEFAULT_MIN_CHECKIN_COOLDOWN)
    }

    /// Returns the timestamp of the most recent check-in for a vault.
    /// Returns `None` if no check-in has been recorded yet.
    pub fn get_last_checkin_time(env: Env, vault_id: u64) -> Option<u64> {
        env.storage()
            .persistent()
            .get(&DataKey::LastCheckInTime(vault_id))
    }

    // ── Issue: Accelerated TTL Decay ──────────────────────────────────────────


    // ── Issue: Geographic Check-in Tracking ───────────────────────────────────


    /// Returns any legacy geographic history still present in contract storage.
    ///
    /// New check-ins do not store geographic data. Historical ledger state and
    /// events emitted before this change may remain publicly observable.
    pub fn get_geo_checkin_log(env: Env, vault_id: u64) -> Vec<GeoCheckInEntry> {
        env.storage()
            .persistent()
            .get(&DataKey::CheckInGeoLog(vault_id))
            .unwrap_or_else(|| Vec::new(&env))
    }
}
