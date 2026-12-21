//! Vault insurance pool (#607).
//!
//! Vaults have no protection against loss. This contract lets a vault owner buy
//! coverage for a vault, pay a premium, and file a claim against that coverage.
//! An admin reviews each claim and approves or rejects it.
//!
//! Accounting:
//! * `Reserve` is the pool's capital: funder deposits plus premiums, less
//!   payouts. The contract's token balance always equals `Reserve`.
//! * Premium is charged pro rata to coverage size and duration, at an annual
//!   rate in basis points: `premium = coverage * rate_bps * duration / (10_000 *
//!   SECONDS_PER_YEAR)`, rounded up so a non-zero coverage never costs nothing.
//! * Each coverage tracks `remaining` (still payable) and `pending` (claimed but
//!   not yet decided). A new claim may not exceed `remaining - pending`.
//! * Every claim carries an evidence reference (a URI or content hash, at most
//!   `MAX_EVIDENCE_LEN` bytes) so the admin can locate the material to review.
//!   It is stored on the claim and emitted in the claim event.
//! * Claims must be filed while coverage is in force. A payout is capped by
//!   the reserve, so a claim can be partially paid. The unpaid part stays
//!   payable under the same coverage until it expires.
//! * Payout priority when the reserve is short (#1106): pro rata, not
//!   first-come. An approved claim is paid `requested * reserve /
//!   total_pending`, where `total_pending` is the sum of all claims still
//!   pending, including this one. Every claim therefore receives the same
//!   fraction of its request, regardless of the order it is decided in. When
//!   the reserve covers all pending claims, each is paid in full. Rounding
//!   down keeps the total paid within the reserve.
//! * A new coverage may replace an old one only after the old one has expired
//!   and no claim on it is pending.
//! * Each claim has a decision deadline of `CLAIM_DECISION_WINDOW_SECS` from
//!   filing. After it passes the admin can no longer approve or reject the
//!   claim, and must close it with `close_expired_claim`, which releases the
//!   pending amount so the vault can be insured again.

#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, symbol_short, token,
    Address, Env, String,
};

/// Longest evidence reference accepted with a claim, in bytes. Evidence is a
/// URI or a content hash that points at off-chain material, so it is short.
pub const MAX_EVIDENCE_LEN: u32 = 256;

/// Approximate ledger-independent year used for pro-rata premiums.
const SECONDS_PER_YEAR: i128 = 365 * 86_400;
const BPS_DENOMINATOR: i128 = 10_000;
/// Annual premium rates above 100% are rejected.
pub const MAX_PREMIUM_RATE_BPS: u32 = 10_000;
/// How long the admin has to decide a claim after it is filed (30 days).
pub const CLAIM_DECISION_WINDOW_SECS: u64 = 30 * 86_400;
/// Longest coverage term that can be bought, in seconds (2 years). Premium
/// grows linearly with duration, so an unbounded term would be priced without
/// regard to the risk it covers. Longer terms are rejected as InvalidDuration.
pub const MAX_COVERAGE_DURATION: u64 = 2 * 365 * 86_400;

/// Persistent entries are refreshed when they have fewer than this many ledgers
/// left, and extended to `TTL_EXTEND_TO` ledgers.
const TTL_THRESHOLD: u32 = 518_400; // about 30 days
const TTL_EXTEND_TO: u32 = 2_073_600; // about 120 days

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Admin,
    Token,
    PremiumRateBps,
    Reserve,
    NextClaimId,
    Coverage(u64),
    Claim(u64),
    TotalPending,
}

/// Coverage held for one vault.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Coverage {
    pub vault_id: u64,
    pub owner: Address,
    /// Coverage limit when purchased.
    pub limit: i128,
    /// Amount still payable under this coverage.
    pub remaining: i128,
    /// Amount requested by claims that are not yet decided.
    pub pending: i128,
    pub premium_paid: i128,
    pub starts_at: u64,
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimStatus {
    Pending,
    Paid,
    PartiallyPaid,
    Rejected,
    /// Not decided before `decide_by`; closed by the admin, nothing paid.
    Expired,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claim {
    pub id: u64,
    pub vault_id: u64,
    pub owner: Address,
    pub requested: i128,
    pub paid: i128,
    pub status: ClaimStatus,
    pub filed_at: u64,
    /// Last timestamp at which the admin may approve or reject this claim.
    pub decide_by: u64,
    /// Reference to the loss evidence, such as a URI or a content hash.
    pub evidence: String,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum InsuranceError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidAmount = 3,
    InvalidDuration = 4,
    InvalidRate = 5,
    CoverageExists = 6,
    CoverageNotFound = 7,
    NotCoverageOwner = 8,
    CoverageExpired = 9,
    CoverageExhausted = 10,
    ClaimNotFound = 11,
    ClaimNotPending = 12,
    NotAdmin = 13,
    DecisionWindowClosed = 14,
    DecisionWindowOpen = 15,
    MissingEvidence = 16,
    EvidenceTooLong = 17,
}

#[contract]
pub struct InsurancePool;

#[contractimpl]
impl InsurancePool {
    /// Constructor, run atomically as part of deployment
    /// (`stellar contract deploy ... -- --admin <ADDRESS> --token <ADDRESS>
    /// --premium_rate_bps <BPS>`). The admin is therefore fixed in the same
    /// transaction that creates the contract and cannot be claimed first by
    /// another account. `premium_rate_bps` is the annual premium rate in basis
    /// points, for example 500 means 5% of coverage per year.
    pub fn __constructor(env: Env, admin: Address, token: Address, premium_rate_bps: u32) {
        if premium_rate_bps > MAX_PREMIUM_RATE_BPS {
            panic_with_error!(&env, InsuranceError::InvalidRate);
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage()
            .instance()
            .set(&DataKey::PremiumRateBps, &premium_rate_bps);
        env.storage().instance().set(&DataKey::Reserve, &0_i128);
        env.storage().instance().set(&DataKey::NextClaimId, &1_u64);
    }

    /// Admin only. Changes the annual premium rate for future purchases.
    pub fn set_premium_rate(
        env: Env,
        admin: Address,
        premium_rate_bps: u32,
    ) -> Result<(), InsuranceError> {
        Self::require_admin(&env, &admin)?;
        if premium_rate_bps > MAX_PREMIUM_RATE_BPS {
            return Err(InsuranceError::InvalidRate);
        }
        env.storage()
            .instance()
            .set(&DataKey::PremiumRateBps, &premium_rate_bps);
        Ok(())
    }

    /// Adds capital to the reserve. Anyone may fund the pool.
    pub fn fund_reserve(env: Env, funder: Address, amount: i128) -> Result<(), InsuranceError> {
        funder.require_auth();
        if amount <= 0 {
            return Err(InsuranceError::InvalidAmount);
        }
        Self::pull_tokens(&env, &funder, amount);
        Self::add_reserve(&env, amount);
        Ok(())
    }

    /// Premium for `coverage_amount` over `duration_secs` at the current rate.
    /// Rounds up so that any non-zero coverage costs at least one unit when the
    /// rate is non-zero.
    pub fn quote_premium(
        env: Env,
        coverage_amount: i128,
        duration_secs: u64,
    ) -> Result<i128, InsuranceError> {
        if coverage_amount <= 0 {
            return Err(InsuranceError::InvalidAmount);
        }
        if !(1..=MAX_COVERAGE_DURATION).contains(&duration_secs) {
            return Err(InsuranceError::InvalidDuration);
        }
        Self::premium_for(&env, coverage_amount, duration_secs)
    }

    /// Buys coverage for `vault_id` and returns the premium paid. Replaces an
    /// earlier coverage for the same vault only if that one has expired and has
    /// no pending claim.
    pub fn purchase_coverage(
        env: Env,
        owner: Address,
        vault_id: u64,
        coverage_amount: i128,
        duration_secs: u64,
    ) -> Result<i128, InsuranceError> {
        owner.require_auth();
        if coverage_amount <= 0 {
            return Err(InsuranceError::InvalidAmount);
        }
        if !(1..=MAX_COVERAGE_DURATION).contains(&duration_secs) {
            return Err(InsuranceError::InvalidDuration);
        }
        let now = env.ledger().timestamp();
        if let Some(existing) = Self::read_coverage(&env, vault_id) {
            if existing.expires_at > now || existing.pending > 0 {
                return Err(InsuranceError::CoverageExists);
            }
        }

        let premium = Self::premium_for(&env, coverage_amount, duration_secs)?;
        if premium > 0 {
            Self::pull_tokens(&env, &owner, premium);
            Self::add_reserve(&env, premium);
        }

        let coverage = Coverage {
            vault_id,
            owner: owner.clone(),
            limit: coverage_amount,
            remaining: coverage_amount,
            pending: 0,
            premium_paid: premium,
            starts_at: now,
            expires_at: now.saturating_add(duration_secs),
        };
        Self::write_coverage(&env, vault_id, &coverage);

        env.events().publish(
            (symbol_short!("ins_cov"), vault_id),
            (coverage_amount, premium, coverage.expires_at),
        );
        Ok(premium)
    }

    /// Files a claim for a loss on `vault_id`. The requested amount is capped at
    /// the coverage still available (`remaining - pending`). Returns the claim id.
    pub fn file_claim(
        env: Env,
        owner: Address,
        vault_id: u64,
        loss_amount: i128,
        evidence: String,
    ) -> Result<u64, InsuranceError> {
        owner.require_auth();
        if loss_amount <= 0 {
            return Err(InsuranceError::InvalidAmount);
        }
        if evidence.is_empty() {
            return Err(InsuranceError::MissingEvidence);
        }
        if evidence.len() > MAX_EVIDENCE_LEN {
            return Err(InsuranceError::EvidenceTooLong);
        }
        let mut coverage =
            Self::read_coverage(&env, vault_id).ok_or(InsuranceError::CoverageNotFound)?;
        if coverage.owner != owner {
            return Err(InsuranceError::NotCoverageOwner);
        }
        let now = env.ledger().timestamp();
        if now > coverage.expires_at {
            return Err(InsuranceError::CoverageExpired);
        }
        let available = coverage.remaining - coverage.pending;
        if available <= 0 {
            return Err(InsuranceError::CoverageExhausted);
        }
        let requested = loss_amount.min(available);

        coverage.pending += requested;
        Self::write_coverage(&env, vault_id, &coverage);
        Self::add_total_pending(&env, requested);

        let id = Self::next_claim_id(&env);
        let claim = Claim {
            id,
            vault_id,
            owner,
            requested,
            paid: 0,
            status: ClaimStatus::Pending,
            filed_at: now,
            decide_by: now.saturating_add(CLAIM_DECISION_WINDOW_SECS),
            evidence: evidence.clone(),
        };
        Self::write_claim(&env, id, &claim);

        env.events().publish(
            (symbol_short!("ins_clm"), id),
            (vault_id, requested, evidence),
        );
        Ok(id)
    }

    /// Admin only. Decides a pending claim. Approval pays the claim's pro-rata
    /// share of the reserve (see the module docs on payout priority). Rejection
    /// releases the pending amount. Returns the amount paid.
    pub fn process_claim(
        env: Env,
        admin: Address,
        claim_id: u64,
        approve: bool,
    ) -> Result<i128, InsuranceError> {
        Self::require_admin(&env, &admin)?;
        let mut claim = Self::read_claim(&env, claim_id).ok_or(InsuranceError::ClaimNotFound)?;
        if claim.status != ClaimStatus::Pending {
            return Err(InsuranceError::ClaimNotPending);
        }
        if env.ledger().timestamp() > claim.decide_by {
            return Err(InsuranceError::DecisionWindowClosed);
        }
        let mut coverage =
            Self::read_coverage(&env, claim.vault_id).ok_or(InsuranceError::CoverageNotFound)?;
        // Work out the payout before any state changes, while every pending
        // claim, including this one, still counts toward the total.
        let payout = if approve {
            Self::payout_share(&env, claim.requested)?
        } else {
            0
        };
        coverage.pending -= claim.requested;
        Self::sub_total_pending(&env, claim.requested);

        if !approve {
            claim.status = ClaimStatus::Rejected;
            Self::write_coverage(&env, claim.vault_id, &coverage);
            Self::write_claim(&env, claim_id, &claim);
            env.events()
                .publish((symbol_short!("ins_rej"), claim_id), claim.vault_id);
            return Ok(0);
        }

        if payout > 0 {
            Self::push_tokens(&env, &claim.owner, payout);
            Self::sub_reserve(&env, payout);
        }
        coverage.remaining -= payout;
        claim.paid = payout;
        claim.status = if payout == claim.requested {
            ClaimStatus::Paid
        } else {
            ClaimStatus::PartiallyPaid
        };

        Self::write_coverage(&env, claim.vault_id, &coverage);
        Self::write_claim(&env, claim_id, &claim);
        env.events()
            .publish((symbol_short!("ins_pay"), claim_id), payout);
        Ok(payout)
    }

    /// Admin only. Closes a pending claim whose decision deadline has passed.
    /// Releases its pending amount so the coverage can be claimed against again
    /// and, once expired, replaced.
    pub fn close_expired_claim(
        env: Env,
        admin: Address,
        claim_id: u64,
    ) -> Result<(), InsuranceError> {
        Self::require_admin(&env, &admin)?;
        let mut claim = Self::read_claim(&env, claim_id).ok_or(InsuranceError::ClaimNotFound)?;
        if claim.status != ClaimStatus::Pending {
            return Err(InsuranceError::ClaimNotPending);
        }
        if env.ledger().timestamp() <= claim.decide_by {
            return Err(InsuranceError::DecisionWindowOpen);
        }
        let mut coverage =
            Self::read_coverage(&env, claim.vault_id).ok_or(InsuranceError::CoverageNotFound)?;
        coverage.pending -= claim.requested;
        Self::sub_total_pending(&env, claim.requested);
        claim.status = ClaimStatus::Expired;

        Self::write_coverage(&env, claim.vault_id, &coverage);
        Self::write_claim(&env, claim_id, &claim);
        env.events()
            .publish((symbol_short!("ins_exp"), claim_id), claim.vault_id);
        Ok(())
    }

    /// Coverage held for `vault_id`, if any.
    pub fn get_coverage(env: Env, vault_id: u64) -> Option<Coverage> {
        Self::read_coverage(&env, vault_id)
    }

    pub fn get_claim(env: Env, claim_id: u64) -> Option<Claim> {
        Self::read_claim(&env, claim_id)
    }

    /// Capital available for payouts. Equals the contract's token balance.
    pub fn get_reserve(env: Env) -> i128 {
        Self::reserve(&env)
    }

    pub fn get_premium_rate(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::PremiumRateBps)
            .unwrap_or(0)
    }

    // ── internals ────────────────────────────────────────────────────────────

    fn require_admin(env: &Env, admin: &Address) -> Result<(), InsuranceError> {
        let stored: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(InsuranceError::NotInitialized)?;
        if stored != *admin {
            return Err(InsuranceError::NotAdmin);
        }
        admin.require_auth();
        Ok(())
    }

    fn premium_for(
        env: &Env,
        coverage_amount: i128,
        duration_secs: u64,
    ) -> Result<i128, InsuranceError> {
        let rate: u32 = env
            .storage()
            .instance()
            .get(&DataKey::PremiumRateBps)
            .ok_or(InsuranceError::NotInitialized)?;
        let numerator = coverage_amount
            .checked_mul(i128::from(rate))
            .and_then(|v| v.checked_mul(i128::from(duration_secs)))
            .ok_or(InsuranceError::InvalidAmount)?;
        let denominator = BPS_DENOMINATOR * SECONDS_PER_YEAR;
        // Round up: (n + d - 1) / d for non-negative n and positive d.
        let rounded = numerator
            .checked_add(denominator - 1)
            .ok_or(InsuranceError::InvalidAmount)?;
        Ok(rounded / denominator)
    }

    fn token_address(env: &Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Token)
            .unwrap_or_else(|| panic_with_error!(env, InsuranceError::NotInitialized))
    }

    fn pull_tokens(env: &Env, from: &Address, amount: i128) {
        let client = token::Client::new(env, &Self::token_address(env));
        client.transfer(from, &env.current_contract_address(), &amount);
    }

    fn push_tokens(env: &Env, to: &Address, amount: i128) {
        let client = token::Client::new(env, &Self::token_address(env));
        client.transfer(&env.current_contract_address(), to, &amount);
    }

    fn reserve(env: &Env) -> i128 {
        env.storage().instance().get(&DataKey::Reserve).unwrap_or(0)
    }

    fn add_reserve(env: &Env, amount: i128) {
        let next = Self::reserve(env)
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(env, InsuranceError::InvalidAmount));
        env.storage().instance().set(&DataKey::Reserve, &next);
    }

    /// Sum of `requested` over all claims still pending.
    fn total_pending(env: &Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::TotalPending)
            .unwrap_or(0)
    }

    fn add_total_pending(env: &Env, amount: i128) {
        env.storage()
            .instance()
            .set(&DataKey::TotalPending, &(Self::total_pending(env) + amount));
    }

    fn sub_total_pending(env: &Env, amount: i128) {
        env.storage()
            .instance()
            .set(&DataKey::TotalPending, &(Self::total_pending(env) - amount));
    }

    /// Pro-rata payout for a claim of `requested` when the reserve must cover
    /// every pending claim. Pays in full while the reserve covers them all;
    /// otherwise pays `requested * reserve / total_pending`, rounded down.
    /// Each payout keeps the reserve-to-pending ratio, so claims decided later
    /// receive the same fraction as earlier ones and the reserve never goes
    /// negative. Rounding dust stays in the reserve.
    fn payout_share(env: &Env, requested: i128) -> Result<i128, InsuranceError> {
        let reserve = Self::reserve(env);
        let total = Self::total_pending(env);
        if reserve >= total {
            return Ok(requested);
        }
        requested
            .checked_mul(reserve)
            .map(|scaled| scaled / total)
            .ok_or(InsuranceError::InvalidAmount)
    }

    fn sub_reserve(env: &Env, amount: i128) {
        env.storage()
            .instance()
            .set(&DataKey::Reserve, &(Self::reserve(env) - amount));
    }

    fn next_claim_id(env: &Env) -> u64 {
        let id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextClaimId)
            .unwrap_or(1);
        env.storage()
            .instance()
            .set(&DataKey::NextClaimId, &(id + 1));
        id
    }

    fn read_coverage(env: &Env, vault_id: u64) -> Option<Coverage> {
        env.storage().persistent().get(&DataKey::Coverage(vault_id))
    }

    fn write_coverage(env: &Env, vault_id: u64, coverage: &Coverage) {
        let key = DataKey::Coverage(vault_id);
        env.storage().persistent().set(&key, coverage);
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    fn read_claim(env: &Env, claim_id: u64) -> Option<Claim> {
        env.storage().persistent().get(&DataKey::Claim(claim_id))
    }

    fn write_claim(env: &Env, claim_id: u64, claim: &Claim) {
        let key = DataKey::Claim(claim_id);
        env.storage().persistent().set(&key, claim);
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
    }
}

#[cfg(test)]
mod test;
