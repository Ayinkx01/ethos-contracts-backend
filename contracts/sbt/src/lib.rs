#![no_std]

#[cfg(test)]
mod atomic_release_tests;
#[cfg(test)]
mod escrow_proof_tests;
#[cfg(test)]
mod recovery_tests;
// Disabled: these modules target APIs that no longer exist on the contract
// (`mint_sbt`, `transfer_sbt`, `create_event_sbt`, chain of custody) and use
// `std`, which is unavailable in this `no_std` crate. Files kept for reference.
#[cfg(any())]
mod delegation_tests;
#[cfg(any())]
mod event_registry_tests;
#[cfg(any())]
mod custody_tracking_tests;
#[cfg(test)]
mod composition_tests;
#[cfg(test)]
mod escrow_cancel_tests;
mod compression;

use crate::compression::{
    compress_metadata as compress_metadata_bytes, decompress_metadata as decompress_metadata_bytes,
    is_compressed, MAX_METADATA_SIZE,
};
use soroban_sdk::{
    contract, contractclient, contracterror, contractimpl, contracttype, panic_with_error,
    symbol_short, Address, Bytes, BytesN, Env, Map, String, Vec,
};

const MINT_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_mint");
const COMPOSE_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_cmpse");
const DECOMPOSE_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_dcmp");
const SHARED_METADATA_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_smeta");
const BATCH_TRANSFER_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_btxfr");
const DELEGATE_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_dlg");
const REVOKE_DELEGATE_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_rdlg");
const METADATA_COMPRESSED_TOPIC: soroban_sdk::Symbol = symbol_short!("sbt_mcmp");
const FRACTIONAL_CREATED_TOPIC: soroban_sdk::Symbol = symbol_short!("frac_crt");
const ESCROW_CREATED_TOPIC: soroban_sdk::Symbol = symbol_short!("esc_crt");
const ESCROW_RELEASED_TOPIC: soroban_sdk::Symbol = symbol_short!("esc_rel");
const ESCROW_CANCELLED_TOPIC: soroban_sdk::Symbol = symbol_short!("esc_cnl");

/// Seconds after escrow creation before the owner may cancel an escrow without
/// the escrow agent's co-signature (#1099).
pub const ESCROW_CANCEL_DEADLINE_SECS: u64 = 30 * 86_400;
const RECOVERY_CODES_GENERATED_TOPIC: soroban_sdk::Symbol = symbol_short!("rc_gen");
const RECOVERY_SUCCEEDED_TOPIC: soroban_sdk::Symbol = symbol_short!("rc_ok");
const RECOVERY_RATE_LIMITED_TOPIC: soroban_sdk::Symbol = symbol_short!("rc_rl");

/// Number of one-time recovery codes an owner commits per `commit_sbt_recovery_codes` call.
pub const RECOVERY_CODE_COUNT: u32 = 5;
/// Recovery attempts allowed per `RECOVERY_ATTEMPT_WINDOW_SECONDS` window, per SBT.
pub const RECOVERY_MAX_ATTEMPTS: u32 = 5;
pub const RECOVERY_ATTEMPT_WINDOW_SECONDS: u64 = 3600;

/// A whole share of ownership, expressed in basis points (10_000 = 100%).
const TOTAL_BASIS_POINTS: u64 = 10_000;

/// Maximum number of direct components a single composition node may reference
/// (issue #782). Prevents unbounded storage writes in `set_composition_components`.
pub const MAX_COMPOSITION_COMPONENTS: u32 = 16;

/// Maximum nesting depth allowed when resolving a composition graph (issue #782).
/// Prevents unbounded recursion / stack growth in `resolve_composition_inner`
/// and limits the total nodes traversed in `composition_reaches_any`.
pub const MAX_COMPOSITION_DEPTH: u32 = 8;

/// Maximum number of credentials accepted per `atomic_release_credentials` call
/// (issue #781). Keeps the batch within per-transaction compute budget.
pub const MAX_CREDENTIAL_BATCH: u32 = 50;

/// Length in bytes of an escrow commitment: a SHA-256 digest (issue #1094).
pub const ESCROW_COMMITMENT_LEN: u32 = 32;
/// Maximum length of an escrow release proof, in bytes (issue #1094).
pub const MAX_ESCROW_PROOF_LEN: u32 = 256;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum SbtError {
    /// Contract has already been initialized.
    AlreadyInitialized = 1,
    /// Contract has not been initialized.
    NotInitialized = 2,
    /// No SBT exists with the given id.
    TokenNotFound = 3,
    /// Metadata bytes were empty.
    EmptyMetadata = 4,
    /// The SBT is already composed with an NFT.
    AlreadyComposed = 5,
    /// The SBT is not currently composed with any NFT.
    NotComposed = 6,
    /// The caller does not own the referenced NFT on the target contract.
    NftOwnershipMismatch = 7,
    /// Delegation duration must be greater than zero.
    InvalidDuration = 8,
    /// The SBT has no active (non-expired) delegation.
    NoActiveDelegation = 9,
    /// `sbt_ids` and `transfers` must be the same length.
    MismatchedBatchLengths = 10,
    /// A conditional transfer's condition was not satisfied.
    TransferConditionNotMet = 11,
    /// Batch operations require at least one entry.
    EmptyBatch = 12,
    /// An SBT cannot be delegated to its own owner.
    SelfDelegation = 13,
    /// Metadata compression failed.
    MetadataCompressionFailed = 14,
    /// SBT id maps to compressed metadata; decompression must be used.
    MetadataIsCompressed = 15,
    /// SBT is fractionally owned; cannot perform operation on single-owner SBTs only.
    FractionalOwnershipExists = 16,
    /// Unanimous approval is required for fractional operations.
    ApprovalNotUnanimous = 17,
    /// Fraction total does not equal basis points (10000).
    InvalidFractionSum = 18,
    /// Holder not found in fractional ownership.
    HolderNotFound = 19,
    /// SBT is not in escrow.
    NotInEscrow = 20,
    /// SBT is already in escrow with another agent.
    AlreadyInEscrow = 21,
    /// Escrow conditions not met.
    EscrowConditionsNotMet = 22,
    /// Only escrow agent can perform this action.
    NotEscrowAgent = 23,
    /// Holder count and fraction count must match.
    MismatchedOwnershipArrays = 24,
    /// An escrowed credential has already been released.
    CredentialAlreadyReleased = 25,
    /// A credential id appears more than once in an atomic release batch.
    DuplicateCredentialId = 26,
    /// No unused recovery codes exist for this SBT.
    NoRecoveryCodes = 27,
    /// Recovery attempts have exceeded the allowed rate for the current window.
    RecoveryRateLimited = 28,
    /// The credential batch exceeds the per-transaction limit (issue #781).
    BatchTooLarge = 29,
    /// The component list exceeds the per-composition limit (issue #782).
    TooManyComponents = 30,
    /// The composition graph exceeds the maximum nesting depth (issue #782).
    CompositionTooDeep = 31,
    /// A composition component list references the SBT itself or forms a cycle.
    InvalidCompositionGraph = 32,
    /// The SBT is held in an active (unreleased) escrow and cannot change holder.
    EscrowActive = 33,
    /// The escrow agent cannot be the SBT owner; self-escrow is rejected.
    SelfEscrowAgent = 34,
    /// A commitment set must contain exactly `RECOVERY_CODE_COUNT` hashes.
    InvalidRecoveryCodeCount = 35,
    /// The same recovery code hash appears twice in one commitment set.
    DuplicateRecoveryCode = 36,
    /// This recovery code hash is already committed to, or was used by, an SBT.
    RecoveryCodeInUse = 37,
}

/// Storage key discriminants. All per-token state is keyed by `sbt_id`.
#[contracttype]
pub enum DataKey {
    Admin,
    NextTokenId,
    Owner(u64),
    Metadata(u64),
    MintedAt(u64),
    Composition(u64),
    CompositionComponents(u64),
    SharedMetadata(u64),
    Delegation(u64),
    DelegationHistory(u64),
    /// Mapping of which SBTs have compressed metadata (schema_version >= 3).
    MetadataCompressed(u64),
    /// Fractional ownership for an SBT (issue #45).
    FractionalOwnership(u64),
    /// Ownership history for fractional SBTs (issue #45).
    OwnershipHistory(u64),
    /// SBT escrow records (issue #46).
    Escrow(u64),
    /// Escrow counter for generating unique escrow IDs.
    NextEscrowId,
    /// Escrow history for auditing.
    EscrowHistory(u64),
    /// sbt_id -> unused, hashed recovery codes (issue #51).
    RecoveryCodes(u64),
    /// recovery code hash -> sbt_id that committed it. Kept after the code is
    /// used, so a spent code cannot be committed again.
    RecoveryCodeOwner(BytesN<32>),
    /// sbt_id -> recovery attempt rate-limit state (issue #51).
    RecoveryAttempts(u64),
}

/// A bridge record linking an SBT to a token on a standard (transferable) NFT
/// contract. While composed, the SBT and the referenced NFT are treated as a
/// linked pair for the purposes of shared metadata; composing does not move
/// or lock the NFT itself, it only records the association on-chain.
#[contracttype]
#[derive(Clone)]
pub struct CompositionRecord {
    pub nft_address: Address,
    pub nft_id: u64,
    pub composed_at: u64,
}

/// Bounded local component references used when resolving composed ownership.
#[contracttype]
#[derive(Clone)]
pub struct CompositionComponents {
    pub component_ids: Vec<u64>,
}

#[contracttype]
#[derive(Clone)]
pub struct DelegationRecord {
    pub delegate: Address,
    pub delegated_at: u64,
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelegationAction {
    Delegated,
    Revoked,
}

/// An append-only audit entry recording a single delegation lifecycle event.
#[contracttype]
#[derive(Clone)]
pub struct DelegationHistoryEntry {
    pub delegate: Address,
    pub action: DelegationAction,
    pub at: u64,
    pub expires_at: u64,
}

/// Represents fractional ownership of an SBT. Multiple holders can own portions of a single SBT.
#[contracttype]
#[derive(Clone)]
pub struct FractionalOwnership {
    pub sbt_id: u64,
    pub holders: Vec<Address>,
    pub fractions: Vec<u64>, // Each fraction is in basis points (0-10000), sum = 10_000
    pub created_at: u64,
}

/// Ownership history entry for tracking fraction changes.
#[contracttype]
#[derive(Clone)]
pub struct OwnershipHistoryEntry {
    pub sbt_id: u64,
    pub holder: Address,
    pub fraction: u64,
    pub action: OwnershipAction,
    pub at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnershipAction {
    Created,
    Updated,
    Removed,
}

/// SBT held in escrow pending condition satisfaction.
#[contracttype]
#[derive(Clone)]
pub struct EscrowRecord {
    pub escrow_id: u64,
    pub sbt_id: u64,
    pub escrow_agent: Address,
    pub conditions: Bytes,
    pub created_at: u64,
    pub released: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscrowStatus {
    Active,
    Released,
    Disputed,
}

/// Per-SBT recovery attempt rate-limit state (issue #51). Both successful
/// and failed recovery attempts count toward `attempt_count` within a
/// `RECOVERY_ATTEMPT_WINDOW_SECONDS` window starting at `window_start`, so
/// brute-forcing a recovery code is bounded to `RECOVERY_MAX_ATTEMPTS`
/// guesses per window.
#[contracttype]
#[derive(Clone)]
pub struct RecoveryAttemptState {
    pub attempt_count: u32,
    pub window_start: u64,
}

/// A condition gating one leg of a conditional batch transfer.
#[contracttype]
#[derive(Clone)]
pub enum TransferCondition {
    /// No restriction beyond ownership.
    Always,
    /// The SBT must have been held by its current owner for at least this
    /// many seconds (measured from mint time).
    MinHoldSeconds(u64),
    /// The SBT must not currently have an active (non-expired) delegation.
    NoActiveDelegation,
}

/// One leg of a `batch_transfer_sbt_conditional` call: the destination owner
/// and the condition that must hold for the transfer to be applied.
#[contracttype]
#[derive(Clone)]
pub struct TransferInstruction {
    pub to: Address,
    pub condition: TransferCondition,
}

/// Minimal interface bridged to standard (transferable) NFT contracts so an
/// SBT can be composed with an NFT the same owner holds elsewhere.
#[contractclient(name = "NftClient")]
pub trait NftInterface {
    fn owner_of(env: Env, token_id: u64) -> Address;
}

#[contract]
pub struct SbtContract;

#[contractimpl]
impl SbtContract {
    // ---- admin/lifecycle ----

    /// Constructor: sets the admin as part of the deployment transaction.
    ///
    /// Soroban runs this exactly once, atomically with contract creation
    /// (`stellar contract deploy ... -- --admin <ADDRESS>`). There is no
    /// separate `initialize` call that another account could win by calling
    /// first, so the admin is always the address the deployer passed in.
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::NextTokenId, &0u64);
    }

    /// Mints a new soulbound token to `to`. Admin only.
    pub fn mint(env: Env, to: Address, metadata: String) -> u64 {
        Self::require_admin(&env);
        if metadata.is_empty() {
            panic_with_error!(&env, SbtError::EmptyMetadata);
        }

        let sbt_id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextTokenId)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::NextTokenId, &(sbt_id + 1));

        env.storage().persistent().set(&DataKey::Owner(sbt_id), &to);
        env.storage()
            .persistent()
            .set(&DataKey::Metadata(sbt_id), &metadata);
        env.storage()
            .persistent()
            .set(&DataKey::MintedAt(sbt_id), &env.ledger().timestamp());

        env.events().publish((MINT_TOPIC,), (sbt_id, to));
        sbt_id
    }

    pub fn owner_of(env: Env, sbt_id: u64) -> Address {
        Self::load_owner(&env, sbt_id)
    }

    pub fn get_metadata(env: Env, sbt_id: u64) -> String {
        if !Self::is_sbt_metadata_compressed(env.clone(), sbt_id) {
            return env
                .storage()
                .persistent()
                .get(&DataKey::Metadata(sbt_id))
                .unwrap_or_else(|| panic_with_error!(&env, SbtError::TokenNotFound));
        }

        let compressed: Bytes = env
            .storage()
            .persistent()
            .get(&DataKey::Metadata(sbt_id))
            .unwrap_or_else(|| panic_with_error!(&env, SbtError::TokenNotFound));
        let metadata = decompress_metadata_bytes(&env, &compressed)
            .unwrap_or_else(|_| panic_with_error!(&env, SbtError::MetadataCompressionFailed));
        Self::bytes_to_string(&env, &metadata)
    }

    /// Compress arbitrary credential metadata using the Ethos MessagePack format.
    ///
    /// Metadata that would not become smaller is returned unchanged.
    pub fn compress_metadata(env: Env, metadata: Bytes) -> Bytes {
        compress_metadata_bytes(&env, &metadata)
    }

    /// Decompress current, legacy, or ordinary uncompressed credential metadata.
    pub fn decompress_metadata(env: Env, metadata: Bytes) -> Bytes {
        decompress_metadata_bytes(&env, &metadata)
            .unwrap_or_else(|_| panic_with_error!(&env, SbtError::MetadataCompressionFailed))
    }

    /// Compress an SBT's metadata in-place. Owner only.
    pub fn compress_sbt_metadata(env: Env, sbt_id: u64) -> u64 {
        Self::require_owner(&env, sbt_id);

        if Self::is_sbt_metadata_compressed(env.clone(), sbt_id) {
            return 0;
        }

        let metadata: String = env
            .storage()
            .persistent()
            .get(&DataKey::Metadata(sbt_id))
            .unwrap_or_else(|| panic_with_error!(&env, SbtError::TokenNotFound));
        let metadata = Self::string_to_bytes(&env, &metadata);
        let compressed = compress_metadata_bytes(&env, &metadata);

        if !is_compressed(&compressed) {
            return 0;
        }

        let original_size = metadata.len() as u64;
        let compressed_size = compressed.len() as u64;

        env.storage()
            .persistent()
            .set(&DataKey::Metadata(sbt_id), &compressed);
        env.storage()
            .persistent()
            .set(&DataKey::MetadataCompressed(sbt_id), &true);

        env.events().publish(
            (METADATA_COMPRESSED_TOPIC,),
            (sbt_id, original_size, compressed_size),
        );

        original_size.saturating_sub(compressed_size)
    }

    /// Decompress an SBT's metadata if it was compressed, returning raw bytes.
    pub fn decompress_sbt_metadata(env: Env, sbt_id: u64) -> Bytes {
        if !Self::is_sbt_metadata_compressed(env.clone(), sbt_id) {
            let metadata: String = env
                .storage()
                .persistent()
                .get(&DataKey::Metadata(sbt_id))
                .unwrap_or_else(|| panic_with_error!(&env, SbtError::TokenNotFound));
            return Self::string_to_bytes(&env, &metadata);
        }

        let metadata: Bytes = env
            .storage()
            .persistent()
            .get(&DataKey::Metadata(sbt_id))
            .unwrap_or_else(|| panic_with_error!(&env, SbtError::TokenNotFound));

        decompress_metadata_bytes(&env, &metadata)
            .unwrap_or_else(|_| panic_with_error!(&env, SbtError::MetadataCompressionFailed))
    }

    /// Check if an SBT's metadata is compressed.
    pub fn is_sbt_metadata_compressed(env: Env, sbt_id: u64) -> bool {
        env.storage()
            .persistent()
            .get::<DataKey, bool>(&DataKey::MetadataCompressed(sbt_id))
            .unwrap_or(false)
    }

    // ---- #45: Fractional Ownership ----

    /// Create a fractionally-owned SBT. All holders must approve.
    pub fn create_fractional_sbt(
        env: Env,
        sbt_id: u64,
        holders: Vec<Address>,
        fractions: Vec<u64>,
    ) -> u64 {
        Self::require_owner(&env, sbt_id);

        if holders.len() != fractions.len() {
            panic_with_error!(&env, SbtError::MismatchedOwnershipArrays);
        }
        if holders.is_empty() {
            panic_with_error!(&env, SbtError::EmptyBatch);
        }

        // Validate fractions sum to 10000 basis points
        let mut total: u64 = 0;
        for fraction in fractions.iter() {
            total = total.saturating_add(fraction);
        }
        if total != TOTAL_BASIS_POINTS {
            panic_with_error!(&env, SbtError::InvalidFractionSum);
        }

        let fractional = FractionalOwnership {
            sbt_id,
            holders: holders.clone(),
            fractions: fractions.clone(),
            created_at: env.ledger().timestamp(),
        };

        env.storage()
            .persistent()
            .set(&DataKey::FractionalOwnership(sbt_id), &fractional);

        // Record ownership history
        for (holder, fraction) in holders.iter().zip(fractions.iter()) {
            let history_entry = OwnershipHistoryEntry {
                sbt_id,
                holder: holder.clone(),
                fraction: fraction,
                action: OwnershipAction::Created,
                at: env.ledger().timestamp(),
            };
            Self::push_ownership_history(&env, sbt_id, history_entry);
        }

        env.events().publish((FRACTIONAL_CREATED_TOPIC,), sbt_id);
        sbt_id
    }

    /// Get fractional ownership details for an SBT.
    pub fn get_fractional_ownership(env: Env, sbt_id: u64) -> Option<FractionalOwnership> {
        env.storage()
            .persistent()
            .get(&DataKey::FractionalOwnership(sbt_id))
    }

    /// Check if an SBT is fractionally owned.
    pub fn is_fractional(env: Env, sbt_id: u64) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::FractionalOwnership(sbt_id))
    }

    // ---- #46: SBT Escrow for Conditional Transfer ----

    /// Place an SBT in escrow with a release commitment.
    ///
    /// `conditions` must be the 32-byte SHA-256 digest of the release proof
    /// (see `release_sbt_from_escrow`).
    pub fn escrow_sbt(env: Env, sbt_id: u64, escrow_agent: Address, conditions: Bytes) -> u64 {
        let owner = Self::require_owner(&env, sbt_id);

        // An owner acting as their own escrow agent could escrow the credential
        // to themselves and release it without any third party involved.
        if escrow_agent == owner {
            panic_with_error!(&env, SbtError::SelfEscrowAgent);
        }

        if env.storage().persistent().has(&DataKey::Escrow(sbt_id)) {
            panic_with_error!(&env, SbtError::AlreadyInEscrow);
        }
        if conditions.len() != ESCROW_COMMITMENT_LEN {
            panic_with_error!(&env, SbtError::InvalidCommitment);
        }

        let escrow_id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextEscrowId)
            .unwrap_or(0);
        env.storage()
            .instance()
            .set(&DataKey::NextEscrowId, &(escrow_id + 1));

        let escrow = EscrowRecord {
            escrow_id,
            sbt_id,
            escrow_agent: escrow_agent.clone(),
            conditions: conditions.clone(),
            created_at: env.ledger().timestamp(),
            released: false,
        };

        env.storage()
            .persistent()
            .set(&DataKey::Escrow(sbt_id), &escrow);

        env.events()
            .publish((ESCROW_CREATED_TOPIC,), (escrow_id, sbt_id, escrow_agent));

        escrow_id
    }

    /// Release an SBT from escrow by presenting its release proof.
    ///
    /// The proof is the preimage of the escrow's commitment: `sha256(proof)`
    /// must equal the 32-byte `conditions` stored by `escrow_sbt`. A proof is
    /// 1 to `MAX_ESCROW_PROOF_LEN` bytes. The escrow agent must authorize the
    /// call. An escrow releases at most once, so a replayed proof is rejected.
    pub fn release_sbt_from_escrow(env: Env, sbt_id: u64, proof: Bytes) {
        let mut escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&DataKey::Escrow(sbt_id))
            .unwrap_or_else(|| panic_with_error!(&env, SbtError::NotInEscrow));

        escrow.escrow_agent.require_auth();

        if escrow.released {
            panic_with_error!(&env, SbtError::CredentialAlreadyReleased);
        }
        if proof.is_empty() {
            panic_with_error!(&env, SbtError::EmptyProof);
        }
        if proof.len() > MAX_ESCROW_PROOF_LEN {
            panic_with_error!(&env, SbtError::ProofTooLarge);
        }

        let digest: Bytes = env.crypto().sha256(&proof).into();
        if digest != escrow.conditions {
            panic_with_error!(&env, SbtError::InvalidProof);
        }

        escrow.released = true;
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(sbt_id), &escrow);

        env.events()
            .publish((ESCROW_RELEASED_TOPIC,), (escrow.escrow_id, sbt_id));
    }

    /// Cancels an escrow that has not been released, returning the SBT to the
    /// owner's unrestricted control (#1099).
    ///
    /// The owner must authorize. Before `ESCROW_CANCEL_DEADLINE_SECS` have
    /// passed since creation, the escrow agent must also authorize (mutual
    /// agreement). After the deadline the owner may cancel alone. A released
    /// escrow cannot be cancelled.
    pub fn cancel_escrow(env: Env, sbt_id: u64) {
        Self::require_owner(&env, sbt_id);

        let escrow: EscrowRecord = env
            .storage()
            .persistent()
            .get(&DataKey::Escrow(sbt_id))
            .unwrap_or_else(|| panic_with_error!(&env, SbtError::NotInEscrow));

        if escrow.released {
            panic_with_error!(&env, SbtError::CredentialAlreadyReleased);
        }

        let deadline = escrow.created_at.saturating_add(ESCROW_CANCEL_DEADLINE_SECS);
        if env.ledger().timestamp() < deadline {
            escrow.escrow_agent.require_auth();
        }

        env.storage().persistent().remove(&DataKey::Escrow(sbt_id));

        env.events()
            .publish((ESCROW_CANCELLED_TOPIC,), (escrow.escrow_id, sbt_id));
    }

    /// Releases multiple escrowed credentials in one atomic invocation.
    ///
    /// Every credential is validated before any escrow record is updated. Each
    /// distinct escrow agent must authorize the invocation, which attests that
    /// the corresponding escrow condition has been satisfied. If any id is
    /// duplicated, missing from escrow, already released, or lacks agent
    /// authorization, Soroban aborts the invocation and commits no changes.
    ///
    /// The returned vector preserves the input order and contains `true` for
    /// every credential when the complete batch succeeds.
    pub fn atomic_release_credentials(env: Env, credential_ids: Vec<u64>) -> Vec<bool> {
        if credential_ids.is_empty() {
            panic_with_error!(&env, SbtError::EmptyBatch);
        }
        if credential_ids.len() > MAX_CREDENTIAL_BATCH {
            panic_with_error!(&env, SbtError::BatchTooLarge);
        }

        let mut seen_ids: Map<u64, bool> = Map::new(&env);
        let mut authorized_agents: Map<Address, bool> = Map::new(&env);
        let mut escrows: Vec<EscrowRecord> = Vec::new(&env);

        for credential_id in credential_ids.iter() {
            if seen_ids.contains_key(credential_id) {
                panic_with_error!(&env, SbtError::DuplicateCredentialId);
            }
            seen_ids.set(credential_id, true);

            let escrow: EscrowRecord = env
                .storage()
                .persistent()
                .get(&DataKey::Escrow(credential_id))
                .unwrap_or_else(|| panic_with_error!(&env, SbtError::NotInEscrow));

            if escrow.released {
                panic_with_error!(&env, SbtError::CredentialAlreadyReleased);
            }

            if !authorized_agents.contains_key(escrow.escrow_agent.clone()) {
                escrow.escrow_agent.require_auth();
                authorized_agents.set(escrow.escrow_agent.clone(), true);
            }

            escrows.push_back(escrow);
        }

        let mut results = Vec::new(&env);
        for escrow in escrows.iter() {
            let mut released = escrow.clone();
            released.released = true;

            env.storage()
                .persistent()
                .set(&DataKey::Escrow(released.sbt_id), &released);
            env.events().publish(
                (ESCROW_RELEASED_TOPIC,),
                (released.escrow_id, released.sbt_id),
            );
            results.push_back(true);
        }

        results
    }

    /// Get escrow details for an SBT if it is in escrow.
    pub fn get_escrow_status(env: Env, sbt_id: u64) -> Option<EscrowRecord> {
        env.storage().persistent().get(&DataKey::Escrow(sbt_id))
    }

    // ---- #54: SBT composability with other NFTs ----

    /// Bridges this SBT to a token on a standard NFT contract. Requires the
    /// SBT owner to also currently own `nft_id` on `nft_address` (verified
    /// via a cross-contract call to the NFT contract's `owner_of`).
    pub fn compose_sbt_with_nft(env: Env, sbt_id: u64, nft_address: Address, nft_id: u64) {
        let owner = Self::require_owner(&env, sbt_id);

        if env.storage().persistent().has(&DataKey::Composition(sbt_id)) {
            panic_with_error!(&env, SbtError::AlreadyComposed);
        }

        let nft_owner = NftClient::new(&env, &nft_address).owner_of(&nft_id);
        if nft_owner != owner {
            panic_with_error!(&env, SbtError::NftOwnershipMismatch);
        }

        let record = CompositionRecord {
            nft_address: nft_address.clone(),
            nft_id,
            composed_at: env.ledger().timestamp(),
        };
        env.storage()
            .persistent()
            .set(&DataKey::Composition(sbt_id), &record);

        env.events()
            .publish((COMPOSE_TOPIC,), (sbt_id, nft_address, nft_id));
    }

    /// Removes the SBT's association with any composed NFT. The NFT itself
    /// is untouched — this only clears the on-chain link.
    pub fn decompose_sbt(env: Env, sbt_id: u64) {
        Self::require_owner(&env, sbt_id);

        if !env.storage().persistent().has(&DataKey::Composition(sbt_id)) {
            panic_with_error!(&env, SbtError::NotComposed);
        }
        env.storage()
            .persistent()
            .remove(&DataKey::Composition(sbt_id));

        env.events().publish((DECOMPOSE_TOPIC,), sbt_id);
    }

    pub fn get_composition(env: Env, sbt_id: u64) -> Option<CompositionRecord> {
        env.storage().persistent().get(&DataKey::Composition(sbt_id))
    }

    /// Sets bounded local SBT components for an existing composition.
    /// Components are validated as a graph before storage is updated.
    pub fn set_composition_components(env: Env, sbt_id: u64, component_ids: Vec<u64>) {
        Self::require_owner(&env, sbt_id);
        if component_ids.is_empty() || Self::composition_reaches_any(&env, &component_ids, sbt_id) {
            panic_with_error!(&env, SbtError::InvalidCompositionGraph);
        }
        if component_ids.len() > MAX_COMPOSITION_COMPONENTS {
            panic_with_error!(&env, SbtError::TooManyComponents);
        }
        for component_id in component_ids.iter() {
            Self::load_owner(&env, component_id);
        }
        env.storage().persistent().set(
            &DataKey::CompositionComponents(sbt_id),
            &CompositionComponents { component_ids },
        );
    }

    pub fn get_composition_components(env: Env, sbt_id: u64) -> Option<Vec<u64>> {
        env.storage()
            .persistent()
            .get::<DataKey, CompositionComponents>(&DataKey::CompositionComponents(sbt_id))
            .map(|components| components.component_ids)
    }

    /// Resolves all reachable local components with a hard depth and cycle bound.
    pub fn resolve_composition(env: Env, sbt_id: u64) -> Vec<u64> {
        let mut visited = Map::new(&env);
        let mut resolved = Vec::new(&env);
        Self::resolve_composition_inner(&env, sbt_id, 0, &mut visited, &mut resolved);
        resolved
    }

    /// Sets metadata shared across the SBT and any NFT it is composed with.
    /// Owner only.
    pub fn set_shared_metadata(env: Env, sbt_id: u64, metadata: String) {
        Self::require_owner(&env, sbt_id);
        env.storage()
            .persistent()
            .set(&DataKey::SharedMetadata(sbt_id), &metadata);
        env.events().publish((SHARED_METADATA_TOPIC,), sbt_id);
    }

    pub fn get_shared_metadata(env: Env, sbt_id: u64) -> Option<String> {
        env.storage()
            .persistent()
            .get(&DataKey::SharedMetadata(sbt_id))
    }

    // ---- #53: batch transfer with conditions ----

    /// Transfers multiple SBTs in a single call, each gated by its own
    /// [`TransferCondition`]. `sbt_ids[i]` is transferred per
    /// `transfers[i]`. Every leg's ownership auth and condition are
    /// validated before any storage is mutated, so the whole batch either
    /// fully applies or (on any panic) fully reverts — Soroban only commits
    /// state changes from a top-level invocation that returns successfully.
    pub fn batch_transfer_sbt_conditional(
        env: Env,
        sbt_ids: Vec<u64>,
        transfers: Vec<TransferInstruction>,
    ) {
        if sbt_ids.len() != transfers.len() {
            panic_with_error!(&env, SbtError::MismatchedBatchLengths);
        }
        if sbt_ids.is_empty() {
            panic_with_error!(&env, SbtError::EmptyBatch);
        }

        for (sbt_id, instruction) in sbt_ids.iter().zip(transfers.iter()) {
            let owner = Self::require_owner(&env, sbt_id);
            Self::ensure_transferable(&env, sbt_id);
            if !Self::evaluate_condition(&env, sbt_id, &owner, &instruction.condition) {
                panic_with_error!(&env, SbtError::TransferConditionNotMet);
            }
        }

        for (sbt_id, instruction) in sbt_ids.iter().zip(transfers.iter()) {
            env.storage()
                .persistent()
                .set(&DataKey::Owner(sbt_id), &instruction.to);
            // A delegation granted by the previous owner should not carry
            // over to the new owner.
            env.storage()
                .persistent()
                .remove(&DataKey::Delegation(sbt_id));

            env.events()
                .publish((BATCH_TRANSFER_TOPIC,), (sbt_id, instruction.to.clone()));
        }
    }

    // ---- #52: delegation with time limits ----

    /// Temporarily delegates the SBT to `delegate` for `duration_seconds`.
    /// Does not change ownership. Owner only.
    pub fn delegate_sbt_temporarily(
        env: Env,
        sbt_id: u64,
        delegate: Address,
        duration_seconds: u64,
    ) {
        let owner = Self::require_owner(&env, sbt_id);
        if duration_seconds == 0 {
            panic_with_error!(&env, SbtError::InvalidDuration);
        }
        if delegate == owner {
            panic_with_error!(&env, SbtError::SelfDelegation);
        }

        let now = env.ledger().timestamp();
        let expires_at = now.saturating_add(duration_seconds);

        let record = DelegationRecord {
            delegate: delegate.clone(),
            delegated_at: now,
            expires_at,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Delegation(sbt_id), &record);

        Self::push_delegation_history(
            &env,
            sbt_id,
            DelegationHistoryEntry {
                delegate: delegate.clone(),
                action: DelegationAction::Delegated,
                at: now,
                expires_at,
            },
        );

        env.events()
            .publish((DELEGATE_TOPIC,), (sbt_id, delegate, expires_at));
    }

    /// Revokes the SBT's active delegation before it expires. Owner only.
    pub fn revoke_sbt_delegation(env: Env, sbt_id: u64) {
        Self::require_owner(&env, sbt_id);

        let record: DelegationRecord = env
            .storage()
            .persistent()
            .get(&DataKey::Delegation(sbt_id))
            .unwrap_or_else(|| panic_with_error!(&env, SbtError::NoActiveDelegation));

        env.storage()
            .persistent()
            .remove(&DataKey::Delegation(sbt_id));

        let now = env.ledger().timestamp();
        Self::push_delegation_history(
            &env,
            sbt_id,
            DelegationHistoryEntry {
                delegate: record.delegate.clone(),
                action: DelegationAction::Revoked,
                at: now,
                expires_at: record.expires_at,
            },
        );

        env.events()
            .publish((REVOKE_DELEGATE_TOPIC,), (sbt_id, record.delegate));
    }

    /// Returns the current delegate, or `None` if there is no delegation or
    /// it has expired. Expiry is enforced here at read time rather than by
    /// eagerly clearing storage, mirroring how attestations are honored
    /// elsewhere in this workspace only while still currently valid.
    pub fn get_active_delegate(env: Env, sbt_id: u64) -> Option<Address> {
        let record: DelegationRecord =
            env.storage().persistent().get(&DataKey::Delegation(sbt_id))?;
        if record.expires_at > env.ledger().timestamp() {
            Some(record.delegate)
        } else {
            None
        }
    }

    pub fn get_delegation_history(env: Env, sbt_id: u64) -> Vec<DelegationHistoryEntry> {
        Self::load_delegation_history(&env, sbt_id)
    }

    // ---- #51: recovery code system ----
    //
    // Recovery codes let a lost SBT be reclaimed without the original
    // owner's signature (the whole point of a recovery flow is that the
    // owner can no longer sign). Only `sha256(code)` is ever stored; the
    // plaintext codes are returned once, at generation time, and the caller
    // is responsible for storing them off-chain. Regenerating replaces (and
    // so invalidates) any previously issued, unused codes.
    //
    // `recover_sbt_with_recovery_code` takes an explicit `new_holder`
    // address rather than relying on an implicit caller identity: Soroban
    // has no `msg.sender` equivalent, so the address regaining control must
    // be passed and authorized explicitly.
    //
    // Codes are generated off-chain by the owner from a cryptographically
    // secure source, and only their SHA-256 hashes are committed on-chain
    // (`commit_sbt_recovery_codes`). The contract never receives or returns a
    // plaintext code before it is spent, so transaction arguments and results
    // reveal nothing that can be used for recovery. See
    // docs/sbt-recovery-code-threat-assessment.md for why the on-chain PRNG
    // was replaced.

    /// Commits the owner's recovery code hashes for `sbt_id`. Owner only.
    ///
    /// `commitments` must hold exactly `RECOVERY_CODE_COUNT` distinct values,
    /// each `sha256(code)` for a code the owner generated off-chain. Committing
    /// replaces any previously committed codes that were not yet used. A hash
    /// already committed to another SBT, or one that was spent for recovery on
    /// any SBT, is rejected.
    pub fn commit_sbt_recovery_codes(env: Env, sbt_id: u64, commitments: Vec<BytesN<32>>) {
        Self::require_owner(&env, sbt_id);

        if commitments.len() != RECOVERY_CODE_COUNT {
            panic_with_error!(&env, SbtError::InvalidRecoveryCodeCount);
        }

        // Release this SBT's unused commitments first, so the owner can
        // recommit the same set without tripping the uniqueness check below.
        let codes_key = DataKey::RecoveryCodes(sbt_id);
        if let Some(previous) = env
            .storage()
            .persistent()
            .get::<DataKey, Vec<BytesN<32>>>(&codes_key)
        {
            for hash in previous.iter() {
                env.storage()
                    .persistent()
                    .remove(&DataKey::RecoveryCodeOwner(hash));
            }
        }

        for i in 0..commitments.len() {
            let hash = commitments.get(i).unwrap();
            for j in (i + 1)..commitments.len() {
                if commitments.get(j).unwrap() == hash {
                    panic_with_error!(&env, SbtError::DuplicateRecoveryCode);
                }
            }
            let owner_key = DataKey::RecoveryCodeOwner(hash);
            if env.storage().persistent().has(&owner_key) {
                panic_with_error!(&env, SbtError::RecoveryCodeInUse);
            }
            env.storage().persistent().set(&owner_key, &sbt_id);
        }

        env.storage().persistent().set(&codes_key, &commitments);

        env.events()
            .publish((RECOVERY_CODES_GENERATED_TOPIC, sbt_id), commitments.len());
    }

    /// Reclaims `sbt_id` for `new_holder` by redeeming a still-unused
    /// recovery code. `new_holder` must authorize the call. Rate limited to
    /// `RECOVERY_MAX_ATTEMPTS` attempts per `RECOVERY_ATTEMPT_WINDOW_SECONDS`
    /// per SBT, counting both successful and failed attempts. Returns
    /// `true` and reassigns the holder on success; `false` if the code does
    /// not match any unused, stored hash.
    pub fn recover_sbt_with_recovery_code(
        env: Env,
        sbt_id: u64,
        recovery_code: Bytes,
        new_holder: Address,
    ) -> bool {
        new_holder.require_auth();
        // Panics with TokenNotFound if the SBT does not exist, before any
        // attempt budget is consumed.
        Self::load_owner(&env, sbt_id);

        // A fractionally-owned or escrowed SBT must not change holder.
        Self::ensure_transferable(&env, sbt_id);

        Self::enforce_recovery_rate_limit(&env, sbt_id);

        let codes_key = DataKey::RecoveryCodes(sbt_id);
        let mut hashed_codes: Vec<BytesN<32>> = env
            .storage()
            .persistent()
            .get(&codes_key)
            .unwrap_or_else(|| panic_with_error!(&env, SbtError::NoRecoveryCodes));

        let submitted_hash: BytesN<32> = env.crypto().sha256(&recovery_code).into();
        let Some(index) = hashed_codes.first_index_of(submitted_hash) else {
            return false;
        };

        hashed_codes.remove(index);
        env.storage().persistent().set(&codes_key, &hashed_codes);

        env.storage()
            .persistent()
            .set(&DataKey::Owner(sbt_id), &new_holder);
        // A delegation granted by the previous holder must not carry over to
        // the new holder, mirroring `batch_transfer_sbt_conditional`.
        env.storage().persistent().remove(&DataKey::Delegation(sbt_id));

        env.events()
            .publish((RECOVERY_SUCCEEDED_TOPIC, sbt_id), new_holder);
        true
    }

    /// Enforces the per-SBT recovery attempt rate limit. Every call to
    /// `recover_sbt_with_recovery_code` — successful or failed — counts
    /// against `RECOVERY_MAX_ATTEMPTS` attempts per
    /// `RECOVERY_ATTEMPT_WINDOW_SECONDS`, so brute-forcing a recovery code
    /// is bounded. Panics with `RecoveryRateLimited` once the budget is
    /// exhausted; the window restarts on the first attempt after it elapses.
    fn enforce_recovery_rate_limit(env: &Env, sbt_id: u64) {
        let now = env.ledger().timestamp();
        let key = DataKey::RecoveryAttempts(sbt_id);
        let mut state = env
            .storage()
            .persistent()
            .get::<DataKey, RecoveryAttemptState>(&key)
            .unwrap_or(RecoveryAttemptState {
                attempt_count: 0,
                window_start: now,
            });

        if now.saturating_sub(state.window_start) >= RECOVERY_ATTEMPT_WINDOW_SECONDS {
            state.window_start = now;
            state.attempt_count = 0;
        }

        if state.attempt_count >= RECOVERY_MAX_ATTEMPTS {
            env.events()
                .publish((RECOVERY_RATE_LIMITED_TOPIC, sbt_id), state.attempt_count);
            panic_with_error!(env, SbtError::RecoveryRateLimited);
        }

        state.attempt_count += 1;
        env.storage().persistent().set(&key, &state);
    }

    // ---- helpers ----

    fn require_admin(env: &Env) {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic_with_error!(env, SbtError::NotInitialized));
        admin.require_auth();
    }

    fn string_to_bytes(env: &Env, metadata: &String) -> Bytes {
        if metadata.len() > MAX_METADATA_SIZE {
            panic_with_error!(env, SbtError::MetadataCompressionFailed);
        }

        let length = metadata.len() as usize;
        let mut buffer = [0u8; MAX_METADATA_SIZE as usize];
        metadata.copy_into_slice(&mut buffer[..length]);
        Bytes::from_slice(env, &buffer[..length])
    }

    fn bytes_to_string(env: &Env, metadata: &Bytes) -> String {
        if metadata.len() > MAX_METADATA_SIZE {
            panic_with_error!(env, SbtError::MetadataCompressionFailed);
        }

        let length = metadata.len() as usize;
        let mut buffer = [0u8; MAX_METADATA_SIZE as usize];
        metadata.copy_into_slice(&mut buffer[..length]);
        String::from_bytes(env, &buffer[..length])
    }

    fn composition_reaches_any(env: &Env, roots: &Vec<u64>, target: u64) -> bool {
        let mut visited = Map::new(env);
        let mut pending = Vec::new(env);
        for root in roots.iter() {
            pending.push_back(root);
        }
        let mut steps = 0u32;
        while let Some(current) = pending.pop_back() {
            if current == target {
                return true;
            }
            if visited.contains_key(current) {
                continue;
            }
            visited.set(current, true);
            steps += 1;
            // Visit budget for the walk. Conservative: exceeding it is treated as
            // an invalid graph. Not the nesting depth cap, which applies to resolution.
            if steps > MAX_COMPOSITION_COMPONENTS * MAX_COMPOSITION_DEPTH {
                return true;
            }
            if let Some(components) = env.storage().persistent().get::<DataKey, CompositionComponents>(
                &DataKey::CompositionComponents(current),
            ) {
                for component in components.component_ids.iter() {
                    pending.push_back(component);
                }
            }
        }
        false
    }

    fn resolve_composition_inner(
        env: &Env,
        current: u64,
        depth: u32,
        visited: &mut Map<u64, bool>,
        resolved: &mut Vec<u64>,
    ) {
        if depth >= MAX_COMPOSITION_DEPTH || visited.contains_key(current) {
            panic_with_error!(env, SbtError::CompositionTooDeep);
        }
        visited.set(current, true);
        if let Some(components) = env.storage().persistent().get::<DataKey, CompositionComponents>(
            &DataKey::CompositionComponents(current),
        ) {
            for component in components.component_ids.iter() {
                Self::load_owner(env, component);
                resolved.push_back(component);
                Self::resolve_composition_inner(env, component, depth + 1, visited, resolved);
            }
        }
    }

    fn load_owner(env: &Env, sbt_id: u64) -> Address {
        env.storage()
            .persistent()
            .get(&DataKey::Owner(sbt_id))
            .unwrap_or_else(|| panic_with_error!(env, SbtError::TokenNotFound))
    }

    fn require_owner(env: &Env, sbt_id: u64) -> Address {
        let owner = Self::load_owner(env, sbt_id);
        owner.require_auth();
        owner
    }

    /// Guards every path that changes an SBT's holder. A credential cannot
    /// change holder while it is fractionally owned (no single holder to
    /// reassign) or while an unreleased escrow is pending on it.
    fn ensure_transferable(env: &Env, sbt_id: u64) {
        if Self::is_fractional(env.clone(), sbt_id) {
            panic_with_error!(env, SbtError::FractionalOwnershipExists);
        }
        if Self::has_active_escrow(env, sbt_id) {
            panic_with_error!(env, SbtError::EscrowActive);
        }
    }

    /// True when the SBT has an escrow record that has not been released.
    fn has_active_escrow(env: &Env, sbt_id: u64) -> bool {
        env.storage()
            .persistent()
            .get::<DataKey, EscrowRecord>(&DataKey::Escrow(sbt_id))
            .map(|escrow| !escrow.released)
            .unwrap_or(false)
    }

    fn has_active_delegation(env: &Env, sbt_id: u64) -> bool {
        env.storage()
            .persistent()
            .get::<DataKey, DelegationRecord>(&DataKey::Delegation(sbt_id))
            .map(|record| record.expires_at > env.ledger().timestamp())
            .unwrap_or(false)
    }

    fn evaluate_condition(
        env: &Env,
        sbt_id: u64,
        _owner: &Address,
        condition: &TransferCondition,
    ) -> bool {
        match condition {
            TransferCondition::Always => true,
            TransferCondition::MinHoldSeconds(min_seconds) => {
                let minted_at: u64 = env
                    .storage()
                    .persistent()
                    .get(&DataKey::MintedAt(sbt_id))
                    .unwrap_or(0);
                env.ledger().timestamp().saturating_sub(minted_at) >= *min_seconds
            }
            TransferCondition::NoActiveDelegation => !Self::has_active_delegation(env, sbt_id),
        }
    }

    fn load_delegation_history(env: &Env, sbt_id: u64) -> Vec<DelegationHistoryEntry> {
        env.storage()
            .persistent()
            .get(&DataKey::DelegationHistory(sbt_id))
            .unwrap_or_else(|| Vec::new(env))
    }

    fn push_delegation_history(env: &Env, sbt_id: u64, entry: DelegationHistoryEntry) {
        let mut history = Self::load_delegation_history(env, sbt_id);
        history.push_back(entry);
        env.storage()
            .persistent()
            .set(&DataKey::DelegationHistory(sbt_id), &history);
    }

    // ---- Helpers for fractional ownership ----

    fn load_ownership_history(env: &Env, sbt_id: u64) -> Vec<OwnershipHistoryEntry> {
        env.storage()
            .persistent()
            .get(&DataKey::OwnershipHistory(sbt_id))
            .unwrap_or_else(|| Vec::new(env))
    }

    fn push_ownership_history(env: &Env, sbt_id: u64, entry: OwnershipHistoryEntry) {
        if let Err(err) = Self::try_push_ownership_history(env, sbt_id, entry) {
            panic_with_error!(env, err);
        }
    }

    /// Non-panicking variant of [`push_ownership_history`]. Returns
    /// `InvalidFractionSum` instead of aborting when the shares recorded
    /// across a token's history would exceed 100% (`TOTAL_BASIS_POINTS`),
    /// and commits nothing in that case. Used by tests to assert that
    /// over-allocation leaves the history untouched.
    fn try_push_ownership_history(
        env: &Env,
        sbt_id: u64,
        entry: OwnershipHistoryEntry,
    ) -> Result<(), SbtError> {
        let mut history = Self::load_ownership_history(env, sbt_id);

        // Guard against over-allocation: the sum of shares recorded across all
        // history rows for a token must never exceed 100% (TOTAL_BASIS_POINTS).
        // Creation seeds the history with rows summing to exactly 10_000 bps;
        // any sequence that would push the recorded total above that is
        // malformed and rejected before a single row is written.
        let mut total: u64 = 0;
        for existing in history.iter() {
            total = total.saturating_add(existing.fraction);
            if total > TOTAL_BASIS_POINTS {
                return Err(SbtError::InvalidFractionSum);
            }
        }
        total = total.saturating_add(entry.fraction);
        if total > TOTAL_BASIS_POINTS {
            return Err(SbtError::InvalidFractionSum);
        }

        history.push_back(entry);
        env.storage()
            .persistent()
            .set(&DataKey::OwnershipHistory(sbt_id), &history);
        Ok(())
    }
}
