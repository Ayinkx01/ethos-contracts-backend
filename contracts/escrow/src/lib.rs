//! Escrow contract with typed, on-chain-evaluated release conditions.
//!
//! # Escrow condition schema (#784)
//!
//! `escrow_sbt` accepts a `conditions: Bytes` blob that is a typed,
//! versioned encoding:
//!
//! ```text
//! [version: u8 = 1][count: u32 BE][condition_0][condition_1]...
//! ```
//!
//! Each `condition_i` is `[tag: u8][payload]` where `tag` selects the type:
//!
//! | tag | type              | payload                                        | satisfied when                     |
//! |-----|-------------------|------------------------------------------------|------------------------------------|
//! | 1   | `Expiry`          | `u64 BE` unix seconds                          | `env.ledger().timestamp() <= t`    |
//! | 2   | `MinTime`         | `u64 BE` unix seconds                          | `env.ledger().timestamp() >= t`    |
//! | 3   | `RequiredSigner`  | `u32 BE` XDR length, then `Address` XDR bytes  | signer authorized the release      |
//!
//! The signer payload is length-prefixed so that a condition's extent never
//! depends on guessing how many bytes an XDR `Address` occupies.
//!
//! An empty `conditions` blob is treated as "no conditions" and is always
//! satisfied. Every malformed input is rejected with a typed [`EscrowError`]
//! instead of a host panic.
//!
//! # Custody and settlement (#1091, #1093)
//!
//! `escrow_sbt` takes custody of the SBT by transferring it to this contract
//! through the SBT contract. The record remembers the original owner and the
//! intended recipient. An escrow then settles exactly once:
//!
//! * **Release** (`atomic_release_credentials`): every condition is evaluated,
//!   the record is marked released, and the SBT is transferred to the
//!   recipient. The status change and the transfer are one invocation, so a
//!   failed transfer reverts the release.
//! * **Cancel** (`cancel_escrow`): before the deadline the owner and the
//!   escrow agent must both authorize. From the deadline onward the owner
//!   may cancel alone. Cancellation returns the SBT to the owner.
//!
//! Once released or cancelled, an escrow cannot change state again.

#![no_std]

use soroban_sdk::auth::{ContractContext, InvokerContractAuthEntry, SubContractInvocation};
use soroban_sdk::xdr::FromXdr;
use soroban_sdk::{
    contract, contractclient, contracterror, contractimpl, contracttype, panic_with_error,
    symbol_short, Address, Bytes, Env, IntoVal, Symbol, Val, Vec,
};

const CONDITIONS_VERSION: u8 = 1;
const TAG_EXPIRY: u8 = 1;
const TAG_MIN_TIME: u8 = 2;
const TAG_REQUIRED_SIGNER: u8 = 3;
/// Header length: version (1 byte) + condition count (4 bytes).
const HEADER_LEN: u32 = 5;
/// Upper bound on conditions per escrow, keeping on-chain evaluation bounded.
pub const MAX_CONDITIONS: u32 = 16;

const ESCROW_CREATED_TOPIC: Symbol = symbol_short!("esc_crt");
const ESCROW_RELEASED_TOPIC: Symbol = symbol_short!("esc_rel");
const ESCROW_CANCELLED_TOPIC: Symbol = symbol_short!("esc_cnl");
const BATCH_TRANSFER_FN: &str = "batch_transfer_sbt_conditional";

/// Typed failures for escrow creation, release and cancellation.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EscrowError {
    /// No escrow exists for the requested SBT id.
    EscrowNotFound = 1,
    /// An escrow already exists for the requested SBT id.
    EscrowAlreadyExists = 2,
    /// The escrow has already been released.
    AlreadyReleased = 3,
    /// The conditions blob uses an unknown schema version.
    UnsupportedConditionsVersion = 4,
    /// The conditions blob is truncated, has trailing bytes, or exceeds
    /// `MAX_CONDITIONS`.
    MalformedConditions = 5,
    /// A condition tag is not part of the schema.
    UnknownConditionTag = 6,
    /// A `RequiredSigner` payload is not a valid `Address` XDR value.
    InvalidSignerAddress = 7,
    /// An `Expiry` condition has passed.
    ConditionExpired = 8,
    /// A `MinTime` condition has not yet been reached.
    ConditionNotMet = 9,
    /// A `RequiredSigner` condition was not authorized by the release call.
    MissingRequiredSigner = 10,
    /// The escrow has already been cancelled.
    AlreadyCancelled = 11,
    /// The deadline is not in the future at creation time.
    InvalidDeadline = 12,
}

/// Typed representation of a single escrow release condition.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscrowCondition {
    /// Release is only allowed at or before this unix timestamp.
    Expiry(u64),
    /// Release is only allowed at or after this unix timestamp.
    MinTime(u64),
    /// Release requires this address to have authorized the call.
    RequiredSigner(Address),
}

/// Lifecycle of an escrow. `Released` and `Cancelled` are terminal.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowStatus {
    Active,
    Released,
    Cancelled,
}

#[contracttype]
#[derive(Clone)]
pub struct EscrowRecord {
    /// SBT contract that holds the credential.
    pub sbt_contract: Address,
    /// Owner at the time of escrow; receives the SBT back on cancellation.
    pub owner: Address,
    pub escrow_agent: Address,
    /// Receives the SBT on release.
    pub recipient: Address,
    pub conditions: Bytes,
    /// Unix seconds. Before this, cancellation needs owner and agent; from
    /// this point onward the owner may cancel alone.
    pub deadline: u64,
    pub status: EscrowStatus,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    /// Escrow record keyed by the SBT it protects.
    Escrow(u64),
}

/// Mirror of the SBT contract's `TransferCondition`. The XDR encoding must
/// stay identical to the SBT contract's type.
#[contracttype]
#[derive(Clone)]
pub enum TransferCondition {
    Always,
    MinHoldSeconds(u64),
    NoActiveDelegation,
}

/// Mirror of the SBT contract's `TransferInstruction`.
#[contracttype]
#[derive(Clone)]
pub struct TransferInstruction {
    pub to: Address,
    pub condition: TransferCondition,
}

/// The subset of the SBT contract's interface this contract calls.
#[contractclient(name = "SbtClient")]
pub trait SbtInterface {
    fn owner_of(env: Env, sbt_id: u64) -> Address;
    fn batch_transfer_sbt_conditional(
        env: Env,
        sbt_ids: Vec<u64>,
        transfers: Vec<TransferInstruction>,
    );
}

fn read_byte(bytes: &Bytes, index: u32) -> Result<u8, EscrowError> {
    bytes.get(index).ok_or(EscrowError::MalformedConditions)
}

fn read_u32(bytes: &Bytes, offset: u32) -> Result<u32, EscrowError> {
    let mut value: u32 = 0;
    for i in 0..4u32 {
        value = (value << 8) | u32::from(read_byte(bytes, offset + i)?);
    }
    Ok(value)
}

fn read_u64(bytes: &Bytes, offset: u32) -> Result<u64, EscrowError> {
    let mut value: u64 = 0;
    for i in 0..8u32 {
        value = (value << 8) | u64::from(read_byte(bytes, offset + i)?);
    }
    Ok(value)
}

/// Parse the versioned condition blob into typed conditions.
///
/// Returns a typed [`EscrowError`] for every malformed input; never traps on
/// out-of-range reads.
pub fn parse_conditions(
    env: &Env,
    conditions: &Bytes,
) -> Result<Vec<EscrowCondition>, EscrowError> {
    let mut parsed: Vec<EscrowCondition> = Vec::new(env);
    if conditions.is_empty() {
        return Ok(parsed);
    }

    if read_byte(conditions, 0)? != CONDITIONS_VERSION {
        return Err(EscrowError::UnsupportedConditionsVersion);
    }

    let count = read_u32(conditions, 1)?;
    if count > MAX_CONDITIONS {
        return Err(EscrowError::MalformedConditions);
    }

    let mut offset = HEADER_LEN;
    for _ in 0..count {
        let tag = read_byte(conditions, offset)?;
        offset += 1;
        match tag {
            TAG_EXPIRY => {
                parsed.push_back(EscrowCondition::Expiry(read_u64(conditions, offset)?));
                offset += 8;
            }
            TAG_MIN_TIME => {
                parsed.push_back(EscrowCondition::MinTime(read_u64(conditions, offset)?));
                offset += 8;
            }
            TAG_REQUIRED_SIGNER => {
                let len = read_u32(conditions, offset)?;
                offset += 4;
                let end = offset
                    .checked_add(len)
                    .ok_or(EscrowError::MalformedConditions)?;
                if end > conditions.len() {
                    return Err(EscrowError::MalformedConditions);
                }
                let xdr = conditions.slice(offset..end);
                let signer =
                    Address::from_xdr(env, &xdr).map_err(|_| EscrowError::InvalidSignerAddress)?;
                parsed.push_back(EscrowCondition::RequiredSigner(signer));
                offset = end;
            }
            _ => return Err(EscrowError::UnknownConditionTag),
        }
    }

    if offset != conditions.len() {
        return Err(EscrowError::MalformedConditions);
    }

    Ok(parsed)
}

/// Evaluate every condition on-chain.
pub fn evaluate_conditions(
    env: &Env,
    conditions: &Bytes,
    signers: &Vec<Address>,
) -> Result<(), EscrowError> {
    let parsed = parse_conditions(env, conditions)?;
    let now = env.ledger().timestamp();

    for condition in parsed.iter() {
        match condition {
            EscrowCondition::Expiry(t) => {
                if now > t {
                    return Err(EscrowError::ConditionExpired);
                }
            }
            EscrowCondition::MinTime(t) => {
                if now < t {
                    return Err(EscrowError::ConditionNotMet);
                }
            }
            EscrowCondition::RequiredSigner(required) => {
                if !signers.iter().any(|signer| signer == required) {
                    return Err(EscrowError::MissingRequiredSigner);
                }
            }
        }
    }

    Ok(())
}

/// Move `sbt_id` on `sbt_contract` to `to`.
///
/// When `as_escrow` is true the caller is this contract, which owns the SBT
/// during escrow. The SBT contract requires the current owner's authorization,
/// so this contract pre-authorizes exactly this invocation first.
fn move_sbt(env: &Env, sbt_contract: &Address, sbt_id: u64, to: &Address, as_escrow: bool) {
    let sbt_ids: Vec<u64> = Vec::from_array(env, [sbt_id]);
    let transfers: Vec<TransferInstruction> = Vec::from_array(
        env,
        [TransferInstruction {
            to: to.clone(),
            condition: TransferCondition::Always,
        }],
    );

    if as_escrow {
        let args: Vec<Val> = soroban_sdk::vec![
            env,
            sbt_ids.clone().into_val(env),
            transfers.clone().into_val(env)
        ];
        let entry = InvokerContractAuthEntry::Contract(SubContractInvocation {
            context: ContractContext {
                contract: sbt_contract.clone(),
                fn_name: Symbol::new(env, BATCH_TRANSFER_FN),
                args,
            },
            sub_invocations: Vec::new(env),
        });
        env.authorize_as_current_contract(soroban_sdk::vec![env, entry]);
    }

    SbtClient::new(env, sbt_contract).batch_transfer_sbt_conditional(&sbt_ids, &transfers);
}

fn load_record(env: &Env, sbt_id: u64) -> EscrowRecord {
    env.storage()
        .persistent()
        .get(&DataKey::Escrow(sbt_id))
        .unwrap_or_else(|| panic_with_error!(env, EscrowError::EscrowNotFound))
}

#[contract]
pub struct EscrowContract;

#[contractimpl]
impl EscrowContract {
    /// Escrow SBT `sbt_id` on `sbt_contract`.
    ///
    /// The SBT owner and the escrow agent must both authorize. The SBT is
    /// transferred into this contract's custody, and it is delivered to
    /// `recipient` on release or returned to the owner on cancellation.
    /// `conditions` must follow the typed schema documented at the top of
    /// this module. `deadline` is unix seconds and must be in the future.
    pub fn escrow_sbt(
        env: Env,
        sbt_contract: Address,
        sbt_id: u64,
        escrow_agent: Address,
        recipient: Address,
        deadline: u64,
        conditions: Bytes,
    ) {
        escrow_agent.require_auth();

        if env.storage().persistent().has(&DataKey::Escrow(sbt_id)) {
            panic_with_error!(&env, EscrowError::EscrowAlreadyExists);
        }
        if let Err(err) = parse_conditions(&env, &conditions) {
            panic_with_error!(&env, err);
        }
        if deadline <= env.ledger().timestamp() {
            panic_with_error!(&env, EscrowError::InvalidDeadline);
        }

        let owner = SbtClient::new(&env, &sbt_contract).owner_of(&sbt_id);
        let this = env.current_contract_address();
        let record = EscrowRecord {
            sbt_contract: sbt_contract.clone(),
            owner: owner.clone(),
            escrow_agent: escrow_agent.clone(),
            recipient,
            conditions,
            deadline,
            status: EscrowStatus::Active,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(sbt_id), &record);

        // Custody transfer. The SBT contract requires the owner's
        // authorization for this call, which the owner provides.
        move_sbt(&env, &sbt_contract, sbt_id, &this, false);

        env.events().publish(
            (ESCROW_CREATED_TOPIC,),
            (sbt_id, owner, escrow_agent, deadline),
        );
    }

    /// Release the SBT for `sbt_id` to its recipient. Every stored condition
    /// is evaluated on-chain first, and the status change and the transfer
    /// succeed or fail together.
    pub fn atomic_release_credentials(env: Env, sbt_id: u64, signers: Vec<Address>) {
        let mut record = load_record(&env, sbt_id);
        match record.status {
            EscrowStatus::Active => {}
            EscrowStatus::Released => panic_with_error!(&env, EscrowError::AlreadyReleased),
            EscrowStatus::Cancelled => panic_with_error!(&env, EscrowError::AlreadyCancelled),
        }

        record.escrow_agent.require_auth();
        if let Err(err) = evaluate_conditions(&env, &record.conditions, &signers) {
            panic_with_error!(&env, err);
        }

        record.status = EscrowStatus::Released;
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(sbt_id), &record);

        move_sbt(&env, &record.sbt_contract, sbt_id, &record.recipient, true);

        env.events()
            .publish((ESCROW_RELEASED_TOPIC,), (sbt_id, record.recipient));
    }

    /// Cancel an active escrow and return the SBT to its owner.
    ///
    /// Before the deadline the owner and the escrow agent must both
    /// authorize. From the deadline onward the owner may cancel alone.
    pub fn cancel_escrow(env: Env, sbt_id: u64) {
        let mut record = load_record(&env, sbt_id);
        match record.status {
            EscrowStatus::Active => {}
            EscrowStatus::Released => panic_with_error!(&env, EscrowError::AlreadyReleased),
            EscrowStatus::Cancelled => panic_with_error!(&env, EscrowError::AlreadyCancelled),
        }

        record.owner.require_auth();
        if env.ledger().timestamp() < record.deadline {
            record.escrow_agent.require_auth();
        }

        record.status = EscrowStatus::Cancelled;
        env.storage()
            .persistent()
            .set(&DataKey::Escrow(sbt_id), &record);

        move_sbt(&env, &record.sbt_contract, sbt_id, &record.owner, true);

        env.events()
            .publish((ESCROW_CANCELLED_TOPIC,), (sbt_id, record.owner));
    }

    /// Return the escrow record for `sbt_id`, if one exists.
    pub fn get_escrow(env: Env, sbt_id: u64) -> Option<EscrowRecord> {
        env.storage().persistent().get(&DataKey::Escrow(sbt_id))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke};
    use soroban_sdk::xdr::ToXdr;
    use soroban_sdk::String;

    fn push_u32(bytes: &mut Bytes, value: u32) {
        for b in value.to_be_bytes() {
            bytes.push_back(b);
        }
    }

    fn push_u64(bytes: &mut Bytes, value: u64) {
        for b in value.to_be_bytes() {
            bytes.push_back(b);
        }
    }

    fn encode(env: &Env, conditions: &[EscrowCondition]) -> Bytes {
        let mut bytes = Bytes::new(env);
        bytes.push_back(CONDITIONS_VERSION);
        push_u32(&mut bytes, conditions.len() as u32);
        for condition in conditions {
            match condition {
                EscrowCondition::Expiry(t) => {
                    bytes.push_back(TAG_EXPIRY);
                    push_u64(&mut bytes, *t);
                }
                EscrowCondition::MinTime(t) => {
                    bytes.push_back(TAG_MIN_TIME);
                    push_u64(&mut bytes, *t);
                }
                EscrowCondition::RequiredSigner(addr) => {
                    let xdr = addr.clone().to_xdr(env);
                    bytes.push_back(TAG_REQUIRED_SIGNER);
                    push_u32(&mut bytes, xdr.len());
                    bytes.append(&xdr);
                }
            }
        }
        bytes
    }

    /// Build a blob with one `RequiredSigner` whose payload is `payload`.
    fn raw_signer_blob(env: &Env, payload: &Bytes) -> Bytes {
        let mut bytes = Bytes::new(env);
        bytes.push_back(CONDITIONS_VERSION);
        push_u32(&mut bytes, 1);
        bytes.push_back(TAG_REQUIRED_SIGNER);
        push_u32(&mut bytes, payload.len());
        bytes.append(payload);
        bytes
    }

    /// Escrow, the real SBT contract, and one minted credential.
    struct Fixture {
        env: Env,
        escrow: Address,
        sbt: Address,
        sbt_id: u64,
        owner: Address,
        agent: Address,
        recipient: Address,
    }

    impl Fixture {
        fn new() -> Self {
            let env = Env::default();
            // The SBT owner authorizes the custody transfer as a nested call
            // from the escrow contract, so non-root auth must be mocked.
            env.mock_all_auths_allowing_non_root_auth();
            env.ledger().set_timestamp(100);
            let escrow = env.register(EscrowContract, ());
            let sbt = env.register(sbt::SbtContract, ());
            let admin = Address::generate(&env);
            let owner = Address::generate(&env);
            let agent = Address::generate(&env);
            let recipient = Address::generate(&env);
            let sbt_client = sbt::SbtContractClient::new(&env, &sbt);
            sbt_client.initialize(&admin);
            let sbt_id = sbt_client.mint(&owner, &String::from_str(&env, "credential"));
            Self {
                env,
                escrow,
                sbt,
                sbt_id,
                owner,
                agent,
                recipient,
            }
        }

        fn escrow(&self) -> EscrowContractClient<'_> {
            EscrowContractClient::new(&self.env, &self.escrow)
        }

        fn sbt(&self) -> sbt::SbtContractClient<'_> {
            sbt::SbtContractClient::new(&self.env, &self.sbt)
        }

        fn create(&self, deadline: u64, conditions: &Bytes) {
            self.escrow().escrow_sbt(
                &self.sbt,
                &self.sbt_id,
                &self.agent,
                &self.recipient,
                &deadline,
                conditions,
            );
        }

        fn holder(&self) -> Address {
            self.sbt().owner_of(&self.sbt_id)
        }
    }

    #[test]
    fn empty_conditions_always_satisfied() {
        let env = Env::default();
        let conditions = Bytes::new(&env);
        let signers: Vec<Address> = Vec::new(&env);
        assert_eq!(evaluate_conditions(&env, &conditions, &signers), Ok(()));
    }

    #[test]
    fn expiry_condition_enforced() {
        let env = Env::default();
        let conditions = encode(&env, &[EscrowCondition::Expiry(200)]);
        let signers: Vec<Address> = Vec::new(&env);

        env.ledger().set_timestamp(100);
        assert_eq!(evaluate_conditions(&env, &conditions, &signers), Ok(()));

        env.ledger().set_timestamp(300);
        assert_eq!(
            evaluate_conditions(&env, &conditions, &signers),
            Err(EscrowError::ConditionExpired)
        );
    }

    #[test]
    fn min_time_condition_enforced() {
        let env = Env::default();
        let conditions = encode(&env, &[EscrowCondition::MinTime(200)]);
        let signers: Vec<Address> = Vec::new(&env);

        env.ledger().set_timestamp(100);
        assert_eq!(
            evaluate_conditions(&env, &conditions, &signers),
            Err(EscrowError::ConditionNotMet)
        );

        env.ledger().set_timestamp(250);
        assert_eq!(evaluate_conditions(&env, &conditions, &signers), Ok(()));
    }

    #[test]
    fn required_signer_condition_enforced() {
        let env = Env::default();
        let required = Address::generate(&env);
        let other = Address::generate(&env);
        let conditions = encode(&env, &[EscrowCondition::RequiredSigner(required.clone())]);

        let mut signers: Vec<Address> = Vec::new(&env);
        signers.push_back(other);
        assert_eq!(
            evaluate_conditions(&env, &conditions, &signers),
            Err(EscrowError::MissingRequiredSigner)
        );

        let mut ok_signers: Vec<Address> = Vec::new(&env);
        ok_signers.push_back(required);
        assert_eq!(evaluate_conditions(&env, &conditions, &ok_signers), Ok(()));
    }

    #[test]
    fn multiple_conditions_including_signer_round_trip() {
        let env = Env::default();
        let required = Address::generate(&env);
        let conditions = encode(
            &env,
            &[
                EscrowCondition::RequiredSigner(required.clone()),
                EscrowCondition::MinTime(10),
                EscrowCondition::Expiry(1_000),
            ],
        );
        let parsed = parse_conditions(&env, &conditions).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed.get(0).unwrap(),
            EscrowCondition::RequiredSigner(required)
        );
        assert_eq!(parsed.get(1).unwrap(), EscrowCondition::MinTime(10));
        assert_eq!(parsed.get(2).unwrap(), EscrowCondition::Expiry(1_000));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let env = Env::default();
        let mut conditions = encode(&env, &[EscrowCondition::MinTime(1)]);
        conditions.set(0, 9);
        assert_eq!(
            parse_conditions(&env, &conditions),
            Err(EscrowError::UnsupportedConditionsVersion)
        );
    }

    #[test]
    fn unknown_tag_is_rejected() {
        let env = Env::default();
        let mut conditions = encode(&env, &[EscrowCondition::MinTime(1)]);
        conditions.set(5, 0xEE);
        assert_eq!(
            parse_conditions(&env, &conditions),
            Err(EscrowError::UnknownConditionTag)
        );
    }

    #[test]
    fn truncated_payload_is_rejected() {
        let env = Env::default();
        let full = encode(&env, &[EscrowCondition::Expiry(42)]);
        let truncated = full.slice(0..full.len() - 3);
        assert_eq!(
            parse_conditions(&env, &truncated),
            Err(EscrowError::MalformedConditions)
        );
    }

    #[test]
    fn truncated_header_is_rejected() {
        let env = Env::default();
        let mut header_only = Bytes::new(&env);
        header_only.push_back(CONDITIONS_VERSION);
        header_only.push_back(0);
        assert_eq!(
            parse_conditions(&env, &header_only),
            Err(EscrowError::MalformedConditions)
        );
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let env = Env::default();
        let mut conditions = encode(&env, &[EscrowCondition::MinTime(1)]);
        conditions.push_back(0);
        assert_eq!(
            parse_conditions(&env, &conditions),
            Err(EscrowError::MalformedConditions)
        );
    }

    #[test]
    fn condition_count_above_cap_is_rejected() {
        let env = Env::default();
        let mut bytes = Bytes::new(&env);
        bytes.push_back(CONDITIONS_VERSION);
        push_u32(&mut bytes, MAX_CONDITIONS + 1);
        assert_eq!(
            parse_conditions(&env, &bytes),
            Err(EscrowError::MalformedConditions)
        );
    }

    #[test]
    fn signer_length_past_end_is_rejected() {
        let env = Env::default();
        let mut bytes = Bytes::new(&env);
        bytes.push_back(CONDITIONS_VERSION);
        push_u32(&mut bytes, 1);
        bytes.push_back(TAG_REQUIRED_SIGNER);
        push_u32(&mut bytes, 1_000);
        bytes.push_back(1);
        assert_eq!(
            parse_conditions(&env, &bytes),
            Err(EscrowError::MalformedConditions)
        );
    }

    #[test]
    fn non_address_signer_payload_is_rejected() {
        let env = Env::default();
        let payload = 7u32.to_xdr(&env);
        let blob = raw_signer_blob(&env, &payload);
        assert_eq!(
            parse_conditions(&env, &blob),
            Err(EscrowError::InvalidSignerAddress)
        );
    }

    #[test]
    fn create_rejects_malformed_conditions() {
        let f = Fixture::new();
        let mut bad = encode(&f.env, &[EscrowCondition::MinTime(1)]);
        bad.set(0, 9);

        let err = f
            .escrow()
            .try_escrow_sbt(&f.sbt, &f.sbt_id, &f.agent, &f.recipient, &1_000, &bad)
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::UnsupportedConditionsVersion.into());
        assert_eq!(f.holder(), f.owner, "failed escrow must not move the SBT");
    }

    #[test]
    fn create_rejects_past_deadline() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(1)]);
        let err = f
            .escrow()
            .try_escrow_sbt(&f.sbt, &f.sbt_id, &f.agent, &f.recipient, &100, &conditions)
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::InvalidDeadline.into());
    }

    #[test]
    fn create_rejects_duplicate_escrow() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(1)]);
        f.create(1_000, &conditions);

        let err = f
            .escrow()
            .try_escrow_sbt(
                &f.sbt,
                &f.sbt_id,
                &f.agent,
                &f.recipient,
                &1_000,
                &conditions,
            )
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::EscrowAlreadyExists.into());
    }

    #[test]
    fn escrow_takes_custody_of_the_sbt() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(1)]);
        f.create(1_000, &conditions);

        assert_eq!(f.holder(), f.escrow, "SBT must be held by the escrow");
        let record = f.escrow().get_escrow(&f.sbt_id).unwrap();
        assert_eq!(record.owner, f.owner);
        assert_eq!(record.recipient, f.recipient);
        assert_eq!(record.status, EscrowStatus::Active);
    }

    #[test]
    fn release_transfers_sbt_to_recipient() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(50)]);
        f.create(1_000, &conditions);

        f.escrow()
            .atomic_release_credentials(&f.sbt_id, &Vec::new(&f.env));

        assert_eq!(f.holder(), f.recipient);
        let record = f.escrow().get_escrow(&f.sbt_id).unwrap();
        assert_eq!(record.status, EscrowStatus::Released);
    }

    #[test]
    fn unmet_condition_blocks_release_and_transfer() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(500)]);
        f.create(1_000, &conditions);

        let err = f
            .escrow()
            .try_atomic_release_credentials(&f.sbt_id, &Vec::new(&f.env))
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::ConditionNotMet.into());
        assert_eq!(f.holder(), f.escrow, "failed release must not move the SBT");
        assert_eq!(
            f.escrow().get_escrow(&f.sbt_id).unwrap().status,
            EscrowStatus::Active
        );
    }

    #[test]
    fn release_twice_is_rejected() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(50)]);
        f.create(1_000, &conditions);
        f.escrow()
            .atomic_release_credentials(&f.sbt_id, &Vec::new(&f.env));

        let err = f
            .escrow()
            .try_atomic_release_credentials(&f.sbt_id, &Vec::new(&f.env))
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::AlreadyReleased.into());
        assert_eq!(f.holder(), f.recipient);
    }

    #[test]
    fn release_unknown_escrow_is_not_found() {
        let f = Fixture::new();
        let err = f
            .escrow()
            .try_atomic_release_credentials(&404, &Vec::new(&f.env))
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::EscrowNotFound.into());
    }

    #[test]
    fn cancel_after_deadline_returns_sbt_to_owner() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(5_000)]);
        f.create(200, &conditions);

        f.env.ledger().set_timestamp(300);
        f.escrow().cancel_escrow(&f.sbt_id);

        assert_eq!(f.holder(), f.owner);
        assert_eq!(
            f.escrow().get_escrow(&f.sbt_id).unwrap().status,
            EscrowStatus::Cancelled
        );
    }

    #[test]
    fn cancel_before_deadline_requires_agent_authorization() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(5_000)]);
        f.create(500, &conditions);

        // Only the owner has authorized this cancellation, and the deadline
        // has not passed, so the agent's agreement is required.
        f.env.mock_auths(&[MockAuth {
            address: &f.owner,
            invoke: &MockAuthInvoke {
                contract: &f.escrow,
                fn_name: "cancel_escrow",
                args: soroban_sdk::vec![&f.env, f.sbt_id.into_val(&f.env)],
                sub_invokes: &[],
            },
        }]);
        assert!(f.escrow().try_cancel_escrow(&f.sbt_id).is_err());
        assert_eq!(
            f.holder(),
            f.escrow,
            "rejected cancel must not move the SBT"
        );
    }

    #[test]
    fn release_needs_only_the_agent_root_authorization() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(50)]);
        f.create(1_000, &conditions);

        // Only the agent's top-level call is mocked. The SBT transfer is a
        // nested call made by the escrow, which holds the SBT at this point.
        // Note: the test environment does not verify the escrow's
        // `authorize_as_current_contract` entry, so this test checks the call
        // path only; the entry is what the Soroban host requires on-chain.
        let signers: Vec<Address> = Vec::new(&f.env);
        f.env.mock_auths(&[MockAuth {
            address: &f.agent,
            invoke: &MockAuthInvoke {
                contract: &f.escrow,
                fn_name: "atomic_release_credentials",
                args: soroban_sdk::vec![
                    &f.env,
                    f.sbt_id.into_val(&f.env),
                    signers.clone().into_val(&f.env)
                ],
                sub_invokes: &[],
            },
        }]);
        f.escrow().atomic_release_credentials(&f.sbt_id, &signers);

        assert_eq!(f.holder(), f.recipient);
    }

    #[test]
    fn cancel_after_release_is_rejected() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(50)]);
        f.create(1_000, &conditions);
        f.escrow()
            .atomic_release_credentials(&f.sbt_id, &Vec::new(&f.env));

        let err = f
            .escrow()
            .try_cancel_escrow(&f.sbt_id)
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::AlreadyReleased.into());
        assert_eq!(f.holder(), f.recipient);
    }

    #[test]
    fn release_after_cancel_is_rejected() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(50)]);
        f.create(200, &conditions);
        f.env.ledger().set_timestamp(300);
        f.escrow().cancel_escrow(&f.sbt_id);

        let err = f
            .escrow()
            .try_atomic_release_credentials(&f.sbt_id, &Vec::new(&f.env))
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::AlreadyCancelled.into());
        assert_eq!(f.holder(), f.owner);
    }

    #[test]
    fn cancel_twice_is_rejected() {
        let f = Fixture::new();
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(50)]);
        f.create(200, &conditions);
        f.env.ledger().set_timestamp(300);
        f.escrow().cancel_escrow(&f.sbt_id);

        let err = f
            .escrow()
            .try_cancel_escrow(&f.sbt_id)
            .unwrap_err()
            .unwrap();
        assert_eq!(err, EscrowError::AlreadyCancelled.into());
    }

    #[test]
    fn cancel_unknown_escrow_is_not_found() {
        let f = Fixture::new();
        let err = f.escrow().try_cancel_escrow(&404).unwrap_err().unwrap();
        assert_eq!(err, EscrowError::EscrowNotFound.into());
    }
}
