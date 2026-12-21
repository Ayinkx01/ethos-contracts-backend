//! Escrow contract with typed, on-chain-evaluated release conditions.
//!
//! # Escrow condition schema (#784)
//!
//! `escrow_sbt` accepts a `conditions: Bytes` blob that is a typed,
//! versioned encoding:
//!
//! ```text
//! [version: u8 = 1][count: u64 BE][condition_0][condition_1]...
//! ```
//!
//! `count` must be at most [`MAX_CONDITIONS`]; larger declared counts are rejected
//! rather than truncated (#1088).
//!
//! Each `condition_i` is `[tag: u8][payload]` where `tag` selects the type:
//!
//! | tag | type              | payload                          | satisfied when                     |
//! |-----|-------------------|----------------------------------|------------------------------------|
//! | 1   | `Expiry`          | `u64 BE` unix seconds            | `env.ledger().timestamp() <= t`    |
//! | 2   | `MinTime`         | `u64 BE` unix seconds            | `env.ledger().timestamp() >= t`    |
//! | 3   | `RequiredSigner`  | `Address` (XDR)                  | address is listed as a signer AND authorized the release |
//!
//! An empty `conditions` blob is treated as "no conditions" and is always
//! satisfied. Unknown versions or tags cause `escrow_sbt` to panic so malformed
//! conditions can never be silently ignored. `atomic_release_credentials`
//! re-parses the stored blob and enforces every condition on-chain before
//! releasing credentials.
//!
//! # Admin controls (#1090)
//!
//! `initialize(admin, sbt_contract)` sets the admin and the SBT contract once,
//! and requires the admin's authorization. The admin can `pause` and `unpause`
//! escrow creation and release, and can `upgrade` the contract WASM. While
//! paused, `escrow_sbt` and `atomic_release_credentials` panic.

use soroban_sdk::xdr::{FromXdr, ToXdr};
use soroban_sdk::{
    contract, contractclient, contractimpl, contracttype, symbol_short, Address, Bytes, BytesN,
    ContractExecutable, Env, Symbol, Vec,
};

const CONDITIONS_VERSION: u8 = 1;

/// Maximum number of conditions a single escrow may declare (#1088).
pub const MAX_CONDITIONS: u64 = 32;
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

/// Persistent entries whose remaining TTL drops below this many ledgers are
/// extended on access (~5.8 days at 5 seconds per ledger).
pub const ESCROW_TTL_THRESHOLD: u32 = 100_000;

/// Number of ledgers an escrow entry stays live after each read or write
/// (~180 days at 5 seconds per ledger). The network caps persistent TTLs, so
/// an escrow that is never touched for longer than this can still expire.
pub const ESCROW_TTL_LEDGERS: u32 = 3_110_400;

/// Event topic emitted when an escrow is created (#1089).
/// Topics: `(EVENT_CREATED, sbt_id)`; data: `escrow_agent`.
const EVENT_CREATED: Symbol = symbol_short!("esc_crt");
/// Event topic emitted when an escrow's credentials are released (#1089).
/// Topics: `(EVENT_RELEASED, sbt_id)`; data: `escrow_agent`.
const EVENT_RELEASED: Symbol = symbol_short!("esc_rel");

/// Typed representation of a single escrow release condition.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscrowCondition {
    /// Release is only allowed at or before this unix timestamp.
    Expiry(u64),
    /// Release is only allowed at or after this unix timestamp.
    MinTime(u64),
    /// Release requires this address to be listed as a signer and to have
    /// authorized the release call.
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
enum DataKey {
    /// Address of the SBT contract that owns the escrowed credentials.
    SbtContract,
    /// Escrow record for a given SBT id.
    Escrow(u64),
    /// Admin address set by `initialize` (#1090).
    Admin,
    /// Whether escrow creation and release are paused (#1090).
    Paused,
}

/// Client interface for the SBT contract. Only the function needed for the
/// ownership check is declared here.
#[contractclient(name = "SbtClient")]
pub trait SbtInterface {
    fn owner_of(env: Env, sbt_id: u64) -> Address;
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

    let count = read_u64(conditions, 1);
    if count > MAX_CONDITIONS {
        panic!("too many escrow conditions");
    }
    let mut offset: u32 = 9;
    let mut i: u64 = 0;
    while i < count {
        let tag = conditions.get(offset).unwrap();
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
                let signer = Address::from_xdr(env, &conditions.slice(offset..conditions.len()))
                    .expect("malformed escrow condition address");
                // Address XDR length is variable; recompute the consumed bytes.
                let consumed = signer.clone().to_xdr(env).len();
                offset += consumed;
                parsed.push_back(EscrowCondition::RequiredSigner(signer));
                offset = end;
            }
            _ => return Err(EscrowError::UnknownConditionTag),
        }
    }

    // Reject bytes appended after the declared conditions (#1087). Without
    // this check the blob would be accepted with unparsed data attached.
    if offset != conditions.len() {
        panic!("escrow conditions have trailing bytes");
    }

    parsed
}

/// Evaluate every condition on-chain. Panics with a descriptive message when
/// any condition is not satisfied.
///
/// A `RequiredSigner` condition is only met when the address is present in
/// `signers` **and** that address authorizes the current invocation via
/// `require_auth()`. Listing an address in `signers` alone is not enough.
pub fn evaluate_conditions(env: &Env, conditions: &Bytes, signers: &Vec<Address>) {
    let parsed = parse_conditions(env, conditions);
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
                required.require_auth();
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

fn extend_escrow_ttl(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, ESCROW_TTL_THRESHOLD, ESCROW_TTL_LEDGERS);
}

#[contract]
pub struct EscrowContract;

#[contractimpl]
impl EscrowContract {
    /// Configure the contract. Sets the admin that controls pause and upgrade,
    /// and the SBT contract whose ownership is checked when escrows are
    /// created. Can only be called once, and only by `admin`. Escrows start
    /// unpaused.
    pub fn initialize(env: Env, admin: Address, sbt_contract: Address) {
        admin.require_auth();
        if env.storage().instance().has(&DataKey::SbtContract)
            || env.storage().instance().has(&DataKey::Admin)
        {
            panic!("escrow already initialized");
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Paused, &false);
        env.storage()
            .instance()
            .set(&DataKey::SbtContract, &sbt_contract);
    }

    /// Create an escrow for `sbt_id`. The current SBT owner and `escrow_agent`
    /// must both authorize the call. `conditions` must follow the typed schema
    /// documented at the top of this module; it is validated eagerly here so
    /// malformed blobs are rejected at creation time.
    pub fn escrow_sbt(env: Env, sbt_id: u64, escrow_agent: Address, conditions: Bytes) {
        ensure_not_paused(&env);
        escrow_agent.require_auth();

        let sbt_contract: Address = env
            .storage()
            .instance()
            .get(&DataKey::SbtContract)
            .expect("escrow not initialized");
        let sbt = SbtClient::new(&env, &sbt_contract);
        let owner = match sbt.try_owner_of(&sbt_id) {
            Ok(Ok(owner)) => owner,
            _ => panic!("sbt not found"),
        };
        owner.require_auth();

        let key = DataKey::Escrow(sbt_id);
        if env.storage().persistent().has(&key) {
            panic!("escrow already exists for sbt");
        }

        let record = EscrowRecord {
            sbt_contract: sbt_contract.clone(),
            owner: owner.clone(),
            escrow_agent: escrow_agent.clone(),
            recipient,
            conditions,
            deadline,
            status: EscrowStatus::Active,
        };
        env.storage().persistent().set(&key, &record);
        extend_escrow_ttl(&env, &key);
        env.events()
            .publish((EVENT_CREATED, sbt_id), record.escrow_agent.clone());
    }

    /// Return the escrow record for `sbt_id`, or `None` if there is none.
    pub fn get_escrow(env: Env, sbt_id: u64) -> Option<EscrowRecord> {
        let key = DataKey::Escrow(sbt_id);
        let record = env.storage().persistent().get(&key);
        if record.is_some() {
            extend_escrow_ttl(&env, &key);
        }
        record
    }

    /// Release the SBT for `sbt_id` to its recipient. Every stored condition
    /// is evaluated on-chain first, and the status change and the transfer
    /// succeed or fail together.
    pub fn atomic_release_credentials(env: Env, sbt_id: u64, signers: Vec<Address>) {
        ensure_not_paused(&env);
        let key = DataKey::Escrow(sbt_id);
        let mut record: EscrowRecord = env
            .storage()
            .persistent()
            .get(&key)
            .expect("escrow not found");
        extend_escrow_ttl(&env, &key);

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

        record.released = true;
        env.storage().persistent().set(&key, &record);
        extend_escrow_ttl(&env, &key);
        env.events()
            .publish((EVENT_RELEASED, sbt_id), record.escrow_agent.clone());
    }

    /// Admin-only. Blocks `escrow_sbt` and `atomic_release_credentials` until
    /// `unpause` is called.
    pub fn pause(env: Env) {
        require_admin(&env);
        env.storage().instance().set(&DataKey::Paused, &true);
    }

    /// Admin-only. Re-enables escrow creation and release.
    pub fn unpause(env: Env) {
        require_admin(&env);
        env.storage().instance().set(&DataKey::Paused, &false);
    }

    /// Returns whether escrow creation and release are currently paused.
    pub fn is_paused(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Paused)
            .unwrap_or(false)
    }

    /// Admin-only. Replaces this contract's WASM with `new_wasm_hash`, which
    /// must already be uploaded to the ledger.
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        require_admin(&env);
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(new_wasm_hash));
    }
}

/// Panics when the contract is paused.
fn ensure_not_paused(env: &Env) {
    let paused: bool = env
        .storage()
        .instance()
        .get(&DataKey::Paused)
        .unwrap_or(false);
    if paused {
        panic!("escrow contract is paused");
    }
}

/// Requires the stored admin to authorize the call and returns it.
fn require_admin(env: &Env) -> Address {
    let admin: Address = env
        .storage()
        .instance()
        .get(&DataKey::Admin)
        .expect("escrow not initialized");
    admin.require_auth();
    admin
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::storage::Persistent as _;
    use soroban_sdk::testutils::{Address as _, Events as _, Ledger, MockAuth, MockAuthInvoke};
    use soroban_sdk::IntoVal;

    const SBT_ID: u64 = 1;

    /// Minimal stand-in for the SBT contract: stores owners and answers
    /// `owner_of`, panicking for ids that were never minted.
    #[contract]
    pub struct MockSbt;

    #[contracttype]
    enum MockKey {
        Owner(u64),
    }

    #[contractimpl]
    impl MockSbt {
        pub fn set_owner(env: Env, sbt_id: u64, owner: Address) {
            env.storage()
                .persistent()
                .set(&MockKey::Owner(sbt_id), &owner);
        }

        pub fn owner_of(env: Env, sbt_id: u64) -> Address {
            env.storage()
                .persistent()
                .get(&MockKey::Owner(sbt_id))
                .expect("token not found")
        }
    }

    fn encode(env: &Env, conditions: &[EscrowCondition]) -> Bytes {
        let mut bytes = Bytes::new(env);
        bytes.push_back(CONDITIONS_VERSION);
        let count: u64 = conditions.len() as u64;
        let mut i = 0;
        while i < 8 {
            bytes.push_back(((count >> (56 - i * 8)) & 0xff) as u8);
            i += 1;
        }
        for condition in conditions.iter() {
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

    struct Fixture {
        env: Env,
        escrow_id: Address,
        owner: Address,
        agent: Address,
    }

    /// Registers the escrow contract and a mock SBT, initializes the escrow
    /// against it, and mints `SBT_ID` to `owner`. Every auth is mocked during
    /// setup only; tests that need specific authorizations set them explicitly.
    fn setup() -> Fixture {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let sbt_id = env.register(MockSbt, ());
        let escrow_id = env.register(EscrowContract, ());
        let escrow = EscrowContractClient::new(&env, &escrow_id);
        let sbt = MockSbtClient::new(&env, &sbt_id);
        escrow.initialize(&admin, &sbt_id);
        sbt.set_owner(&SBT_ID, &owner);
        Fixture {
            env,
            escrow_id,
            owner,
            agent,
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
    #[should_panic(expected = "too many escrow conditions")]
    fn oversized_condition_count_rejected() {
        let env = Env::default();
        // Declared count 2^32 + 1: a u32 truncation would read it as 1 and
        // silently accept the blob.
        let mut conditions = Bytes::new(&env);
        conditions.push_back(CONDITIONS_VERSION);
        for byte in ((1u64 << 32) + 1).to_be_bytes() {
            conditions.push_back(byte);
        }
        conditions.push_back(TAG_EXPIRY);
        push_u64(&mut conditions, 200);
        parse_conditions(&env, &conditions);
    }

    #[test]
    fn condition_count_at_maximum_accepted() {
        let env = Env::default();
        let mut list: std::vec::Vec<EscrowCondition> = std::vec::Vec::new();
        for _ in 0..MAX_CONDITIONS {
            list.push(EscrowCondition::MinTime(0));
        }
        let conditions = encode(&env, &list);
        let parsed = parse_conditions(&env, &conditions);
        assert_eq!(parsed.len() as u64, MAX_CONDITIONS);
    }

    #[test]
    #[should_panic(expected = "escrow conditions have trailing bytes")]
    fn trailing_bytes_after_declared_conditions_rejected() {
        let env = Env::default();
        let mut conditions = encode(&env, &[EscrowCondition::Expiry(200)]);
        conditions.push_back(0xff);
        parse_conditions(&env, &conditions);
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
        // The positive path needs a contract invocation for `require_auth`; it
        // is covered by `required_signer_must_authorize_release`.
        let env = Env::default();
        let required = Address::generate(&env);
        let other = Address::generate(&env);
        let conditions = encode(&env, &[EscrowCondition::RequiredSigner(required.clone())]);

        let mut signers: Vec<Address> = Vec::new(&env);
        signers.push_back(other);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            evaluate_conditions(&env, &conditions, &signers);
        }));
        assert!(result.is_err());
    }

    /// #1083: listing the required signer is not enough; that address must
    /// also authorize the release.
    #[test]
    fn required_signer_must_authorize_release() {
        let f = setup();
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        let required = Address::generate(&f.env);
        let conditions = encode(&f.env, &[EscrowCondition::RequiredSigner(required.clone())]);
        client.escrow_sbt(&SBT_ID, &f.agent, &conditions);

        let mut signers: Vec<Address> = Vec::new(&f.env);
        signers.push_back(required.clone());

        // Only the escrow agent authorizes. The listed signer has not.
        f.env.mock_auths(&[MockAuth {
            address: &f.agent,
            invoke: &MockAuthInvoke {
                contract: &f.escrow_id,
                fn_name: "atomic_release_credentials",
                args: (SBT_ID, signers.clone()).into_val(&f.env),
                sub_invokes: &[],
            },
        }]);
        assert!(client
            .try_atomic_release_credentials(&SBT_ID, &signers)
            .is_err());
        assert!(!client.get_escrow(&SBT_ID).unwrap().released);

        // With the required signer's authorization as well, release succeeds.
        f.env.mock_auths(&[
            MockAuth {
                address: &f.agent,
                invoke: &MockAuthInvoke {
                    contract: &f.escrow_id,
                    fn_name: "atomic_release_credentials",
                    args: (SBT_ID, signers.clone()).into_val(&f.env),
                    sub_invokes: &[],
                },
            },
            MockAuth {
                address: &required,
                invoke: &MockAuthInvoke {
                    contract: &f.escrow_id,
                    fn_name: "atomic_release_credentials",
                    args: (SBT_ID, signers.clone()).into_val(&f.env),
                    sub_invokes: &[],
                },
            },
        ]);
        client.atomic_release_credentials(&SBT_ID, &signers);
        assert!(client.get_escrow(&SBT_ID).unwrap().released);
    }

    /// #1084: a second `escrow_sbt` for the same id must fail and must not
    /// reset the released state of the existing escrow.
    #[test]
    fn escrow_sbt_cannot_overwrite_existing_escrow() {
        let f = setup();
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        let original = encode(&f.env, &[EscrowCondition::MinTime(200)]);
        client.escrow_sbt(&SBT_ID, &f.agent, &original);

        f.env.ledger().set_timestamp(250);
        let signers: Vec<Address> = Vec::new(&f.env);
        client.atomic_release_credentials(&SBT_ID, &signers);
        assert!(client.get_escrow(&SBT_ID).unwrap().released);

        // Attempt to re-create the escrow with empty conditions.
        let replacement = Bytes::new(&f.env);
        assert!(client
            .try_escrow_sbt(&SBT_ID, &f.agent, &replacement)
            .is_err());

        let record = client.get_escrow(&SBT_ID).unwrap();
        assert!(record.released);
        assert_eq!(record.conditions, original);

        // The credentials cannot be released a second time.
        assert!(client
            .try_atomic_release_credentials(&SBT_ID, &signers)
            .is_err());
    }

    #[test]
    fn create_and_release_emit_events() {
        let f = setup();
        f.env.ledger().set_timestamp(100);
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        let env = &f.env;
        let contract_id = f.escrow_id.clone();
        let agent = f.agent.clone();

        client.escrow_sbt(&SBT_ID, &agent, &Bytes::new(env));
        let created = soroban_sdk::vec![
            env,
            (
                contract_id.clone(),
                soroban_sdk::vec![env, EVENT_CREATED.into_val(env), SBT_ID.into_val(env)],
                agent.clone().into_val(env),
            )
        ];
        assert!(env.events().all() == created);

        let signers: Vec<Address> = Vec::new(env);
        client.atomic_release_credentials(&SBT_ID, &signers);
        let released = soroban_sdk::vec![
            env,
            (
                contract_id.clone(),
                soroban_sdk::vec![env, EVENT_RELEASED.into_val(env), SBT_ID.into_val(env)],
                agent.clone().into_val(env),
            )
        ];
        assert!(env.events().all() == released);
    }

    #[test]
    fn initialize_sets_unpaused_and_rejects_second_call() {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let contract_id = env.register_contract(None, EscrowContract);
        let client = EscrowContractClient::new(&env, &contract_id);

        assert!(!client.is_paused());
        client.initialize(&admin, &Address::generate(&env));
        assert!(!client.is_paused());
        assert!(client
            .try_initialize(&admin, &Address::generate(&env))
            .is_err());
    }

    #[test]
    fn admin_controls_require_initialization() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register_contract(None, EscrowContract);
        let client = EscrowContractClient::new(&env, &contract_id);
        assert!(client.try_pause().is_err());
        assert!(!client.is_paused());
    }

    #[test]
    fn paused_contract_blocks_create_and_release() {
        let f = setup();
        let env = &f.env;
        let client = EscrowContractClient::new(env, &f.escrow_id);

        client.pause();
        assert!(client.is_paused());
        assert!(client
            .try_escrow_sbt(&SBT_ID, &f.agent, &Bytes::new(env))
            .is_err());

        client.unpause();
        assert!(!client.is_paused());
        client.escrow_sbt(&SBT_ID, &f.agent, &Bytes::new(env));

        client.pause();
        let signers: Vec<Address> = Vec::new(env);
        assert!(client
            .try_atomic_release_credentials(&SBT_ID, &signers)
            .is_err());

        client.unpause();
        client.atomic_release_credentials(&SBT_ID, &signers);
    }

    #[test]
    fn pause_and_upgrade_require_admin_auth() {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let contract_id = env.register_contract(None, EscrowContract);
        let client = EscrowContractClient::new(&env, &contract_id);
        client.initialize(&admin, &Address::generate(&env));

        // Drop the blanket mock so admin-gated calls carry no authorization.
        env.mock_auths(&[]);
        assert!(client.try_pause().is_err());
        assert!(!client.is_paused());
        assert!(client.try_unpause().is_err());
        assert!(client
            .try_upgrade(&BytesN::from_array(&env, &[0u8; 32]))
            .is_err());
    }

    /// #1085: an escrow can only be created by the SBT's current owner.
    #[test]
    fn escrow_sbt_requires_sbt_owner_authorization() {
        let f = setup();
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        let conditions = Bytes::new(&f.env);

        // Only the escrow agent authorizes; the SBT owner does not.
        f.env.mock_auths(&[MockAuth {
            address: &f.agent,
            invoke: &MockAuthInvoke {
                contract: &f.escrow_id,
                fn_name: "escrow_sbt",
                args: (SBT_ID, f.agent.clone(), conditions.clone()).into_val(&f.env),
                sub_invokes: &[],
            },
        }]);
        assert!(client
            .try_escrow_sbt(&SBT_ID, &f.agent, &conditions)
            .is_err());
        assert!(client.get_escrow(&SBT_ID).is_none());

        // The owner authorizes as well, so the escrow is created.
        f.env.mock_auths(&[
            MockAuth {
                address: &f.agent,
                invoke: &MockAuthInvoke {
                    contract: &f.escrow_id,
                    fn_name: "escrow_sbt",
                    args: (SBT_ID, f.agent.clone(), conditions.clone()).into_val(&f.env),
                    sub_invokes: &[],
                },
            },
            MockAuth {
                address: &f.owner,
                invoke: &MockAuthInvoke {
                    contract: &f.escrow_id,
                    fn_name: "escrow_sbt",
                    args: (SBT_ID, f.agent.clone(), conditions.clone()).into_val(&f.env),
                    sub_invokes: &[],
                },
            },
        ]);
        client.escrow_sbt(&SBT_ID, &f.agent, &conditions);
        assert!(client.get_escrow(&SBT_ID).is_some());
    }

    /// #1085: escrowing an id that was never minted is rejected.
    #[test]
    fn escrow_sbt_rejects_nonexistent_sbt() {
        let f = setup();
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        let conditions = Bytes::new(&f.env);
        assert!(client.try_escrow_sbt(&999, &f.agent, &conditions).is_err());
        assert!(client.get_escrow(&999).is_none());
    }

    /// #1085: the SBT contract address can only be configured once.
    #[test]
    fn initialize_is_one_shot() {
        let f = setup();
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        let admin = Address::generate(&f.env);
        let other_sbt = Address::generate(&f.env);
        assert!(client.try_initialize(&admin, &other_sbt).is_err());
    }

    /// Remaining TTL, in ledgers, of the escrow entry for `sbt_id`.
    fn escrow_ttl(f: &Fixture, sbt_id: u64) -> u32 {
        f.env.as_contract(&f.escrow_id, || {
            f.env
                .storage()
                .persistent()
                .get_ttl(&DataKey::Escrow(sbt_id))
        })
    }

    /// #1086: escrow writes and reads extend the entry's TTL to the configured
    /// lifetime, so an escrow outlives the initial persistent TTL.
    #[test]
    fn escrow_ttl_extended_on_write_read_and_release() {
        let f = setup();
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(200)]);
        client.escrow_sbt(&SBT_ID, &f.agent, &conditions);
        assert!(escrow_ttl(&f, SBT_ID) >= ESCROW_TTL_LEDGERS);

        // Let the TTL run down below the extension threshold without touching
        // the entry.
        let idle = ESCROW_TTL_LEDGERS - ESCROW_TTL_THRESHOLD / 2;
        f.env.ledger().with_mut(|li| li.sequence_number += idle);
        assert!(escrow_ttl(&f, SBT_ID) < ESCROW_TTL_THRESHOLD);

        // A read restores the full lifetime.
        assert!(client.get_escrow(&SBT_ID).is_some());
        assert!(escrow_ttl(&f, SBT_ID) >= ESCROW_TTL_LEDGERS);

        // Release (a write) also keeps the full lifetime.
        f.env.ledger().with_mut(|li| li.sequence_number += idle);
        f.env.ledger().set_timestamp(250);
        let signers: Vec<Address> = Vec::new(&f.env);
        client.atomic_release_credentials(&SBT_ID, &signers);
        assert!(escrow_ttl(&f, SBT_ID) >= ESCROW_TTL_LEDGERS);
    }

    #[test]
    fn release_evaluates_conditions() {
        let f = setup();
        let client = EscrowContractClient::new(&f.env, &f.escrow_id);
        f.env.ledger().set_timestamp(100);
        let conditions = encode(&f.env, &[EscrowCondition::MinTime(200)]);
        client.escrow_sbt(&SBT_ID, &f.agent, &conditions);

        let signers: Vec<Address> = Vec::new(&f.env);
        assert!(client
            .try_atomic_release_credentials(&SBT_ID, &signers)
            .is_err());

        f.env.ledger().set_timestamp(250);
        client.atomic_release_credentials(&SBT_ID, &signers);
    }
}
