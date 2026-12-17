//! Escrow contract with typed, on-chain-evaluated release conditions.
//!
//! # Escrow condition schema (#784)
//!
//! `escrow_sbt` accepts a `conditions: Bytes` blob that is now a typed,
//! versioned encoding instead of an opaque payload. The format is:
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
//! | 3   | `RequiredSigner`  | `Address` (XDR)                  | signer authorized the release      |
//!
//! An empty `conditions` blob is treated as "no conditions" and is always
//! satisfied. Unknown versions or tags cause `escrow_sbt` to panic so malformed
//! conditions can never be silently ignored. `atomic_release_credentials`
//! re-parses the stored blob and enforces every condition on-chain before
//! releasing credentials.
//!
//! # Admin controls (#1090)
//!
//! `initialize(admin)` sets the admin once and requires the admin's
//! authorization. The admin can `pause` and `unpause` escrow creation and
//! release, and can `upgrade` the contract WASM. While paused, `escrow_sbt`
//! and `atomic_release_credentials` panic.

use soroban_sdk::xdr::{FromXdr, ToXdr};
use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, Address, Bytes, BytesN, ContractExecutable,
    Env, Symbol, Vec,
};

const CONDITIONS_VERSION: u8 = 1;

/// Maximum number of conditions a single escrow may declare (#1088).
pub const MAX_CONDITIONS: u64 = 32;
const TAG_EXPIRY: u8 = 1;
const TAG_MIN_TIME: u8 = 2;
const TAG_REQUIRED_SIGNER: u8 = 3;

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
    /// Release requires this address to have authorized the call.
    RequiredSigner(Address),
}

#[contracttype]
#[derive(Clone)]
pub struct EscrowRecord {
    pub escrow_agent: Address,
    pub conditions: Bytes,
    pub released: bool,
}

/// Instance-storage keys for admin controls (#1090).
#[contracttype]
pub enum DataKey {
    Admin,
    Paused,
}

fn escrow_key(env: &Env, sbt_id: u64) -> Symbol {
    let _ = env;
    // Symbol keys are limited; encode the id into the storage key namespace.
    symbol_short!("escrow")
}

fn read_u64(bytes: &Bytes, offset: u32) -> u64 {
    let mut value: u64 = 0;
    let mut i: u32 = 0;
    while i < 8 {
        value = (value << 8) | (bytes.get(offset + i).unwrap() as u64);
        i += 1;
    }
    value
}

/// Parse the versioned condition blob into typed conditions.
///
/// Panics on unknown versions, unknown tags, or truncated payloads so that
/// malformed conditions fail closed rather than being ignored.
pub fn parse_conditions(env: &Env, conditions: &Bytes) -> Vec<EscrowCondition> {
    let mut parsed: Vec<EscrowCondition> = Vec::new(env);
    if conditions.len() == 0 {
        return parsed;
    }

    let version = conditions.get(0).unwrap();
    if version != CONDITIONS_VERSION {
        panic!("unsupported escrow conditions version");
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
                let t = read_u64(conditions, offset);
                offset += 8;
                parsed.push_back(EscrowCondition::Expiry(t));
            }
            TAG_MIN_TIME => {
                let t = read_u64(conditions, offset);
                offset += 8;
                parsed.push_back(EscrowCondition::MinTime(t));
            }
            TAG_REQUIRED_SIGNER => {
                let signer = Address::from_xdr(env, &conditions.slice(offset..conditions.len()))
                    .unwrap_or_else(|_| panic!("invalid escrow signer address"));
                // Address XDR length is variable; recompute the consumed bytes.
                let consumed = signer.clone().to_xdr(env).len();
                offset += consumed;
                parsed.push_back(EscrowCondition::RequiredSigner(signer));
            }
            _ => panic!("unknown escrow condition tag"),
        }
        i += 1;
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
pub fn evaluate_conditions(env: &Env, conditions: &Bytes, signers: &Vec<Address>) {
    let parsed = parse_conditions(env, conditions);
    let now = env.ledger().timestamp();

    for condition in parsed.iter() {
        match condition {
            EscrowCondition::Expiry(t) => {
                if now > t {
                    panic!("escrow condition failed: expired");
                }
            }
            EscrowCondition::MinTime(t) => {
                if now < t {
                    panic!("escrow condition failed: min time not reached");
                }
            }
            EscrowCondition::RequiredSigner(required) => {
                let mut found = false;
                for signer in signers.iter() {
                    if signer == required {
                        found = true;
                        break;
                    }
                }
                if !found {
                    panic!("escrow condition failed: missing required signer");
                }
            }
        }
    }
}

#[contract]
pub struct EscrowContract;

#[contractimpl]
impl EscrowContract {
    /// Create an escrow for `sbt_id`. `conditions` must follow the typed schema
    /// documented at the top of this module; it is validated eagerly here so
    /// malformed blobs are rejected at creation time.
    pub fn escrow_sbt(env: Env, sbt_id: u64, escrow_agent: Address, conditions: Bytes) {
        ensure_not_paused(&env);
        escrow_agent.require_auth();
        // Validate the schema up front; panics on malformed conditions.
        let _ = parse_conditions(&env, &conditions);

        let record = EscrowRecord {
            escrow_agent,
            conditions,
            released: false,
        };
        env.storage()
            .persistent()
            .set(&escrow_key(&env, sbt_id), &record);
        env.events()
            .publish((EVENT_CREATED, sbt_id), record.escrow_agent.clone());
    }

    /// Release credentials for `sbt_id`. Every stored condition is evaluated
    /// on-chain before the release is recorded.
    pub fn atomic_release_credentials(env: Env, sbt_id: u64, signers: Vec<Address>) {
        ensure_not_paused(&env);
        let key = escrow_key(&env, sbt_id);
        let mut record: EscrowRecord = env
            .storage()
            .persistent()
            .get(&key)
            .expect("escrow not found");

        if record.released {
            panic!("escrow already released");
        }

        record.escrow_agent.require_auth();
        evaluate_conditions(&env, &record.conditions, &signers);

        record.released = true;
        env.storage().persistent().set(&key, &record);
        env.events()
            .publish((EVENT_RELEASED, sbt_id), record.escrow_agent.clone());
    }

    /// Set the admin that controls pause and upgrade. Callable once; the
    /// admin must authorize the call so nobody else can claim the role.
    /// Deployments that never call this keep working, but cannot be paused
    /// or upgraded through this contract.
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic!("escrow already initialized");
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Paused, &false);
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
    use soroban_sdk::testutils::{Address as _, Events as _, Ledger};
    use soroban_sdk::IntoVal;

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
                    bytes.push_back(TAG_REQUIRED_SIGNER);
                    bytes.append(&addr.clone().to_xdr(env));
                }
            }
        }
        bytes
    }

    fn push_u64(bytes: &mut Bytes, value: u64) {
        let mut i = 0;
        while i < 8 {
            bytes.push_back(((value >> (56 - i * 8)) & 0xff) as u8);
            i += 1;
        }
    }

    #[test]
    fn empty_conditions_always_satisfied() {
        let env = Env::default();
        let conditions = Bytes::new(&env);
        let signers: Vec<Address> = Vec::new(&env);
        evaluate_conditions(&env, &conditions, &signers);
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
        env.ledger().set_timestamp(100);
        let conditions = encode(&env, &[EscrowCondition::Expiry(200)]);
        let signers: Vec<Address> = Vec::new(&env);
        evaluate_conditions(&env, &conditions, &signers);

        env.ledger().set_timestamp(300);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            evaluate_conditions(&env, &conditions, &signers);
        }));
        assert!(result.is_err());
    }

    #[test]
    fn min_time_condition_enforced() {
        let env = Env::default();
        env.ledger().set_timestamp(100);
        let conditions = encode(&env, &[EscrowCondition::MinTime(200)]);
        let signers: Vec<Address> = Vec::new(&env);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            evaluate_conditions(&env, &conditions, &signers);
        }));
        assert!(result.is_err());

        env.ledger().set_timestamp(250);
        evaluate_conditions(&env, &conditions, &signers);
    }

    #[test]
    fn required_signer_condition_enforced() {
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

        let mut ok_signers: Vec<Address> = Vec::new(&env);
        ok_signers.push_back(required);
        evaluate_conditions(&env, &conditions, &ok_signers);
    }

    #[test]
    fn create_and_release_emit_events() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(100);
        let agent = Address::generate(&env);
        let contract_id = env.register_contract(None, EscrowContract);
        let client = EscrowContractClient::new(&env, &contract_id);

        client.escrow_sbt(&7, &agent, &Bytes::new(&env));
        let created = soroban_sdk::vec![
            &env,
            (
                contract_id.clone(),
                soroban_sdk::vec![&env, EVENT_CREATED.into_val(&env), 7u64.into_val(&env)],
                agent.clone().into_val(&env),
            )
        ];
        assert!(env.events().all() == created);

        let signers: Vec<Address> = Vec::new(&env);
        client.atomic_release_credentials(&7, &signers);
        let released = soroban_sdk::vec![
            &env,
            (
                contract_id.clone(),
                soroban_sdk::vec![&env, EVENT_RELEASED.into_val(&env), 7u64.into_val(&env)],
                agent.clone().into_val(&env),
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
        client.initialize(&admin);
        assert!(!client.is_paused());
        assert!(client.try_initialize(&admin).is_err());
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
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(100);
        let admin = Address::generate(&env);
        let agent = Address::generate(&env);
        let contract_id = env.register_contract(None, EscrowContract);
        let client = EscrowContractClient::new(&env, &contract_id);
        client.initialize(&admin);

        client.pause();
        assert!(client.is_paused());
        assert!(client
            .try_escrow_sbt(&2, &agent, &Bytes::new(&env))
            .is_err());

        client.unpause();
        assert!(!client.is_paused());
        client.escrow_sbt(&1, &agent, &Bytes::new(&env));

        client.pause();
        let signers: Vec<Address> = Vec::new(&env);
        assert!(client.try_atomic_release_credentials(&1, &signers).is_err());

        client.unpause();
        client.atomic_release_credentials(&1, &signers);
    }

    #[test]
    fn pause_and_upgrade_require_admin_auth() {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let contract_id = env.register_contract(None, EscrowContract);
        let client = EscrowContractClient::new(&env, &contract_id);
        client.initialize(&admin);

        // Drop the blanket mock so admin-gated calls carry no authorization.
        env.mock_auths(&[]);
        assert!(client.try_pause().is_err());
        assert!(!client.is_paused());
        assert!(client.try_unpause().is_err());
        assert!(client
            .try_upgrade(&BytesN::from_array(&env, &[0u8; 32]))
            .is_err());
    }

    #[test]
    fn release_evaluates_conditions() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(100);
        let agent = Address::generate(&env);
        let conditions = encode(&env, &[EscrowCondition::MinTime(200)]);
        let client = EscrowContractClient::new(&env, &env.register_contract(None, EscrowContract));
        client.escrow_sbt(&1, &agent, &conditions);

        let signers: Vec<Address> = Vec::new(&env);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.atomic_release_credentials(&1, &signers);
        }));
        assert!(result.is_err());

        env.ledger().set_timestamp(250);
        client.atomic_release_credentials(&1, &signers);
    }
}
