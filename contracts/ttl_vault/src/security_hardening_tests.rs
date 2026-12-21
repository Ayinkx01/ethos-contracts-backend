//! Regression tests for issues #1071 (owner-only snapshots), #1072 (admin
//! transfer expiry and cancellation) and #1073 (timelocked, allowlisted bridge
//! registration).

#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke},
    token::StellarAssetClient,
    Address, Env, IntoVal,
};

use crate::types::DataKey;

/// Seconds the admin timelock must elapse before a transfer can be accepted.
const TIMELOCK: u64 = 86_400;
/// Seconds the bridge registration timelock must elapse before it applies.
const BRIDGE_TIMELOCK: u64 = 86_400;

pub(crate) fn setup() -> (Env, Address, Address, TtlVaultContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let admin = Address::generate(&env);
    let token_admin = Address::generate(&env);
    let token_address = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    StellarAssetClient::new(&env, &token_address).mint(&owner, &1_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token_address, &admin);

    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };
    (env, owner, admin, client)
}

fn has_event(env: &Env, name: &str) -> bool {
    crate::test_event_support::emitted_event_names(env)
        .iter()
        .any(|n| n == name)
}

// ---- Issue #1071: only the vault owner may create snapshots ----

#[test]
fn owner_can_create_vault_snapshot() {
    let (env, owner, _, client) = setup();
    let vault_id = client.create_vault(&owner, &Address::generate(&env), &1_000u64, &None);

    let hash = client.create_vault_snapshot(&vault_id);
    assert!(hash.is_some());
}

#[test]
fn third_party_cannot_create_vault_snapshot() {
    let (env, owner, _, client) = setup();
    let beneficiary = Address::generate(&env);
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let attacker = Address::generate(&env);

    // Authorise the call as the attacker only: the owner's auth is absent.
    let args = (vault_id,).into_val(&env);
    let contract_id = client.address.clone();
    let result = client
        .mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "create_vault_snapshot",
                args,
                sub_invokes: &[],
            },
        }])
        .try_create_vault_snapshot(&vault_id);

    assert!(result.is_err(), "non-owner snapshot must be rejected");
    assert!(client
        .get_vault_snapshot(&vault_id, &env.ledger().timestamp())
        .is_none());
}

#[test]
fn third_party_snapshots_cannot_evict_owner_history() {
    let (env, owner, _, client) = setup();
    let vault_id = client.create_vault(&owner, &Address::generate(&env), &1_000u64, &None);

    // Owner records a snapshot at t0.
    let owner_ts = env.ledger().timestamp();
    client.create_vault_snapshot(&vault_id);

    // Attacker attempts to add a snapshot at a later timestamp; it must fail
    // and the owner's history must be untouched.
    env.ledger().with_mut(|l| l.timestamp += 10);
    let attacker = Address::generate(&env);
    let args = (vault_id,).into_val(&env);
    let contract_id = client.address.clone();
    let result = client
        .mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "create_vault_snapshot",
                args,
                sub_invokes: &[],
            },
        }])
        .try_create_vault_snapshot(&vault_id);
    assert!(result.is_err());

    assert!(client.get_vault_snapshot(&vault_id, &owner_ts).is_some());
}

// ---- Issue #1072: admin transfer expiry and cancellation ----

#[test]
fn accept_admin_succeeds_just_before_expiry() {
    let (env, _, _, client) = setup();
    let new_admin = Address::generate(&env);
    client.propose_new_admin(&new_admin);

    // One second before the proposal expires, after the timelock has passed.
    env.ledger()
        .with_mut(|l| l.timestamp += ADMIN_TRANSFER_EXPIRY - 1);
    client.accept_admin();
    assert_eq!(client.get_admin(), new_admin);
}

#[test]
#[should_panic(expected = "Error(Contract, #180)")]
fn accept_admin_rejected_after_expiry() {
    let (env, _, _, client) = setup();
    let new_admin = Address::generate(&env);
    client.propose_new_admin(&new_admin);

    env.ledger()
        .with_mut(|l| l.timestamp += ADMIN_TRANSFER_EXPIRY);
    client.accept_admin();
}

#[test]
fn expired_proposal_can_be_replaced_and_accepted() {
    let (env, _, _, client) = setup();
    let stale = Address::generate(&env);
    let fresh = Address::generate(&env);
    client.propose_new_admin(&stale);

    env.ledger()
        .with_mut(|l| l.timestamp += ADMIN_TRANSFER_EXPIRY + 1);
    client.propose_new_admin(&fresh);

    env.ledger().with_mut(|l| l.timestamp += TIMELOCK);
    client.accept_admin();
    assert_eq!(client.get_admin(), fresh);
}

#[test]
fn cancel_admin_transfer_clears_pending_nominee() {
    let (env, _, _, client) = setup();
    let new_admin = Address::generate(&env);
    client.propose_new_admin(&new_admin);
    assert_eq!(client.get_pending_admin(), Some(new_admin));

    client.cancel_admin_transfer();
    assert!(has_event(&env, "adm_canc"));

    assert_eq!(client.get_pending_admin(), None);
}

#[test]
#[should_panic(expected = "Error(Contract, #11)")]
fn accept_admin_rejected_after_cancellation() {
    let (env, _, _, client) = setup();
    let new_admin = Address::generate(&env);
    client.propose_new_admin(&new_admin);
    client.cancel_admin_transfer();

    env.ledger().with_mut(|l| l.timestamp += TIMELOCK);
    client.accept_admin();
}

#[test]
#[should_panic(expected = "Error(Contract, #11)")]
fn cancel_admin_transfer_without_pending_fails() {
    let (_env, _, _, client) = setup();
    client.cancel_admin_transfer();
}

#[test]
#[should_panic(expected = "Error(Contract, #179)")]
fn accept_admin_rejects_missing_proposal_timestamp() {
    let (env, _, _, client) = setup();
    let new_admin = Address::generate(&env);
    client.propose_new_admin(&new_admin);

    // Simulate corrupted state: the proposal time has gone missing. It must
    // be an error, not a zero that satisfies the timelock trivially.
    let contract_id = client.address.clone();
    env.as_contract(&contract_id, || {
        env.storage()
            .instance()
            .remove(&DataKey::AdminTransferProposedAt);
    });

    env.ledger().with_mut(|l| l.timestamp += TIMELOCK * 2);
    client.accept_admin();
}

// ---- Issue #1073: timelocked, allowlisted bridge registration ----

#[test]
fn propose_bridge_does_not_activate_immediately() {
    let (env, _, _, client) = setup();
    let bridge = Address::generate(&env);

    client.propose_bridge(&1u32, &bridge);
    assert!(has_event(&env, "br_prop"));

    assert!(client.get_bridge_config(&1u32).is_none());
}

#[test]
fn apply_bridge_activates_after_timelock() {
    let (env, _, _, client) = setup();
    let bridge = Address::generate(&env);
    client.propose_bridge(&1u32, &bridge);

    env.ledger().with_mut(|l| l.timestamp += BRIDGE_TIMELOCK);
    client.apply_bridge(&1u32);
    assert!(has_event(&env, "br_appl"));

    let config = client.get_bridge_config(&1u32).expect("bridge registered");
    assert!(config.is_active);
    assert_eq!(config.bridge_address, bridge);
    assert_eq!(config.chain_id, 1);
}

#[test]
#[should_panic(expected = "Error(Contract, #184)")]
fn apply_bridge_blocked_before_timelock() {
    let (env, _, _, client) = setup();
    client.propose_bridge(&1u32, &Address::generate(&env));
    env.ledger()
        .with_mut(|l| l.timestamp += BRIDGE_TIMELOCK - 1);
    client.apply_bridge(&1u32);
}

#[test]
#[should_panic(expected = "Error(Contract, #183)")]
fn propose_bridge_rejects_unsupported_chain() {
    let (env, _, _, client) = setup();
    client.propose_bridge(&999_999u32, &Address::generate(&env));
}

#[test]
#[should_panic(expected = "Error(Contract, #181)")]
fn propose_bridge_refuses_to_replace_active_bridge() {
    let (env, _, _, client) = setup();
    client.propose_bridge(&1u32, &Address::generate(&env));
    env.ledger().with_mut(|l| l.timestamp += BRIDGE_TIMELOCK);
    client.apply_bridge(&1u32);

    // An active bridge already exists, so a new proposal is refused.
    client.propose_bridge(&1u32, &Address::generate(&env));
}

#[test]
fn bridge_can_be_replaced_after_deactivation() {
    let (env, _, _, client) = setup();
    let first = Address::generate(&env);
    let second = Address::generate(&env);
    client.propose_bridge(&1u32, &first);
    env.ledger().with_mut(|l| l.timestamp += BRIDGE_TIMELOCK);
    client.apply_bridge(&1u32);

    client.deactivate_bridge(&1u32);
    client.propose_bridge(&1u32, &second);
    env.ledger().with_mut(|l| l.timestamp += BRIDGE_TIMELOCK);
    client.apply_bridge(&1u32);

    let config = client.get_bridge_config(&1u32).expect("bridge registered");
    assert_eq!(config.bridge_address, second);
    assert!(config.is_active);
}

#[test]
#[should_panic(expected = "Error(Contract, #182)")]
fn apply_bridge_without_proposal_fails() {
    let (_env, _, _, client) = setup();
    client.apply_bridge(&1u32);
}

#[test]
#[should_panic(expected = "Error(Contract, #182)")]
fn cancelled_bridge_proposal_cannot_be_applied() {
    let (env, _, _, client) = setup();
    client.propose_bridge(&1u32, &Address::generate(&env));
    client.cancel_bridge_proposal(&1u32);
    assert!(has_event(&env, "br_canc"));

    env.ledger().with_mut(|l| l.timestamp += BRIDGE_TIMELOCK);
    client.apply_bridge(&1u32);
}
