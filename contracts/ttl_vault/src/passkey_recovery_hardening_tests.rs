//! Passkey recovery hardening: request expiry and owner cancellation (Issue #1048).
//!
//! A recovery request is approvable only until `expires_at`. After that, approvals
//! are rejected, anyone can clear the stale request with `expire_passkey_recovery`,
//! and the vault owner can cancel a pending request at any time. Cancellation and
//! expiry both emit an event so the owner can see that a request was closed.

#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Events, Ledger},
    token::StellarAssetClient,
    vec, Address, BytesN, Env, String, Symbol, Vec,
};

const T0: u64 = 1_000_000;

fn setup() -> (Env, Address, Address, TtlVaultContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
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
    env.ledger().set_timestamp(T0);
    (env, owner, beneficiary, client)
}

/// Starts a 2-of-2 recovery for `vault_id` and returns the two contacts.
fn initiate(
    env: &Env,
    client: &TtlVaultContractClient,
    vault_id: u64,
) -> (Address, Address, BytesN<32>) {
    let c1 = Address::generate(env);
    let c2 = Address::generate(env);
    let new_hash = BytesN::<32>::from_array(env, &[9u8; 32]);
    let contacts: Vec<Address> = vec![env, c1.clone(), c2.clone()];
    client.initiate_passkey_recovery(
        &vault_id,
        &new_hash,
        &String::from_str(env, "recovery-code"),
        &contacts,
        &2u32,
    );
    (c1, c2, new_hash)
}

/// Returns true if the most recent event emitted by `contract` has `topic` as its first topic.
fn last_event_has_topic(env: &Env, contract: &Address, topic: &str) -> bool {
    use soroban_sdk::xdr::{ContractEventBody, ScVal};
    let events = env.events().all().filter_by_contract(contract);
    let Some(last) = events.events().last() else {
        return false;
    };
    let ContractEventBody::V0(body) = &last.body;
    let Some(ScVal::Symbol(first)) = body.topics.first() else {
        return false;
    };
    first.0.as_slice() == topic.as_bytes()
}

// --- Expiry boundaries ---

/// The event topic constants must keep the literal names the tests look for.
#[test]
fn recovery_event_topics_are_stable() {
    let env = Env::default();
    assert_eq!(PASSKEY_RECOVERY_EXPIRED_TOPIC, Symbol::new(&env, "pk_rexp"));
    assert_eq!(
        PASSKEY_RECOVERY_CANCELLED_TOPIC,
        Symbol::new(&env, "pk_rcancl")
    );
}

#[test]
fn approval_accepted_at_exact_expiry_boundary() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, _c2, _) = initiate(&env, &client, vault_id);

    // `now == expires_at` is still inside the window.
    env.ledger()
        .set_timestamp(T0 + PASSKEY_RECOVERY_WINDOW_SECONDS);
    let result = client.try_approve_passkey_recovery(&vault_id, &c1);
    assert!(result.is_ok(), "approval at the boundary must succeed");
}

#[test]
fn approval_rejected_one_second_after_expiry() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, _c2, _) = initiate(&env, &client, vault_id);

    env.ledger()
        .set_timestamp(T0 + PASSKEY_RECOVERY_WINDOW_SECONDS + 1);
    let result = client.try_approve_passkey_recovery(&vault_id, &c1);
    assert_eq!(result, Err(Ok(ContractError::RecoveryRequestExpired)));
}

#[test]
fn expire_rejected_while_request_is_still_live() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    initiate(&env, &client, vault_id);

    env.ledger()
        .set_timestamp(T0 + PASSKEY_RECOVERY_WINDOW_SECONDS);
    let result = client.try_expire_passkey_recovery(&vault_id);
    assert_eq!(result, Err(Ok(ContractError::RecoveryNotExpired)));
}

#[test]
fn expire_clears_request_and_emits_event() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, _c2, _) = initiate(&env, &client, vault_id);

    env.ledger()
        .set_timestamp(T0 + PASSKEY_RECOVERY_WINDOW_SECONDS + 1);
    client.expire_passkey_recovery(&vault_id);

    assert!(last_event_has_topic(&env, &client.address, "pk_rexp"));
    // The request is gone, so contacts can no longer approve it.
    assert!(client.try_approve_passkey_recovery(&vault_id, &c1).is_err());
    assert_eq!(
        client.try_expire_passkey_recovery(&vault_id),
        Err(Ok(ContractError::RecoveryRequestNotFound))
    );
}

// --- Owner cancellation ---

#[test]
fn owner_cancels_pending_recovery_and_emits_event() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, _c2, _) = initiate(&env, &client, vault_id);

    client.cancel_passkey_recovery(&vault_id, &owner);

    assert!(last_event_has_topic(&env, &client.address, "pk_rcancl"));
    assert!(client.try_approve_passkey_recovery(&vault_id, &c1).is_err());
    assert_eq!(
        client.try_cancel_passkey_recovery(&vault_id, &owner),
        Err(Ok(ContractError::RecoveryRequestNotFound))
    );
}

#[test]
fn non_owner_cannot_cancel_recovery() {
    let (env, owner, beneficiary, client) = setup();
    let stranger = Address::generate(&env);
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, _c2, _) = initiate(&env, &client, vault_id);

    assert_eq!(
        client.try_cancel_passkey_recovery(&vault_id, &stranger),
        Err(Ok(ContractError::NotOwner))
    );

    // The request is untouched and a contact can still approve it.
    assert!(client.try_approve_passkey_recovery(&vault_id, &c1).is_ok());
}

// --- Activation timelock (Issue #1049) ---

/// Current passkeys stored for the vault, read straight from contract storage.
fn active_passkey_count(env: &Env, client: &TtlVaultContractClient, vault_id: u64) -> u32 {
    env.as_contract(&client.address, || {
        env.storage()
            .persistent()
            .get::<DataKey, Vec<PasskeyHash>>(&DataKey::VaultPasskeys(vault_id))
            .map_or(0, |v| v.len())
    })
}

/// Drives a 2-of-2 recovery to its approval threshold.
fn approve_to_threshold(
    client: &TtlVaultContractClient,
    vault_id: u64,
    c1: &Address,
    c2: &Address,
) {
    client.approve_passkey_recovery(&vault_id, c1);
    client.approve_passkey_recovery(&vault_id, c2);
}

#[test]
fn threshold_starts_timelock_without_activating_passkey() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, c2, _) = initiate(&env, &client, vault_id);

    approve_to_threshold(&client, vault_id, &c1, &c2);

    // Check events before any storage reads: `as_contract` starts a new frame
    // and would hide the events emitted by the approval.
    assert!(last_event_has_topic(&env, &client.address, "pk_rpend"));
    assert_eq!(active_passkey_count(&env, &client, vault_id), 0);
    assert_eq!(
        client.try_finalize_passkey_recovery(&vault_id),
        Err(Ok(ContractError::RecoveryTimelockActive))
    );
}

#[test]
fn passkey_activates_once_default_timelock_elapses() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, c2, _) = initiate(&env, &client, vault_id);
    approve_to_threshold(&client, vault_id, &c1, &c2);

    env.ledger()
        .set_timestamp(T0 + DEFAULT_PASSKEY_RECOVERY_TIMELOCK_SECONDS - 1);
    assert_eq!(
        client.try_finalize_passkey_recovery(&vault_id),
        Err(Ok(ContractError::RecoveryTimelockActive))
    );

    env.ledger()
        .set_timestamp(T0 + DEFAULT_PASSKEY_RECOVERY_TIMELOCK_SECONDS);
    client.finalize_passkey_recovery(&vault_id);

    assert!(last_event_has_topic(&env, &client.address, "pk_rcvd"));
    assert_eq!(active_passkey_count(&env, &client, vault_id), 1);
    // Finalising twice is not possible: the pending activation is consumed.
    assert_eq!(
        client.try_finalize_passkey_recovery(&vault_id),
        Err(Ok(ContractError::RecoveryRequestNotFound))
    );
}

#[test]
fn owner_configured_timelock_is_used() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.set_recovery_timelock(&vault_id, &owner, &7_200u64);
    let (c1, c2, _) = initiate(&env, &client, vault_id);
    approve_to_threshold(&client, vault_id, &c1, &c2);

    env.ledger().set_timestamp(T0 + 7_200);
    client.finalize_passkey_recovery(&vault_id);
    assert_eq!(active_passkey_count(&env, &client, vault_id), 1);
}

#[test]
fn owner_timelock_must_be_within_bounds() {
    let (_env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);

    assert_eq!(
        client.try_set_recovery_timelock(
            &vault_id,
            &owner,
            &(MIN_PASSKEY_RECOVERY_TIMELOCK_SECONDS - 1)
        ),
        Err(Ok(ContractError::InvalidAmount))
    );
    assert_eq!(
        client.try_set_recovery_timelock(
            &vault_id,
            &owner,
            &(MAX_PASSKEY_RECOVERY_TIMELOCK_SECONDS + 1)
        ),
        Err(Ok(ContractError::InvalidAmount))
    );
    assert!(client
        .try_set_recovery_timelock(&vault_id, &owner, &MIN_PASSKEY_RECOVERY_TIMELOCK_SECONDS)
        .is_ok());
}

#[test]
fn non_owner_cannot_set_timelock() {
    let (env, owner, beneficiary, client) = setup();
    let stranger = Address::generate(&env);
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);

    assert_eq!(
        client.try_set_recovery_timelock(&vault_id, &stranger, &7_200u64),
        Err(Ok(ContractError::NotOwner))
    );
}

#[test]
fn owner_cancels_recovery_during_timelock() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, c2, _) = initiate(&env, &client, vault_id);
    approve_to_threshold(&client, vault_id, &c1, &c2);

    client.cancel_passkey_recovery(&vault_id, &owner);
    assert!(last_event_has_topic(&env, &client.address, "pk_rcancl"));

    env.ledger()
        .set_timestamp(T0 + DEFAULT_PASSKEY_RECOVERY_TIMELOCK_SECONDS);
    assert_eq!(
        client.try_finalize_passkey_recovery(&vault_id),
        Err(Ok(ContractError::RecoveryRequestNotFound))
    );
    assert_eq!(active_passkey_count(&env, &client, vault_id), 0);
}

#[test]
fn non_owner_cannot_cancel_during_timelock() {
    let (env, owner, beneficiary, client) = setup();
    let stranger = Address::generate(&env);
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let (c1, c2, _) = initiate(&env, &client, vault_id);
    approve_to_threshold(&client, vault_id, &c1, &c2);

    assert_eq!(
        client.try_cancel_passkey_recovery(&vault_id, &stranger),
        Err(Ok(ContractError::NotOwner))
    );

    // The recovery is still pending and activates when the timelock elapses.
    env.ledger()
        .set_timestamp(T0 + DEFAULT_PASSKEY_RECOVERY_TIMELOCK_SECONDS);
    client.finalize_passkey_recovery(&vault_id);
    assert_eq!(active_passkey_count(&env, &client, vault_id), 1);
}
