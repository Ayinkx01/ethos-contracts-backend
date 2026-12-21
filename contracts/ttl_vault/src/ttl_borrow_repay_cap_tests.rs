//! Issue #1057 — Repaying a TTL borrow must not push the lender past the maximum TTL.
//!
//! `repay_ttl_borrow` restores the lender's check-in by the borrowed amount. The
//! restored check-in is capped so the lender's remaining TTL never exceeds
//! `max_ttl_seconds`, the same bound `check_in` enforces. A repayment is also
//! refused when the lender's check-in is already in the future.
#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    Address, BytesN, Env,
};

const T0: u64 = 10_000;

fn setup() -> (Env, Address, TtlVaultContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = T0);

    let owner = Address::generate(&env);
    let admin = Address::generate(&env);

    let token_admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    StellarAssetClient::new(&env, &token).mint(&owner, &10_000_000);

    let contract = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract);
    client.initialize(&token, &admin);

    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };
    (env, owner, client)
}

/// Creates a vault with a fresh beneficiary. The contract rejects duplicate
/// (owner, beneficiary, interval) vaults, so each vault needs its own beneficiary.
fn new_vault(
    env: &Env,
    client: &TtlVaultContractClient<'static>,
    owner: &Address,
    interval: u64,
) -> u64 {
    let beneficiary = Address::generate(env);
    client.create_vault(owner, &beneficiary, &interval, &None)
}

fn check_in(env: &Env, client: &TtlVaultContractClient<'static>, vault_id: u64, owner: &Address) {
    client.check_in(
        &vault_id,
        owner,
        &BytesN::from_array(env, &[1u8; 32]),
        &0u64,
    );
}

/// The lender's remaining TTL after repayment must not exceed the configured
/// maximum. Before the fix the repayment added 600s on top of a fresh check-in
/// and left 1600s of TTL against a 1000s maximum.
#[test]
fn test_repay_never_pushes_lender_ttl_past_max() {
    let (env, owner, client) = setup();
    client.set_max_ttl_seconds(&1_000u64);

    let borrower = new_vault(&env, &client, &owner, 1_000);
    let lender = new_vault(&env, &client, &owner, 1_000);

    client.borrow_ttl(&borrower, &lender, &owner, &600u64);
    env.ledger().with_mut(|l| l.timestamp += 100);
    check_in(&env, &client, lender, &owner);

    client.repay_ttl_borrow(&borrower, &owner);

    let remaining = client
        .get_ttl_remaining(&lender)
        .expect("lender still alive");
    assert!(
        remaining <= 1_000,
        "lender TTL {} exceeds max_ttl_seconds 1000 after repay",
        remaining
    );
    // Exactly at the cap: the restore is clamped to the cap, not dropped.
    assert_eq!(remaining, 1_000);
}

/// Below the cap the full borrowed amount is restored.
#[test]
fn test_repay_restores_full_amount_below_cap() {
    let (env, owner, client) = setup();

    let borrower = new_vault(&env, &client, &owner, 1_000);
    let lender = new_vault(&env, &client, &owner, 1_000);

    client.borrow_ttl(&borrower, &lender, &owner, &200u64);
    env.ledger().with_mut(|l| l.timestamp += 50);
    check_in(&env, &client, lender, &owner);

    client.repay_ttl_borrow(&borrower, &owner);

    // Check-in at T0+50 gives deadline T0+1050. Repay adds 200: deadline T0+1250.
    // Remaining = 1250 - 50 = 1200.
    assert_eq!(client.get_ttl_remaining(&lender), Some(1_200));
}

/// A repayment is refused when the lender's check-in is already in the future,
/// and the refused call leaves the lender's check-in unchanged.
#[test]
fn test_repay_rejected_when_lender_checkin_is_in_future() {
    let (env, owner, client) = setup();

    let borrower_1 = new_vault(&env, &client, &owner, 1_000);
    let borrower_2 = new_vault(&env, &client, &owner, 1_000);
    let lender = new_vault(&env, &client, &owner, 1_000);

    client.borrow_ttl(&borrower_1, &lender, &owner, &600u64);
    env.ledger().with_mut(|l| l.timestamp += 100);
    check_in(&env, &client, lender, &owner);
    client.borrow_ttl(&borrower_2, &lender, &owner, &100u64);

    // Repaying borrower 1 moves the lender's check-in past `now`.
    client.repay_ttl_borrow(&borrower_1, &owner);
    let lender_checkin = client.get_vault(&lender).unwrap().last_check_in;
    assert!(
        lender_checkin > T0 + 100,
        "precondition: check-in is in the future"
    );

    let err: soroban_sdk::Error = client
        .try_repay_ttl_borrow(&borrower_2, &owner)
        .unwrap_err()
        .unwrap()
        .into();
    assert_eq!(
        err,
        soroban_sdk::Error::from_contract_error(ContractError::InvalidStateTransition as u32)
    );
    assert_eq!(
        client.get_vault(&lender).unwrap().last_check_in,
        lender_checkin
    );
    assert!(!client.get_ttl_borrow(&borrower_2).unwrap().repaid);
}
