//! Issue #1056 — Balance-conservation invariant.
//!
//! The contract holds tokens on behalf of its vaults, so at every point:
//!
//! ```text
//! token.balance(contract) == Σ vault.balance   (over all vaults)
//! ```
//!
//! Storage semantics this relies on (checked against the implementation):
//!
//! * `deposit` transfers tokens in and credits `vault.balance`.
//! * `create_withdrawal_escrow` does **not** debit `vault.balance`; the escrowed
//!   amount still sits inside the balance until it is released. Adding escrow
//!   amounts on top would double-count them, so they are not added here.
//! * `initiate_vesting_claim` does **not** move funds; the pending amount is
//!   still inside `vault.balance` until `finalize_vesting_claim` transfers it.
//!
//! After every mutating step, [`assert_conservation`] checks the identity
//! above over the vaults created by the test.
#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    Address, Env, String, Vec,
};

struct World {
    env: Env,
    owner: Address,
    beneficiary: Address,
    token: Address,
    contract: Address,
    client: TtlVaultContractClient<'static>,
}

fn setup() -> World {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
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
    World {
        env,
        owner,
        beneficiary,
        token,
        contract,
        client,
    }
}

/// Asserts the conservation identity over `vault_ids`, and that reservations
/// stay within what the vaults book.
///
/// * `token.balance(contract) == Σ vault.balance`
/// * `Σ escrow.amount + Σ pending vesting amount <= Σ vault.balance`
///
/// Escrowed and pending amounts are not added to the left-hand side because
/// they are already inside `vault.balance`. Counting them again would hide a
/// double-debit or an unbacked credit.
///
/// `step` names the operation just performed so a failure points at it.
fn assert_conservation(w: &World, vault_ids: &[u64], step: &str) {
    let held = TokenClient::new(&w.env, &w.token).balance(&w.contract);
    let booked: i128 = vault_ids
        .iter()
        .map(|id| {
            w.client
                .get_vault(id)
                .expect("tracked vault must exist")
                .balance
        })
        .sum();
    assert_eq!(
        held, booked,
        "conservation broken after `{}`: contract holds {} but vaults book {}",
        step, held, booked
    );

    let reserved: i128 = w.env.as_contract(&w.contract, || {
        vault_ids
            .iter()
            .map(|&id| {
                let escrow = w
                    .env
                    .storage()
                    .persistent()
                    .get::<DataKey, WithdrawalEscrow>(&DataKey::WithdrawalEscrow(id))
                    .map(|e| e.amount)
                    .unwrap_or(0);
                let pending = w
                    .env
                    .storage()
                    .persistent()
                    .get::<DataKey, VestingPendingClaim>(&DataKey::VestingPendingClaim(id, 0))
                    .map(|p| p.amount)
                    .unwrap_or(0);
                escrow + pending
            })
            .sum()
    });
    assert!(
        reserved <= booked,
        "reservations {} exceed booked balance {} after `{}`",
        reserved,
        booked,
        step
    );
}

#[test]
fn test_conservation_holds_across_deposit_and_withdraw() {
    let w = setup();
    let id = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None);
    let ids = [id];

    w.client.deposit(&id, &w.owner, &1_000i128);
    assert_conservation(&w, &ids, "deposit");

    w.client.withdraw(&id, &w.owner, &300i128);
    assert_conservation(&w, &ids, "withdraw");

    w.client.withdraw(&id, &w.owner, &700i128);
    assert_conservation(&w, &ids, "withdraw to zero");
}

#[test]
fn test_conservation_holds_across_multiple_vaults() {
    let w = setup();
    let a = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None);
    let b = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &200u64, &None);
    let ids = [a, b];

    w.client.deposit(&a, &w.owner, &400i128);
    assert_conservation(&w, &ids, "deposit A");
    w.client.deposit(&b, &w.owner, &600i128);
    assert_conservation(&w, &ids, "deposit B");

    let mut vec_ids: Vec<u64> = Vec::new(&w.env);
    vec_ids.push_back(a);
    vec_ids.push_back(b);
    let mut amounts: Vec<i128> = Vec::new(&w.env);
    amounts.push_back(100i128);
    amounts.push_back(250i128);
    w.client.batch_withdraw(&vec_ids, &amounts, &w.owner);
    assert_conservation(&w, &ids, "batch_withdraw");
}

#[test]
fn test_conservation_holds_across_escrow_create_and_verify() {
    let w = setup();
    let id = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None);
    let ids = [id];
    w.client.deposit(&id, &w.owner, &1_000i128);

    w.client
        .create_withdrawal_escrow(&id, &400i128, &w.beneficiary, &w.owner);
    assert_conservation(&w, &ids, "create_withdrawal_escrow");

    w.client.verify_withdrawal_escrow(&id, &w.beneficiary);
    assert_conservation(&w, &ids, "verify_withdrawal_escrow");
}

#[test]
fn test_conservation_holds_across_vesting_claim() {
    let w = setup();
    let id = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None);
    let ids = [id];
    w.client.deposit(&id, &w.owner, &1_000i128);

    let start_time = w.env.ledger().timestamp() + 200;
    w.client.set_vesting_schedule(
        &id,
        &w.owner,
        &start_time,
        &100u64,
        &4u32,
        &1_000i128,
        &0u64,
    );
    w.env.ledger().with_mut(|l| l.timestamp += 200);
    w.client.trigger_release(&id);
    assert_conservation(&w, &ids, "trigger_release");

    w.env.ledger().with_mut(|l| l.timestamp += 100);
    w.client.claim_vested_installment(&id, &w.beneficiary);
    assert_conservation(&w, &ids, "claim_vested_installment");
}

#[test]
fn test_conservation_holds_across_pending_vesting_claim() {
    let w = setup();
    let id = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None);
    let ids = [id];
    w.client.deposit(&id, &w.owner, &1_000i128);

    let start_time = w.env.ledger().timestamp() + 200;
    w.client.set_vesting_schedule(
        &id,
        &w.owner,
        &start_time,
        &100u64,
        &4u32,
        &1_000i128,
        &0u64,
    );
    w.env.ledger().with_mut(|l| l.timestamp += 200);
    w.client.trigger_release(&id);

    w.env.ledger().with_mut(|l| l.timestamp += 100);
    w.client.initiate_vesting_claim(&id, &50u64);
    assert_conservation(&w, &ids, "initiate_vesting_claim");

    w.env.ledger().with_mut(|l| l.timestamp += 60);
    w.client.finalize_vesting_claim(&id);
    assert_conservation(&w, &ids, "finalize_vesting_claim");
}

/// Rollback must not create balance. A rollback that credits `vault.balance`
/// without any matching inflow of tokens breaks the identity.
#[test]
fn test_conservation_holds_across_withdrawal_rollback() {
    let w = setup();
    let id = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None);
    let ids = [id];
    w.client.deposit(&id, &w.owner, &1_000i128);
    w.client.withdraw(&id, &w.owner, &300i128);
    assert_conservation(&w, &ids, "withdraw before rollback");

    let reason = String::from_str(&w.env, "fraud");
    w.client
        .rollback_withdrawal(&id, &300i128, &reason, &w.owner);
    assert_conservation(&w, &ids, "rollback_withdrawal");
}
