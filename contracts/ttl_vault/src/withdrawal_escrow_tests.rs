#![cfg(test)]

extern crate alloc;

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Events, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    Address, Env,
};

fn setup() -> (
    Env,
    Address,
    Address,
    Address,
    TtlVaultContractClient<'static>,
) {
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
    (env, owner, beneficiary, token_address, client)
}

// Issue #261: a non-owner, non-authorized caller must not be able to create a
// withdrawal escrow, and no storage write may occur as a side effect of the
// rejected call.
#[test]
fn test_create_withdrawal_escrow_requires_owner() {
    let (env, owner, beneficiary, _token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);

    let attacker = Address::generate(&env);
    let err = client
        .try_create_withdrawal_escrow(&vault_id, &50_000i128, &attacker, &attacker)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::NotOwner);

    // Prove no escrow was written: the legitimate beneficiary trying to verify
    // must see VaultNotFound (no escrow record exists), not any other error.
    let verify_err = client
        .try_verify_withdrawal_escrow(&vault_id, &beneficiary)
        .unwrap_err()
        .unwrap();
    assert_eq!(verify_err, ContractError::VaultNotFound);

    // Vault balance must be untouched by the rejected call.
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 100_000i128);
}

// Issue #1051: creating an escrow reserves its amount by debiting the vault
// balance, so the reserved funds are no longer counted as spendable.
#[test]
fn test_create_withdrawal_escrow_succeeds_for_owner() {
    let (env, owner, beneficiary, _token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);

    client.create_withdrawal_escrow(&vault_id, &50_000i128, &beneficiary, &owner);

    assert!(saw_topic(&env, "wd_esc"));
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 50_000i128);
}

// Issue #261: even if an escrow is validly created, an unrelated address must
// not be able to trigger the release by calling verify_withdrawal_escrow.
#[test]
fn test_verify_withdrawal_escrow_requires_beneficiary() {
    let (env, owner, beneficiary, _token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &50_000i128, &beneficiary, &owner);

    let stranger = Address::generate(&env);
    let err = client
        .try_verify_withdrawal_escrow(&vault_id, &stranger)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::NotBeneficiary);

    // No transfer should have occurred: the escrow is still pending and the
    // real beneficiary can still verify it.
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 50_000i128);
    client.verify_withdrawal_escrow(&vault_id, &beneficiary);
}

#[test]
fn test_verify_withdrawal_escrow_succeeds_for_beneficiary() {
    let (env, owner, beneficiary, token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &50_000i128, &beneficiary, &owner);

    client.verify_withdrawal_escrow(&vault_id, &beneficiary);

    assert!(saw_topic(&env, "wd_ver"));
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 50_000i128);
    assert_eq!(
        TokenClient::new(&env, &token).balance(&beneficiary),
        50_000i128
    );

    // The escrow record is removed after verification, so a second attempt
    // must fail with VaultNotFound rather than allowing a double release.
    let err = client
        .try_verify_withdrawal_escrow(&vault_id, &beneficiary)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::VaultNotFound);
    assert_eq!(
        TokenClient::new(&env, &token).balance(&beneficiary),
        50_000i128
    );
}

// Issue #1051: while an escrow is pending, the reserved amount cannot be paid
// out by a normal withdrawal, even though the vault otherwise has the funds.
#[test]
fn test_normal_withdraw_cannot_spend_reserved_escrow_funds() {
    let (_env, owner, beneficiary, _token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &100_000i128, &beneficiary, &owner);

    // The whole balance is reserved, so even a single unit must be refused.
    assert!(client.try_withdraw(&vault_id, &owner, &1i128).is_err());
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 0i128);
}

// Issue #1051/#1052: the same funds must not be payable twice. Once the escrow
// has paid out the reserved amount, the balance stays at what the owner has
// left, and a repeat verification or a normal withdrawal cannot pay it again.
#[test]
fn test_escrow_cannot_pay_same_funds_twice() {
    let (_env, owner, beneficiary, token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &100_000i128, &beneficiary, &owner);

    client.verify_withdrawal_escrow(&vault_id, &beneficiary);
    assert_eq!(
        TokenClient::new(&_env, &token).balance(&beneficiary),
        100_000i128
    );

    // Nothing is left in the vault to pay out a second time.
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 0i128);
    assert!(client.try_withdraw(&vault_id, &owner, &1i128).is_err());
    assert!(client
        .try_verify_withdrawal_escrow(&vault_id, &beneficiary)
        .is_err());
    assert_eq!(
        TokenClient::new(&_env, &token).balance(&beneficiary),
        100_000i128
    );
}

// Issue #1051: only one escrow may be pending per vault. A second create must not
// overwrite the first and orphan its reservation.
#[test]
fn test_create_withdrawal_escrow_rejects_second_pending_escrow() {
    let (_env, owner, beneficiary, _token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &40_000i128, &beneficiary, &owner);

    let err = client
        .try_create_withdrawal_escrow(&vault_id, &10_000i128, &beneficiary, &owner)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::WithdrawalEscrowExists);
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 60_000i128);
}

// Issue #1051: cancelling a pending escrow returns its reservation to the balance.
#[test]
fn test_cancel_withdrawal_escrow_releases_reservation() {
    let (env, owner, beneficiary, token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &50_000i128, &beneficiary, &owner);

    client.cancel_withdrawal_escrow(&vault_id, &owner);

    assert!(saw_topic(&env, "wd_can"));
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 100_000i128);
    // The cancelled escrow can no longer be verified and nothing was paid out.
    let err = client
        .try_verify_withdrawal_escrow(&vault_id, &beneficiary)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::VaultNotFound);
    assert_eq!(TokenClient::new(&env, &token).balance(&beneficiary), 0i128);
}

#[test]
fn test_cancel_withdrawal_escrow_requires_owner() {
    let (_env, owner, beneficiary, _token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &50_000i128, &beneficiary, &owner);

    let err = client
        .try_cancel_withdrawal_escrow(&vault_id, &beneficiary)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::NotOwner);
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 50_000i128);
}

// Issue #1051: a pending escrow only releases its reservation once it has expired.
// Expiry is measured from creation using the vault's check-in interval (1_000s here).
#[test]
fn test_expire_withdrawal_escrow_releases_reservation_after_window() {
    let (env, owner, beneficiary, _token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.create_withdrawal_escrow(&vault_id, &50_000i128, &beneficiary, &owner);

    // Too early: the escrow is still within its verification window.
    let err = client
        .try_expire_withdrawal_escrow(&vault_id)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::WithdrawalEscrowNotExpired);

    env.ledger().with_mut(|l| l.timestamp += 1_000);

    // Once expired the beneficiary can no longer verify it.
    let err = client
        .try_verify_withdrawal_escrow(&vault_id, &beneficiary)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::WithdrawalEscrowExpired);

    // Anyone may expire it, which restores the reserved amount.
    client.expire_withdrawal_escrow(&vault_id);
    assert!(saw_topic(&env, "wd_exp"));
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 100_000i128);
}

// Returns true when any emitted contract event starts with the given topic symbol.
fn saw_topic(env: &Env, name: &str) -> bool {
    use soroban_sdk::xdr::{ContractEventBody, ScSymbol, ScVal, StringM};
    let expected = ScSymbol(StringM::try_from(name.as_bytes().to_vec()).unwrap());
    env.events().all().events().iter().any(|e| {
        let ContractEventBody::V0(body) = &e.body;
        matches!(body.topics.first(), Some(ScVal::Symbol(s)) if *s == expected)
    })
}
