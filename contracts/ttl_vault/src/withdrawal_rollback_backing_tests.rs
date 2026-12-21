//! `rollback_withdrawal` must be backed by a recorded withdrawal (Issue #1050).
//!
//! Before this fix, rollback only checked that the amount was positive and the
//! caller owned the vault, then credited `vault.balance` without moving any tokens.
//! An owner could inflate a vault's balance and withdraw tokens held for other vaults.
//! These tests check that a rollback:
//!   * needs an unconsumed withdrawal of at least that amount, inside the 1-hour window,
//!   * moves the tokens back into the contract, and
//!   * consumes the withdrawal record, so it cannot back a second rollback or a reversal.

#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    Address, Env, String,
};

const T0: u64 = 1_000_000;

fn setup() -> (
    Env,
    Address,
    Address,
    TtlVaultContractClient<'static>,
    Address,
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
    StellarAssetClient::new(&env, &token_address).mint(&owner, &10_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token_address, &admin);

    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };
    env.ledger().set_timestamp(T0);
    (env, owner, beneficiary, client, token_address)
}

fn reason(env: &Env) -> String {
    String::from_str(env, "fraud check")
}

/// Tokens the contract itself holds, across all vaults.
fn contract_tokens(env: &Env, token: &Address, client: &TtlVaultContractClient) -> i128 {
    TokenClient::new(env, token).balance(&client.address)
}

#[test]
fn rollback_restores_balance_and_moves_tokens_back() {
    let (env, owner, beneficiary, client, token) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.withdraw(&vault_id, &owner, &10_000i128);
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 90_000);
    assert_eq!(contract_tokens(&env, &token, &client), 90_000);

    client.rollback_withdrawal(&vault_id, &10_000i128, &reason(&env), &owner);

    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 100_000);
    assert_eq!(contract_tokens(&env, &token, &client), 100_000);
}

#[test]
fn rollback_allowed_at_exact_window_boundary() {
    let (env, owner, beneficiary, client, _token) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.withdraw(&vault_id, &owner, &10_000i128);

    env.ledger()
        .set_timestamp(T0 + WITHDRAWAL_ROLLBACK_WINDOW_SECONDS);
    let result = client.try_rollback_withdrawal(&vault_id, &10_000i128, &reason(&env), &owner);
    assert!(
        result.is_ok(),
        "rollback at the window boundary must succeed"
    );
}

#[test]
fn rollback_rejected_after_one_hour_window() {
    let (env, owner, beneficiary, client, _token) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.withdraw(&vault_id, &owner, &10_000i128);

    env.ledger()
        .set_timestamp(T0 + WITHDRAWAL_ROLLBACK_WINDOW_SECONDS + 1);
    assert_eq!(
        client.try_rollback_withdrawal(&vault_id, &10_000i128, &reason(&env), &owner),
        Err(Ok(ContractError::NoRollbackableWithdrawal))
    );
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 90_000);
}

#[test]
fn rollback_cannot_exceed_withdrawn_amount() {
    let (env, owner, beneficiary, client, token) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.withdraw(&vault_id, &owner, &10_000i128);

    assert_eq!(
        client.try_rollback_withdrawal(&vault_id, &10_001i128, &reason(&env), &owner),
        Err(Ok(ContractError::NoRollbackableWithdrawal))
    );
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 90_000);
    assert_eq!(contract_tokens(&env, &token, &client), 90_000);
}

#[test]
fn rollback_consumes_the_withdrawal_record() {
    let (env, owner, beneficiary, client, _token) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.withdraw(&vault_id, &owner, &10_000i128);
    client.rollback_withdrawal(&vault_id, &10_000i128, &reason(&env), &owner);

    // The same withdrawal cannot back a second rollback.
    assert_eq!(
        client.try_rollback_withdrawal(&vault_id, &1i128, &reason(&env), &owner),
        Err(Ok(ContractError::NoRollbackableWithdrawal))
    );
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 100_000);
}

#[test]
fn rollback_without_withdrawal_cannot_inflate_balance() {
    // Two vaults share the contract's tokens. Vault B has 1,000 of its own; vault A holds
    // 100,000. Before the fix, rolling back 5,000 on B with no withdrawal credited B's
    // balance and let the owner withdraw tokens that belong to A.
    let (env, owner, beneficiary, client, token) = setup();
    let vault_a = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    let vault_b = client.create_vault(&owner, &Address::generate(&env), &86_400u64, &None);
    client.deposit(&vault_a, &owner, &100_000i128);
    client.deposit(&vault_b, &owner, &1_000i128);

    assert_eq!(
        client.try_rollback_withdrawal(&vault_b, &5_000i128, &reason(&env), &owner),
        Err(Ok(ContractError::NoRollbackableWithdrawal))
    );
    assert_eq!(client.get_vault(&vault_b).unwrap().balance, 1_000);
    assert_eq!(contract_tokens(&env, &token, &client), 101_000);
}

#[test]
fn rollback_cannot_use_another_vaults_withdrawal() {
    let (env, owner, beneficiary, client, _token) = setup();
    let vault_a = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    let vault_b = client.create_vault(&owner, &Address::generate(&env), &86_400u64, &None);
    client.deposit(&vault_a, &owner, &100_000i128);
    client.deposit(&vault_b, &owner, &100_000i128);
    client.withdraw(&vault_a, &owner, &10_000i128);

    assert_eq!(
        client.try_rollback_withdrawal(&vault_b, &10_000i128, &reason(&env), &owner),
        Err(Ok(ContractError::NoRollbackableWithdrawal))
    );
    assert_eq!(client.get_vault(&vault_b).unwrap().balance, 100_000);
}

#[test]
fn rolled_back_withdrawal_cannot_be_reversed_again() {
    let (env, owner, beneficiary, client, _token) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.withdraw(&vault_id, &owner, &10_000i128);
    client.rollback_withdrawal(&vault_id, &10_000i128, &reason(&env), &owner);

    // `reverse_withdrawal` shares the same record, so it cannot credit the amount twice.
    assert_eq!(
        client.try_reverse_withdrawal(&vault_id, &owner, &0u64),
        Err(Ok(ContractError::WithdrawalAlreadyReversed))
    );
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 100_000);
}

#[test]
fn non_owner_cannot_rollback() {
    let (env, owner, beneficiary, client, _token) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &86_400u64, &None);
    client.deposit(&vault_id, &owner, &100_000i128);
    client.withdraw(&vault_id, &owner, &10_000i128);

    assert_eq!(
        client.try_rollback_withdrawal(&vault_id, &10_000i128, &reason(&env), &beneficiary),
        Err(Ok(ContractError::NotOwner))
    );
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 90_000);
}
