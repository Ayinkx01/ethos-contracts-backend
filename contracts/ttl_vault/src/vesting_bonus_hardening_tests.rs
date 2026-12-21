#![cfg(test)]

//! Regression tests for the vesting bonus claim path:
//! - Issue #1061: bonus arithmetic overflow surfaces as a contract error.
//! - Issue #1062: zero-value bonus payouts are rejected explicitly.

use crate::types::{DataKey, Vault};
use crate::{ContractError, TtlVaultContract, TtlVaultContractClient};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    Address, Env,
};

fn setup_bonus_vault() -> (Env, Address, u64, TtlVaultContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let admin = Address::generate(&env);
    let token_admin = Address::generate(&env);
    let token_address = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();

    StellarAssetClient::new(&env, &token_address).mint(&owner, &1_000_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token_address, &admin);
    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };

    let vault_id = client.create_vault(&owner, &beneficiary, &100u64, &None);
    client.deposit(&vault_id, &owner, &4_000_000);

    (env, owner, vault_id, client)
}

/// Sets a single-installment vesting schedule with a 100% on-time bonus, then
/// releases the vault so `claim_with_bonus` is callable at timestamp 100.
fn release_with_full_bonus(
    env: &Env,
    owner: &Address,
    vault_id: u64,
    client: &TtlVaultContractClient<'static>,
) {
    env.ledger().set_timestamp(0);
    client.set_vesting_schedule(&vault_id, owner, &100u64, &1u64, &1u32, &1_000i128, &0u64);
    client.set_vesting_bonus(&vault_id, owner, &10_000u32, &1_000u64);
    env.ledger().set_timestamp(100);
    client.trigger_release(&vault_id);
}

/// Overwrites the stored vault balance, bypassing the token transfer path.
fn set_vault_balance(
    env: &Env,
    client: &TtlVaultContractClient<'static>,
    vault_id: u64,
    balance: i128,
) {
    env.as_contract(&client.address, || {
        let key = DataKey::Vault(vault_id);
        let mut vault: Vault = env.storage().persistent().get(&key).unwrap();
        vault.balance = balance;
        env.storage().persistent().set(&key, &vault);
    });
}

// ========== Issue #1061: checked bonus arithmetic ==========

#[test]
fn test_claim_with_bonus_overflow_returns_invalid_amount() {
    let (env, owner, vault_id, client) = setup_bonus_vault();
    release_with_full_bonus(&env, &owner, vault_id, &client);

    // A base amount this large makes `base * 10_000` overflow i128.
    set_vault_balance(&env, &client, vault_id, i128::MAX / 2);

    let result = client.try_claim_with_bonus(&vault_id);
    assert_eq!(result, Err(Ok(ContractError::InvalidAmount)));
}

// ========== Issue #1062: zero-value bonus payouts ==========

#[test]
fn test_claim_with_bonus_zero_balance_vault_is_rejected() {
    let (env, owner, vault_id, client) = setup_bonus_vault();
    release_with_full_bonus(&env, &owner, vault_id, &client);

    set_vault_balance(&env, &client, vault_id, 0);

    let result = client.try_claim_with_bonus(&vault_id);
    assert_eq!(result, Err(Ok(ContractError::InsufficientBalance)));

    // No payout was recorded and the schedule was not advanced.
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 0);
}
