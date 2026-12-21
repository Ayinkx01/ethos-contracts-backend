#![cfg(test)]

extern crate alloc;

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    vec, Address, Env,
};

fn setup_bps_total_env() -> (Env, Address, Address, TtlVaultContractClient<'static>) {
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

/// Creates a vault with a deposit and advances the ledger past its expiry so
/// that `trigger_release` is eligible to run.
fn expired_vault_with_deposit(
    env: &Env,
    owner: &Address,
    client: &TtlVaultContractClient<'static>,
    interval: u64,
) -> u64 {
    let primary = Address::generate(env);
    let vault_id = client.create_vault(owner, &primary, &interval, &None);
    client.deposit(&vault_id, owner, &100_000i128);
    env.ledger().with_mut(|l| l.timestamp = interval + 1);
    assert!(client.is_expired(&vault_id).unwrap_or(false));
    vault_id
}

/// Issue #1063: a list totalling 9,000 bps must not be releasable.
#[test]
fn release_rejected_when_beneficiary_total_is_9000_bps() {
    let (env, owner, _, client) = setup_bps_total_env();
    let vault_id = expired_vault_with_deposit(&env, &owner, &client, 1_000);

    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    client.add_beneficiary(&vault_id, &owner, &b1, &4_000u32);
    client.add_beneficiary(&vault_id, &owner, &b2, &5_000u32);

    let total: u32 = client
        .get_vault(&vault_id)
        .unwrap()
        .beneficiaries
        .iter()
        .map(|e| e.bps)
        .sum();
    assert_eq!(total, 9_000);

    let result = client.try_trigger_release(&vault_id);
    assert_eq!(
        result.unwrap_err().unwrap(),
        soroban_sdk::Error::from_contract_error(ContractError::InvalidBps as u32)
    );

    // The failed release must leave the vault untouched.
    let vault = client.get_vault(&vault_id).unwrap();
    assert_eq!(vault.status, ReleaseStatus::Locked);
    assert_eq!(vault.balance, 100_000);
}

/// Issue #1063: a list totalling exactly 10,000 bps still releases.
#[test]
fn release_allowed_when_beneficiary_total_is_10000_bps() {
    let (env, owner, _, client) = setup_bps_total_env();
    let vault_id = expired_vault_with_deposit(&env, &owner, &client, 1_000);

    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    client.add_beneficiary(&vault_id, &owner, &b1, &4_000u32);
    client.add_beneficiary(&vault_id, &owner, &b2, &6_000u32);

    client.trigger_release(&vault_id);
    assert_eq!(
        client.get_vault(&vault_id).unwrap().status,
        ReleaseStatus::Released
    );
}

/// Issue #1063: removing an entry may not leave a non-empty list short of 10,000 bps.
#[test]
fn remove_rejected_when_it_leaves_list_short_of_10000_bps() {
    let (env, owner, _, client) = setup_bps_total_env();
    let primary = Address::generate(&env);
    let vault_id = client.create_vault(&owner, &primary, &1_000u64, &None);

    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    let b3 = Address::generate(&env);
    client.set_beneficiaries(
        &vault_id,
        &owner,
        &vec![
            &env,
            BeneficiaryEntry {
                address: b1.clone(),
                bps: 5_000,
                minimum_threshold: 0,
            },
            BeneficiaryEntry {
                address: b2.clone(),
                bps: 3_000,
                minimum_threshold: 0,
            },
            BeneficiaryEntry {
                address: b3.clone(),
                bps: 2_000,
                minimum_threshold: 0,
            },
        ],
    );

    // Removing the 2,000 bps entry would leave 8,000 bps.
    let result = client.try_remove_beneficiary(&vault_id, &owner, &b3);
    assert_eq!(result.unwrap_err().unwrap(), ContractError::InvalidBps);
    assert_eq!(client.get_vault(&vault_id).unwrap().beneficiaries.len(), 3);
}

/// Issue #1063: removing the only entry empties the list, which is allowed.
#[test]
fn remove_allowed_when_it_empties_the_list() {
    let (env, owner, _, client) = setup_bps_total_env();
    let primary = Address::generate(&env);
    let vault_id = client.create_vault(&owner, &primary, &1_000u64, &None);

    let b1 = Address::generate(&env);
    client.add_beneficiary(&vault_id, &owner, &b1, &10_000u32);
    client.remove_beneficiary(&vault_id, &owner, &b1);

    assert_eq!(client.get_vault(&vault_id).unwrap().beneficiaries.len(), 0);
}
