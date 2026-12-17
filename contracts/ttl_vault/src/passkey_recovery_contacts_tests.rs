#![cfg(test)]

use super::*;
use soroban_sdk::testutils::Address as _;

fn setup() -> (Env, Address, u64, TtlVaultContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(admin.clone())
        .address();
    let contract = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract);
    client.initialize(&token, &admin);
    let vault_id = client.create_vault(&owner, &beneficiary, &1000, &None);
    let client = unsafe { core::mem::transmute(client) };
    (env, owner, vault_id, client)
}

#[test]
fn non_owner_cannot_initiate_passkey_recovery() {
    let (env, owner, vault_id, client) = setup();
    let stranger = Address::generate(&env);
    let contact = Address::generate(&env);
    let hash = BytesN::from_array(&env, &[7; 32]);
    let code = String::from_str(&env, "code");
    let contacts = soroban_sdk::vec![&env, contact];
    assert_eq!(
        client.try_initiate_passkey_recovery(&vault_id, &stranger, &hash, &code, &contacts, &1),
        Err(Ok(ContractError::NotOwner))
    );
    assert!(client
        .try_approve_passkey_recovery(&vault_id, &owner)
        .is_err());
}

#[test]
fn passkey_recovery_rejects_unsatisfiable_threshold() {
    let (env, owner, vault_id, client) = setup();
    let contact = Address::generate(&env);
    let hash = BytesN::from_array(&env, &[7; 32]);
    let code = String::from_str(&env, "code");
    let contacts = soroban_sdk::vec![&env, contact];
    assert_eq!(
        client.try_initiate_passkey_recovery(&vault_id, &owner, &hash, &code, &contacts, &2),
        Err(Ok(ContractError::InvalidThreshold))
    );
}
