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
    let hash = BytesN::from_array(&env, &[7; 32]);
    let code = String::from_str(&env, "code");
    assert_eq!(
        client.try_initiate_passkey_recovery(&vault_id, &stranger, &hash, &code, &1),
        Err(Ok(ContractError::NotOwner))
    );
    assert!(client
        .try_approve_passkey_recovery(&vault_id, &owner)
        .is_err());
}

#[test]
fn passkey_recovery_rejects_unsatisfiable_threshold() {
    let (env, owner, vault_id, client) = setup();
    let hash = BytesN::from_array(&env, &[7; 32]);
    let code = String::from_str(&env, "code");
    assert_eq!(
        client.try_initiate_passkey_recovery(&vault_id, &owner, &hash, &code, &2),
        Err(Ok(ContractError::InvalidThreshold))
    );
}

#[test]
fn initiation_uses_stored_contacts_without_changing_them() {
    let (env, owner, vault_id, client) = setup();
    let approved = Address::generate(&env);
    let stranger = Address::generate(&env);
    let hash = BytesN::from_array(&env, &[9; 32]);
    let code = String::from_str(&env, "code");
    let contract = client.address.clone();
    let contacts = soroban_sdk::vec![&env, approved.clone()];
    client.set_recovery_contact(&vault_id, &owner, &approved);

    client.initiate_passkey_recovery(&vault_id, &owner, &hash, &code, &1);
    assert_eq!(
        client.try_approve_passkey_recovery(&vault_id, &stranger),
        Err(Ok(ContractError::NotRecoveryContact))
    );
    let stored: Vec<Address> = env.as_contract(&contract, || {
        env.storage()
            .persistent()
            .get(&DataKey::RecoveryContacts(vault_id))
            .unwrap()
    });
    assert_eq!(stored, contacts);
    client.approve_passkey_recovery(&vault_id, &approved);
}

#[test]
fn owner_contact_setter_persists_and_rejects_duplicates_and_overflow() {
    let (env, owner, vault_id, client) = setup();
    let contract = client.address.clone();
    let first = Address::generate(&env);
    client.set_recovery_contact(&vault_id, &owner, &first);
    let stored: Vec<Address> = env.as_contract(&contract, || {
        env.storage()
            .persistent()
            .get(&DataKey::RecoveryContacts(vault_id))
            .unwrap()
    });
    assert_eq!(stored, soroban_sdk::vec![&env, first.clone()]);
    assert_eq!(
        client.try_set_recovery_contact(&vault_id, &owner, &first),
        Err(Ok(ContractError::DuplicateRecoveryContact))
    );
    for _ in 1..10 {
        client.set_recovery_contact(&vault_id, &owner, &Address::generate(&env));
    }
    assert_eq!(
        client.try_set_recovery_contact(&vault_id, &owner, &Address::generate(&env)),
        Err(Ok(ContractError::TooManyRecoveryContacts))
    );
}
