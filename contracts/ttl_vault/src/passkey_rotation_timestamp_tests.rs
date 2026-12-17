//! Issue #1047: the passkey rotation timestamp used by `enforce_passkey_rotation`
//! must come from the owner-authorised `rotate_passkey` path only. The former
//! public `record_passkey_rotation` entry point has been removed, so a third party
//! cannot start a rotation cooldown for someone else's vault.

#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    Address, Bytes, BytesN, Env,
};

const DAY: u64 = 86_400;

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
    env.ledger().set_timestamp(1_000_000);
    (env, owner, beneficiary, client)
}

/// Seeds a single legacy passkey hash on the vault (see passkey_audit_tests for
/// the same pattern: `rotate_passkey` requires `vault.passkey_hash` to be set).
fn seed_passkey(env: &Env, client: &TtlVaultContractClient, vault_id: u64, hash: &BytesN<32>) {
    let mut vault = client.get_vault(&vault_id).unwrap();
    vault.passkey_hash = Some(Bytes::from_array(env, &hash.to_array()));
    env.as_contract(&client.address, || {
        env.storage()
            .persistent()
            .set(&DataKey::Vault(vault_id), &vault);
    });
}

/// A third party cannot rotate a passkey on someone else's vault, and nothing
/// they do can start a rotation cooldown for the vault's passkeys.
#[test]
fn third_party_cannot_start_rotation_cooldown() {
    let (env, owner, beneficiary, client) = setup();
    let stranger = Address::generate(&env);
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let old_hash = BytesN::<32>::from_array(&env, &[1u8; 32]);
    let new_hash = BytesN::<32>::from_array(&env, &[2u8; 32]);
    seed_passkey(&env, &client, vault_id, &old_hash);

    client.set_passkey_rotation_policy(&vault_id, &owner, &30u32, &true);

    let attempt = client.try_rotate_passkey(&vault_id, &stranger, &old_hash, &new_hash);
    assert!(attempt.is_err(), "non-owner rotation must be rejected");

    // No rotation was recorded, so the new hash is still compliant.
    assert!(client.enforce_passkey_rotation(&vault_id, &new_hash));
}

/// An owner-authorised rotation starts the clock for the new passkey: it is
/// compliant for the whole rotation period and due once the period has elapsed.
#[test]
fn owner_rotation_starts_rotation_clock_for_new_passkey() {
    let (env, owner, beneficiary, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &1_000u64, &None);
    let old_hash = BytesN::<32>::from_array(&env, &[1u8; 32]);
    let new_hash = BytesN::<32>::from_array(&env, &[2u8; 32]);
    seed_passkey(&env, &client, vault_id, &old_hash);

    client.set_passkey_rotation_policy(&vault_id, &owner, &30u32, &true);
    client.rotate_passkey(&vault_id, &owner, &old_hash, &new_hash);

    // Just inside the 30-day period: still compliant.
    env.ledger().set_timestamp(1_000_000 + 30 * DAY - 1);
    assert!(client.enforce_passkey_rotation(&vault_id, &new_hash));

    // Period elapsed: rotation is due.
    env.ledger().set_timestamp(1_000_000 + 30 * DAY);
    assert!(!client.enforce_passkey_rotation(&vault_id, &new_hash));
}
