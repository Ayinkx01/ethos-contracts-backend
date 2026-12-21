//! Tests for the standard state-change event (issue #1074).
//!
//! Each entry point that writes storage without a dedicated event must publish
//! a `StateChangedEvent` on success. `env.events().all()` only reports events
//! from the most recent invocation, so every assertion runs immediately after
//! the call under test.

#![cfg(test)]
use super::*;
use crate::security_hardening_tests::setup;
use crate::state_events::{StateChangedEvent, STATE_CHANGED_TOPIC};
use crate::test_event_support::events_all;
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    Address, BytesN, Env, String, Symbol, TryFromVal, TryIntoVal, Vec,
};

/// Returns the payload of the most recent standard state-change event for
/// `field`, if the last invocation emitted one.
fn last_state_change(env: &Env, field: &str) -> Option<StateChangedEvent> {
    let wanted = Symbol::new(env, field);
    events_all(env).iter().find_map(|(_, topics, data)| {
        if topics.len() != 2 {
            return None;
        }
        let first: Symbol = topics.get(0)?.try_into_val(env).ok()?;
        if first != STATE_CHANGED_TOPIC {
            return None;
        }
        let second: Symbol = topics.get(1)?.try_into_val(env).ok()?;
        if second != wanted {
            return None;
        }
        StateChangedEvent::try_from_val(env, data).ok()
    })
}

fn hash(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

fn new_vault(
    env: &Env,
    owner: &Address,
    client: &TtlVaultContractClient<'static>,
) -> (u64, Address) {
    let beneficiary = Address::generate(env);
    let vault_id = client.create_vault(owner, &beneficiary, &1_000u64, &None);
    (vault_id, beneficiary)
}

// ---- Admin / contract-wide configuration (vault_id = None) ----

#[test]
fn initialize_emits_state_change() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let token_admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    let contract_id = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_id);

    client.initialize(&token, &admin);

    let event = last_state_change(&env, "initialize").expect("initialize must emit");
    assert_eq!(event.vault_id, None);
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn remove_token_whitelist_emits_state_change() {
    let (env, _, admin, client) = setup();
    let token = Address::generate(&env);

    client.remove_token_whitelist(&token);

    let event = last_state_change(&env, "token_whitelist").expect("must emit");
    assert_eq!(event.vault_id, None);
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn set_upgrade_manifest_emits_state_change() {
    let (env, _, admin, client) = setup();

    client.set_upgrade_manifest(&10u32, &5u32, &hash(&env, 1));

    let event = last_state_change(&env, "upgrade_manifest").expect("must emit");
    assert_eq!(event.vault_id, None);
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn upgrade_with_manifest_emits_state_change() {
    let (env, _, admin, client) = setup();
    client.set_upgrade_manifest(&10u32, &5u32, &hash(&env, 1));

    client.upgrade_with_manifest(&hash(&env, 2), &10u32, &5u32, &hash(&env, 1));

    let event = last_state_change(&env, "upgrade_manifest").expect("must emit");
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn propose_upgrade_with_manifest_emits_state_change() {
    let (env, _, admin, client) = setup();
    client.set_upgrade_manifest(&10u32, &5u32, &hash(&env, 1));

    client.propose_upgrade_with_manifest(&hash(&env, 2), &10u32, &5u32, &hash(&env, 1));

    let event = last_state_change(&env, "upgrade_proposal").expect("must emit");
    assert_eq!(event.vault_id, None);
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn propose_signed_upgrade_emits_state_change() {
    let (env, _, admin, client) = setup();
    client.set_upgrade_manifest_signed(&10u32, &5u32, &hash(&env, 1), &hash(&env, 3));

    client.propose_signed_upgrade(
        &hash(&env, 2),
        &10u32,
        &5u32,
        &hash(&env, 1),
        &hash(&env, 3),
    );

    let event = last_state_change(&env, "upgrade_proposal").expect("must emit");
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn propose_legacy_signed_upgrade_emits_state_change() {
    let (env, _, admin, client) = setup();
    client.set_upgrade_manifest_signed(&10u32, &5u32, &hash(&env, 1), &hash(&env, 3));

    client.propose_legacy_signed_upgrade(
        &hash(&env, 2),
        &10u32,
        &5u32,
        &hash(&env, 1),
        &hash(&env, 3),
    );

    let event = last_state_change(&env, "upgrade_proposal").expect("must emit");
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn set_upgrade_manifest_signed_emits_state_change() {
    let (env, _, admin, client) = setup();

    client.set_upgrade_manifest_signed(&10u32, &5u32, &hash(&env, 1), &hash(&env, 3));

    let event = last_state_change(&env, "upgrade_manifest").expect("must emit");
    assert_eq!(event.actor, Some(admin));
}

/// A minimal WebAssembly module that the Soroban host accepts as an upgrade
/// target: the WASM header plus a `contractenvmetav0` custom section declaring
/// ledger protocol 29, pre-release 0. The full contract is too large to swap in
/// a single test invocation, so the tests only need a loadable module.
const EMPTY_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // header
    0x00, 0x1e, 0x11, // custom section: id, payload size (30), name length (17)
    0x63, 0x6f, 0x6e, 0x74, 0x72, 0x61, 0x63, 0x74, 0x65, 0x6e, 0x76, 0x6d, 0x65, 0x74, 0x61, 0x76,
    0x30, // "contractenvmetav0"
    0x00, 0x00, 0x00, 0x00, // ScEnvMetaKindInterfaceVersion
    0x00, 0x00, 0x00, 0x1d, // protocol 29
    0x00, 0x00, 0x00, 0x00, // pre-release 0
];

#[test]
fn execute_upgrade_emits_state_change() {
    let (env, _, admin, client) = setup();
    // The replacement module only needs to be a valid WASM blob; the full
    // contract is too large to upgrade inside one test invocation.
    let new_hash: BytesN<32> = env.deployer().upload_contract_wasm(EMPTY_WASM);
    client.set_upgrade_manifest(&0u32, &0u32, &hash(&env, 1));
    client.propose_upgrade_with_manifest(&new_hash, &0u32, &0u32, &hash(&env, 1));
    env.ledger().with_mut(|l| l.timestamp += UPGRADE_TIMELOCK);

    client.execute_upgrade();

    let event = last_state_change(&env, "upgrade_executed").expect("must emit");
    assert_eq!(event.vault_id, None);
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn set_compression_inactivity_days_emits_state_change() {
    let (env, _, admin, client) = setup();

    client.set_compression_inactivity_days(&30u32);

    let event = last_state_change(&env, "compression_inactivity_days").expect("must emit");
    assert_eq!(event.vault_id, None);
    assert_eq!(event.actor, Some(admin));
}

#[test]
fn init_credential_emits_state_change() {
    let (env, _, _, client) = setup();

    client.init_credential(&7u64);

    let event = last_state_change(&env, "credential_state").expect("must emit");
    assert_eq!(event.vault_id, None);
    assert_eq!(event.actor, None);
}

// ---- Vault-scoped changes (vault_id = Some) ----

#[test]
fn set_vault_notes_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.set_vault_notes(
        &vault_id,
        &owner,
        &String::from_str(&env, "name"),
        &String::from_str(&env, "description"),
        &String::from_str(&env, "notes"),
    );

    let event = last_state_change(&env, "vault_notes").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn remove_multisig_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.remove_multisig(&vault_id, &owner);

    let event = last_state_change(&env, "multisig_config").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn set_release_vote_threshold_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.set_release_vote_threshold(&vault_id, &owner, &2u32);

    let event = last_state_change(&env, "release_vote_threshold").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn set_acceptance_deadline_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);
    let contract_id = client.address.clone();
    env.as_contract(&contract_id, || {
        env.storage().persistent().set(
            &DataKey::ConditionalAcceptance(vault_id),
            &ConditionalAcceptanceEntry {
                conditions: String::from_str(&env, "conditions"),
                approved_by_owner: false,
                acceptance_deadline: None,
                min_balance_threshold: None,
            },
        );
    });

    client.set_acceptance_deadline(&vault_id, &(env.ledger().timestamp() + 500));

    let event = last_state_change(&env, "acceptance_deadline").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
}

#[test]
fn approve_conditional_acceptance_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);
    let contract_id = client.address.clone();
    env.as_contract(&contract_id, || {
        env.storage().persistent().set(
            &DataKey::ConditionalAcceptance(vault_id),
            &ConditionalAcceptanceEntry {
                conditions: String::from_str(&env, "conditions"),
                approved_by_owner: false,
                acceptance_deadline: None,
                min_balance_threshold: None,
            },
        );
    });

    client.approve_conditional_acceptance(&vault_id);

    let event = last_state_change(&env, "conditional_acceptance").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
}

#[test]
fn clear_passkey_compromise_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.clear_passkey_compromise(&vault_id, &owner, &hash(&env, 9));

    let event = last_state_change(&env, "passkey_compromise").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn record_passkey_rotation_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.record_passkey_rotation(&vault_id, &hash(&env, 9));

    let event = last_state_change(&env, "passkey_rotation").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, None);
}

#[test]
fn initiate_vesting_claim_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);
    let contract_id = client.address.clone();
    env.as_contract(&contract_id, || {
        let mut vault: Vault = env
            .storage()
            .persistent()
            .get(&DataKey::Vault(vault_id))
            .expect("vault exists");
        vault.status = ReleaseStatus::Released;
        env.storage()
            .persistent()
            .set(&DataKey::Vault(vault_id), &vault);
        env.storage().persistent().set(
            &DataKey::VestingSchedule(vault_id, 0),
            &VestingSchedule {
                start_time: env.ledger().timestamp(),
                interval: 10,
                num_installments: 4,
                claimed_installments: 0,
                total_amount: 1_000,
                cliff_period: 0,
            },
        );
    });

    client.initiate_vesting_claim(&vault_id, &100u64);

    let event = last_state_change(&env, "vesting_claim").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
}

#[test]
fn set_release_conditions_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);
    let conditions = Vec::from_array(&env, [ReleaseCondition::TTLExpiry]);

    client.set_release_conditions(&vault_id, &owner, &conditions);

    let event = last_state_change(&env, "release_conditions").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn veto_release_condition_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, beneficiary) = new_vault(&env, &owner, &client);

    client.veto_release_condition(&vault_id, &beneficiary);

    let event = last_state_change(&env, "release_condition_veto").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(beneficiary));
}

#[test]
fn revoke_veto_release_condition_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, beneficiary) = new_vault(&env, &owner, &client);
    client.veto_release_condition(&vault_id, &beneficiary);

    client.revoke_veto_release_condition(&vault_id, &beneficiary);

    let event = last_state_change(&env, "release_condition_veto").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(beneficiary));
}

#[test]
fn set_slice_rules_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.set_slice_rules(&vault_id, &owner, &1u64, &Vec::new(&env));

    let event = last_state_change(&env, "slice_rules").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn set_withdrawal_rate_limit_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.set_withdrawal_rate_limit(&vault_id, &60u64, &owner);

    let event = last_state_change(&env, "withdrawal_rate_limit").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn check_in_with_geo_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);
    env.ledger().with_mut(|l| l.timestamp += 61);

    client.check_in_with_geo(
        &vault_id,
        &owner,
        &hash(&env, 9),
        &0i64,
        &0i64,
        &String::from_str(&env, "US"),
    );

    let event = last_state_change(&env, "geo_checkin_log").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}

#[test]
fn create_vault_snapshot_emits_state_change() {
    let (env, owner, _, client) = setup();
    let (vault_id, _) = new_vault(&env, &owner, &client);

    client.create_vault_snapshot(&vault_id);

    let event = last_state_change(&env, "vault_snapshot").expect("must emit");
    assert_eq!(event.vault_id, Some(vault_id));
    assert_eq!(event.actor, Some(owner));
}
