#![cfg(test)]

extern crate alloc;

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    Address, Env,
};

fn setup_vesting() -> (Env, Address, Address, u64, TtlVaultContractClient<'static>) {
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

    (env, owner, beneficiary, vault_id, client)
}

// ========== Beneficiary Vesting Edge Cases ==========

#[test]
fn test_vesting_with_multiple_beneficiaries_different_schedules() {
    let (env, owner, _, vault_id, client) = setup_vesting();

    let ben_a = Address::generate(&env);
    let ben_b = Address::generate(&env);

    let start = env.ledger().timestamp() + 100;

    // Different vesting schedules for different beneficiaries
    let result_a = client
        .try_set_beneficiary_vesting(&vault_id, &owner, &ben_a, &start, &86_400u64, &4u32, &0u64);
    let result_b = client.try_set_beneficiary_vesting(
        &vault_id,
        &owner,
        &ben_b,
        &(start + 172_800u64), // 2 days later
        &172_800u64,           // 2-day interval
        &2u32,
        &0u64,
    );

    assert!(result_a.is_ok());
    assert!(result_b.is_ok());

    let sched_a = client.get_beneficiary_vesting(&vault_id, &ben_a).unwrap();
    let sched_b = client.get_beneficiary_vesting(&vault_id, &ben_b).unwrap();

    assert_eq!(sched_a.start_time, start);
    assert_eq!(sched_b.start_time, start + 172_800u64);
    assert_eq!(sched_a.interval, 86_400u64);
    assert_eq!(sched_b.interval, 172_800u64);
}

#[test]
fn test_vesting_schedule_can_be_updated() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    let start = env.ledger().timestamp() + 100;

    // Set initial schedule
    client.set_beneficiary_vesting(
        &vault_id,
        &owner,
        &beneficiary,
        &start,
        &86_400u64,
        &4u32,
        &0u64,
    );

    let initial = client
        .get_beneficiary_vesting(&vault_id, &beneficiary)
        .unwrap();
    assert_eq!(initial.num_installments, 4u32);

    // Update to new schedule
    client.set_beneficiary_vesting(
        &vault_id,
        &owner,
        &beneficiary,
        &start,
        &86_400u64,
        &6u32,
        &0u64,
    );

    let updated = client
        .get_beneficiary_vesting(&vault_id, &beneficiary)
        .unwrap();
    assert_eq!(updated.num_installments, 6u32);
    assert_eq!(updated.claimed_installments, 0u32); // Reset on update
}

#[test]
fn test_vesting_cliff_prevents_early_claim() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    let start = 1000u64;
    env.ledger().set_timestamp(start);

    let cliff = 31_536_000u64; // 1 year

    client.set_beneficiary_vesting(
        &vault_id,
        &owner,
        &beneficiary,
        &start,
        &86_400u64,
        &4u32,
        &cliff,
    );

    client.trigger_release(&vault_id);

    // Try to claim before cliff reached
    env.ledger().set_timestamp(start + 86_400);
    let result = client.try_claim_beneficiary_vesting(&vault_id, &beneficiary);
    assert!(result.is_err());

    // Move past cliff
    env.ledger().set_timestamp(start + cliff + 86_400);
    let result = client.try_claim_beneficiary_vesting(&vault_id, &beneficiary);
    assert!(result.is_ok());
}

#[test]
fn test_vesting_with_uneven_amounts() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    // 1,000,001 stroops / 3 installments = 333,333 + 333,333 + 333_335
    // setup_vesting() already deposited 4_000_000; withdraw the excess so the
    // vault balance (which becomes the vesting total) is exactly `amount`.
    let amount = 1_000_001i128;
    client.withdraw(&vault_id, &owner, &(4_000_000 - amount));

    let start = 100u64;
    env.ledger().set_timestamp(start);

    client.set_beneficiary_vesting(&vault_id, &owner, &beneficiary, &start, &1u64, &3u32, &0u64);

    client.trigger_release(&vault_id);

    // First claim (elapsed=0 -> installment 1 of 3)
    env.ledger().set_timestamp(start);
    let amount_1 = client.claim_beneficiary_vesting(&vault_id, &beneficiary);

    // Second claim (elapsed=1 -> installment 2 of 3)
    env.ledger().set_timestamp(start + 1);
    let amount_2 = client.claim_beneficiary_vesting(&vault_id, &beneficiary);

    // Last installment should include remainder (elapsed=2 -> installment 3 of 3)
    env.ledger().set_timestamp(start + 2);
    let amount_3 = client.claim_beneficiary_vesting(&vault_id, &beneficiary);

    let total = amount_1 + amount_2 + amount_3;
    assert_eq!(total, amount);
}

#[test]
fn test_vesting_requires_vault_released() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    let start = env.ledger().timestamp() + 100;
    client.set_beneficiary_vesting(
        &vault_id,
        &owner,
        &beneficiary,
        &start,
        &86_400u64,
        &4u32,
        &0u64,
    );

    // Try to claim before vault is released
    env.ledger().set_timestamp(start + 86_400 + 10);
    let result = client.try_claim_beneficiary_vesting(&vault_id, &beneficiary);

    assert!(result.is_err());
}

#[test]
fn test_vesting_nonexistent_schedule() {
    let (env, _, _, vault_id, client) = setup_vesting();

    let nonexistent = Address::generate(&env);
    // Advance past check_in_interval (100s) so the vault is expired and eligible for release.
    env.ledger().with_mut(|l| l.timestamp += 100);
    client.trigger_release(&vault_id);

    let result = client.try_claim_beneficiary_vesting(&vault_id, &nonexistent);
    assert!(result.is_err());
}

#[test]
fn test_vesting_claim_sequence() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    let start = 100u64;
    env.ledger().set_timestamp(start);

    client.set_beneficiary_vesting(&vault_id, &owner, &beneficiary, &start, &1u64, &4u32, &0u64);
    client.trigger_release(&vault_id);

    // Per installment = 4_000_000 / 4 = 1_000_000
    let per_install = 1_000_000i128;

    // Claim 1: exactly at start (elapsed=0 -> 1 installment available)
    env.ledger().set_timestamp(start);
    let claim_1 = client.claim_beneficiary_vesting(&vault_id, &beneficiary);
    assert_eq!(claim_1, per_install);

    // Claim 2: one interval later (elapsed=1 -> 1 more installment available)
    env.ledger().set_timestamp(start + 1);
    let claim_2 = client.claim_beneficiary_vesting(&vault_id, &beneficiary);
    assert_eq!(claim_2, per_install);

    // Verify claimed_installments advanced
    let schedule = client
        .get_beneficiary_vesting(&vault_id, &beneficiary)
        .unwrap();
    assert_eq!(schedule.claimed_installments, 2u32);
}

#[test]
fn test_vesting_all_claimed_blocks_further_claims() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    let start = 100u64;
    env.ledger().set_timestamp(start);

    client.set_beneficiary_vesting(&vault_id, &owner, &beneficiary, &start, &1u64, &2u32, &0u64);
    client.trigger_release(&vault_id);

    // Claim first installment (elapsed=0 -> 1 of 2 installments available)
    env.ledger().set_timestamp(start);
    let _ = client.claim_beneficiary_vesting(&vault_id, &beneficiary);

    // Claim second (final) installment (elapsed=1 -> both installments available)
    env.ledger().set_timestamp(start + 1);
    let _ = client.claim_beneficiary_vesting(&vault_id, &beneficiary);

    // Try to claim again - should fail
    env.ledger().set_timestamp(start + 2);
    let result = client.try_claim_beneficiary_vesting(&vault_id, &beneficiary);
    assert!(result.is_err());
}

#[test]
fn test_vesting_large_amounts() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    // Deposit a large amount (setup_vesting only mints 1_000_000_000 stroops to the
    // owner, and has already deposited 4_000_000 of it, so cap this below that).
    let large_amount = 500_000_000i128;
    client.deposit(&vault_id, &owner, &(large_amount - 4_000_000));

    let start = 100u64;
    env.ledger().set_timestamp(start);

    client.set_beneficiary_vesting(
        &vault_id,
        &owner,
        &beneficiary,
        &start,
        &86_400u64,
        &100u32,
        &0u64,
    );
    client.trigger_release(&vault_id);

    let per_install = large_amount / 100;

    // Claim exactly at start (elapsed=0 -> 1 of 100 installments available).
    env.ledger().set_timestamp(start);
    let claimed = client.claim_beneficiary_vesting(&vault_id, &beneficiary);

    assert_eq!(claimed, per_install);
}

// ========== Issue #1059: only the beneficiary may claim ==========

#[test]
fn test_claim_beneficiary_vesting_requires_beneficiary_auth() {
    let (env, owner, beneficiary, vault_id, client) = setup_vesting();

    client.set_beneficiary_vesting(
        &vault_id,
        &owner,
        &beneficiary,
        &100u64,
        &1u64,
        &1u32,
        &0u64,
    );
    env.ledger().set_timestamp(100);
    client.trigger_release(&vault_id);

    // From here on no authorisation is pre-approved, so any `require_auth`
    // (including the beneficiary's) must be satisfied explicitly.
    env.set_auths(&[]);

    let result = client.try_claim_beneficiary_vesting(&vault_id, &beneficiary);
    assert!(
        result.is_err(),
        "claim without beneficiary authorisation must fail"
    );

    // The failed claim must not have moved any funds.
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 4_000_000);
}

// ========== Issue #1060: final installment pays only the beneficiary's share ==========

#[test]
fn test_final_installment_pays_only_beneficiary_share() {
    let (env, owner, _, vault_id, client) = setup_vesting();

    let ben_a = Address::generate(&env);
    let ben_b = Address::generate(&env);

    // 50/50 split of the 4_000_000 stroop vault balance.
    let mut split = soroban_sdk::Vec::new(&env);
    split.push_back(crate::types::BeneficiaryEntry {
        address: ben_a.clone(),
        bps: 5_000,
        minimum_threshold: 0,
    });
    split.push_back(crate::types::BeneficiaryEntry {
        address: ben_b.clone(),
        bps: 5_000,
        minimum_threshold: 0,
    });
    client.set_beneficiaries(&vault_id, &owner, &split);

    // Each allocation is 2_000_000 over 3 installments: 666_666, 666_666, 666_668.
    client.set_beneficiary_vesting(&vault_id, &owner, &ben_a, &100u64, &1u64, &3u32, &0u64);
    client.set_beneficiary_vesting(&vault_id, &owner, &ben_b, &100u64, &1u64, &3u32, &0u64);
    assert_eq!(
        client
            .get_beneficiary_vesting(&vault_id, &ben_a)
            .unwrap()
            .total_amount,
        2_000_000
    );
    assert_eq!(
        client
            .get_beneficiary_vesting(&vault_id, &ben_b)
            .unwrap()
            .total_amount,
        2_000_000
    );

    env.ledger().set_timestamp(100);
    client.trigger_release(&vault_id);

    // Beneficiary A claims all of their installments, including the final one.
    let mut a_total = 0i128;
    for t in 100u64..=102 {
        env.ledger().set_timestamp(t);
        a_total += client.claim_beneficiary_vesting(&vault_id, &ben_a);
    }
    assert_eq!(a_total, 2_000_000);

    // B's share must still be fully intact in the vault after A's final claim.
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 2_000_000);

    let mut b_total = 0i128;
    for t in 100u64..=102 {
        env.ledger().set_timestamp(t);
        b_total += client.claim_beneficiary_vesting(&vault_id, &ben_b);
    }
    assert_eq!(b_total, 2_000_000);
    assert_eq!(client.get_vault(&vault_id).unwrap().balance, 0);
}
