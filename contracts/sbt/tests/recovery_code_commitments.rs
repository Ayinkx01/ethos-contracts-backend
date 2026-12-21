//! Recovery codes are generated off-chain and only their hashes are committed
//! on-chain (issue #1098). These tests check the commitment rules: the right
//! count, no duplicates, uniqueness across SBTs and across calls, and that a
//! spent code cannot be reused.

#![cfg(test)]

use sbt::{SbtContract, SbtContractClient, SbtError};
use soroban_sdk::{testutils::Address as _, Address, Bytes, BytesN, Env, String, Vec};

struct Fixture<'a> {
    env: Env,
    client: SbtContractClient<'a>,
}

fn setup<'a>() -> Fixture<'a> {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(SbtContract, (&admin,));
    let client = SbtContractClient::new(&env, &contract_id);
    Fixture { env, client }
}

fn mint_to(f: &Fixture, to: &Address) -> u64 {
    f.client.mint(to, &String::from_str(&f.env, "credential"))
}

fn err_of(error: SbtError) -> soroban_sdk::Error {
    soroban_sdk::Error::from_contract_error(error as u32)
}

/// Plaintext code for `seed`: 32 bytes, distinct per seed.
fn code(env: &Env, seed: u8) -> Bytes {
    Bytes::from_array(env, &[seed; 32])
}

fn hash_of(env: &Env, plaintext: &Bytes) -> BytesN<32> {
    env.crypto().sha256(plaintext).into()
}

/// Hashes for codes `seeds`, in order.
fn hashes(env: &Env, seeds: &[u8]) -> Vec<BytesN<32>> {
    let mut out = Vec::new(env);
    for seed in seeds {
        out.push_back(hash_of(env, &code(env, *seed)));
    }
    out
}

#[test]
fn committed_code_recovers_once_then_is_spent() {
    let f = setup();
    let owner = Address::generate(&f.env);
    let new_holder = Address::generate(&f.env);
    let sbt_id = mint_to(&f, &owner);

    f.client
        .commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[1, 2, 3, 4, 5]));

    assert!(f
        .client
        .recover_sbt_with_recovery_code(&sbt_id, &code(&f.env, 1), &new_holder));
    assert_eq!(f.client.owner_of(&sbt_id), new_holder);

    // The same code cannot be replayed.
    assert!(!f
        .client
        .recover_sbt_with_recovery_code(&sbt_id, &code(&f.env, 1), &new_holder));
}

#[test]
fn commit_rejects_wrong_number_of_codes() {
    let f = setup();
    let owner = Address::generate(&f.env);
    let sbt_id = mint_to(&f, &owner);

    let result = f
        .client
        .try_commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[1, 2, 3, 4]));
    assert_eq!(result, Err(Ok(err_of(SbtError::InvalidRecoveryCodeCount))));
}

#[test]
fn commit_rejects_duplicate_within_one_set() {
    let f = setup();
    let owner = Address::generate(&f.env);
    let sbt_id = mint_to(&f, &owner);

    let result = f
        .client
        .try_commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[1, 2, 3, 4, 1]));
    assert_eq!(result, Err(Ok(err_of(SbtError::DuplicateRecoveryCode))));
}

#[test]
fn commit_rejects_code_already_committed_to_another_sbt() {
    let f = setup();
    let owner_a = Address::generate(&f.env);
    let owner_b = Address::generate(&f.env);
    let sbt_a = mint_to(&f, &owner_a);
    let sbt_b = mint_to(&f, &owner_b);

    f.client
        .commit_sbt_recovery_codes(&sbt_a, &hashes(&f.env, &[1, 2, 3, 4, 5]));

    // Owner B reuses one of owner A's hashes.
    let result = f
        .client
        .try_commit_sbt_recovery_codes(&sbt_b, &hashes(&f.env, &[9, 8, 7, 6, 3]));
    assert_eq!(result, Err(Ok(err_of(SbtError::RecoveryCodeInUse))));
}

#[test]
fn recommitting_same_set_succeeds() {
    let f = setup();
    let owner = Address::generate(&f.env);
    let sbt_id = mint_to(&f, &owner);

    f.client
        .commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[1, 2, 3, 4, 5]));
    f.client
        .commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[1, 2, 3, 4, 5]));
}

#[test]
fn recommit_invalidates_unused_codes_from_earlier_call() {
    let f = setup();
    let owner = Address::generate(&f.env);
    let new_holder = Address::generate(&f.env);
    let sbt_id = mint_to(&f, &owner);

    f.client
        .commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[1, 2, 3, 4, 5]));
    f.client
        .commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[11, 12, 13, 14, 15]));

    // An unused code from the first call no longer recovers the SBT.
    assert!(!f
        .client
        .recover_sbt_with_recovery_code(&sbt_id, &code(&f.env, 1), &new_holder));
    // A code from the current set does.
    assert!(f
        .client
        .recover_sbt_with_recovery_code(&sbt_id, &code(&f.env, 11), &new_holder));
}

#[test]
fn spent_code_cannot_be_committed_again_after_recovery() {
    let f = setup();
    let owner = Address::generate(&f.env);
    let new_holder = Address::generate(&f.env);
    let sbt_id = mint_to(&f, &owner);

    f.client
        .commit_sbt_recovery_codes(&sbt_id, &hashes(&f.env, &[1, 2, 3, 4, 5]));
    assert!(f
        .client
        .recover_sbt_with_recovery_code(&sbt_id, &code(&f.env, 1), &new_holder));

    // The new holder cannot re-register the spent code on any SBT.
    let other = mint_to(&f, &new_holder);
    let result = f
        .client
        .try_commit_sbt_recovery_codes(&other, &hashes(&f.env, &[1, 21, 22, 23, 24]));
    assert_eq!(result, Err(Ok(err_of(SbtError::RecoveryCodeInUse))));
}
