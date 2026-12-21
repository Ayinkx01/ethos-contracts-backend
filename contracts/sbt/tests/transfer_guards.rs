//! Integration tests for the holder-change guards on SBTs (issues #1095, #1096).
//!
//! These live under `tests/` rather than `src/` because the crate's unit-test
//! modules do not currently compile; this file links the library directly.

#![cfg(test)]

use sbt::{SbtContract, SbtContractClient, SbtError, TransferCondition, TransferInstruction};
use soroban_sdk::{testutils::Address as _, vec, Address, Bytes, Env, String, Vec};

struct Fixture<'a> {
    env: Env,
    client: SbtContractClient<'a>,
    owner: Address,
}

fn setup<'a>() -> Fixture<'a> {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(SbtContract, (&admin,));
    let client = SbtContractClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    Fixture { env, client, owner }
}

fn mint(f: &Fixture, to: &Address) -> u64 {
    f.client.mint(to, &String::from_str(&f.env, "credential"))
}

fn transfer_to(f: &Fixture, to: &Address) -> TransferInstruction {
    let _ = f;
    TransferInstruction {
        to: to.clone(),
        condition: TransferCondition::Always,
    }
}

fn err_of(error: SbtError) -> soroban_sdk::Error {
    soroban_sdk::Error::from_contract_error(error as u32)
}

/// Commits five recovery code hashes for `sbt_id` and returns the first
/// plaintext code, as the owner would hold it off-chain.
fn commit_recovery_codes(f: &Fixture, sbt_id: u64) -> Bytes {
    let mut hashes: Vec<soroban_sdk::BytesN<32>> = Vec::new(&f.env);
    let mut first = Bytes::new(&f.env);
    for i in 0..5u8 {
        let code = Bytes::from_array(&f.env, &[i + 1; 32]);
        if i == 0 {
            first = code.clone();
        }
        hashes.push_back(f.env.crypto().sha256(&code).into());
    }
    f.client.commit_sbt_recovery_codes(&sbt_id, &hashes);
    first
}

fn conditions(env: &Env) -> Bytes {
    Bytes::from_slice(env, b"kyc-complete")
}

// ---- #1095: batch transfer must reject escrowed and fractional SBTs ----

#[test]
fn batch_transfer_rejects_escrowed_sbt() {
    let f = setup();
    let agent = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    let sbt_id = mint(&f, &f.owner);
    f.client.escrow_sbt(&sbt_id, &agent, &conditions(&f.env));

    let result = f.client.try_batch_transfer_sbt_conditional(
        &vec![&f.env, sbt_id],
        &vec![&f.env, transfer_to(&f, &recipient)],
    );
    assert_eq!(result, Err(Ok(err_of(SbtError::EscrowActive))));
    assert_eq!(f.client.owner_of(&sbt_id), f.owner);
}

#[test]
fn batch_transfer_rejects_whole_batch_when_one_leg_is_escrowed() {
    let f = setup();
    let agent = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    let free_id = mint(&f, &f.owner);
    let escrowed_id = mint(&f, &f.owner);
    f.client
        .escrow_sbt(&escrowed_id, &agent, &conditions(&f.env));

    let result = f.client.try_batch_transfer_sbt_conditional(
        &vec![&f.env, free_id, escrowed_id],
        &vec![
            &f.env,
            transfer_to(&f, &recipient),
            transfer_to(&f, &recipient),
        ],
    );
    assert_eq!(result, Err(Ok(err_of(SbtError::EscrowActive))));
    // Nothing moved, including the leg that was otherwise valid.
    assert_eq!(f.client.owner_of(&free_id), f.owner);
    assert_eq!(f.client.owner_of(&escrowed_id), f.owner);
}

#[test]
fn batch_transfer_rejects_fractional_sbt() {
    let f = setup();
    let recipient = Address::generate(&f.env);
    let holder_b = Address::generate(&f.env);
    let sbt_id = mint(&f, &f.owner);
    f.client.create_fractional_sbt(
        &sbt_id,
        &vec![&f.env, f.owner.clone(), holder_b],
        &vec![&f.env, 6000u64, 4000u64],
    );

    let result = f.client.try_batch_transfer_sbt_conditional(
        &vec![&f.env, sbt_id],
        &vec![&f.env, transfer_to(&f, &recipient)],
    );
    assert_eq!(result, Err(Ok(err_of(SbtError::FractionalOwnershipExists))));
    assert_eq!(f.client.owner_of(&sbt_id), f.owner);
}

#[test]
fn batch_transfer_succeeds_for_plain_sbt() {
    let f = setup();
    let recipient = Address::generate(&f.env);
    let sbt_id = mint(&f, &f.owner);

    f.client.batch_transfer_sbt_conditional(
        &vec![&f.env, sbt_id],
        &vec![&f.env, transfer_to(&f, &recipient)],
    );
    assert_eq!(f.client.owner_of(&sbt_id), recipient);
}

#[test]
fn batch_transfer_succeeds_after_escrow_is_released() {
    let f = setup();
    let agent = Address::generate(&f.env);
    let recipient = Address::generate(&f.env);
    let sbt_id = mint(&f, &f.owner);
    f.client.escrow_sbt(&sbt_id, &agent, &conditions(&f.env));
    f.client
        .release_sbt_from_escrow(&sbt_id, &Bytes::from_slice(&f.env, b"proof"));

    f.client.batch_transfer_sbt_conditional(
        &vec![&f.env, sbt_id],
        &vec![&f.env, transfer_to(&f, &recipient)],
    );
    assert_eq!(f.client.owner_of(&sbt_id), recipient);
}

#[test]
fn recovery_rejects_escrowed_sbt() {
    let f = setup();
    let agent = Address::generate(&f.env);
    let new_holder = Address::generate(&f.env);
    let sbt_id = mint(&f, &f.owner);
    let code = commit_recovery_codes(&f, sbt_id);
    f.client.escrow_sbt(&sbt_id, &agent, &conditions(&f.env));

    let result = f
        .client
        .try_recover_sbt_with_recovery_code(&sbt_id, &code, &new_holder);
    assert_eq!(result, Err(Ok(err_of(SbtError::EscrowActive))));
    assert_eq!(f.client.owner_of(&sbt_id), f.owner);
}

// ---- #1096: an owner must not escrow an SBT to themselves ----

#[test]
fn escrow_rejects_owner_as_escrow_agent() {
    let f = setup();
    let sbt_id = mint(&f, &f.owner);

    let result = f
        .client
        .try_escrow_sbt(&sbt_id, &f.owner, &conditions(&f.env));
    assert_eq!(result, Err(Ok(err_of(SbtError::SelfEscrowAgent))));
    assert!(f.client.get_escrow_status(&sbt_id).is_none());
}

#[test]
fn escrow_accepts_distinct_third_party_agent() {
    let f = setup();
    let agent = Address::generate(&f.env);
    let sbt_id = mint(&f, &f.owner);

    let escrow_id = f.client.escrow_sbt(&sbt_id, &agent, &conditions(&f.env));
    let record = f.client.get_escrow_status(&sbt_id).unwrap();
    assert_eq!(record.escrow_id, escrow_id);
    assert_eq!(record.escrow_agent, agent);
}
