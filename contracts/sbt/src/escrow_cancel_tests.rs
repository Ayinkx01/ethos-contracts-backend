#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    Address, Env,
};

const CREATED_AT: u64 = 1_000;

fn setup() -> (Env, Address) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(CREATED_AT);

    let admin = Address::generate(&env);
    let contract_id = env.register_contract(None, SbtContract);
    SbtContractClient::new(&env, &contract_id).initialize(&admin);

    (env, contract_id)
}

fn escrowed(env: &Env, contract_id: &Address, owner: &Address, agent: &Address) -> u64 {
    let client = SbtContractClient::new(env, contract_id);
    let sbt_id = client.mint(owner, &String::from_str(env, "credential"));
    client.escrow_sbt(&sbt_id, agent, &Bytes::from_slice(env, b"condition"));
    sbt_id
}

/// True if `who` was required to authorize the most recent contract call.
fn required_auth(env: &Env, who: &Address) -> bool {
    env.auths().iter().any(|(addr, _)| addr == who)
}

#[test]
fn cancel_before_deadline_requires_owner_and_agent() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let sbt_id = escrowed(&env, &contract_id, &owner, &agent);

    client.cancel_escrow(&sbt_id);

    assert!(required_auth(&env, &owner));
    assert!(required_auth(&env, &agent));
    assert!(client.get_escrow_status(&sbt_id).is_none());
}

#[test]
fn cancel_after_deadline_requires_only_owner() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let sbt_id = escrowed(&env, &contract_id, &owner, &agent);

    env.ledger()
        .set_timestamp(CREATED_AT + ESCROW_CANCEL_DEADLINE_SECS);
    client.cancel_escrow(&sbt_id);

    assert!(required_auth(&env, &owner));
    assert!(!required_auth(&env, &agent));
    assert!(client.get_escrow_status(&sbt_id).is_none());
}

#[test]
fn cancel_one_second_before_deadline_still_requires_agent() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let sbt_id = escrowed(&env, &contract_id, &owner, &agent);

    env.ledger()
        .set_timestamp(CREATED_AT + ESCROW_CANCEL_DEADLINE_SECS - 1);
    client.cancel_escrow(&sbt_id);

    assert!(required_auth(&env, &agent));
}

#[test]
fn cancelled_sbt_can_be_escrowed_again() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let sbt_id = escrowed(&env, &contract_id, &owner, &agent);

    client.cancel_escrow(&sbt_id);
    client.escrow_sbt(&sbt_id, &agent, &Bytes::from_slice(&env, b"new"));

    assert!(!client.get_escrow_status(&sbt_id).unwrap().released);
}

#[test]
fn cancel_without_escrow_is_rejected() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let sbt_id = client.mint(&owner, &String::from_str(&env, "credential"));

    let err = client.try_cancel_escrow(&sbt_id).unwrap_err().unwrap();
    assert_eq!(err, SbtError::NotInEscrow.into());
}

#[test]
fn cancel_after_release_is_rejected() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let sbt_id = escrowed(&env, &contract_id, &owner, &agent);

    client.release_sbt_from_escrow(&sbt_id, &Bytes::from_slice(&env, b"proof"));

    let err = client.try_cancel_escrow(&sbt_id).unwrap_err().unwrap();
    assert_eq!(err, SbtError::CredentialAlreadyReleased.into());
    assert!(client.get_escrow_status(&sbt_id).unwrap().released);
}

#[test]
fn cancel_after_release_is_rejected_past_deadline() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let sbt_id = escrowed(&env, &contract_id, &owner, &agent);

    client.release_sbt_from_escrow(&sbt_id, &Bytes::from_slice(&env, b"proof"));
    env.ledger()
        .set_timestamp(CREATED_AT + ESCROW_CANCEL_DEADLINE_SECS);

    let err = client.try_cancel_escrow(&sbt_id).unwrap_err().unwrap();
    assert_eq!(err, SbtError::CredentialAlreadyReleased.into());
}

#[test]
fn other_escrows_are_unaffected_by_cancel() {
    let (env, contract_id) = setup();
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let client = SbtContractClient::new(&env, &contract_id);
    let first = escrowed(&env, &contract_id, &owner, &agent);
    let second = escrowed(&env, &contract_id, &owner, &agent);

    client.cancel_escrow(&first);

    assert!(client.get_escrow_status(&first).is_none());
    assert!(client.get_escrow_status(&second).is_some());
}
