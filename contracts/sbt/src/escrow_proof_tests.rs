#![cfg(test)]

//! Release-proof verification for `release_sbt_from_escrow` (issue #1094).

use super::*;
use soroban_sdk::testutils::Address as _;

const PREIMAGE: &[u8] = b"release-proof-1";

fn commitment(env: &Env, preimage: &[u8]) -> Bytes {
    env.crypto()
        .sha256(&Bytes::from_slice(env, preimage))
        .into()
}

/// Initialize the contract, mint one SBT and escrow it against `PREIMAGE`.
fn setup_escrow(env: &Env) -> (SbtContractClient<'_>, u64) {
    env.mock_all_auths();
    let admin = Address::generate(env);
    let owner = Address::generate(env);
    let agent = Address::generate(env);
    let contract_id = env.register(SbtContract, ());
    let client = SbtContractClient::new(env, &contract_id);
    client.initialize(&admin);
    let sbt_id = client.mint(&owner, &String::from_str(env, "credential"));
    client.escrow_sbt(&sbt_id, &agent, &commitment(env, PREIMAGE));
    (client, sbt_id)
}

#[test]
fn valid_proof_releases_escrow() {
    let env = Env::default();
    let (client, sbt_id) = setup_escrow(&env);

    client.release_sbt_from_escrow(&sbt_id, &Bytes::from_slice(&env, PREIMAGE));

    assert!(client.get_escrow_status(&sbt_id).unwrap().released);
}

#[test]
fn empty_proof_is_rejected() {
    let env = Env::default();
    let (client, sbt_id) = setup_escrow(&env);

    let err = client
        .try_release_sbt_from_escrow(&sbt_id, &Bytes::new(&env))
        .unwrap_err()
        .unwrap();
    assert_eq!(err, SbtError::EmptyProof.into());
    assert!(!client.get_escrow_status(&sbt_id).unwrap().released);
}

#[test]
fn mismatched_proof_is_rejected() {
    let env = Env::default();
    let (client, sbt_id) = setup_escrow(&env);

    let err = client
        .try_release_sbt_from_escrow(&sbt_id, &Bytes::from_slice(&env, b"not-the-preimage"))
        .unwrap_err()
        .unwrap();
    assert_eq!(err, SbtError::InvalidProof.into());
    assert!(!client.get_escrow_status(&sbt_id).unwrap().released);
}

#[test]
fn oversized_proof_is_rejected() {
    let env = Env::default();
    let (client, sbt_id) = setup_escrow(&env);
    let oversized = Bytes::from_slice(&env, &[0u8; (MAX_ESCROW_PROOF_LEN + 1) as usize]);

    let err = client
        .try_release_sbt_from_escrow(&sbt_id, &oversized)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, SbtError::ProofTooLarge.into());
    assert!(!client.get_escrow_status(&sbt_id).unwrap().released);
}

#[test]
fn replayed_proof_is_rejected() {
    let env = Env::default();
    let (client, sbt_id) = setup_escrow(&env);
    let proof = Bytes::from_slice(&env, PREIMAGE);
    client.release_sbt_from_escrow(&sbt_id, &proof);

    let err = client
        .try_release_sbt_from_escrow(&sbt_id, &proof)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, SbtError::CredentialAlreadyReleased.into());
}

#[test]
fn proof_for_another_escrow_is_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let contract_id = env.register(SbtContract, ());
    let client = SbtContractClient::new(&env, &contract_id);
    client.initialize(&admin);

    let first = client.mint(&owner, &String::from_str(&env, "first"));
    let second = client.mint(&owner, &String::from_str(&env, "second"));
    client.escrow_sbt(&first, &agent, &commitment(&env, b"first-proof"));
    client.escrow_sbt(&second, &agent, &commitment(&env, b"second-proof"));

    let err = client
        .try_release_sbt_from_escrow(&first, &Bytes::from_slice(&env, b"second-proof"))
        .unwrap_err()
        .unwrap();
    assert_eq!(err, SbtError::InvalidProof.into());
    assert!(!client.get_escrow_status(&first).unwrap().released);
    assert!(!client.get_escrow_status(&second).unwrap().released);
}

#[test]
fn escrow_rejects_conditions_that_are_not_a_commitment() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let contract_id = env.register(SbtContract, ());
    let client = SbtContractClient::new(&env, &contract_id);
    client.initialize(&admin);
    let sbt_id = client.mint(&owner, &String::from_str(&env, "credential"));

    let err = client
        .try_escrow_sbt(&sbt_id, &agent, &Bytes::from_slice(&env, b"too-short"))
        .unwrap_err()
        .unwrap();
    assert_eq!(err, SbtError::InvalidCommitment.into());
    assert!(client.get_escrow_status(&sbt_id).is_none());
}
