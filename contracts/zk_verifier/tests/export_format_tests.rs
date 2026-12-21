#![cfg(test)]

//! Regression tests for `export_proof_for_verification` format validation
//! (issue #1110). The format used to be truncated with `as u8`, so 256 was
//! written as 0 and 257 as 1, and the output did not match the request.

use soroban_sdk::{bytes, testutils::Address as _, Address, Env};
use zk_verifier::{ZkVerifierContract, ZkVerifierContractClient, EXPORT_FORMAT_V1};

fn setup() -> (Env, ZkVerifierContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let id = env.register_contract(None, ZkVerifierContract);
    let client = ZkVerifierContractClient::new(&env, &id);
    client.initialize(&admin);
    let client: ZkVerifierContractClient<'static> = unsafe { core::mem::transmute(client) };
    (env, client)
}

#[test]
fn supported_format_is_written_as_header_byte() {
    let (env, client) = setup();
    let proof = bytes!(&env, 0xcafebabe);
    let out = client.export_proof_for_verification(&proof, &EXPORT_FORMAT_V1);
    assert_eq!(out.get(0).unwrap(), 1u8);
}

#[test]
#[should_panic(expected = "Error(Contract, #24)")]
fn format_zero_is_rejected() {
    let (env, client) = setup();
    client.export_proof_for_verification(&bytes!(&env, 0xcafebabe), &0);
}

#[test]
#[should_panic(expected = "Error(Contract, #24)")]
fn format_256_is_rejected_instead_of_truncated_to_zero() {
    let (env, client) = setup();
    client.export_proof_for_verification(&bytes!(&env, 0xcafebabe), &256);
}

#[test]
#[should_panic(expected = "Error(Contract, #24)")]
fn format_257_is_rejected_instead_of_truncated_to_one() {
    let (env, client) = setup();
    client.export_proof_for_verification(&bytes!(&env, 0xcafebabe), &257);
}

#[test]
#[should_panic(expected = "Error(Contract, #24)")]
fn format_u32_max_is_rejected() {
    let (env, client) = setup();
    client.export_proof_for_verification(&bytes!(&env, 0xcafebabe), &u32::MAX);
}
