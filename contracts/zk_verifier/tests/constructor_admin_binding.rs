//! The zk verifier's admin is set by its constructor, atomically with
//! deployment (issue #1097). These tests check that the address passed at
//! deploy time is the account that admin-only calls require.

#![cfg(test)]

use soroban_sdk::{testutils::Address as _, Address, Env};
use zk_verifier::{ZkVerifierContract, ZkVerifierContractClient};

#[test]
fn constructor_binds_admin_passed_at_deploy() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let oracle = Address::generate(&env);

    let id = env.register(ZkVerifierContract, (&admin,));
    let client = ZkVerifierContractClient::new(&env, &id);
    client.register_oracle(&oracle);

    // The admin-only call recorded the address it required; it must be the
    // one the deployer passed to the constructor.
    let (required, _) = env.auths().first().cloned().unwrap();
    assert_eq!(required, admin);
}

#[test]
fn each_deployment_gets_its_own_admin() {
    let env = Env::default();
    env.mock_all_auths();
    let admin_a = Address::generate(&env);
    let admin_b = Address::generate(&env);
    let oracle = Address::generate(&env);

    let id_a = env.register(ZkVerifierContract, (&admin_a,));
    let id_b = env.register(ZkVerifierContract, (&admin_b,));
    assert_ne!(id_a, id_b);

    ZkVerifierContractClient::new(&env, &id_b).register_oracle(&oracle);
    let (required, _) = env.auths().first().cloned().unwrap();
    assert_eq!(required, admin_b);
}
