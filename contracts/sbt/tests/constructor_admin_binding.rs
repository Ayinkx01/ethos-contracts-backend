//! The SBT contract's admin is set by its constructor, atomically with
//! deployment (issue #1097). Admin-only calls must require the address the
//! deployer passed in, and that binding must not be reassignable.

#![cfg(test)]

use sbt::{SbtContract, SbtContractClient};
use soroban_sdk::{testutils::Address as _, Address, Env, String};

#[test]
fn constructor_binds_admin_passed_at_deploy() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let recipient = Address::generate(&env);

    let id = env.register(SbtContract, (&admin,));
    let client = SbtContractClient::new(&env, &id);
    client.mint(&recipient, &String::from_str(&env, "credential"));

    // `mint` is admin-only; the auth it recorded must be the deploy-time admin.
    let (required, _) = env.auths().first().cloned().unwrap();
    assert_eq!(required, admin);
}

#[test]
fn each_deployment_gets_its_own_admin() {
    let env = Env::default();
    env.mock_all_auths();
    let admin_a = Address::generate(&env);
    let admin_b = Address::generate(&env);
    let recipient = Address::generate(&env);

    let id_a = env.register(SbtContract, (&admin_a,));
    let id_b = env.register(SbtContract, (&admin_b,));
    assert_ne!(id_a, id_b);

    SbtContractClient::new(&env, &id_b).mint(&recipient, &String::from_str(&env, "credential"));
    let (required, _) = env.auths().first().cloned().unwrap();
    assert_eq!(required, admin_b);
}
