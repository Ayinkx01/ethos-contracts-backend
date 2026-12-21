#![cfg(test)]

use soroban_sdk::Env;
use zk_verifier::{ZkVerifierContract, ZkVerifierContractClient};

/// `version()` must report the crate version and needs no initialization.
#[test]
fn version_matches_crate_version() {
    let env = Env::default();
    let id = env.register_contract(None, ZkVerifierContract);
    let client = ZkVerifierContractClient::new(&env, &id);
    assert_eq!(
        client.version(),
        soroban_sdk::String::from_str(&env, env!("CARGO_PKG_VERSION"))
    );
}
