#![cfg(test)]

//! Tests for the per-proof verification history: who can read it (#1111) and
//! how long it can grow (#1112).

use super::*;
use soroban_sdk::{testutils::Address as _, testutils::Ledger, Bytes, Env};

fn setup() -> (Env, Address, ZkVerifierContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let id = env.register(ZkVerifierContract, ());
    let client = ZkVerifierContractClient::new(&env, &id);
    client.initialize(&admin);
    let client: ZkVerifierContractClient<'static> = unsafe { core::mem::transmute(client) };
    (env, admin, client)
}

/// Registers an oracle, attests `(proof, claim)` and returns the proof hash.
fn attested_proof(
    env: &Env,
    client: &ZkVerifierContractClient<'static>,
    proof: &Bytes,
    claim: &Bytes,
) -> BytesN<32> {
    let oracle = Address::generate(env);
    client.register_oracle(&oracle);
    client.attest(&oracle, proof, claim);
    env.crypto().sha256(proof).into()
}

#[test]
fn history_is_readable_by_the_admin() {
    let (env, admin, client) = setup();
    let proof = Bytes::from_slice(&env, b"proof-admin-read");
    let claim = Bytes::from_slice(&env, b"claim");
    let proof_hash = attested_proof(&env, &client, &proof, &claim);

    assert!(client.verify_claim(&proof, &claim));
    let history = client.get_proof_verification_history(&admin, &proof_hash);
    assert_eq!(history.len(), 1);
    assert!(history.get(0).expect("one record").verified);
}

#[test]
#[should_panic(expected = "Error(Contract, #21)")]
fn history_is_denied_to_non_admin_callers() {
    let (env, _admin, client) = setup();
    let proof = Bytes::from_slice(&env, b"proof-private");
    let claim = Bytes::from_slice(&env, b"claim");
    let proof_hash = attested_proof(&env, &client, &proof, &claim);
    assert!(client.verify_claim(&proof, &claim));

    let stranger = Address::generate(&env);
    // Denied with AccessDenied (#21).
    client.get_proof_verification_history(&stranger, &proof_hash);
}

#[test]
fn history_is_capped_to_the_most_recent_records() {
    let (env, admin, client) = setup();
    let proof = Bytes::from_slice(&env, b"proof-capped");
    let claim = Bytes::from_slice(&env, b"claim");
    let proof_hash = attested_proof(&env, &client, &proof, &claim);

    let total = MAX_VERIFICATION_HISTORY + 5;
    for t in 1..=total {
        env.ledger().set_timestamp(u64::from(t));
        assert!(client.verify_claim(&proof, &claim));
    }

    let history = client.get_proof_verification_history(&admin, &proof_hash);
    assert_eq!(history.len(), MAX_VERIFICATION_HISTORY);
    // The five oldest records were dropped, so the window starts at t = 6.
    assert_eq!(history.get(0).expect("oldest kept").timestamp, 6);
    assert_eq!(
        history
            .get(MAX_VERIFICATION_HISTORY - 1)
            .expect("newest kept")
            .timestamp,
        u64::from(total)
    );
}
