//! Issue #1055 — Every fund-moving entry point must honour the pause flag.
//!
//! Each function below is called while the contract is paused and must fail
//! with `ContractError::Paused`. Arguments are deliberately dummy values: the
//! pause check runs before any argument validation, so a paused contract must
//! reject the call regardless of what it is given. After unpausing, the same
//! call must fail for a different reason, which shows the pause gate, and not
//! a generic failure, was what rejected it.
//!
//! Operations that intentionally remain available while paused (inflows,
//! check-ins, read-only views, and admin controls) are documented in
//! `docs/pause-behaviour.md` and are not covered here.
#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::Address as _, token::StellarAssetClient, Address, Bytes, Env, String,
};

fn setup() -> (Env, Address, Address, TtlVaultContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let admin = Address::generate(&env);

    let token_admin = Address::generate(&env);
    let token_address = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    StellarAssetClient::new(&env, &token_address).mint(&owner, &10_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token_address, &admin);

    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };
    (env, owner, beneficiary, client)
}

/// Asserts that a `try_*` result failed with `ContractError::Paused`.
///
/// Functions that return `Result<_, ContractError>` surface a `ContractError`
/// here, while panicking functions surface a raw `soroban_sdk::Error`. Both
/// are normalised to `soroban_sdk::Error` before comparing.
macro_rules! assert_paused {
    ($name:expr, $res:expr) => {
        let err = $res
            .err()
            .unwrap_or_else(|| panic!("{} succeeded while paused", $name));
        let err: soroban_sdk::Error = err
            .unwrap_or_else(|e| panic!("{} returned a host error while paused: {:?}", $name, e))
            .into();
        assert_eq!(
            err,
            soroban_sdk::Error::from_contract_error(ContractError::Paused as u32),
            "{} did not fail with Paused",
            $name
        );
    };
}

/// Asserts that a `try_*` result failed, but not because of the pause flag.
macro_rules! assert_failed_not_paused {
    ($name:expr, $res:expr) => {
        let err = $res
            .err()
            .unwrap_or_else(|| panic!("{} unexpectedly succeeded", $name));
        if let Ok(e) = err {
            let e: soroban_sdk::Error = e.into();
            assert_ne!(
                e,
                soroban_sdk::Error::from_contract_error(ContractError::Paused as u32),
                "{} still reports Paused after unpause",
                $name
            );
        }
    };
}

#[test]
fn test_fund_moving_entry_points_reject_while_paused() {
    let (env, owner, beneficiary, client) = setup();
    let reason = Bytes::from_array(&env, &[0x01]);
    let proof = Bytes::new(&env);
    let memo = String::from_str(&env, "pause test");

    client.pause(&reason);

    // Issue-named entry points.
    assert_paused!(
        "create_withdrawal_escrow",
        client.try_create_withdrawal_escrow(&1u64, &100i128, &beneficiary, &owner)
    );
    assert_paused!("distribute_yield", client.try_distribute_yield(&1u64));
    assert_paused!(
        "execute_approved_withdrawal",
        client.try_execute_approved_withdrawal(&1u64)
    );
    assert_paused!(
        "claim_beneficiary_vesting",
        client.try_claim_beneficiary_vesting(&1u64, &beneficiary)
    );

    // Other balance-moving entry points gated by the same change.
    assert_paused!(
        "verify_withdrawal_escrow",
        client.try_verify_withdrawal_escrow(&1u64, &beneficiary)
    );
    assert_paused!(
        "rollback_withdrawal",
        client.try_rollback_withdrawal(&1u64, &100i128, &memo, &owner)
    );
    assert_paused!(
        "execute_multisig",
        client.try_execute_multisig(&1u64, &1u64, &owner)
    );
    assert_paused!(
        "cancel_vesting_schedule",
        client.try_cancel_vesting_schedule(&1u64, &0u32, &owner)
    );
    assert_paused!(
        "veto_release_condition",
        client.try_veto_release_condition(&1u64, &owner)
    );
    assert_paused!(
        "decline_beneficiary_role",
        client.try_decline_beneficiary_role(&1u64, &beneficiary)
    );
    assert_paused!(
        "reveal_beneficiary",
        client.try_reveal_beneficiary(&1u64, &proof, &beneficiary)
    );
    assert_paused!("donate", client.try_donate(&1u64, &owner, &100i128));
}

#[test]
fn test_fund_moving_entry_points_are_not_blocked_after_unpause() {
    let (env, owner, beneficiary, client) = setup();
    let reason = Bytes::from_array(&env, &[0x01]);
    let proof = Bytes::new(&env);
    let memo = String::from_str(&env, "pause test");

    client.pause(&reason);
    client.unpause();

    // With no vault 1 in existence these calls must fail, but for a reason
    // other than the pause flag. That confirms the gate is the only thing
    // that rejected them while paused.
    assert_failed_not_paused!(
        "create_withdrawal_escrow",
        client.try_create_withdrawal_escrow(&1u64, &100i128, &beneficiary, &owner)
    );
    assert_failed_not_paused!("distribute_yield", client.try_distribute_yield(&1u64));
    assert_failed_not_paused!(
        "execute_approved_withdrawal",
        client.try_execute_approved_withdrawal(&1u64)
    );
    assert_failed_not_paused!(
        "claim_beneficiary_vesting",
        client.try_claim_beneficiary_vesting(&1u64, &beneficiary)
    );
    assert_failed_not_paused!(
        "verify_withdrawal_escrow",
        client.try_verify_withdrawal_escrow(&1u64, &beneficiary)
    );
    assert_failed_not_paused!(
        "rollback_withdrawal",
        client.try_rollback_withdrawal(&1u64, &100i128, &memo, &owner)
    );
    assert_failed_not_paused!(
        "execute_multisig",
        client.try_execute_multisig(&1u64, &1u64, &owner)
    );
    assert_failed_not_paused!(
        "cancel_vesting_schedule",
        client.try_cancel_vesting_schedule(&1u64, &0u32, &owner)
    );
    assert_failed_not_paused!(
        "veto_release_condition",
        client.try_veto_release_condition(&1u64, &owner)
    );
    assert_failed_not_paused!(
        "decline_beneficiary_role",
        client.try_decline_beneficiary_role(&1u64, &beneficiary)
    );
    assert_failed_not_paused!(
        "reveal_beneficiary",
        client.try_reveal_beneficiary(&1u64, &proof, &beneficiary)
    );
    assert_failed_not_paused!("donate", client.try_donate(&1u64, &owner, &100i128));
}
