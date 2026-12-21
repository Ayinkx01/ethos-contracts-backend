//! Issue #1058 — Who may trigger a payout.
//!
//! Policy: a payout may be triggered only by the vault owner or by the address
//! that receives the payout (the vault beneficiary, or the delegated beneficiary
//! for scheduled withdrawals). The caller must authorise the call. Anyone else is
//! rejected with `ContractError::NotBeneficiary`.
//!
//! The check runs before any state checks, so a stranger is rejected whatever
//! the vault's state is. The tests below pin that behaviour for every payout
//! trigger.
#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    Address, BytesN, Env,
};

const T0: u64 = 10_000;

struct World {
    env: Env,
    owner: Address,
    beneficiary: Address,
    stranger: Address,
    client: TtlVaultContractClient<'static>,
}

fn setup() -> World {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = T0);

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let stranger = Address::generate(&env);
    let admin = Address::generate(&env);

    let token_admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    StellarAssetClient::new(&env, &token).mint(&owner, &10_000_000);

    let contract = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract);
    client.initialize(&token, &admin);

    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };
    World {
        env,
        owner,
        beneficiary,
        stranger,
        client,
    }
}

/// A vesting vault that is released and has an installment ready to claim.
fn released_vesting_vault(w: &World) -> u64 {
    let id = w
        .client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None);
    w.client.deposit(&id, &w.owner, &1_000i128);
    let start_time = w.env.ledger().timestamp() + 200;
    w.client.set_vesting_schedule(
        &id,
        &w.owner,
        &start_time,
        &100u64,
        &4u32,
        &1_000i128,
        &0u64,
    );
    w.env.ledger().with_mut(|l| l.timestamp += 200);
    w.client.trigger_release(&id);
    w.env.ledger().with_mut(|l| l.timestamp += 100);
    id
}

/// A vault with no payout set up. Used where the state is irrelevant, because
/// the caller check fails first.
fn empty_vault(w: &World) -> u64 {
    w.client
        .create_vault(&w.owner, &w.beneficiary, &100u64, &None)
}

/// Asserts that a `try_*` call was rejected with `ContractError::NotBeneficiary`.
macro_rules! assert_rejects_stranger {
    ($name:expr, $res:expr) => {
        let err = $res
            .err()
            .unwrap_or_else(|| panic!("{} accepted a stranger", $name));
        let err: soroban_sdk::Error = err
            .unwrap_or_else(|e| panic!("{} returned a host error: {:?}", $name, e))
            .into();
        assert_eq!(
            err,
            soroban_sdk::Error::from_contract_error(ContractError::NotBeneficiary as u32),
            "{} did not reject a stranger with NotBeneficiary",
            $name
        );
    };
}

/// Asserts that a `try_*` call was NOT rejected with `NotBeneficiary`. It may
/// still fail on state, which is fine: the caller check has passed.
macro_rules! assert_passes_caller_check {
    ($name:expr, $res:expr) => {
        if let Some(Ok(e)) = $res.err() {
            let e: soroban_sdk::Error = e.into();
            assert_ne!(
                e,
                soroban_sdk::Error::from_contract_error(ContractError::NotBeneficiary as u32),
                "{} rejected an authorised caller with NotBeneficiary",
                $name
            );
        }
    };
}

#[test]
fn test_stranger_cannot_trigger_any_payout() {
    let w = setup();
    let id = empty_vault(&w);
    let s = &w.stranger;

    assert_rejects_stranger!(
        "claim_vested_installment",
        w.client.try_claim_vested_installment(&id, s)
    );
    assert_rejects_stranger!("claim_with_bonus", w.client.try_claim_with_bonus(&id, s));
    assert_rejects_stranger!(
        "claim_catchup_vesting",
        w.client.try_claim_catchup_vesting(&id, s)
    );
    assert_rejects_stranger!(
        "claim_milestone_installments",
        w.client.try_claim_milestone_installments(&id, s)
    );
    assert_rejects_stranger!(
        "execute_scheduled_withdrawal",
        w.client.try_execute_scheduled_withdrawal(&id, s)
    );
}

#[test]
fn test_beneficiary_is_allowed_to_trigger_vesting_claim() {
    let w = setup();
    let id = released_vesting_vault(&w);

    let claimed = w.client.claim_vested_installment(&id, &w.beneficiary);
    assert!(
        claimed > 0,
        "beneficiary should be able to claim a due installment"
    );
}

#[test]
fn test_owner_is_allowed_to_trigger_vesting_claim() {
    let w = setup();
    let id = released_vesting_vault(&w);

    let claimed = w.client.claim_vested_installment(&id, &w.owner);
    assert!(claimed > 0, "owner should be able to trigger a due claim");
}

/// Beneficiary and owner pass the caller check on every other payout trigger.
/// They may then fail on state (for example, nothing to claim yet), but never
/// with `NotBeneficiary`.
#[test]
fn test_authorised_callers_pass_policy_on_every_trigger() {
    let w = setup();
    let id = empty_vault(&w);

    for caller in [&w.beneficiary, &w.owner] {
        assert_passes_caller_check!(
            "claim_with_bonus",
            w.client.try_claim_with_bonus(&id, caller)
        );
        assert_passes_caller_check!(
            "claim_catchup_vesting",
            w.client.try_claim_catchup_vesting(&id, caller)
        );
        assert_passes_caller_check!(
            "claim_milestone_installments",
            w.client.try_claim_milestone_installments(&id, caller)
        );
        assert_passes_caller_check!(
            "execute_scheduled_withdrawal",
            w.client.try_execute_scheduled_withdrawal(&id, caller)
        );
    }
}

/// The caller check runs before the schedule lookup. A beneficiary therefore
/// reaches `NoScheduledWithdrawals`, while a stranger is rejected first.
#[test]
fn test_scheduled_withdrawal_checks_caller_before_schedule() {
    let w = setup();
    let id = empty_vault(&w);

    let beneficiary_err: soroban_sdk::Error = w
        .client
        .try_execute_scheduled_withdrawal(&id, &w.beneficiary)
        .unwrap_err()
        .unwrap()
        .into();
    assert_eq!(
        beneficiary_err,
        soroban_sdk::Error::from_contract_error(ContractError::NoScheduledWithdrawals as u32)
    );
}
