#![cfg(test)]

// Issue #1053: spending_limit must cap vesting, bonus and catch-up claims.
// Issue #1054: the burn percentage must be taken from the released funds on the
// single-beneficiary path, with the beneficiary receiving only the net amount.

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    Address, Env,
};

fn setup() -> (
    Env,
    Address,
    Address,
    Address,
    TtlVaultContractClient<'static>,
) {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let admin = Address::generate(&env);

    let token_admin = Address::generate(&env);
    let token_address = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    StellarAssetClient::new(&env, &token_address).mint(&owner, &1_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token_address, &admin);

    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };
    (env, owner, beneficiary, token_address, client)
}

// Creates a released vault with a 4-installment, 100s-interval vesting schedule
// over `amount`. Installment size is `amount / 4`.
fn released_vesting_vault(
    env: &Env,
    owner: &Address,
    beneficiary: &Address,
    client: &TtlVaultContractClient<'static>,
    amount: i128,
) -> u64 {
    let vault_id = client.create_vault(owner, beneficiary, &100u64, &None);
    client.deposit(&vault_id, owner, &amount);
    let start = env.ledger().timestamp() + 200;
    client.set_vesting_schedule(&vault_id, owner, &start, &100u64, &4u32, &amount, &0u64);
    env.ledger().with_mut(|l| l.timestamp += 200);
    client.trigger_release(&vault_id);
    vault_id
}

// ---- Issue #1053: spending limit on claim paths ----

#[test]
fn test_vesting_claim_rejected_when_installment_exceeds_spending_limit() {
    let (env, owner, beneficiary, _token, client) = setup();
    // Four installments of 250 each.
    let vault_id = released_vesting_vault(&env, &owner, &beneficiary, &client, 1_000);
    client.set_spending_limit(&vault_id, &Some(100i128));

    let err = client
        .try_claim_vested_installment(&vault_id)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::SpendingLimitExceeded);

    // Rejected claims leave the schedule and the balance untouched.
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 1_000i128);
    assert_eq!(
        client
            .get_vesting_schedule(&vault_id)
            .unwrap()
            .claimed_installments,
        0
    );
}

#[test]
fn test_vesting_claim_allowed_at_spending_limit() {
    let (env, owner, beneficiary, token, client) = setup();
    let vault_id = released_vesting_vault(&env, &owner, &beneficiary, &client, 1_000);
    client.set_spending_limit(&vault_id, &Some(250i128));

    let paid = client.claim_vested_installment(&vault_id);
    assert_eq!(paid, 250i128);
    assert_eq!(
        TokenClient::new(&env, &token).balance(&beneficiary),
        250i128
    );
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 750i128);
}

#[test]
fn test_bonus_claim_cap_includes_bonus() {
    let (env, owner, beneficiary, _token, client) = setup();
    let vault_id = released_vesting_vault(&env, &owner, &beneficiary, &client, 1_000);
    // 1% bonus on a 250 installment is 2, so the bonus-inclusive payout is 252.
    client.set_vesting_bonus(&vault_id, &owner, &100u32, &10_000u64);
    client.set_spending_limit(&vault_id, &Some(250i128));

    let err = client.try_claim_with_bonus(&vault_id).unwrap_err().unwrap();
    assert_eq!(err, ContractError::SpendingLimitExceeded);

    // Raising the limit to cover the bonus lets the claim through.
    client.set_spending_limit(&vault_id, &Some(252i128));
    assert_eq!(client.claim_with_bonus(&vault_id), 252i128);
    let _ = env;
}

#[test]
fn test_catchup_claim_rejected_above_spending_limit() {
    let (env, owner, beneficiary, _token, client) = setup();
    let vault_id = released_vesting_vault(&env, &owner, &beneficiary, &client, 1_000);
    client.set_vesting_catchup(&vault_id, &owner, &true, &0u32);
    // Elapsed time since the schedule start is 200s, so three installments are
    // unlocked and a catch-up claim would pay 3 * 250 = 750.
    env.ledger().with_mut(|l| l.timestamp += 200);
    client.set_spending_limit(&vault_id, &Some(500i128));

    let err = client
        .try_claim_catchup_vesting(&vault_id)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::SpendingLimitExceeded);
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 1_000i128);

    client.set_spending_limit(&vault_id, &None);
    assert_eq!(client.claim_catchup_vesting(&vault_id), 750i128);
}

// ---- Issue #1054: burn on the single-beneficiary release path ----

#[test]
fn test_single_beneficiary_release_pays_net_and_burns_share() {
    let (env, owner, beneficiary, token, client) = setup();
    let vault_id = client.create_vault(&owner, &beneficiary, &100u64, &None);
    client.deposit(&vault_id, &owner, &10_000i128);
    // 10% burn (1_000 bps).
    client.set_burn_percentage(&vault_id, &1_000u32);

    env.ledger().with_mut(|l| l.timestamp += 200);
    client.trigger_release(&vault_id);

    let token_client = TokenClient::new(&env, &token);
    // The beneficiary receives the net 9_000 only, never the full 10_000.
    assert_eq!(token_client.balance(&beneficiary), 9_000i128);
    // The 1_000 burn share is destroyed, so it is not held by the contract either.
    assert_eq!(token_client.balance(&client.address), 0i128);
    assert_eq!(token_client.balance(&owner), 1_000_000i128 - 10_000i128);
    // The vault is fully drained by the release.
    assert_eq!(client.get_vault_balance(&vault_id).unwrap(), 0i128);
}
