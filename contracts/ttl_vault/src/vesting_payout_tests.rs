#![cfg(test)]

extern crate alloc;

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    vec, Address, Env, String,
};

// Issue #1064: these tests pin the observable payouts of the installment claim
// paths (vested, catch-up, bonus) for single and split beneficiaries, so the
// shared payout routine can be refactored without changing behaviour.
//
// Schedule used throughout: 1,000 over 4 installments of 250, interval 100s,
// first unlock at t=200. The vault expires at t=200 and is released there.

struct PayoutFixture {
    env: Env,
    owner: Address,
    beneficiary: Address,
    token: Address,
    client: TtlVaultContractClient<'static>,
}

fn setup_payout() -> PayoutFixture {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let admin = Address::generate(&env);
    let token_admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();

    StellarAssetClient::new(&env, &token).mint(&owner, &1_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token, &admin);
    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };

    PayoutFixture {
        env,
        owner,
        beneficiary,
        token,
        client,
    }
}

impl PayoutFixture {
    fn balance(&self, who: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(who)
    }

    /// Creates, funds and releases a vesting vault. `split` sets a two-way
    /// beneficiary list (60/40) before release; `None` keeps a single beneficiary.
    fn released_vault(&self, split: Option<(&Address, &Address)>) -> u64 {
        let vault_id = self
            .client
            .create_vault(&self.owner, &self.beneficiary, &100u64, &None);
        if let Some((first, second)) = split {
            self.client.set_beneficiaries(
                &vault_id,
                &self.owner,
                &vec![
                    &self.env,
                    BeneficiaryEntry {
                        address: first.clone(),
                        bps: 6_000,
                        minimum_threshold: 0,
                    },
                    BeneficiaryEntry {
                        address: second.clone(),
                        bps: 4_000,
                        minimum_threshold: 0,
                    },
                ],
            );
        }
        self.client.deposit(&vault_id, &self.owner, &1_000i128);
        let start = self.env.ledger().timestamp() + 200;
        self.client.set_vesting_schedule(
            &vault_id,
            &self.owner,
            &start,
            &100u64,
            &4u32,
            &1_000i128,
            &0u64,
        );
        self.env.ledger().with_mut(|l| l.timestamp = 200);
        self.client.trigger_release(&vault_id);
        vault_id
    }
}

#[test]
fn vested_claim_pays_single_beneficiary_one_installment() {
    let f = setup_payout();
    let vault_id = f.released_vault(None);

    let claimed = f.client.claim_vested_installment(&vault_id);

    assert_eq!(claimed, 250);
    assert_eq!(f.balance(&f.beneficiary), 250);
    assert_eq!(f.client.get_vault(&vault_id).unwrap().balance, 750);
}

#[test]
fn vested_claim_splits_one_installment_across_beneficiaries() {
    let f = setup_payout();
    let first = Address::generate(&f.env);
    let second = Address::generate(&f.env);
    let vault_id = f.released_vault(Some((&first, &second)));

    let claimed = f.client.claim_vested_installment(&vault_id);

    assert_eq!(claimed, 250);
    assert_eq!(f.balance(&first), 150, "60% of 250");
    assert_eq!(
        f.balance(&second),
        100,
        "40% of 250, remainder to last entry"
    );
    assert_eq!(f.client.get_vault(&vault_id).unwrap().balance, 750);
}

#[test]
fn catchup_claim_pays_all_unlocked_installments_to_single_beneficiary() {
    let f = setup_payout();
    let vault_id = f.released_vault(None);
    f.client
        .set_vesting_catchup(&vault_id, &f.owner, &true, &0u32);
    // Three installments have unlocked by t=400.
    f.env.ledger().with_mut(|l| l.timestamp = 400);

    let claimed = f.client.claim_catchup_vesting(&vault_id);

    assert_eq!(claimed, 750);
    assert_eq!(f.balance(&f.beneficiary), 750);
    assert_eq!(f.client.get_vault(&vault_id).unwrap().balance, 250);
}

#[test]
fn catchup_claim_splits_across_beneficiaries() {
    let f = setup_payout();
    let first = Address::generate(&f.env);
    let second = Address::generate(&f.env);
    let vault_id = f.released_vault(Some((&first, &second)));
    f.client
        .set_vesting_catchup(&vault_id, &f.owner, &true, &0u32);
    f.env.ledger().with_mut(|l| l.timestamp = 400);

    let claimed = f.client.claim_catchup_vesting(&vault_id);

    assert_eq!(claimed, 750);
    assert_eq!(f.balance(&first), 450, "60% of 750");
    assert_eq!(f.balance(&second), 300, "40% of 750");
}

#[test]
fn bonus_claim_adds_on_time_bonus_for_single_beneficiary() {
    let f = setup_payout();
    let vault_id = f.released_vault(None);
    // 10% bonus, with a window wide enough that every installment is on time.
    f.client
        .set_vesting_bonus(&vault_id, &f.owner, &1_000u32, &10_000u64);
    f.env.ledger().with_mut(|l| l.timestamp = 400);

    let claimed = f.client.claim_with_bonus(&vault_id);

    // Base 750 plus a 75 bonus.
    assert_eq!(claimed, 825);
    assert_eq!(f.balance(&f.beneficiary), 825);
    assert_eq!(f.client.get_vault(&vault_id).unwrap().balance, 175);
}

#[test]
fn bonus_claim_splits_base_and_bonus_across_beneficiaries() {
    let f = setup_payout();
    let first = Address::generate(&f.env);
    let second = Address::generate(&f.env);
    let vault_id = f.released_vault(Some((&first, &second)));
    f.client
        .set_vesting_bonus(&vault_id, &f.owner, &1_000u32, &10_000u64);
    f.env.ledger().with_mut(|l| l.timestamp = 400);

    let claimed = f.client.claim_with_bonus(&vault_id);

    assert_eq!(claimed, 825);
    assert_eq!(f.balance(&first), 495, "60% of 825");
    assert_eq!(f.balance(&second), 330, "40% of 825");
}

#[test]
fn bonus_claim_falls_back_to_base_when_vault_cannot_cover_bonus() {
    let f = setup_payout();
    let vault_id = f.released_vault(None);
    // A 50% bonus (375) on base 750 needs 1,125, but only 1,000 is held.
    f.client
        .set_vesting_bonus(&vault_id, &f.owner, &5_000u32, &10_000u64);
    f.env.ledger().with_mut(|l| l.timestamp = 400);

    let claimed = f.client.claim_with_bonus(&vault_id);

    assert_eq!(claimed, 750, "bonus is dropped, base is still paid");
    assert_eq!(f.balance(&f.beneficiary), 750);
    assert_eq!(f.client.get_vault(&vault_id).unwrap().balance, 250);
}

#[test]
fn bonus_claim_fallback_splits_base_across_beneficiaries() {
    let f = setup_payout();
    let first = Address::generate(&f.env);
    let second = Address::generate(&f.env);
    let vault_id = f.released_vault(Some((&first, &second)));
    f.client
        .set_vesting_bonus(&vault_id, &f.owner, &5_000u32, &10_000u64);
    f.env.ledger().with_mut(|l| l.timestamp = 400);

    let claimed = f.client.claim_with_bonus(&vault_id);

    assert_eq!(claimed, 750);
    assert_eq!(f.balance(&first), 450, "60% of 750");
    assert_eq!(f.balance(&second), 300, "40% of 750");
}

/// Milestone vesting: 40% and 60% milestones over the vault's 1,000 balance.
/// Only the first milestone is fulfilled, so the claim pays 40% of the total.
fn setup_milestone_vault(f: &PayoutFixture, split: Option<(&Address, &Address)>) -> u64 {
    let vault_id = f
        .client
        .create_vault(&f.owner, &f.beneficiary, &100u64, &None);
    if let Some((first, second)) = split {
        f.client.set_beneficiaries(
            &vault_id,
            &f.owner,
            &vec![
                &f.env,
                BeneficiaryEntry {
                    address: first.clone(),
                    bps: 6_000,
                    minimum_threshold: 0,
                },
                BeneficiaryEntry {
                    address: second.clone(),
                    bps: 4_000,
                    minimum_threshold: 0,
                },
            ],
        );
    }
    f.client.deposit(&vault_id, &f.owner, &1_000i128);
    let oracle = Address::generate(&f.env);
    let milestones = vec![
        &f.env,
        MilestoneEntry {
            label: String::from_str(&f.env, "first"),
            target_value: 10,
            current_value: 0,
            bps: 4_000,
            is_fulfilled: false,
            claimed: false,
        },
        MilestoneEntry {
            label: String::from_str(&f.env, "second"),
            target_value: 20,
            current_value: 0,
            bps: 6_000,
            is_fulfilled: false,
            claimed: false,
        },
    ];
    f.client
        .set_milestone_vesting(&vault_id, &f.owner, &milestones, &oracle);
    f.env.ledger().with_mut(|l| l.timestamp = 200);
    f.client.trigger_release(&vault_id);
    f.client
        .report_milestone_progress(&vault_id, &vec![&f.env, 0u32], &vec![&f.env, 10i128]);
    vault_id
}

#[test]
fn milestone_claim_pays_fulfilled_share_to_single_beneficiary() {
    let f = setup_payout();
    let vault_id = setup_milestone_vault(&f, None);

    let claimed = f.client.claim_milestone_installments(&vault_id);

    assert_eq!(claimed, 400, "40% of 1,000 for the fulfilled milestone");
    assert_eq!(f.balance(&f.beneficiary), 400);
    assert_eq!(f.client.get_vault(&vault_id).unwrap().balance, 600);
}

#[test]
fn milestone_claim_splits_across_beneficiaries() {
    let f = setup_payout();
    let first = Address::generate(&f.env);
    let second = Address::generate(&f.env);
    let vault_id = setup_milestone_vault(&f, Some((&first, &second)));

    let claimed = f.client.claim_milestone_installments(&vault_id);

    assert_eq!(claimed, 400);
    assert_eq!(f.balance(&first), 240, "60% of 400");
    assert_eq!(f.balance(&second), 160, "40% of 400");
}
