#![cfg(test)]

extern crate alloc;

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    Address, Env,
};

const AUCTION_START: u64 = 100;
const AUCTION_END: u64 = AUCTION_START + 604_800;

struct AuctionFixture {
    env: Env,
    owner: Address,
    token: Address,
    vault_id: u64,
    client: TtlVaultContractClient<'static>,
    /// Contract token balance before any bids; the vault deposit lives here too.
    escrow_base: i128,
}

fn setup_escrow_auction(minimum_bid: i128) -> AuctionFixture {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let admin = Address::generate(&env);
    let token_admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();

    StellarAssetClient::new(&env, &token).mint(&owner, &1_000_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token, &admin);
    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };

    let vault_id = client.create_vault(&owner, &beneficiary, &100u64, &None);
    client.deposit(&vault_id, &owner, &10_000_000i128);
    client.create_beneficiary_auction(
        &vault_id,
        &owner,
        &AUCTION_START,
        &AUCTION_END,
        &10_000u32,
        &minimum_bid,
    );

    let escrow_base = balance_of(&env, &token, &client.address);

    AuctionFixture {
        env,
        owner,
        token,
        vault_id,
        client,
        escrow_base,
    }
}

fn fund(fixture: &AuctionFixture, who: &Address, amount: i128) {
    StellarAssetClient::new(&fixture.env, &fixture.token).mint(who, &amount);
}

fn balance_of(env: &Env, token: &Address, who: &Address) -> i128 {
    TokenClient::new(env, token).balance(who)
}

fn balance(fixture: &AuctionFixture, who: &Address) -> i128 {
    balance_of(&fixture.env, &fixture.token, who)
}

/// Bid escrow held by the contract, excluding the vault's own deposit.
fn escrow(fixture: &AuctionFixture) -> i128 {
    balance(fixture, &fixture.client.address) - fixture.escrow_base
}

fn set_time_in_auction(fixture: &AuctionFixture) {
    fixture.env.ledger().set_timestamp(AUCTION_START + 10);
}

// ── Issue #1065: escrow bid funds at placement ──────────────────────────────

#[test]
fn bid_transfers_bid_amount_into_contract_escrow() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let bidder = Address::generate(&f.env);
    fund(&f, &bidder, 1_000_000);

    f.client
        .place_auction_bid(&f.vault_id, &bidder, &400_000i128, &5_000u32);

    assert_eq!(balance(&f, &bidder), 600_000);
    assert_eq!(escrow(&f), 400_000);
}

#[test]
fn bid_beyond_bidder_balance_is_rejected_and_not_recorded() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let bidder = Address::generate(&f.env);
    fund(&f, &bidder, 100_000);

    let result = f
        .client
        .try_place_auction_bid(&f.vault_id, &bidder, &500_000i128, &5_000u32);
    assert!(result.is_err());

    assert_eq!(balance(&f, &bidder), 100_000);
    assert_eq!(f.client.get_beneficiary_auction_bids(&f.vault_id).len(), 0);
}

#[test]
fn non_positive_bid_is_rejected() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let bidder = Address::generate(&f.env);

    let zero = f
        .client
        .try_place_auction_bid(&f.vault_id, &bidder, &0i128, &5_000u32);
    assert_eq!(zero.unwrap_err().unwrap(), ContractError::InvalidAmount);

    let negative = f
        .client
        .try_place_auction_bid(&f.vault_id, &bidder, &-1i128, &5_000u32);
    assert_eq!(negative.unwrap_err().unwrap(), ContractError::InvalidAmount);
}

// ── Settlement at finalization ──────────────────────────────────────────────

#[test]
fn finalize_pays_winner_to_owner_and_refunds_losers() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let loser = Address::generate(&f.env);
    let winner = Address::generate(&f.env);
    fund(&f, &loser, 300_000);
    fund(&f, &winner, 900_000);

    f.client
        .place_auction_bid(&f.vault_id, &loser, &200_000i128, &3_000u32);
    f.client
        .place_auction_bid(&f.vault_id, &winner, &900_000i128, &7_000u32);
    assert_eq!(escrow(&f), 1_100_000);

    f.env.ledger().set_timestamp(AUCTION_END);
    let owner_before = balance(&f, &f.owner);
    f.client.finalize_beneficiary_auction(&f.vault_id);

    assert_eq!(
        balance(&f, &loser),
        300_000,
        "loser must be refunded in full"
    );
    assert_eq!(
        balance(&f, &winner),
        0,
        "winner's bid is paid, not refunded"
    );
    assert_eq!(balance(&f, &f.owner), owner_before + 900_000);
    assert_eq!(escrow(&f), 0, "escrow must be fully settled");
}

#[test]
fn finalize_refunds_every_losing_bid_from_the_same_bidder() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let multi = Address::generate(&f.env);
    let other = Address::generate(&f.env);
    fund(&f, &multi, 1_000_000);
    fund(&f, &other, 1_000_000);

    f.client
        .place_auction_bid(&f.vault_id, &multi, &300_000i128, &3_000u32);
    f.client
        .place_auction_bid(&f.vault_id, &other, &500_000i128, &5_000u32);
    f.client
        .place_auction_bid(&f.vault_id, &multi, &700_000i128, &7_000u32);

    f.env.ledger().set_timestamp(AUCTION_END);
    f.client.finalize_beneficiary_auction(&f.vault_id);

    // `multi` escrowed 1,000k in total. Its 700k winning bid goes to the owner,
    // so only the 300k losing bid comes back: 300k is left in its wallet.
    assert_eq!(balance(&f, &multi), 300_000);
    // `other` escrowed 500k and is a loser, so all of it is refunded.
    assert_eq!(balance(&f, &other), 1_000_000);
}

#[test]
fn finalize_with_no_bids_moves_no_funds() {
    let f = setup_escrow_auction(0);
    f.env.ledger().set_timestamp(AUCTION_END);
    f.client.finalize_beneficiary_auction(&f.vault_id);
    assert_eq!(escrow(&f), 0);
}

#[test]
fn finalize_twice_is_rejected_and_does_not_pay_again() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let bidder = Address::generate(&f.env);
    fund(&f, &bidder, 500_000);
    f.client
        .place_auction_bid(&f.vault_id, &bidder, &500_000i128, &5_000u32);

    f.env.ledger().set_timestamp(AUCTION_END);
    f.client.finalize_beneficiary_auction(&f.vault_id);
    let owner_after_first = balance(&f, &f.owner);

    let second = f.client.try_finalize_beneficiary_auction(&f.vault_id);
    assert_eq!(
        second.unwrap_err().unwrap(),
        ContractError::AuctionAlreadyFinalized
    );
    assert_eq!(balance(&f, &f.owner), owner_after_first);
}

// ── Issue #1066: bound desired_allocation_bps ───────────────────────────────

#[test]
fn allocation_bps_rejects_zero_and_above_10000() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let bidder = Address::generate(&f.env);
    fund(&f, &bidder, 1_000_000);

    let zero = f
        .client
        .try_place_auction_bid(&f.vault_id, &bidder, &100_000i128, &0u32);
    assert_eq!(zero.unwrap_err().unwrap(), ContractError::InvalidBps);

    let above = f
        .client
        .try_place_auction_bid(&f.vault_id, &bidder, &100_000i128, &10_001u32);
    assert_eq!(above.unwrap_err().unwrap(), ContractError::InvalidBps);

    // Rejected bids must not move funds or leave a record.
    assert_eq!(balance(&f, &bidder), 1_000_000);
    assert_eq!(f.client.get_beneficiary_auction_bids(&f.vault_id).len(), 0);
}

#[test]
fn allocation_bps_accepts_boundary_values_1_and_10000() {
    let f = setup_escrow_auction(0);
    set_time_in_auction(&f);
    let bidder = Address::generate(&f.env);
    fund(&f, &bidder, 1_000_000);

    f.client
        .place_auction_bid(&f.vault_id, &bidder, &100_000i128, &1u32);
    f.client
        .place_auction_bid(&f.vault_id, &bidder, &200_000i128, &10_000u32);

    assert_eq!(f.client.get_beneficiary_auction_bids(&f.vault_id).len(), 2);
}
