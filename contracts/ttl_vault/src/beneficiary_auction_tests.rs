#![cfg(test)]

extern crate alloc;

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    vec, Address, Env,
};

fn setup_auction() -> (Env, Address, Address, u64, TtlVaultContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);
    let admin = Address::generate(&env);

    let token_admin = Address::generate(&env);
    let token_address = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();

    StellarAssetClient::new(&env, &token_address).mint(&owner, &1_000_000_000);

    let contract_address = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_address);
    client.initialize(&token_address, &admin);

    let client: TtlVaultContractClient<'static> = unsafe { core::mem::transmute(client) };

    let vault_id = client.create_vault(&owner, &beneficiary, &100u64, &None);
    client.deposit(&vault_id, &owner, &10_000_000);

    (env, owner, beneficiary, vault_id, client)
}

// ========== Beneficiary Auction Edge Cases ==========

#[test]
fn test_auction_timing_validation() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    // Before auction starts
    env.ledger().set_timestamp((start - 1) as u64);
    let bidder = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &bidder);
    let result = client.try_place_auction_bid(&vault_id, &bidder, &500_000i128, &5_000u32);
    assert!(result.is_err()); // Should fail - auction hasn't started

    // During auction
    env.ledger().set_timestamp((start + 10) as u64);
    fund_bidder(&env, &client, vault_id, &bidder);
    let result = client.try_place_auction_bid(&vault_id, &bidder, &500_000i128, &5_000u32);
    assert!(result.is_ok());

    // After auction ends
    env.ledger().set_timestamp((end + 1) as u64);
    let bidder2 = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &bidder2);
    let result = client.try_place_auction_bid(&vault_id, &bidder2, &500_000i128, &5_000u32);
    assert!(result.is_err()); // Should fail - auction ended
}

#[test]
fn test_auction_minimum_bid_enforcement() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    let minimum_bid = 1_000_000i128;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &minimum_bid);

    env.ledger().set_timestamp((start + 10) as u64);

    let bidder = Address::generate(&env);

    // Below minimum
    fund_bidder(&env, &client, vault_id, &bidder);
    let result = client.try_place_auction_bid(&vault_id, &bidder, &(minimum_bid - 1), &5_000u32);
    assert!(result.is_err());

    // At minimum
    fund_bidder(&env, &client, vault_id, &bidder);
    let result = client.try_place_auction_bid(&vault_id, &bidder, &minimum_bid, &5_000u32);
    assert!(result.is_ok());

    // Above minimum
    let bidder2 = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &bidder2);
    let result =
        client.try_place_auction_bid(&vault_id, &bidder2, &(minimum_bid + 100_000), &5_000u32);
    assert!(result.is_ok());
}

#[test]
fn test_auction_winner_selection() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);

    let bidder1 = Address::generate(&env);
    let bidder2 = Address::generate(&env);
    let bidder3 = Address::generate(&env);

    fund_bidder(&env, &client, vault_id, &bidder1);
    client.place_auction_bid(&vault_id, &bidder1, &200_000i128, &3_000u32);
    fund_bidder(&env, &client, vault_id, &bidder2);
    client.place_auction_bid(&vault_id, &bidder2, &900_000i128, &7_000u32); // Highest
    fund_bidder(&env, &client, vault_id, &bidder3);
    client.place_auction_bid(&vault_id, &bidder3, &400_000i128, &4_000u32);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert!(auction.finalized);
    assert_eq!(auction.winner, Some(bidder2));
}

#[test]
fn test_auction_with_no_bids() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((end + 1) as u64);
    let result = client.try_finalize_beneficiary_auction(&vault_id);

    assert!(result.is_ok());
    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert!(auction.finalized);
    assert_eq!(auction.winner, None);
}

#[test]
fn test_auction_allocation_tracking() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    let allocation = 5_000u32; // 50%

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &allocation, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);

    let bidder = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &bidder);
    client.place_auction_bid(&vault_id, &bidder, &500_000i128, &allocation);

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert_eq!(auction.total_allocation_bps, allocation);

    let bid = auction.bids.get(0).unwrap();
    assert_eq!(bid.desired_allocation_bps, allocation);
}

#[test]
fn test_auction_multiple_rounds() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;

    // First auction
    let start1 = now + 100;
    let end1 = start1 + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start1, &end1, &10_000u32, &100_000i128);

    // Can't create second auction for same vault
    let result = client.try_create_beneficiary_auction(
        &vault_id,
        &owner,
        &(end1 + 100),
        &(end1 + 700_800u64),
        &10_000u32,
        &100_000i128,
    );

    assert!(result.is_err());
}

#[test]
fn test_auction_bid_ordering() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);

    let mut bidders = vec![&env];
    let mut bids = vec![&env];

    // Place 5 bids in random order
    for i in 0..5 {
        let bidder = Address::generate(&env);
        let amount = 300_000i128 + (i as i128 * 100_000i128);
        fund_bidder(&env, &client, vault_id, &bidder);
        client.place_auction_bid(&vault_id, &bidder, &amount, &2_000u32);
        bidders.push_back(bidder);
        bids.push_back(amount);
    }

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert_eq!(auction.bids.len(), 5);

    // Verify all bids recorded
    for i in 0..5 {
        let bid = auction.bids.get(i).unwrap();
        assert_eq!(bid.bidder, bidders.get(i).unwrap());
        assert_eq!(bid.bid_amount, bids.get(i).unwrap());
    }
}

#[test]
fn test_auction_bid_timestamp_recorded() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);

    let bidder = Address::generate(&env);
    let bid_timestamp = (start + 10) as u64;

    fund_bidder(&env, &client, vault_id, &bidder);
    client.place_auction_bid(&vault_id, &bidder, &500_000i128, &5_000u32);

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    let bid = auction.bids.get(0).unwrap();

    assert_eq!(bid.bid_timestamp, bid_timestamp);
}

#[test]
fn test_auction_same_bidder_multiple_bids() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);

    let bidder = Address::generate(&env);

    // Same bidder places multiple bids
    fund_bidder(&env, &client, vault_id, &bidder);
    client.place_auction_bid(&vault_id, &bidder, &300_000i128, &3_000u32);
    fund_bidder(&env, &client, vault_id, &bidder);
    client.place_auction_bid(&vault_id, &bidder, &700_000i128, &7_000u32); // Increase bid

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert_eq!(auction.bids.len(), 2);

    let bid1 = auction.bids.get(0).unwrap();
    let bid2 = auction.bids.get(1).unwrap();

    assert_eq!(bid1.bidder, bidder);
    assert_eq!(bid2.bidder, bidder);
    assert_eq!(bid1.bid_amount, 300_000i128);
    assert_eq!(bid2.bid_amount, 700_000i128);
}

#[test]
fn test_auction_large_allocation_percentages() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    // 100% allocation
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);

    let bidder = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &bidder);
    let result = client.try_place_auction_bid(&vault_id, &bidder, &500_000i128, &10_000u32);

    assert!(result.is_ok());

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    let bid = auction.bids.get(0).unwrap();
    assert_eq!(bid.desired_allocation_bps, 10_000u32);
}

#[test]
fn test_auction_nonexistent_vault() {
    let (env, owner, _, _, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    let nonexistent_vault = 9999u64;
    let result = client.try_create_beneficiary_auction(
        &nonexistent_vault,
        &owner,
        &start,
        &end,
        &10_000u32,
        &100_000i128,
    );

    assert!(result.is_err());
}

#[test]
fn test_auction_finalization_timing() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    // Try to finalize before end time
    env.ledger().set_timestamp((end - 1) as u64);
    let result = client.try_finalize_beneficiary_auction(&vault_id);
    assert!(result.is_err());

    // At end time boundary: the auction end is inclusive, so finalization succeeds.
    env.ledger().set_timestamp(end as u64);
    let result = client.try_finalize_beneficiary_auction(&vault_id);
    assert!(result.is_ok());
}

/// Mints enough of the vault's token to a bidder to cover any test bid, since
/// `place_auction_bid` escrows the bid amount from the bidder.
fn fund_bidder(
    env: &Env,
    client: &TtlVaultContractClient<'static>,
    vault_id: u64,
    bidder: &Address,
) {
    let token = client.get_vault(&vault_id).unwrap().token_address;
    StellarAssetClient::new(env, &token).mint(bidder, &1_000_000_000_000i128);
}

// ========== Issue #1067: equal bids break ties toward the earliest bid ==========

#[test]
fn test_auction_equal_bids_earliest_wins() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);

    let early = Address::generate(&env);
    let late = Address::generate(&env);
    let lower = Address::generate(&env);

    fund_bidder(&env, &client, vault_id, &early);
    client.place_auction_bid(&vault_id, &early, &900_000i128, &5_000u32);
    fund_bidder(&env, &client, vault_id, &lower);
    client.place_auction_bid(&vault_id, &lower, &400_000i128, &5_000u32);
    fund_bidder(&env, &client, vault_id, &late);
    client.place_auction_bid(&vault_id, &late, &900_000i128, &5_000u32);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert_eq!(auction.winner, Some(early));
}

// ========== Issue #1068: finalisation is one-shot ==========

#[test]
fn test_auction_second_finalize_is_rejected() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let first = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &first);
    client.place_auction_bid(&vault_id, &first, &500_000i128, &5_000u32);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);
    let finalized_once = client.get_beneficiary_auction(&vault_id).unwrap();

    // A second call is rejected and leaves the stored result untouched.
    let err = client
        .try_finalize_beneficiary_auction(&vault_id)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::AuctionAlreadyFinalized);

    let finalized_twice = client.get_beneficiary_auction(&vault_id).unwrap();
    assert!(finalized_twice.finalized);
    assert_eq!(finalized_twice.winner, Some(first));
    assert_eq!(finalized_twice.winner, finalized_once.winner);
}

#[test]
fn test_auction_empty_finalize_is_also_one_shot() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let err = client
        .try_finalize_beneficiary_auction(&vault_id)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::AuctionAlreadyFinalized);
}

// ========== Issue #1069: the auction winner is applied to beneficiary allocations ==========

fn bps_of(vault: &Vault, who: &Address) -> Option<u32> {
    vault
        .beneficiaries
        .iter()
        .find(|e| e.address == *who)
        .map(|e| e.bps)
}

fn total_bps(vault: &Vault) -> u32 {
    vault.beneficiaries.iter().map(|e| e.bps).sum()
}

#[test]
fn test_auction_winner_takes_share_from_primary_beneficiary() {
    let (env, owner, primary, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;

    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &3_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let winner = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &winner);
    client.place_auction_bid(&vault_id, &winner, &500_000i128, &3_000u32);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let vault = client.get_vault(&vault_id).unwrap();
    assert_eq!(bps_of(&vault, &winner), Some(3_000));
    assert_eq!(bps_of(&vault, &primary), Some(7_000));
    assert_eq!(total_bps(&vault), 10_000);
}

#[test]
fn test_auction_winner_scales_existing_split_and_gives_rounding_to_winner() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let a = Address::generate(&env);
    let b = Address::generate(&env);
    let c = Address::generate(&env);
    client.set_beneficiaries(
        &vault_id,
        &owner,
        &vec![
            &env,
            BeneficiaryEntry {
                address: a.clone(),
                bps: 3_333,
                minimum_threshold: 0,
            },
            BeneficiaryEntry {
                address: b.clone(),
                bps: 3_333,
                minimum_threshold: 0,
            },
            BeneficiaryEntry {
                address: c.clone(),
                bps: 3_334,
                minimum_threshold: 0,
            },
        ],
    );

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &1_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let winner = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &winner);
    client.place_auction_bid(&vault_id, &winner, &500_000i128, &1_000u32);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    // Retained 9_000 bps split by floor: 2_999 + 2_999 + 3_000 = 8_998, so the
    // 2 bps of rounding dust join the winner's 1_000 bps.
    let vault = client.get_vault(&vault_id).unwrap();
    assert_eq!(bps_of(&vault, &a), Some(2_999));
    assert_eq!(bps_of(&vault, &b), Some(2_999));
    assert_eq!(bps_of(&vault, &c), Some(3_000));
    assert_eq!(bps_of(&vault, &winner), Some(1_002));
    assert_eq!(total_bps(&vault), 10_000);
    assert_eq!(vault.beneficiaries.len(), 4);
}

#[test]
fn test_auction_winner_already_beneficiary_is_merged() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let winner = Address::generate(&env);
    let other = Address::generate(&env);
    client.set_beneficiaries(
        &vault_id,
        &owner,
        &vec![
            &env,
            BeneficiaryEntry {
                address: winner.clone(),
                bps: 5_000,
                minimum_threshold: 0,
            },
            BeneficiaryEntry {
                address: other.clone(),
                bps: 5_000,
                minimum_threshold: 0,
            },
        ],
    );

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &2_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    fund_bidder(&env, &client, vault_id, &winner);
    client.place_auction_bid(&vault_id, &winner, &500_000i128, &2_000u32);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let vault = client.get_vault(&vault_id).unwrap();
    assert_eq!(vault.beneficiaries.len(), 2);
    assert_eq!(bps_of(&vault, &winner), Some(6_000)); // 4_000 retained + 2_000 won
    assert_eq!(bps_of(&vault, &other), Some(4_000));
    assert_eq!(total_bps(&vault), 10_000);
}

#[test]
fn test_auction_full_allocation_replaces_split() {
    let (env, owner, primary, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &10_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let winner = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &winner);
    client.place_auction_bid(&vault_id, &winner, &500_000i128, &10_000u32);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let vault = client.get_vault(&vault_id).unwrap();
    assert_eq!(vault.beneficiaries.len(), 1);
    assert_eq!(bps_of(&vault, &winner), Some(10_000));
    assert_eq!(bps_of(&vault, &primary), None);
}

#[test]
fn test_auction_without_bids_leaves_split_unchanged() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &5_000u32, &100_000i128);

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let vault = client.get_vault(&vault_id).unwrap();
    assert!(vault.beneficiaries.is_empty());
}

#[test]
fn test_auction_owner_bid_is_rejected() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &5_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let err = client
        .try_place_auction_bid(&vault_id, &owner, &500_000i128, &5_000u32)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::InvalidBeneficiary);
}

#[test]
fn test_auction_finalize_after_release_is_rejected() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &3_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let winner = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &winner);
    client.place_auction_bid(&vault_id, &winner, &500_000i128, &3_000u32);

    // Release the vault (expiry) before the auction is finalised.
    env.ledger().set_timestamp((end + 1) as u64);
    client.trigger_release(&vault_id);

    let err = client
        .try_finalize_beneficiary_auction(&vault_id)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::AlreadyReleased);

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert!(!auction.finalized);
    assert_eq!(auction.winner, None);
}

// ========== Issue #1070: bounded bid count per auction ==========

#[test]
fn test_auction_bid_cap_default_is_100() {
    let (_env, _owner, _, _vault_id, client) = setup_auction();
    assert_eq!(client.get_max_auction_bids(), 100u32);
}

#[test]
fn test_auction_bid_cap_rejects_bids_over_limit() {
    let (env, owner, _, vault_id, client) = setup_auction();

    client.set_max_auction_bids(&2u32);
    assert_eq!(client.get_max_auction_bids(), 2u32);

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &3_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    let b3 = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &b1);
    client.place_auction_bid(&vault_id, &b1, &200_000i128, &3_000u32);
    fund_bidder(&env, &client, vault_id, &b2);
    client.place_auction_bid(&vault_id, &b2, &900_000i128, &3_000u32);

    let err = client
        .try_place_auction_bid(&vault_id, &b3, &9_000_000i128, &3_000u32)
        .unwrap_err()
        .unwrap();
    assert_eq!(err, ContractError::AuctionBidLimitReached);

    // The rejected bid is not recorded.
    let bids = client.get_beneficiary_auction_bids(&vault_id);
    assert_eq!(bids.len(), 2);
}

#[test]
fn test_auction_bid_cap_still_allows_finalization_with_highest_capped_bid() {
    let (env, owner, _, vault_id, client) = setup_auction();

    client.set_max_auction_bids(&2u32);

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &3_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let low = Address::generate(&env);
    let high = Address::generate(&env);
    let late_high = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &low);
    client.place_auction_bid(&vault_id, &low, &200_000i128, &3_000u32);
    fund_bidder(&env, &client, vault_id, &high);
    client.place_auction_bid(&vault_id, &high, &900_000i128, &3_000u32);
    assert!(client
        .try_place_auction_bid(&vault_id, &late_high, &9_000_000i128, &3_000u32)
        .is_err());

    env.ledger().set_timestamp((end + 1) as u64);
    client.finalize_beneficiary_auction(&vault_id);

    let auction = client.get_beneficiary_auction(&vault_id).unwrap();
    assert!(auction.finalized);
    assert_eq!(auction.winner, Some(high.clone()));

    let vault = client.get_vault(&vault_id).unwrap();
    assert_eq!(bps_of(&vault, &high), Some(3_000));
}

#[test]
fn test_auction_bid_cap_lowered_mid_auction_keeps_existing_bids() {
    let (env, owner, _, vault_id, client) = setup_auction();

    let now = env.ledger().timestamp() as u64;
    let start = now + 100;
    let end = start + 604_800u64;
    client.create_beneficiary_auction(&vault_id, &owner, &start, &end, &3_000u32, &100_000i128);

    env.ledger().set_timestamp((start + 10) as u64);
    let b1 = Address::generate(&env);
    let b2 = Address::generate(&env);
    fund_bidder(&env, &client, vault_id, &b1);
    client.place_auction_bid(&vault_id, &b1, &200_000i128, &3_000u32);
    fund_bidder(&env, &client, vault_id, &b2);
    client.place_auction_bid(&vault_id, &b2, &300_000i128, &3_000u32);

    // Lowering the cap below the current count only blocks new bids.
    client.set_max_auction_bids(&1u32);
    assert_eq!(client.get_beneficiary_auction_bids(&vault_id).len(), 2);
    let b3 = Address::generate(&env);
    assert!(client
        .try_place_auction_bid(&vault_id, &b3, &400_000i128, &3_000u32)
        .is_err());
}

#[test]
fn test_auction_bid_cap_zero_is_rejected() {
    let (_env, _owner, _, _vault_id, client) = setup_auction();
    let err = client.try_set_max_auction_bids(&0u32).unwrap_err().unwrap();
    assert_eq!(err, ContractError::InvalidAmount);
    assert_eq!(client.get_max_auction_bids(), 100u32);
}
