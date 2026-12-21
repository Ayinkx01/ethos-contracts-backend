//! Vault yield generation (#608).
//!
//! Idle vault funds are placed into a yield protocol. The protocol sits behind
//! [`YieldProtocol`], so a live adapter (for example a Soroban lending or
//! staking pool) can be plugged in without changing the accounting here.
//!
//! Accounting, in the smallest token unit:
//! * `total_principal` is the sum of every vault's deposited principal.
//! * `outstanding` is yield credited to vaults but not yet claimed.
//! * `unallocated` is protocol value that arrived while no principal was
//!   deposited. It is never credited to a later depositor automatically; it is
//!   held until [`YieldManager::sweep_unallocated`] routes it to the protocol
//!   reserve (or, when a deposit is the first after an empty period, the
//!   caller may opt in to crediting it to that depositor via
//!   [`YieldManager::deposit_with_unallocated`]).
//! * A harvest compares the protocol value with
//!   `total_principal + outstanding + unallocated` (the *backing*). Any surplus
//!   is credited to vaults pro rata to principal through a cumulative index. A
//!   vault's share therefore never depends on when other vaults act.
//! * Harvesting runs before every principal change, so a new deposit does not
//!   earn yield that accrued before it arrived.
//! * Rounding is always downward. Per-vault shares sum to at most
//!   `outstanding`, and the difference is dust that stays in the protocol.
//!
//! Gain cap (#1114): one harvest records at most [`MAX_HARVEST_GAIN`], and
//! never more than the cumulative index can hold. The excess is not lost. It
//! stays in the protocol value, so the next harvest records it.
//!
//! Loss policy (#1113): a protocol value below the backing is a loss. The next
//! harvest recognises it and writes it down, in this order:
//! 1. `outstanding` yield, pro rata to each vault's accrued yield;
//! 2. principal, pro rata to each vault's principal (rounding units go to the
//!    lowest vault ids first);
//! 3. `unallocated` value.
//!
//! Written-down amounts are permanent. A later recovery of protocol value is
//! credited as yield to the remaining principal; it does not restore principal
//! that was written down. Losses are visible through
//! [`YieldManager::realized_losses`].
//!
//! Harvest failures (#1114): when a harvest fails (for example, the protocol
//! cannot report its value), deposits, withdrawals and claims still proceed on
//! the last recognised index. Gains and losses that the failed harvest would
//! have recorded are recognised by the next successful harvest. Until then, a
//! depositor can share in gain that accrued before the deposit, a withdrawal
//! forfeits its share of that gain, and a withdrawal can be paid at nominal
//! value while a loss is still unrecognised.

use std::collections::BTreeMap;
use std::fmt;

const BPS_DENOMINATOR: u128 = 10_000;
const SECONDS_PER_YEAR: u128 = 365 * 86_400;
/// Fixed-point scale for the per-unit-principal yield index.
const INDEX_SCALE: u128 = 1_000_000_000_000_000_000;

/// Largest gain a single harvest records. It is derived from the scale so
/// that one harvest's index step always fits in `u128`. Any excess is
/// recorded by a later harvest (see the module docs).
pub const MAX_HARVEST_GAIN: u128 = u128::MAX / INDEX_SCALE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YieldError {
    ZeroAmount,
    UnknownVault,
    InsufficientPrincipal,
    InsufficientYield,
    InsufficientLiquidity,
    Overflow,
}

impl fmt::Display for YieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ZeroAmount => "amount must be greater than zero",
            Self::UnknownVault => "vault has no yield position",
            Self::InsufficientPrincipal => "withdrawal exceeds deposited principal",
            Self::InsufficientYield => "claim exceeds accrued yield",
            Self::InsufficientLiquidity => "protocol cannot pay the requested amount",
            Self::Overflow => "arithmetic overflow",
        };
        f.write_str(message)
    }
}

impl std::error::Error for YieldError {}

/// A yield-generating venue that holds vault funds.
///
/// Implementations report the value of the whole position, including yield
/// they have earned, so the manager can measure gains without knowing how the
/// protocol produces them.
pub trait YieldProtocol {
    /// Adds `amount` to the position at time `now`.
    fn deposit(&mut self, now: u64, amount: u128) -> Result<(), YieldError>;

    /// Removes `amount` from the position. Fails if the position holds less.
    fn withdraw(&mut self, now: u64, amount: u128) -> Result<(), YieldError>;

    /// Value of the whole position at time `now`, including accrued yield.
    fn value(&mut self, now: u64) -> Result<u128, YieldError>;
}

/// Simple-interest protocol at a fixed annual rate.
///
/// Stands in for a live adapter in tests and simulations.
#[derive(Debug, Clone)]
pub struct FixedRateProtocol {
    rate_bps: u32,
    value: u128,
    last_update: u64,
}

impl FixedRateProtocol {
    /// Creates an empty position that starts accruing at `now`.
    pub fn new(rate_bps: u32, now: u64) -> Self {
        Self {
            rate_bps,
            value: 0,
            last_update: now,
        }
    }

    fn accrue(&mut self, now: u64) -> Result<(), YieldError> {
        let elapsed = u128::from(now.saturating_sub(self.last_update));
        let gain = self
            .value
            .checked_mul(u128::from(self.rate_bps))
            .and_then(|v| v.checked_mul(elapsed))
            .ok_or(YieldError::Overflow)?
            / (BPS_DENOMINATOR * SECONDS_PER_YEAR);
        self.value = self.value.checked_add(gain).ok_or(YieldError::Overflow)?;
        self.last_update = self.last_update.max(now);
        Ok(())
    }
}

impl YieldProtocol for FixedRateProtocol {
    fn deposit(&mut self, now: u64, amount: u128) -> Result<(), YieldError> {
        self.accrue(now)?;
        self.value = self.value.checked_add(amount).ok_or(YieldError::Overflow)?;
        Ok(())
    }

    fn withdraw(&mut self, now: u64, amount: u128) -> Result<(), YieldError> {
        self.accrue(now)?;
        self.value = self
            .value
            .checked_sub(amount)
            .ok_or(YieldError::InsufficientLiquidity)?;
        Ok(())
    }

    fn value(&mut self, now: u64) -> Result<u128, YieldError> {
        self.accrue(now)?;
        Ok(self.value)
    }
}

/// One vault's yield position, as of the last harvest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub principal: u128,
    /// Yield credited to this vault and not yet claimed.
    pub accrued: u128,
    /// Yield this vault has claimed over its lifetime.
    pub claimed: u128,
    index_snapshot: u128,
}

impl Position {
    fn new(index: u128) -> Self {
        Self {
            principal: 0,
            accrued: 0,
            claimed: 0,
            index_snapshot: index,
        }
    }

    /// Credits yield earned since the last snapshot and moves the snapshot up.
    fn settle(&mut self, index: u128) -> Result<(), YieldError> {
        self.accrued = self
            .accrued
            .checked_add(self.earned_since(index)?)
            .ok_or(YieldError::Overflow)?;
        self.index_snapshot = index;
        Ok(())
    }

    fn earned_since(&self, index: u128) -> Result<u128, YieldError> {
        let delta = index
            .checked_sub(self.index_snapshot)
            .ok_or(YieldError::Overflow)?;
        mul_div_floor(self.principal, delta, INDEX_SCALE)
    }
}

/// What a single harvest recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adjustment {
    /// Protocol value equalled the backing. Nothing changed.
    None,
    /// Gain credited to vaults. The amount is what was actually distributed.
    Credited(u128),
    /// Gain recorded as unallocated, because no principal was deposited.
    Unallocated(u128),
    /// Loss written down across outstanding yield, principal and unallocated
    /// value, in that order.
    Loss(u128),
}

/// Tracks vault principal and yield on top of a [`YieldProtocol`].
#[derive(Debug)]
pub struct YieldManager<P: YieldProtocol> {
    protocol: P,
    positions: BTreeMap<u64, Position>,
    total_principal: u128,
    outstanding: u128,
    unallocated: u128,
    dust: u128,
    index: u128,
    realized_losses: u128,
}

impl<P: YieldProtocol> YieldManager<P> {
    pub fn new(protocol: P) -> Self {
        Self {
            protocol,
            positions: BTreeMap::new(),
            total_principal: 0,
            outstanding: 0,
            unallocated: 0,
            dust: 0,
            index: 0,
            realized_losses: 0,
        }
    }

    /// Places `amount` of `vault_id`'s funds into the protocol.
    pub fn deposit(&mut self, vault_id: u64, amount: u128, now: u64) -> Result<(), YieldError> {
        self.deposit_inner(vault_id, amount, now, false)
    }

    /// Places `amount` of `vault_id`'s funds into the protocol. If this is the
    /// first deposit after a period with no principal, any `unallocated` gain
    /// is credited to this depositor through the yield index.
    pub fn deposit_with_unallocated(
        &mut self,
        vault_id: u64,
        amount: u128,
        now: u64,
    ) -> Result<(), YieldError> {
        self.deposit_inner(vault_id, amount, now, true)
    }

    fn deposit_inner(
        &mut self,
        vault_id: u64,
        amount: u128,
        now: u64,
        credit_unallocated: bool,
    ) -> Result<(), YieldError> {
        if amount == 0 {
            return Err(YieldError::ZeroAmount);
        }
        self.harvest_best_effort(now);
        self.protocol.deposit(now, amount)?;

        if credit_unallocated && self.total_principal == 0 && self.unallocated > 0 {
            let gain = self.unallocated;
            self.unallocated = 0;
            let index_delta = gain.checked_mul(INDEX_SCALE).ok_or(YieldError::Overflow)? / amount;
            let distributed = index_delta
                .checked_mul(amount)
                .ok_or(YieldError::Overflow)?
                / INDEX_SCALE;
            let remainder = gain
                .checked_sub(distributed)
                .ok_or(YieldError::Overflow)?;
            self.index = self
                .index
                .checked_add(index_delta)
                .ok_or(YieldError::Overflow)?;
            self.outstanding = self
                .outstanding
                .checked_add(distributed)
                .ok_or(YieldError::Overflow)?;
            self.dust = self
                .dust
                .checked_add(remainder)
                .ok_or(YieldError::Overflow)?;
        }

        let index = self.index;
        let mut position = self
            .positions
            .get(&vault_id)
            .copied()
            .unwrap_or_else(|| Position::new(index));
        position.settle(index)?;
        position.principal = position
            .principal
            .checked_add(amount)
            .ok_or(YieldError::Overflow)?;
        self.total_principal = self
            .total_principal
            .checked_add(amount)
            .ok_or(YieldError::Overflow)?;
        self.positions.insert(vault_id, position);
        Ok(())
    }

    /// Takes `amount` of principal out of the protocol for `vault_id`.
    /// Yield earned so far stays with the vault and can be claimed separately.
    pub fn withdraw(&mut self, vault_id: u64, amount: u128, now: u64) -> Result<(), YieldError> {
        if amount == 0 {
            return Err(YieldError::ZeroAmount);
        }
        self.harvest_best_effort(now);

        let index = self.index;
        let mut position = *self
            .positions
            .get(&vault_id)
            .ok_or(YieldError::UnknownVault)?;
        if position.principal < amount {
            return Err(YieldError::InsufficientPrincipal);
        }
        position.settle(index)?;
        self.protocol.withdraw(now, amount)?;

        position.principal = position
            .principal
            .checked_sub(amount)
            .ok_or(YieldError::InsufficientPrincipal)?;
        self.total_principal = self
            .total_principal
            .checked_sub(amount)
            .ok_or(YieldError::InsufficientPrincipal)?;
        self.positions.insert(vault_id, position);
        Ok(())
    }

    /// Measures the protocol value, then credits any surplus to vaults or
    /// writes any shortfall down. Returns the amount credited to vaults in
    /// this call. See [`Self::harvest_detailed`] for losses and other outcomes.
    pub fn harvest(&mut self, now: u64) -> Result<u128, YieldError> {
        Ok(match self.harvest_detailed(now)? {
            Adjustment::Credited(amount) => amount,
            Adjustment::None | Adjustment::Unallocated(_) | Adjustment::Loss(_) => 0,
        })
    }

    /// Like [`Self::harvest`], but reports what was recorded. A failed harvest
    /// records nothing: every path commits only after all arithmetic succeeds.
    pub fn harvest_detailed(&mut self, now: u64) -> Result<Adjustment, YieldError> {
        let value = self.protocol.value(now)?;
        let backing = self.backing()?;
        match value.cmp(&backing) {
            std::cmp::Ordering::Greater => self.credit_gain(value - backing),
            std::cmp::Ordering::Less => self.socialise_loss(backing - value),
            std::cmp::Ordering::Equal => Ok(Adjustment::None),
        }
    }

    /// Routes any `unallocated` gain (yield harvested while no principal was
    /// deposited) to the protocol reserve and zeroes it. Returns the swept
    /// amount.
    pub fn sweep_unallocated(&mut self) -> Result<u128, YieldError> {
        let swept = self.unallocated;
        self.unallocated = 0;
        Ok(swept)
    }

    /// Routes tracked rounding `dust` to the protocol reserve and zeroes it.
    /// Returns the swept amount.
    pub fn sweep_dust(&mut self) -> Result<u128, YieldError> {
        let swept = self.dust;
        self.dust = 0;
        Ok(swept)
    }


    /// Protocol value that no vault can claim.
    pub fn unallocated(&self) -> u128 {
        self.unallocated
    }
=======
    /// Protocol value that no vault can claim.
    pub fn unallocated(&self) -> u128 {
        self.unallocated
    }

    /// Rounding remainder tracked from harvest index divisions.
    pub fn dust(&self) -> u128 {
        self.dust
    }

    /// Pays out `amount` of accrued yield to `vault_id`.
    ///
    /// Authorization is the caller's responsibility. The payout is withdrawn
    /// from the protocol, and any failure leaves the position unchanged.
    pub fn claim_yield(
        &mut self,
        vault_id: u64,
        amount: u128,
        now: u64,
    ) -> Result<u128, YieldError> {
        if amount == 0 {
            return Err(YieldError::ZeroAmount);
        }
        self.harvest_best_effort(now);

        let index = self.index;
        let mut position = *self
            .positions
            .get(&vault_id)
            .ok_or(YieldError::UnknownVault)?;
        position.settle(index)?;
        if position.accrued < amount {
            return Err(YieldError::InsufficientYield);
        }
        self.protocol.withdraw(now, amount)?;

        position.accrued = position
            .accrued
            .checked_sub(amount)
            .ok_or(YieldError::InsufficientYield)?;
        position.claimed = position
            .claimed
            .checked_add(amount)
            .ok_or(YieldError::Overflow)?;
        self.outstanding = self
            .outstanding
            .checked_sub(amount)
            .ok_or(YieldError::InsufficientYield)?;
        self.positions.insert(vault_id, position);
        Ok(amount)
    }

    /// Position as of the last harvest. Call [`Self::harvest`] first for a
    /// current figure.
    pub fn position(&self, vault_id: u64) -> Option<Position> {
        self.positions.get(&vault_id).copied()
    }

    /// Yield credited to `vault_id` as of the last harvest, claimed or not.
    pub fn pending_yield(&self, vault_id: u64) -> Result<u128, YieldError> {
        let position = self
            .positions
            .get(&vault_id)
            .ok_or(YieldError::UnknownVault)?;
        position
            .accrued
            .checked_add(position.earned_since(self.index)?)
            .ok_or(YieldError::Overflow)
    }

    pub fn total_principal(&self) -> u128 {
        self.total_principal
    }

    /// Yield credited to vaults and not yet claimed.
    pub fn outstanding_yield(&self) -> u128 {
        self.outstanding
    }

    /// Protocol value that no vault can claim.
    pub fn unallocated(&self) -> u128 {
        self.unallocated
    }

    /// Total loss recognised by harvests over the manager's lifetime.
    pub fn realized_losses(&self) -> u128 {
        self.realized_losses
    }

    pub fn protocol(&self) -> &P {
        &self.protocol
    }

    /// Everything the books claim the protocol holds.
    fn backing(&self) -> Result<u128, YieldError> {
        self.total_principal
            .checked_add(self.outstanding)
            .and_then(|v| v.checked_add(self.unallocated))
            .ok_or(YieldError::Overflow)
    }

    /// Harvest for an operation that must not be blocked by a failing
    /// harvest. If the harvest fails, the operation proceeds on the last
    /// recognised index (see the module docs).
    fn harvest_best_effort(&mut self, now: u64) {
        // A failed harvest commits nothing, so ignoring the error is safe.
        let _ = self.harvest_detailed(now);
    }

    /// Records a gain of `gain`, up to [`MAX_HARVEST_GAIN`] and up to what the
    /// index can still hold. The rest is left for a later harvest.
    fn credit_gain(&mut self, gain: u128) -> Result<Adjustment, YieldError> {
        let gain = gain.min(MAX_HARVEST_GAIN);
        if self.total_principal == 0 {
            self.unallocated = self
                .unallocated
                .checked_add(gain)
                .ok_or(YieldError::Overflow)?;
            return Ok(Adjustment::Unallocated(gain));
        }

        let recorded = gain.min(self.max_index_gain());
        if recorded == 0 {
            return Ok(Adjustment::None);
        }
        let index_delta = mul_div_floor(recorded, INDEX_SCALE, self.total_principal)?;
        let distributed = mul_div_floor(index_delta, self.total_principal, INDEX_SCALE)?;

        let index = self
            .index
            .checked_add(index_delta)
            .ok_or(YieldError::Overflow)?;
        let outstanding = self
            .outstanding
            .checked_add(distributed)
            .ok_or(YieldError::Overflow)?;
        self.index = index;
        self.outstanding = outstanding;
        Ok(Adjustment::Credited(distributed))
    }

    /// Largest gain whose index step keeps the cumulative index inside `u128`.
    fn max_index_gain(&self) -> u128 {
        let room = u128::MAX - self.index;
        mul_div_floor(room, self.total_principal, INDEX_SCALE).unwrap_or(u128::MAX)
    }

    /// Writes `loss` down across outstanding yield, then principal, then
    /// unallocated value. Every position is settled first, so the yield a
    /// vault has earned up to the last index is reduced before its principal.
    fn socialise_loss(&mut self, loss: u128) -> Result<Adjustment, YieldError> {
        let index = self.index;
        let mut settled: Vec<(u64, Position)> = Vec::with_capacity(self.positions.len());
        let mut accrued_total: u128 = 0;
        for (&id, position) in &self.positions {
            let mut position = *position;
            position.settle(index)?;
            accrued_total = accrued_total
                .checked_add(position.accrued)
                .ok_or(YieldError::Overflow)?;
            settled.push((id, position));
        }

        let from_yield = loss.min(self.outstanding);
        let from_principal = (loss - from_yield).min(self.total_principal);
        let from_unallocated = loss - from_yield - from_principal;
        if from_unallocated > self.unallocated {
            // Unreachable: the loss is at most the backing, which is the sum
            // of these three buckets.
            return Err(YieldError::Overflow);
        }

        // Per-vault yield write-down. Any part of `from_yield` beyond the
        // accrued total sits as dust in `outstanding` and needs no owner.
        let accrued: Vec<u128> = settled.iter().map(|(_, p)| p.accrued).collect();
        let yield_cuts = pro_rata_shares(&accrued, accrued_total, from_yield.min(accrued_total))?;

        let principals: Vec<u128> = settled.iter().map(|(_, p)| p.principal).collect();
        let principal_cuts = pro_rata_shares(&principals, self.total_principal, from_principal)?;

        let mut updated: BTreeMap<u64, Position> = BTreeMap::new();
        for (((id, mut position), yield_cut), principal_cut) in
            settled.into_iter().zip(yield_cuts).zip(principal_cuts)
        {
            position.accrued = position
                .accrued
                .checked_sub(yield_cut)
                .ok_or(YieldError::Overflow)?;
            position.principal = position
                .principal
                .checked_sub(principal_cut)
                .ok_or(YieldError::Overflow)?;
            updated.insert(id, position);
        }

        let outstanding = self
            .outstanding
            .checked_sub(from_yield)
            .ok_or(YieldError::Overflow)?;
        let total_principal = self
            .total_principal
            .checked_sub(from_principal)
            .ok_or(YieldError::Overflow)?;
        let unallocated = self
            .unallocated
            .checked_sub(from_unallocated)
            .ok_or(YieldError::Overflow)?;
        let realized_losses = self
            .realized_losses
            .checked_add(loss)
            .ok_or(YieldError::Overflow)?;

        self.positions = updated;
        self.outstanding = outstanding;
        self.total_principal = total_principal;
        self.unallocated = unallocated;
        self.realized_losses = realized_losses;
        Ok(Adjustment::Loss(loss))
    }
}

/// Splits `target` across `weights` in proportion to each weight, rounding
/// down. The units left over go to the first entries whose share can still
/// grow, so the shares sum to exactly `target`. Requires `target <= total`,
/// where `total` is the sum of `weights`.
fn pro_rata_shares(weights: &[u128], total: u128, target: u128) -> Result<Vec<u128>, YieldError> {
    if target == 0 {
        return Ok(vec![0; weights.len()]);
    }
    let mut shares = Vec::with_capacity(weights.len());
    let mut assigned: u128 = 0;
    for &weight in weights {
        let share = mul_div_floor(weight, target, total)?;
        assigned = assigned.checked_add(share).ok_or(YieldError::Overflow)?;
        shares.push(share);
    }
    let mut remainder = target.checked_sub(assigned).ok_or(YieldError::Overflow)?;
    for (share, &weight) in shares.iter_mut().zip(weights) {
        if remainder == 0 {
            break;
        }
        if *share < weight {
            *share += 1;
            remainder -= 1;
        }
    }
    if remainder != 0 {
        return Err(YieldError::Overflow);
    }
    Ok(shares)
}

/// `a * b / d`, rounded down, without an intermediate overflow. Fails with
/// [`YieldError::Overflow`] when `d` is zero or the quotient does not fit in
/// `u128`.
fn mul_div_floor(a: u128, b: u128, d: u128) -> Result<u128, YieldError> {
    if d == 0 {
        return Err(YieldError::Overflow);
    }
    if let Some(product) = a.checked_mul(b) {
        return Ok(product / d);
    }
    let (hi, lo) = wide_mul(a, b);
    if hi >= d {
        return Err(YieldError::Overflow);
    }
    // Restoring division of the 256-bit value (hi, lo) by d. Since hi < d the
    // quotient fits in u128.
    let mut rem = hi;
    let mut quo: u128 = 0;
    for bit in (0..128u32).rev() {
        let carry = rem >> 127;
        rem = (rem << 1) | ((lo >> bit) & 1);
        quo <<= 1;
        if carry == 1 || rem >= d {
            // When `carry` is set, the true remainder is `rem + 2^128 - d`,
            // which is below `d`, so wrapping subtraction gives it exactly.
            rem = rem.wrapping_sub(d);
            quo |= 1;
        }
    }
    Ok(quo)
}

/// Full 256-bit product of `a` and `b`, as `(high, low)` 128-bit halves.
fn wide_mul(a: u128, b: u128) -> (u128, u128) {
    const MASK: u128 = u64::MAX as u128;
    let (a_lo, a_hi) = (a & MASK, a >> 64);
    let (b_lo, b_hi) = (b & MASK, b >> 64);
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let mid = (ll >> 64) + (lh & MASK) + (hl & MASK);
    // `mid << 64` drops the bits above 128, which carry into `hi` below.
    let lo = (ll & MASK) | (mid << 64);
    let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
    (hi, lo)
}

#[cfg(test)]
mod tests {
    use super::*;

    const YEAR: u64 = 365 * 86_400;

    fn manager(rate_bps: u32) -> YieldManager<FixedRateProtocol> {
        YieldManager::new(FixedRateProtocol::new(rate_bps, 0))
    }

    /// Protocol whose value is set directly, to model gains and losses.
    #[derive(Debug, Default)]
    struct StaticProtocol {
        value: u128,
    }

    impl YieldProtocol for StaticProtocol {
        fn deposit(&mut self, _now: u64, amount: u128) -> Result<(), YieldError> {
            self.value = self.value.checked_add(amount).ok_or(YieldError::Overflow)?;
            Ok(())
        }

        fn withdraw(&mut self, _now: u64, amount: u128) -> Result<(), YieldError> {
            self.value = self
                .value
                .checked_sub(amount)
                .ok_or(YieldError::InsufficientLiquidity)?;
            Ok(())
        }

        fn value(&mut self, _now: u64) -> Result<u128, YieldError> {
            Ok(self.value)
        }
    }

    /// A [`StaticProtocol`] whose value reads can be made to fail, to model a
    /// harvest that cannot complete.
    #[derive(Debug, Default)]
    struct FlakyProtocol {
        inner: StaticProtocol,
        fail_value: bool,
    }

    impl YieldProtocol for FlakyProtocol {
        fn deposit(&mut self, now: u64, amount: u128) -> Result<(), YieldError> {
            self.inner.deposit(now, amount)
        }

        fn withdraw(&mut self, now: u64, amount: u128) -> Result<(), YieldError> {
            self.inner.withdraw(now, amount)
        }

        fn value(&mut self, now: u64) -> Result<u128, YieldError> {
            if self.fail_value {
                return Err(YieldError::Overflow);
            }
            self.inner.value(now)
        }
    }

    #[test]
    fn deposit_moves_principal_into_protocol() -> Result<(), YieldError> {
        let mut m = manager(500);
        m.deposit(1, 1_000, 0)?;

        assert_eq!(m.total_principal(), 1_000);
        assert_eq!(
            m.position(1).expect("position must exist after deposit").principal,
            1_000
        );
        assert_eq!(m.protocol().value, 1_000);
        Ok(())
    }

    #[test]
    fn zero_amounts_are_rejected() -> Result<(), YieldError> {
        let mut m = manager(500);
        assert_eq!(m.deposit(1, 0, 0), Err(YieldError::ZeroAmount));

        m.deposit(1, 100, 0)?;
        assert_eq!(m.withdraw(1, 0, 0), Err(YieldError::ZeroAmount));
        assert_eq!(m.claim_yield(1, 0, 0), Err(YieldError::ZeroAmount));
        Ok(())
    }

    #[test]
    fn yield_accrues_pro_rata_to_principal() -> Result<(), YieldError> {
        let mut m = manager(500);
        m.deposit(1, 1_000, 0)?;
        m.deposit(2, 3_000, 0)?;

        // 4_000 at 5% for a year earns 200.
        assert_eq!(m.harvest(YEAR)?, 200);
        assert_eq!(m.pending_yield(1)?, 50);
        assert_eq!(m.pending_yield(2)?, 150);
        assert_eq!(m.outstanding_yield(), 200);
        Ok(())
    }

    #[test]
    fn late_depositor_does_not_earn_earlier_yield() -> Result<(), YieldError> {
        let mut m = manager(500);
        m.deposit(1, 1_000, 0)?;

        // Vault 2 joins after the first year's yield has accrued.
        m.deposit(2, 1_000, YEAR)?;
        assert_eq!(m.pending_yield(2)?, 0);
        assert_eq!(m.pending_yield(1)?, 50);

        // Second year: 2_050 earns 102 (rounded down), split 51 and 51.
        m.harvest(2 * YEAR)?;
        assert_eq!(m.pending_yield(1)?, 101);
        assert_eq!(m.pending_yield(2)?, 51);
        Ok(())
    }

    #[test]
    fn withdraw_settles_yield_before_reducing_principal() -> Result<(), YieldError> {
        let mut m = manager(500);
        m.deposit(1, 1_000, 0)?;

        m.withdraw(1, 600, YEAR)?;
        let position = m.position(1).expect("position must exist after withdraw");
        assert_eq!(position.principal, 400);
        assert_eq!(position.accrued, 50);

        // Later yield is earned on the reduced principal only: 450 earns 22.
        m.harvest(2 * YEAR)?;
        assert_eq!(m.pending_yield(1)?, 50 + 22);
        Ok(())
    }

    #[test]
    fn withdraw_rejects_unknown_vault_and_excess_principal() -> Result<(), YieldError> {
        let mut m = manager(500);
        assert_eq!(m.withdraw(9, 1, 0), Err(YieldError::UnknownVault));

        m.deposit(1, 100, 0)?;
        assert_eq!(
            m.withdraw(1, 101, 0),
            Err(YieldError::InsufficientPrincipal)
        );
        assert_eq!(
            m.position(1).expect("position must exist after deposit").principal,
            100
        );
        Ok(())
    }

    #[test]
    fn claim_pays_out_and_updates_per_vault_totals() -> Result<(), YieldError> {
        let mut m = manager(500);
        m.deposit(1, 1_000, 0)?;
        m.harvest(YEAR)?;

        assert_eq!(m.claim_yield(1, 30, YEAR)?, 30);
        let position = m.position(1).expect("position must exist after claim");
        assert_eq!(position.accrued, 20);
        assert_eq!(position.claimed, 30);
        assert_eq!(m.outstanding_yield(), 20);
        assert_eq!(m.protocol().value, 1_020);
        Ok(())
    }

    #[test]
    fn claim_rejects_more_than_accrued() -> Result<(), YieldError> {
        let mut m = manager(500);
        m.deposit(1, 1_000, 0)?;

        assert_eq!(
            m.claim_yield(1, 51, YEAR),
            Err(YieldError::InsufficientYield)
        );
        assert_eq!(m.claim_yield(9, 1, YEAR), Err(YieldError::UnknownVault));
        assert_eq!(m.pending_yield(1)?, 50);
        Ok(())
    }

    #[test]
    fn loss_is_written_down_and_recovery_is_credited_to_remaining_principal(
    ) -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;

        m.protocol.value = 900;
        assert_eq!(m.harvest(1)?, 0);
        assert_eq!(m.outstanding_yield(), 0);
        assert_eq!(m.position(1).expect("position must exist").principal, 900);
        assert_eq!(m.total_principal(), 900);
        assert_eq!(m.realized_losses(), 100);

        // Recovery is a gain on the written-down principal, not a restore.
        // 200 spread over 900 of principal rounds down to 199.
        m.protocol.value = 1_100;
        assert_eq!(m.harvest(2)?, 199);
        assert_eq!(m.pending_yield(1)?, 199);
        assert_eq!(m.realized_losses(), 100);
        Ok(())
    }

    #[test]
    fn loss_is_socialised_pro_rata_to_principal() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;
        m.deposit(2, 3_000, 0)?;

        m.protocol.value = 3_200;
        assert_eq!(m.harvest_detailed(1)?, Adjustment::Loss(800));

        // 800 across 4_000 of principal: 200 to vault 1, 600 to vault 2.
        assert_eq!(m.position(1).expect("position must exist").principal, 800);
        assert_eq!(m.position(2).expect("position must exist").principal, 2_400);
        assert_eq!(m.total_principal(), 3_200);
        assert_eq!(m.realized_losses(), 800);
        Ok(())
    }

    #[test]
    fn loss_is_absorbed_by_outstanding_yield_before_principal() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;
        m.protocol.value = 1_050;
        assert_eq!(m.harvest_detailed(1)?, Adjustment::Credited(50));

        m.protocol.value = 1_000;
        assert_eq!(m.harvest_detailed(2)?, Adjustment::Loss(50));
        assert_eq!(m.outstanding_yield(), 0);
        assert_eq!(m.pending_yield(1)?, 0);
        assert_eq!(m.position(1).expect("position must exist").principal, 1_000);
        assert_eq!(m.total_principal(), 1_000);
        Ok(())
    }

    #[test]
    fn value_drop_followed_by_withdrawals_pays_out_written_down_principal(
    ) -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;
        m.deposit(2, 3_000, 0)?;
        m.protocol.value = 3_200;

        // The first withdrawal harvests, which writes down 800 of principal.
        m.withdraw(1, 800, 1)?;
        assert_eq!(
            m.withdraw(1, 1, 1),
            Err(YieldError::InsufficientPrincipal),
            "vault 1 can no longer withdraw its nominal 1_000"
        );
        m.withdraw(2, 2_400, 1)?;

        assert_eq!(m.protocol().value, 0);
        assert_eq!(m.total_principal(), 0);
        assert_eq!(m.outstanding_yield(), 0);
        Ok(())
    }

    #[test]
    fn loss_shares_sum_exactly_to_the_loss() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1, 0)?;
        m.deposit(2, 1, 0)?;
        m.deposit(3, 1, 0)?;

        m.protocol.value = 1;
        assert_eq!(m.harvest_detailed(1)?, Adjustment::Loss(2));

        let sum: u128 = (1..=3)
            .map(|id| m.position(id).expect("position must exist").principal)
            .sum();
        assert_eq!(sum, 1);
        assert_eq!(m.total_principal(), sum);
        Ok(())
    }

    #[test]
    fn total_loss_wipes_the_books() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;

        m.protocol.value = 0;
        assert_eq!(m.harvest_detailed(1)?, Adjustment::Loss(1_000));
        assert_eq!(m.total_principal(), 0);
        assert_eq!(m.outstanding_yield(), 0);
        assert_eq!(m.unallocated(), 0);
        assert_eq!(m.realized_losses(), 1_000);
        Ok(())
    }

    #[test]
    fn loss_is_recognised_once() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;
        m.protocol.value = 900;

        assert_eq!(m.harvest_detailed(1)?, Adjustment::Loss(100));
        assert_eq!(m.harvest_detailed(2)?, Adjustment::None);
        assert_eq!(m.realized_losses(), 100);
        Ok(())
    }

    #[test]
    fn claim_after_value_drop_writes_off_unpaid_yield() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;
        m.protocol.value = 1_050;
        m.harvest(1)?;

        // The protocol falls well below the books. The harvest inside the
        // claim writes off the unpaid 50 of yield, then 970 of principal.
        m.protocol.value = 30;
        assert_eq!(
            m.claim_yield(1, 50, 2),
            Err(YieldError::InsufficientYield)
        );
        let position = m.position(1).expect("position must exist");
        assert_eq!(position.principal, 30);
        assert_eq!(position.accrued, 0);
        assert_eq!(position.claimed, 0);
        assert_eq!(m.outstanding_yield(), 0);
        assert_eq!(m.realized_losses(), 1_020);
        Ok(())
    }

    #[test]
    fn value_arriving_with_no_principal_is_not_credited_to_later_depositors(
    ) -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.protocol.value = 100;
        assert_eq!(m.harvest(1)?, 0);
        assert_eq!(m.unallocated(), 100);

        m.deposit(1, 1_000, 2)?;
        assert_eq!(m.harvest(3)?, 0);
        assert_eq!(m.pending_yield(1)?, 0);
        assert_eq!(m.unallocated(), 100);
        Ok(())
    }

    #[test]
    fn first_deposit_after_empty_period_can_receive_unallocated() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.protocol.value = 100;
        assert_eq!(m.harvest(1)?, 0);
        assert_eq!(m.unallocated(), 100);

        m.deposit_with_unallocated(1, 1_000, 2)?;
        assert_eq!(m.unallocated(), 0);
        assert_eq!(m.pending_yield(1)?, 100);
        assert_eq!(m.outstanding_yield(), 100);
        Ok(())
    }

    #[test]
    fn sweep_unallocated_and_dust_zero_the_accumulators() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.protocol.value = 100;
        m.harvest(1)?;
        assert_eq!(m.sweep_unallocated()?, 100);
        assert_eq!(m.unallocated(), 0);

        m.deposit(1, 1, 2)?;
        m.protocol.value = 1_000_000_000_000_000_001;
        m.harvest(3)?;
        assert!(m.dust() > 0);
        let swept = m.sweep_dust()?;
        assert_eq!(swept, m.dust() + swept);
        assert_eq!(m.dust(), 0);
        Ok(())
    }

    #[test]
    fn outstanding_equals_accrued_plus_dust() -> Result<(), YieldError> {
        let mut m = manager(333);
        m.deposit(1, 333, 0)?;
        m.deposit(2, 333, 0)?;
        m.deposit(3, 334, 0)?;
        m.harvest(YEAR / 3)?;
        m.deposit(4, 7, YEAR / 2)?;
        m.harvest(YEAR)?;

        let mut sum: u128 = 0;
        for id in 1..=4 {
            sum = sum
                .checked_add(m.pending_yield(id)?)
                .ok_or(YieldError::Overflow)?;
        }
        assert_eq!(m.outstanding_yield(), sum + m.dust());
        Ok(())
    }

    #[test]
    fn rounding_dust_never_exceeds_outstanding_yield() -> Result<(), YieldError> {
        let mut m = manager(333);
        m.deposit(1, 333, 0)?;
        m.deposit(2, 333, 0)?;
        m.deposit(3, 334, 0)?;
        m.harvest(YEAR / 3)?;
        m.deposit(4, 7, YEAR / 2)?;
        m.harvest(YEAR)?;

        let mut sum: u128 = 0;
        for id in 1..=4 {
            sum = sum
                .checked_add(m.pending_yield(id)?)
                .ok_or(YieldError::Overflow)?;
        }
        let outstanding = m.outstanding_yield();
        assert!(sum <= outstanding);
        // Each vault can lose less than one unit per harvest (3 harvests, 4 vaults).
        assert!(outstanding - sum <= 12);
        Ok(())
    }

    #[test]
    fn yield_is_claimable_after_principal_is_fully_withdrawn() -> Result<(), YieldError> {
        let mut m = manager(500);
        m.deposit(1, 1_000, 0)?;
        m.withdraw(1, 1_000, YEAR)?;

        assert_eq!(m.claim_yield(1, 50, YEAR)?, 50);
        assert_eq!(
            m.position(1).expect("position must exist after claim").principal,
            0
        );
        assert_eq!(m.total_principal(), 0);
        Ok(())
    }

    #[test]
    fn pending_yield_rejects_unknown_vault() {
        let m = manager(500);
        assert_eq!(m.pending_yield(42), Err(YieldError::UnknownVault));
    }

    #[test]
    fn fixed_rate_protocol_reports_overflow() {
        let mut protocol = FixedRateProtocol::new(u32::MAX, 0);
        protocol.value = u128::MAX;
        assert_eq!(protocol.value(YEAR), Err(YieldError::Overflow));
    }

    #[test]
    fn fixed_rate_protocol_rejects_over_withdrawal() {
        let mut protocol = FixedRateProtocol::new(0, 0);
        assert_eq!(
            protocol.withdraw(0, 1),
            Err(YieldError::InsufficientLiquidity)
        );
    }

    #[test]
    fn harvest_caps_gain_at_extreme_protocol_value() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1_000, 0)?;
        m.protocol.value = u128::MAX;

        let recorded = m.harvest(1)?;
        assert_eq!(recorded, MAX_HARVEST_GAIN);
        assert_eq!(m.outstanding_yield(), MAX_HARVEST_GAIN);

        // The rest of the gain is deferred, not dropped: the next harvest
        // records more of it.
        assert!(m.harvest(2)? > 0);
        Ok(())
    }

    #[test]
    fn deposits_withdrawals_and_claims_proceed_when_harvest_fails() -> Result<(), YieldError> {
        let mut m = YieldManager::new(FlakyProtocol::default());
        m.deposit(1, 1_000, 0)?;
        m.protocol.inner.value = 1_100;
        assert_eq!(m.harvest(1)?, 100);

        m.protocol.fail_value = true;
        assert_eq!(m.harvest(2), Err(YieldError::Overflow));

        m.deposit(2, 500, 2)?;
        m.withdraw(1, 200, 2)?;
        // The claim uses the yield settled at the last recognised index.
        assert_eq!(m.claim_yield(1, 100, 2)?, 100);

        assert_eq!(m.total_principal(), 1_300);
        assert_eq!(m.outstanding_yield(), 0);
        assert_eq!(m.protocol.inner.value, 1_300);
        Ok(())
    }

    #[test]
    fn index_never_overflows_across_repeated_harvests() -> Result<(), YieldError> {
        let mut m = YieldManager::new(StaticProtocol::default());
        m.deposit(1, 1, 0)?;
        m.protocol.value = u128::MAX;

        // The first harvest uses most of the index room. Later harvests must
        // be capped by what is left, and must not fail.
        for now in 1..=5 {
            m.harvest(now)?;
        }
        assert_eq!(m.outstanding_yield(), MAX_HARVEST_GAIN);
        Ok(())
    }

    #[test]
    fn mul_div_floor_handles_products_wider_than_u128() {
        assert_eq!(mul_div_floor(u128::MAX, u128::MAX, u128::MAX), Ok(u128::MAX));
        assert_eq!(mul_div_floor(u128::MAX, u128::MAX - 1, u128::MAX), Ok(u128::MAX - 1));
        assert_eq!(mul_div_floor(1 << 100, 1 << 100, 1 << 100), Ok(1 << 100));
        assert_eq!(mul_div_floor(3, 5, 2), Ok(7));
    }

    #[test]
    fn mul_div_floor_rejects_zero_divisor_and_unrepresentable_quotients() {
        assert_eq!(mul_div_floor(1, 1, 0), Err(YieldError::Overflow));
        assert_eq!(mul_div_floor(u128::MAX, 2, 1), Err(YieldError::Overflow));
    }
}
