# Vesting Schedules

Vesting schedules allow vault funds to be released to beneficiaries in equal installments over time, rather than as a lump sum on `trigger_release`.

## How It Works

1. **Owner attaches a schedule** (while vault is `Locked`) via `set_vesting_schedule`.
2. **Vault expires** and anyone calls `trigger_release`. Because a schedule is attached, the vault transitions to `Released` but the balance stays in the contract.
3. **Beneficiary claims** available installments via `claim_vested_installment`. Each call transfers all unlocked-but-unclaimed tranches.

## Example: 25% per year for 4 years

```rust
// 1. Create vault and deposit 1,000 XLM
let vault_id = client.create_vault(&owner, &beneficiary, &check_in_interval);
client.deposit(&vault_id, &owner, &1_000_000_000); // 100 XLM in stroops

// 2. Attach vesting schedule with a 1-year cliff
//    start_time:       Unix timestamp of first claimable installment
//    interval:         seconds between installments (1 year ≈ 31_536_000 s)
//    num_installments: 4
//    cliff_period:     seconds after start_time before any claim is allowed (1 year)
client.set_vesting_schedule(
    &vault_id,
    &owner,
    &start_time,          // e.g. env.ledger().timestamp() + 31_536_000
    &31_536_000u64,       // 1 year in seconds
    &4u32,
    &31_536_000u64,       // 1-year cliff
);

// 3. After vault expires, anyone triggers release (no funds move yet)
client.trigger_release(&vault_id);

// 4. Beneficiary claims each year (first claim only possible after cliff)
client.claim_vested_installment(&vault_id, &beneficiary); // year 1: 250 XLM
// ... one year later ...
client.claim_vested_installment(&vault_id, &beneficiary); // year 2: 250 XLM
```

## API Reference

### `set_vesting_schedule`

```rust
fn set_vesting_schedule(
    env: Env,
    vault_id: u64,
    caller: Address,      // must be vault owner
    start_time: u64,      // Unix timestamp of first claimable installment
    interval: u64,        // seconds between installments (must be > 0)
    num_installments: u32 // total number of tranches (must be > 0)
    cliff_period: u64,    // seconds after start_time before any claim is allowed (0 = no cliff)
) -> Result<(), ContractError>
```

Constraints:
- Caller must be the vault owner.
- Vault must be `Locked` (not yet released or cancelled).
- `interval` and `num_installments` must both be > 0.
- Vault balance must be > 0.
- Replaces any previously set schedule (claimed_installments resets to 0).
- `cliff_period` may be 0 (disables cliff enforcement).

### `get_vesting_schedule`

```rust
fn get_vesting_schedule(env: Env, vault_id: u64) -> Option<VestingSchedule>
```

Returns the attached schedule, or `None` if none exists.

### `claim_vested_installment`

```rust
fn claim_vested_installment(env: Env, vault_id: u64, caller: Address) -> Result<i128, ContractError>
```

Claims all installments that have become available since the last claim. Returns the total amount transferred.

The `caller` must be the vault owner or the beneficiary, and must authorise the call. Other callers are rejected with `NotBeneficiary`. See [Payout trigger policy](payout-trigger-policy.md).

Constraints:
- Vault must be `Released`.
- A vesting schedule must be attached.
- At least one new installment window must have elapsed since `start_time`.
- All installments must not already be claimed.

Errors:
| Code | Name | Meaning |
|------|------|---------|
| 22 | `VestingNotFound` | No schedule attached to this vault |
| 23 | `NothingToClaimYet` | No new installments available (before `start_time` or between windows) |
| 24 | `VestingAlreadyComplete` | All installments have been claimed |
| 55 | `CliffNotReached` | Current time is before `start_time + cliff_period` |

## Cliff Periods

A cliff period prevents any installment from being claimed until a minimum duration has elapsed since `start_time`. This is useful for enforcing a lock-up before vesting begins.

- Set `cliff_period > 0` in `set_vesting_schedule` to enable.
- Set `cliff_period = 0` to disable (default behaviour, no lock-up).
- Attempting to claim before `start_time + cliff_period` returns `CliffNotReached` (error 55).
- A `clif_rch` event is emitted on the **first successful claim** after the cliff (only once per schedule).

### Example: 1-year cliff, then quarterly vesting

```rust
// Cliff of 1 year, then 4 quarterly installments
client.set_vesting_schedule(
    &vault_id, &owner,
    &start_time,
    &7_884_000u64,   // ~91 days per installment
    &4u32,
    &31_536_000u64,  // 1-year cliff
);
```

## Installment Calculation

Each installment = `total_amount / num_installments` (integer division).  
The **last installment** absorbs any remainder to ensure the full balance is distributed.

Example with 1,000 stroops over 3 installments:
- Installment 1: 333
- Installment 2: 333
- Installment 3: 334 (absorbs remainder)

## Multi-Beneficiary Vesting

Vesting is compatible with `set_beneficiaries`. Each claim distributes the installment amount proportionally by BPS, with the last beneficiary absorbing dust.

```rust
// Set 60/40 split
client.set_beneficiaries(&vault_id, &owner, &entries);

// Attach vesting schedule
client.set_vesting_schedule(&vault_id, &owner, &start, &interval, &4u32);

// Each claim splits the installment: 60% to ben_a, 40% to ben_b
client.claim_vested_installment(&vault_id, &beneficiary);
```

## Vesting Reversal (Issue #548)

The vault owner may configure a reversal grace period on a per-claim basis. Instead of calling `claim_vested_installment` (which transfers immediately), use the 2-phase flow:

1. **`initiate_vesting_claim(vault_id, reversal_window_seconds)`** — calculates the claimable amount and holds it in escrow inside the contract. The schedule counter is advanced to block double-initiation. Returns the escrowed amount.

2. **`reverse_vesting_claim(vault_id, caller)`** (owner only) — cancels the pending claim within the reversal window. The schedule counter is rolled back so the installments become claimable again.

3. **`finalize_vesting_claim(vault_id)`** (anyone) — after the reversal window closes, completes the token transfer to the beneficiary.

### API Reference

```rust
fn initiate_vesting_claim(env: Env, vault_id: u64, reversal_window_seconds: u64) -> Result<i128, ContractError>
fn reverse_vesting_claim(env: Env, vault_id: u64, caller: Address) -> Result<(), ContractError>
fn finalize_vesting_claim(env: Env, vault_id: u64) -> Result<i128, ContractError>
fn get_pending_vesting_claim(env: Env, vault_id: u64) -> Option<VestingPendingClaim>
```

| Error | Code | Meaning |
|-------|------|---------|
| `VestingReversalNotFound` | 61 | No pending claim on this vault |
| `VestingReversalExpired`  | 60 | Reversal window has already closed |
| `InvalidAmount`           |  5 | A pending claim already exists (call finalize first) |

## Vesting Rollover (Issue #541)

When enabled, any installments that were available but not claimed in a previous period roll over and accumulate. This ensures that a beneficiary doesn't lose out if they miss a claim window.

### `set_vesting_rollover`
```rust
fn set_vesting_rollover(env: Env, vault_id: u64, caller: Address, enabled: bool) -> Result<(), ContractError>
```

## Vesting Forfeiture (Issue #542)

If a beneficiary declines their role, all remaining unvested funds are automatically transferred to a designated forfeiture recipient instead of remaining in the vault or returning to the owner.

### `set_vesting_forfeiture`
```rust
fn set_vesting_forfeiture(env: Env, vault_id: u64, caller: Address, forfeiture_recipient: Address) -> Result<(), ContractError>
```

## Vesting Acceleration on Death (Issue #543)

Allows a designated oracle to immediately unlock all remaining vesting installments. This is typically used to handle the owner's passing.

### `set_vesting_acceleration`
```rust
fn set_vesting_acceleration(env: Env, vault_id: u64, caller: Address, oracle: Address) -> Result<(), ContractError>
```

### `accelerate_vesting`
```rust
fn accelerate_vesting(env: Env, vault_id: u64, caller: Address) -> Result<(), ContractError>
```
- `caller` must be the designated oracle.

## Vesting Staggering (Issue #544)

Stagger vesting across multiple beneficiaries with different schedules. Each beneficiary has their own start time, interval, and number of installments.

### `set_vesting_stagger`
```rust
fn set_vesting_stagger(env: Env, vault_id: u64, caller: Address, entries: Vec<VestingStaggerEntry>) -> Result<(), ContractError>
```

### `claim_staggered_vesting`
```rust
fn claim_staggered_vesting(env: Env, vault_id: u64, caller: Address) -> Result<i128, ContractError>
```

## Vesting Catch-Up (Issue #545)

When enabled, a beneficiary who missed claiming periods can catch up and claim all accumulated missed installments in a single call, rather than having to call `claim_vested_installment` multiple times.

### `set_vesting_catchup`

```rust
fn set_vesting_catchup(
    env: Env,
    vault_id: u64,
    caller: Address,           // must be vault owner
    enabled: bool,
    max_catchup_installments: u32, // 0 = unlimited
) -> Result<(), ContractError>
```

### `get_vesting_catchup`

```rust
fn get_vesting_catchup(env: Env, vault_id: u64) -> Option<VestingCatchUpConfig>
```

### `claim_catchup_vesting`

```rust
fn claim_catchup_vesting(env: Env, vault_id: u64, caller: Address) -> Result<i128, ContractError>
```

Claims all unlocked-but-unclaimed installments at once. If `max_catchup_installments` is set, at most that many missed installments are claimed per call.

| Error | Code | Meaning |
|-------|------|---------|
| `CatchUpNotEnabled` | 72 | Catch-up not configured or disabled for this vault |
| `VestingNotFound`   | 22 | No vesting schedule attached |
| `NothingToClaimYet` | 23 | No missed installments to catch up on |
| `VestingAlreadyComplete` | 24 | All installments already claimed |

### Events

| Topic | Data | Emitted when |
|-------|------|--------------|
| `vest_cu` | `(enabled, max_catchup_installments)` | Catch-up config set |
| `vest_cuc` | `(beneficiary, amount, installments_claimed)` | Catch-up claimed |

## Vesting Bonus (Issue #546)

Awards a bonus to the beneficiary when they claim on time — i.e., within `on_time_window_seconds` of an installment unlocking. Use `claim_with_bonus` instead of `claim_vested_installment` to receive the bonus.

### `set_vesting_bonus`

```rust
fn set_vesting_bonus(
    env: Env,
    vault_id: u64,
    caller: Address,              // must be vault owner
    bonus_bps: u32,               // 1–10000 (e.g. 100 = 1%)
    on_time_window_seconds: u64,  // seconds after unlock to qualify
) -> Result<(), ContractError>
```

### `get_vesting_bonus`

```rust
fn get_vesting_bonus(env: Env, vault_id: u64) -> Option<VestingBonusConfig>
```

### `claim_with_bonus`

```rust
fn claim_with_bonus(env: Env, vault_id: u64, caller: Address) -> Result<i128, ContractError>
```

Claims available installments. If all claimable installments are within the on-time window, a bonus of `bonus_bps / 10_000` is added on top of the base payout. If the vault balance cannot cover the bonus, the base amount is paid without bonus.

Example: 1% bonus, 7-day window, installment of 100 XLM claimed on time → 101 XLM paid.

| Error | Code | Meaning |
|-------|------|---------|
| `BonusNotEnabled` | 73 | No bonus config set for this vault |
| `VestingNotFound` | 22 | No vesting schedule attached |
| `NothingToClaimYet` | 23 | No installments available |
| `VestingAlreadyComplete` | 24 | All installments already claimed |

### Events

| Topic | Data | Emitted when |
|-------|------|--------------|
| `vest_bon` | `(bonus_bps, on_time_window_seconds)` | Bonus config set |
| `vest_bonc` | `(beneficiary, total_amount, bonus_amount)` | Bonus claim completed |

## Late-Claim Penalty (Issue #547)
...

The vault owner may attach a penalty config to a vesting schedule. If a beneficiary claims an installment more than `grace_period_seconds` after it unlocked, the payout for that installment is reduced by `penalty_bps` basis points.

### `set_vesting_penalty`

```rust
fn set_vesting_penalty(
    env: Env,
    vault_id: u64,
    caller: Address,           // must be vault owner
    penalty_bps: u32,          // 1–10000 (e.g. 500 = 5%)
    grace_period_seconds: u64, // seconds after unlock before penalty applies
) -> Result<(), ContractError>
```

### `get_vesting_penalty`

```rust
fn get_vesting_penalty(env: Env, vault_id: u64) -> Option<VestingPenaltyConfig>
```

### Penalty Calculation

For each claimable installment:
- If `now > unlock_time + grace_period_seconds`, the installment is "late".
- Late installment payout = `per_installment * (1 - penalty_bps / 10_000)`.
- On-time installments receive the full `per_installment` amount.

Example: 5% penalty, no grace period, 3 late installments of 100 each:
- Full payout would be 300.
- Penalized payout: 300 - 15 = 285.

## Events

| Topic | Data | Emitted when |
|-------|------|--------------|
| `set_vest` | `(start_time, interval, num_installments, total_amount, cliff_period)` | Schedule attached |
| `clm_vest` | `(beneficiary, amount, installments_unlocked)` | Installment claimed (one event per beneficiary) |
| `clif_rch` | `(timestamp,)` | First claim after cliff period is reached (emitted once per schedule) |

## Timestamp Edge Cases

All vesting timestamps are **UNIX seconds stored as `u64`**. There are no
calendar conversions, no timezone adjustments, and no special handling for leap
years. Every boundary is a plain arithmetic comparison against
`env.ledger().timestamp()`.

### Exact boundary semantics (≥, not >)

The contract uses `>=` for all availability checks:

- An installment is **unlocked** when `now >= start_time + n * interval`.
- The cliff is **reached** when `now >= start_time + cliff_period`.

This means the first second of any window is always valid. Off-by-one mistakes
(using `>` instead of `>=`) would silently delay claims by one second — these
tests confirm the inclusive boundary is upheld.

### Leap-year boundary crossing

A schedule whose interval is exactly one regular year (`31_536_000 s =
365 × 86_400`) will cross a leap day in leap years. Because the contract does
no calendar arithmetic, this is transparent: `start + interval` produces a
well-defined UNIX timestamp regardless of whether a Feb 29 falls in the
interval. The amount distributed per installment is unaffected.

Year lengths for reference:

| Year type   | Seconds     |
|-------------|-------------|
| Regular (365 days) | 31_536_000 |
| Leap (366 days)    | 31_622_400 |

Both constants can be used directly as `interval` values. There is no
"correct" choice — the schedule will behave identically because the contract
never converts seconds to calendar units.

### Large timestamps (near u32::MAX)

Schedule fields (`start_time`, `interval`, `cliff_period`) are all `u64`.
Timestamps near `u32::MAX` (~4.3 billion seconds ≈ year 2106) are valid and
must not cause integer overflow. No explicit overflow handling is required
because the arithmetic is purely additive and bounded by `u64::MAX`.

### Test Coverage

`contracts/ttl_vault/src/vesting_timestamp_edge_case_tests.rs` covers:

| Test | Edge case validated |
|------|---------------------|
| `test_installment_claimable_at_exact_start_timestamp` | `now == start_time` → immediately claimable (inclusive boundary) |
| `test_nothing_claimable_one_second_before_start` | `now == start_time - 1` → error |
| `test_claim_succeeds_at_exact_cliff_boundary` | `now == start_time + cliff_period` exactly → succeeds |
| `test_claim_fails_one_second_before_cliff_boundary` | `now == start_time + cliff_period - 1` → `CliffNotReached` |
| `test_installment_claimable_at_exact_interval_boundary` | `now == start_time + n * interval` exactly → succeeds |
| `test_no_installment_one_second_before_interval_boundary` | `now == start_time + n * interval - 1` → error |
| `test_vesting_interval_crossing_leap_year_2000` | 1-year interval spanning Feb 29 2000 → correct claim sequence |
| `test_vesting_interval_uses_leap_year_length` | Leap-year-length interval (31_622_400 s) → correct total |
| `test_cliff_spanning_leap_year_boundary` | Cliff of one leap year crossing Feb 29 → boundary respected |
| `test_multi_year_schedule_spanning_year_2000_leap` | 4-year schedule from Y2K → all installments correct, total = vault balance |
| `test_zero_cliff_claimable_from_epoch_zero` | `cliff_period = 0, start_time = 0` → claimable at Unix epoch |
| `test_large_unix_timestamp_no_overflow` | `start_time ≈ u32::MAX` → no overflow panic |
