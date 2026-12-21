# Storage default audit (`unwrap_or(0)`)

Issue #1077. Every `unwrap_or(0)`-style default on a storage read in
`contracts/ttl_vault/src/contract_impls` was classified as one of:

- **Counter / index**: `0` is the true starting value (no entries yet). Keep.
- **Optional setting**: `0` is the documented "not configured" meaning
  (for example "no decay", "unlimited", "no grace period"). Keep, and the
  behaviour is part of the contract's documented API.
- **Non-storage arithmetic or byte padding**: the default is not a storage read
  (for example a checked-math fallback). Keep.
- **Missing state (fixed)**: the value is required for correctness, so an
  absent value must be rejected with a typed error.

## Fixed

| Site | Value | Change |
| --- | --- | --- |
| `admin.rs` `accept_admin` | `AdminTransferProposedAt` | Missing timestamp now panics with `NoPendingAdmin` instead of defaulting to 0. A default of 0 made the 24-hour timelock already elapsed. Covered by `test_accept_admin_rejects_pending_admin_without_proposal_timestamp`. |

## Counters and indexes (keep)

- `passkeys_and_recovery.rs`: `VaultAuditLogLen` (three reads)
- `beneficiary_workflows.rs`: `MultiSigProposalCount` (two reads),
  `CheckInHistoryLen`, `CheckInHistoryHead` (four reads),
  `BeneficiaryAuctionCount`, `CountdownFired` (bitmask)
- `vesting.rs`: `VestingScheduleCount` (three reads)
- `views.rs`: `VaultCount`
- `vault_lifecycle.rs`: `DelegateNonce`
- `withdrawal_and_tokens.rs`: `WithdrawalReversalCounter`

## Optional settings (keep, `0` is the defined default)

- `admin.rs`: `TtlDecayRate` (`0` = no decay), `MaxVaultsPerOwner`
  (`0` = unlimited), and the same reads in `get_protocol_config`
- `vault_lifecycle.rs`: the per-owner limit is read from `OwnerVaultCount`
  (`0` = unlimited). The key name says "count" but the value is a limit.
- `beneficiary_workflows.rs`: `BeneficiaryVaultLimit` (`0` = unlimited),
  `BeneficiaryTierThreshold` (`0` = no tier requirement for that beneficiary)
- `views.rs`: `get_beneficiary_tier_threshold` (same meaning as above)
- `withdrawals.rs`: `ReleaseGracePeriodSeconds` (`0` = no grace period)

## Non-storage defaults (keep)

- `admin.rs`: yield arithmetic (`checked_mul` / `checked_div` fallbacks)
- `withdrawal_and_tokens.rs`: lending interest arithmetic
- `beneficiary_workflows.rs`: payload byte padding (length is checked first)
- `withdrawals.rs`, `beneficiary_workflows.rs`: `get_ttl_remaining(...).unwrap_or(0)`
  converts an `Option`, not a storage read

## Follow-up

- `ReleaseGracePeriodSeconds` has no writer in the contract (see #1075). It always
  reads `0`. If a setter is added, it should be an optional setting with an explicit
  "not configured" meaning.
- `BeneficiaryTierThreshold` and `MaxVaultsPerOwner` are optional by design. A
  missing-state check would break existing vaults, so they are not converted to errors.
