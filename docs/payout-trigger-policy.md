# Payout Trigger Policy

Issue #1058. This page sets out who may trigger a payout, and what each
payout trigger requires. The rule applies to the trigger, not the recipient:
funds always go to the recipient, so the policy controls only *who chooses
when a payout happens*.

## Decision

A payout trigger may be called only by:

- the **vault owner**, or
- the **payout recipient**: the vault beneficiary, or the delegated beneficiary
  for scheduled withdrawals when a delegate is set.

The caller must authorise the call (`caller.require_auth()`). Any other caller
is rejected with `ContractError::NotBeneficiary` (code 30). The check runs
straight after the vault is loaded, before any state check, so a stranger is
rejected whatever the vault's state is.

Before this change these triggers had no caller check, so any address could
choose the moment a payout happened. The money still went to the configured
recipient, so this was a timing issue, not a theft risk.

## Payout triggers

| Function | Recipient | Caller check |
| --- | --- | --- |
| `claim_vested_installment(vault_id, caller)` | vault beneficiary | owner or beneficiary |
| `claim_with_bonus(vault_id, caller)` | vault beneficiary | owner or beneficiary |
| `claim_catchup_vesting(vault_id, caller)` | vault beneficiary | owner or beneficiary |
| `claim_milestone_installments(vault_id, caller)` | vault beneficiary (plus configured shares) | owner or beneficiary |
| `execute_scheduled_withdrawal(vault_id, caller)` | delegated beneficiary, else vault beneficiary | owner or recipient |

`caller` is a new argument on each function. Callers must pass the address
they are authorising.

## Still permissionless

These functions are outside this change and remain callable by anyone:

- `trigger_release` and `trigger_release_manual`: they change vault status
  but move no funds on their own.
- `finalize_vesting_claim`: completes a claim after its reversal window has
  closed. It transfers funds to the beneficiary, so it is the next candidate
  for the same policy if you want it.

## Tests

`contracts/ttl_vault/src/payout_trigger_policy_tests.rs` checks that:

- a stranger is rejected with `NotBeneficiary` by every trigger above;
- the beneficiary and the owner pass the caller check;
- `execute_scheduled_withdrawal` checks the caller before it looks up the
  schedule.

## Changing the policy

To let third parties (for example, keepers) trigger payouts again, remove the
`assert_payout_caller` call from the function. Then update this page and the
tests, so the new behaviour is pinned.
