# Pause Behaviour (TTL Vault)

Issue #1055. When the admin calls `pause`, the TTL vault contract stops every
operation that moves tokens or changes a vault balance. This page lists what is
blocked and what remains available, so operators and integrators know what a
pause does and does not stop.

## Rule

An entry point must reject with `ContractError::Paused` (code 10) while the
contract is paused if it:

- transfers tokens out of the contract, or to any other address, or
- changes a vault's `balance` (credit or debit), or reserves funds in escrow.

The check must run before any other validation or authorisation, so a paused
contract rejects these calls regardless of their arguments.

## Blocked while paused

These entry points are gated. Each one has a test in
`contracts/ttl_vault/src/pause_gating_tests.rs`.

| Area | Entry points |
| --- | --- |
| Deposits and check-ins | `deposit`, `check_in`, `donate` |
| Releases and withdrawals | `trigger_release`, `trigger_release_manual`, `withdraw`, `batch_withdraw`, `partial_liquidate`, `reverse_withdrawal`, `cancel_vault` |
| Withdrawal escrow | `create_withdrawal_escrow`, `verify_withdrawal_escrow`, `rollback_withdrawal`, `execute_approved_withdrawal` |
| Vesting and installments | `claim_vested_installment`, `claim_with_bonus`, `claim_catchup_vesting`, `claim_milestone_installments`, `cancel_vesting_schedule`, `claim_beneficiary_vesting` |
| Beneficiary payouts | `execute_scheduled_withdrawal`, `execute_multisig`, `reveal_beneficiary`, `veto_release_condition`, `decline_beneficiary_role` |
| Yield | `distribute_yield` |

## Available while paused

These do not move tokens or change balances, so the pause does not block them.

- **Admin controls:** `pause`, `unpause`, `initialize`, and configuration
  setters. The admin must be able to unpause.
- **Read-only views:** every `get_*` and `is_*` function.
- **Vault setup that moves no funds:** `create_vault` (it creates an empty
  vault and takes no tokens) and non-financial beneficiary settings such as
  `set_beneficiary_release_triggers`.

## Operator notes

- Pausing stops funds from leaving the contract and stops balances from
  changing. Operators should expect deposits and donations to be rejected
  during a pause.
- A paused contract still reports state. Use the read-only views to check
  balances and pending escrows during an incident.
