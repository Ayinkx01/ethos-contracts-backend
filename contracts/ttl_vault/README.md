# ttl_vault

Soroban contract for the Ethos micro-endowment check-in vault. See the
top-level [README](../../README.md) for the product overview and
[`docs/api-reference.md`](../../docs/api-reference.md) for the entry points.

## Events

Every state-changing entry point publishes an event on success, so off-chain
indexers can reconstruct contract state from the event stream alone.

### Standard state-change event (`st_chg`)

Entry points that write or remove storage without a dedicated event publish a
standard state-change event (issue #1074).

| Part    | Value                                                       |
| ------- | ----------------------------------------------------------- |
| Topic 0 | `st_chg` (the constant `STATE_CHANGED_TOPIC`)               |
| Topic 1 | `field`: the changed field, as a `Symbol` (see table below) |
| Data    | `StateChangedEvent` (below)                                 |

Data structure, encoded as a Soroban `contracttype` struct:

| Field      | Type           | Meaning                                                                                                                                                                    |
| ---------- | -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vault_id` | `Option<u64>`  | The vault that changed. `None` for contract-wide configuration such as the upgrade manifest, the token whitelist or the credential state.                                  |
| `actor`    | `Option<Address>` | The `caller` argument when the entry point takes one; the current admin for admin-only entry points; `None` when the entry point has no caller argument.               |
| `field`    | `Symbol`       | The same value as topic 1.                                                                                                                                                 |

Changed-field values and the entry points that emit them:

| `field`                          | Entry points                                                                                                                                                    | `vault_id` | `actor`                  |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- | ------------------------ |
| `initialize`                     | `initialize`                                                                                                                                                    | `None`     | admin                    |
| `token_whitelist`                | `remove_token_whitelist`                                                                                                                                        | `None`     | admin                    |
| `upgrade_manifest`               | `set_upgrade_manifest`, `set_upgrade_manifest_signed`, `upgrade_with_manifest`                                                                                  | `None`     | admin                    |
| `upgrade_proposal`               | `propose_signed_upgrade`, `propose_legacy_signed_upgrade`, `propose_upgrade_with_manifest`                                                                      | `None`     | admin                    |
| `upgrade_executed`               | `execute_upgrade`                                                                                                                                               | `None`     | admin                    |
| `compression_inactivity_days`    | `set_compression_inactivity_days`                                                                                                                               | `None`     | admin                    |
| `credential_state`               | `init_credential`                                                                                                                                               | `None`     | `None`                   |
| `vault_notes`                    | `set_vault_notes`                                                                                                                                               | vault      | caller                   |
| `multisig_config`                | `remove_multisig`                                                                                                                                               | vault      | caller                   |
| `release_vote_threshold`         | `set_release_vote_threshold`                                                                                                                                    | vault      | caller                   |
| `conditional_acceptance`         | `approve_conditional_acceptance`                                                                                                                                | vault      | `None`                   |
| `acceptance_deadline`            | `set_acceptance_deadline`                                                                                                                                       | vault      | `None`                   |
| `passkey_compromise`             | `clear_passkey_compromise`                                                                                                                                      | vault      | caller                   |
| `passkey_rotation`               | `record_passkey_rotation`                                                                                                                                       | vault      | `None`                   |
| `vesting_claim`                  | `initiate_vesting_claim`                                                                                                                                        | vault      | `None`                   |
| `release_conditions`             | `set_release_conditions`                                                                                                                                        | vault      | caller                   |
| `release_condition_veto`         | `veto_release_condition`, `revoke_veto_release_condition`                                                                                                       | vault      | caller                   |
| `slice_rules`                    | `set_slice_rules`                                                                                                                                               | vault      | caller                   |
| `withdrawal_rate_limit`          | `set_withdrawal_rate_limit`                                                                                                                                     | vault      | caller                   |
| `geo_checkin_log`                | `check_in_with_geo`                                                                                                                                             | vault      | caller                   |
| `vault_snapshot`                 | `create_vault_snapshot`                                                                                                                                         | vault      | owner                    |

Example: a consumer that wants every change to a vault's release conditions
filters on topic 0 equal to `st_chg` and topic 1 equal to `release_conditions`,
then reads `vault_id` from the data.

### Other events

Entry points with a dedicated event keep it. Examples: `adm_prop` and
`adm_done` for admin transfers, `pc_prop` and `pc_apply` for protocol
configuration, and `br_prop`, `br_appl` and `br_canc` for bridge registration.
