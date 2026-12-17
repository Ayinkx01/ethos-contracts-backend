//! Standard state-change event (issue #1074).
//!
//! Several entry points write or remove contract storage without publishing
//! any event, so off-chain indexers cannot reconstruct those changes. Each of
//! them now calls [`emit_state_changed`] on its success path.
//!
//! # Event schema
//!
//! * Topics: `("st_chg", <field>)`. The first topic is the constant
//!   [`STATE_CHANGED_TOPIC`]; the second is the changed field, so indexers can
//!   filter by field without decoding the data.
//! * Data: [`StateChangedEvent`]
//!   * `vault_id` — the vault that changed, or `None` for contract-wide
//!     configuration (for example the upgrade manifest or the token whitelist).
//!   * `actor` — the `caller` argument when the entry point takes one, the
//!     current admin for admin-only entry points, or `None` when the entry
//!     point has no caller argument.
//!   * `field` — the same name as the second topic.

use soroban_sdk::{contracttype, symbol_short, Address, Env, Symbol};

use crate::types::DataKey;

/// First topic of every standard state-change event (issue #1074).
pub const STATE_CHANGED_TOPIC: Symbol = symbol_short!("st_chg");

/// Data payload of a standard state-change event (issue #1074).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateChangedEvent {
    /// The vault that changed, or `None` for contract-wide configuration.
    pub vault_id: Option<u64>,
    /// The actor that authorised the change, when known.
    pub actor: Option<Address>,
    /// The field that changed.
    pub field: Symbol,
}

/// Publishes a standard state-change event.
///
/// Call this only after the storage write has succeeded, so the event never
/// describes a change that was rolled back.
pub fn emit_state_changed(env: &Env, vault_id: Option<u64>, actor: Option<Address>, field: &str) {
    let field = Symbol::new(env, field);
    env.events().publish(
        (STATE_CHANGED_TOPIC, field.clone()),
        StateChangedEvent {
            vault_id,
            actor,
            field,
        },
    );
}

/// Returns the current admin, for use as the actor of admin-only changes.
pub fn admin_actor(env: &Env) -> Option<Address> {
    env.storage().instance().get(&DataKey::Admin)
}
