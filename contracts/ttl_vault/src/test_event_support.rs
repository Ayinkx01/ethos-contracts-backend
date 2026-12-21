//! Test-only helpers for inspecting emitted events.
//!
//! soroban-sdk 29 changed `Events::all()` to return a `ContractEvents` value
//! that holds raw XDR records, so the tuple-style iteration used in older tests
//! no longer compiles. [`events_all`] rebuilds the `(contract, topics, data)`
//! tuples so assertions can keep reading topics and payloads as `Val`s.

#![cfg(test)]

use alloc::vec::Vec as StdVec;
use soroban_sdk::{
    testutils::Events,
    xdr::{ContractEventBody, ScAddress, ScVal},
    Address, Env, TryFromVal, Val, Vec,
};

/// Every event emitted in the test environment so far, as
/// `(contract address, topics, data)` tuples.
pub fn events_all(env: &Env) -> StdVec<(Address, Vec<Val>, Val)> {
    env.events()
        .all()
        .events()
        .iter()
        .filter_map(|event| {
            let contract_id = event.contract_id.clone()?;
            let ContractEventBody::V0(body) = &event.body;

            let address =
                Address::try_from_val(env, &ScVal::Address(ScAddress::Contract(contract_id)))
                    .ok()?;

            let mut topics: Vec<Val> = Vec::new(env);
            for topic in body.topics.iter() {
                topics.push_back(Val::try_from_val(env, topic).ok()?);
            }
            let data = Val::try_from_val(env, &body.data).ok()?;
            Some((address, topics, data))
        })
        .collect()
}

/// Names of the first topic (the event symbol) of every event emitted so far.
pub fn emitted_event_names(env: &Env) -> StdVec<alloc::string::String> {
    env.events()
        .all()
        .events()
        .iter()
        .filter_map(|event| {
            let ContractEventBody::V0(body) = &event.body;
            match body.topics.first()? {
                ScVal::Symbol(sym) => {
                    Some(alloc::string::String::from_utf8_lossy(sym.0.as_slice()).into_owned())
                }
                _ => None,
            }
        })
        .collect()
}
