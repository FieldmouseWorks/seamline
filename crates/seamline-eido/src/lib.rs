//! Typed model for a small profile of the NENA Emergency Incident Data Object
//! (EIDO, NENA-STA-021.1b, `eidoVersion` "1.0").
//!
//! The profile covers what a shared incident board needs: the incident, its
//! location, the agencies and agents involved, the units assigned, notes and
//! dispositions. Calls, callbacks, persons, vehicles, alarms, links and merges
//! are left out for now (docs/GAPS.md says why and where they attach).
//!
//! The types make as many rule violations as possible unrepresentable: a
//! common code is a value checked against its registry, a location is given
//! by value or by reference but never both, a unit always names at least one
//! secondary status and one agent. The independent checker in
//! `seamline-check` works on raw JSON and does not use these types, so it can
//! judge EIDOs this crate did not build.

pub mod ids;
pub mod model;
pub mod pidf;
pub mod registry;
mod registry_data;

pub use model::Eido;
