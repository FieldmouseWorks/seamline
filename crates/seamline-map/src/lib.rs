//! Reusable source-to-EIDO translation layer, independent of any specific CAD
//! or synthetic simulator:
//!
//! - [`source`]: source-agnostic incident snapshot model that any CAD adapter
//!   (or simulator) populates in its agency's own local codes;
//! - [`mapping`]: versioned TOML mapping file (`mapping_version = 1`) pairing
//!   local codes with validated NENA EIDO common values;
//! - [`adapter`]: deterministic, collision-checked conversion to EIDO.

pub mod adapter;
pub mod mapping;
#[cfg(feature = "six")]
pub mod six;
pub mod source;

pub use adapter::{AdaptError, to_eido};
pub use mapping::{Mapping, MappingError};
pub use source::{SourceAddress, SourceIncident, SourceNote, SourceUnit};
