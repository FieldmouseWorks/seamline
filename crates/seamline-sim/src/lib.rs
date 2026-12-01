//! Everything on the "source" side of the seam, with no real data anywhere:
//!
//! - [`local`]: what an incident looks like in a made-up CAD's own feed, with
//!   that agency's own codes;
//! - [`mapping`]: a plain file an agency writes once, saying which common
//!   value each of its codes means;
//! - [`adapter`]: the conversion from the first to EIDO, using the second;
//! - [`scenario`]: invented incidents to feed through it.
//!
//! The agencies, people, addresses and incident numbers here are fictional.

pub mod adapter;
pub mod local;
pub mod mapping;
pub mod scenario;
