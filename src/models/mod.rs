//! What the crate stores and the vocabulary it grants access in.

#[cfg(feature = "database")]
pub(crate) mod audit;
#[cfg(feature = "database")]
pub(crate) mod grant;
pub(crate) mod permission;
