//! Apple Push Notification service (APNs) HTTP/2 client with ES256 .p8 JWT signing and token caching for Laravel for Rust.
//!
//! ```
//! assert_eq!(laravel_rust_apn::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_apn::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}

mod client;
mod error;
mod payload;
mod request;
mod response;
mod signer;

#[cfg(feature = "laravel")]
mod integration;

pub use client::{ApnsClient, ApnsClientBuilder};
pub use error::ApnsError;
#[cfg(feature = "laravel")]
pub use integration::{Apn, ApnsRoute};
pub use payload::{ApnsAlert, ApnsPayload, ApsDictionary};
pub use request::{
    ApnsEnvironment, ApnsPriority, ApnsPushType, ApnsRequest, DeviceToken, device_endpoint,
    validate_device_token,
};
pub use response::{ApnsReason, ApnsRejection, ApnsResponse};
pub use signer::{ApnsSigner, ApnsTokenCache, DEFAULT_TOKEN_TTL_SECS};
