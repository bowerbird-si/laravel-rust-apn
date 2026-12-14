use std::fmt;

use crate::ApnsRejection;

/// An APNs configuration, signing, validation, transport, or provider error.
///
/// Formatting an error omits credentials, request URLs, and untrusted response text.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum ApnsError {
    /// The key is invalid or cannot be used for P-256 signing.
    #[error("invalid P-256 PKCS#8 private key")]
    InvalidPrivateKey,
    /// The supplied signing identifier is invalid.
    #[error("invalid APNs signing identifier: {field}")]
    InvalidIdentifier {
        /// The identifier field.
        field: &'static str,
    },
    /// The issuance timestamp is negative.
    #[error("invalid provider token issuance timestamp")]
    InvalidIssuedAt,
    /// The provider token could not be signed.
    #[error("could not sign APNs provider token")]
    SigningFailed,
    /// The configured token lifetime is outside the supported range (1,200–3,540 seconds).
    #[error("APNs token TTL must be between 1200 and 3540 seconds")]
    InvalidTokenTtl,
    /// The token cache lock was poisoned.
    #[error("APNs token cache lock was poisoned")]
    CachePoisoned,
    /// The current time cannot be represented as Unix seconds.
    #[error("current time cannot be represented as Unix seconds")]
    ClockUnavailable,
    /// The environment name was unrecognized.
    #[error("invalid APNs environment")]
    InvalidEnvironment,
    /// The token is outside the supported hexadecimal format.
    #[error("invalid APNs device token")]
    InvalidDeviceToken,
    /// The base URL violates the transport policy.
    #[error("invalid APNs base URL")]
    InvalidBaseUrl,
    /// The configured response limit is zero.
    #[error("APNs response limit must be greater than zero")]
    InvalidResponseLimit,
    /// The given request field is invalid.
    #[error("invalid APNs request field: {field}")]
    InvalidRequest {
        /// The invalid field.
        field: &'static str,
    },
    /// A custom field tried to use the reserved `aps` key.
    #[error("aps is a reserved APNs payload key")]
    ReservedPayloadKey,
    /// The relevance score is non-finite or outside zero through one.
    #[error("APNs relevance score must be finite and between zero and one")]
    InvalidRelevanceScore,
    /// JSON serialization failed.
    #[error("could not serialize APNs JSON")]
    SerializationFailed,
    /// The serialized message exceeds the selected push type's limit.
    #[error("APNs payload is {size} bytes, exceeding the {max_bytes}-byte limit")]
    PayloadTooLarge {
        /// Serialized payload length in bytes.
        size: usize,
        /// Maximum permitted payload length in bytes.
        max_bytes: usize,
    },
    /// The HTTP client could not be built.
    #[error("could not configure APNs HTTP client")]
    ClientBuildFailed,
    /// The HTTP request or response read failed.
    #[error("APNs HTTP transport failed")]
    TransportFailed,
    /// The response exceeded the configured limit.
    #[error("APNs response exceeds the {max_bytes}-byte limit")]
    ResponseTooLarge {
        /// Maximum permitted response length in bytes.
        max_bytes: usize,
    },
    /// APNs returned a status other than 200.
    #[error("APNs rejected the request with HTTP {status}", status = .0.status.as_u16())]
    Rejected(ApnsRejection),
}

impl fmt::Debug for ApnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}
