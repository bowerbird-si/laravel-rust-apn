use std::fmt;

use reqwest::StatusCode;
use serde::Deserialize;

/// Identifiers returned for a successful APNs delivery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApnsResponse {
    /// The APNs notification identifier, if returned.
    pub apns_id: Option<String>,
    /// The APNs unique identifier, if returned.
    pub apns_unique_id: Option<String>,
}

/// A non-200 response from APNs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApnsRejection {
    /// The HTTP status of the response.
    pub status: StatusCode,
    /// The provider's reason, or an unknown reason for a missing or malformed body.
    pub reason: ApnsReason,
    /// The time in Unix milliseconds when APNs confirmed the device token was inactive.
    pub timestamp: Option<u64>,
    /// The APNs notification identifier, if returned.
    pub apns_id: Option<String>,
}

impl ApnsRejection {
    /// Decode a non-200 response from its HTTP status, identifier, and bounded JSON body.
    pub fn from_response(status: StatusCode, apns_id: Option<String>, body: &[u8]) -> Self {
        #[derive(Default, Deserialize)]
        struct ErrorBody {
            reason: Option<String>,
            timestamp: Option<u64>,
        }

        let ErrorBody { reason, timestamp } = serde_json::from_slice(body).unwrap_or_default();
        Self {
            status,
            reason: reason
                .map(ApnsReason::from_wire)
                .unwrap_or_else(|| ApnsReason::Other(String::new())),
            timestamp,
            apns_id,
        }
    }

    /// Return whether the token should be removed for the topic used for this request.
    pub fn should_remove_token(&self) -> bool {
        matches!(
            self.reason,
            ApnsReason::BadDeviceToken | ApnsReason::Unregistered | ApnsReason::DeviceTokenNotForTopic
        )
    }
}

macro_rules! apns_reasons {
    ($(#[$doc:meta] $reason:ident,)*) => {
        /// An APNs error reason. Debug output redacts unrecognized response text.
        #[derive(Clone, Eq, PartialEq)]
        #[non_exhaustive]
        pub enum ApnsReason {
            $(#[$doc] $reason,)*
            /// An unknown provider reason. An empty string represents a missing or malformed reason.
            Other(String),
        }

        impl ApnsReason {
            fn from_wire(reason: String) -> Self {
                match reason.as_str() {
                    $(stringify!($reason) => Self::$reason,)*
                    _ => Self::Other(reason),
                }
            }
        }

        impl fmt::Debug for ApnsReason {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(match self {
                    $(Self::$reason => stringify!($reason),)*
                    Self::Other(_) => "Other([redacted])",
                })
            }
        }
    };
}

apns_reasons! {
    /// Invalid collapse identifier.
    BadCollapseId,
    /// Invalid device token.
    BadDeviceToken,
    /// Invalid expiry date.
    BadExpirationDate,
    /// Invalid APNs message identifier.
    BadMessageId,
    /// Invalid delivery priority.
    BadPriority,
    /// Invalid topic.
    BadTopic,
    /// The token does not match the topic.
    DeviceTokenNotForTopic,
    /// Duplicate request headers.
    DuplicateHeaders,
    /// The connection timed out while idle.
    IdleTimeout,
    /// Invalid push type.
    InvalidPushType,
    /// The request omitted the device token.
    MissingDeviceToken,
    /// The request omitted the topic.
    MissingTopic,
    /// The request omitted the payload.
    PayloadEmpty,
    /// The topic is forbidden for these credentials.
    TopicDisallowed,
    /// Invalid certificate.
    BadCertificate,
    /// The certificate targets another environment.
    BadCertificateEnvironment,
    /// The provider token expired.
    ExpiredProviderToken,
    /// The request is forbidden.
    Forbidden,
    /// Invalid provider token.
    InvalidProviderToken,
    /// The request omitted the provider token.
    MissingProviderToken,
    /// Invalid request path.
    BadPath,
    /// Invalid HTTP method.
    MethodNotAllowed,
    /// The device token expired.
    ExpiredToken,
    /// The device token is no longer active for this topic.
    Unregistered,
    /// The payload exceeds the provider limit.
    PayloadTooLarge,
    /// The provider token changed too frequently.
    TooManyProviderTokenUpdates,
    /// The provider is rate limiting requests.
    TooManyRequests,
    /// The provider encountered an internal error.
    InternalServerError,
    /// The provider is unavailable.
    ServiceUnavailable,
    /// The provider is shutting down.
    Shutdown,
}
