use std::fmt;

use reqwest::header::{HeaderMap, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{ApnsError, ApnsPayload};

/// The APNs host to contact.
///
/// ```
/// use laravel_rust_apn::ApnsEnvironment;
/// assert_eq!(ApnsEnvironment::parse("dev")?, ApnsEnvironment::Sandbox);
/// # Ok::<(), laravel_rust_apn::ApnsError>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApnsEnvironment {
    /// Apple's production endpoint.
    #[default]
    Production,
    /// Apple's development endpoint.
    Sandbox,
}

impl ApnsEnvironment {
    /// Return the HTTPS origin for this environment.
    pub const fn host(self) -> &'static str {
        match self {
            Self::Production => "https://api.push.apple.com",
            Self::Sandbox => "https://api.sandbox.push.apple.com",
        }
    }

    /// Parse `production`, `prod`, `sandbox`, `development`, or `dev`, ignoring ASCII case.
    pub fn parse(raw: &str) -> Result<Self, ApnsError> {
        match raw.to_ascii_lowercase().as_str() {
            "production" | "prod" => Ok(Self::Production),
            "sandbox" | "development" | "dev" => Ok(Self::Sandbox),
            _ => Err(ApnsError::InvalidEnvironment),
        }
    }
}

/// A validated APNs device token. Debug output reveals only its hexadecimal length.
///
/// ```
/// use laravel_rust_apn::DeviceToken;
/// let token = DeviceToken::new(&"AB".repeat(32))?;
/// assert!(token.as_str().starts_with("ab"));
/// # Ok::<(), laravel_rust_apn::ApnsError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct DeviceToken(String);

impl DeviceToken {
    /// Validate and normalize a device token.
    pub fn new(raw: &str) -> Result<Self, ApnsError> {
        validate_device_token(raw).map(Self)
    }

    /// Borrow the normalized hexadecimal string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for DeviceToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(&raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Debug for DeviceToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceToken")
            .field("hex_len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// Trim ASCII whitespace and normalize an even-length ASCII hexadecimal device token.
///
/// Apple treats device tokens as variable-length binary values; this crate enforces a
/// 64–256 hex-character (32–128 byte) safety bound.
pub fn validate_device_token(raw: &str) -> Result<String, ApnsError> {
    let token = raw.trim_ascii();
    if !(64..=256).contains(&token.len())
        || !token.len().is_multiple_of(2)
        || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ApnsError::InvalidDeviceToken);
    }
    Ok(token.to_ascii_lowercase())
}

/// Return the URL for a validated device token in the given APNs environment.
pub fn device_endpoint(env: ApnsEnvironment, device_token: &str) -> Result<String, ApnsError> {
    let token = validate_device_token(device_token)?;
    Ok(format!("{}/3/device/{token}", env.host()))
}

/// The APNs push type, which also determines the serialized payload limit.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum ApnsPushType {
    /// User-facing alert.
    #[default]
    Alert,
    /// Silent background update.
    Background,
    /// Location query.
    Location,
    /// Voice over IP call.
    Voip,
    /// Watch complication update.
    Complication,
    /// File provider update.
    Fileprovider,
    /// Push to Talk update.
    Pushtotalk,
}

impl ApnsPushType {
    /// Return the value for the `apns-push-type` header.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Background => "background",
            Self::Location => "location",
            Self::Voip => "voip",
            Self::Complication => "complication",
            Self::Fileprovider => "fileprovider",
            Self::Pushtotalk => "pushtotalk",
        }
    }

    /// Return the maximum JSON payload size in bytes.
    pub const fn max_payload_bytes(self) -> usize {
        match self {
            Self::Voip => 5_120,
            _ => 4_096,
        }
    }
}

/// The delivery priority sent to APNs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum ApnsPriority {
    /// Deliver at the lowest priority, value 1.
    Low,
    /// Schedule delivery to conserve power, value 5.
    ConservePower,
    /// Deliver immediately, value 10.
    Immediate,
}

impl ApnsPriority {
    /// Return the numerical header value.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::ConservePower => 5,
            Self::Immediate => 10,
        }
    }

    fn header_value(self) -> HeaderValue {
        HeaderValue::from_static(match self {
            Self::Low => "1",
            Self::ConservePower => "5",
            Self::Immediate => "10",
        })
    }
}

/// An APNs notification payload and per-notification headers.
///
/// ```
/// use laravel_rust_apn::{ApnsPayload, ApnsPushType, ApnsRequest};
/// let mut request = ApnsRequest::new(ApnsPayload::background());
/// request.push_type = ApnsPushType::Background;
/// request.validate()?;
/// # Ok::<(), laravel_rust_apn::ApnsError>(())
/// ```
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApnsRequest {
    /// The JSON payload.
    pub payload: ApnsPayload,
    /// The topic override. An absent value uses the client's default topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// The type of notification. Deserialization defaults to `Alert`.
    #[serde(default)]
    pub push_type: ApnsPushType,
    /// The optional hyphenated UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apns_id: Option<String>,
    /// The optional expiry as Unix seconds. Zero requests immediate discard if undeliverable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<u64>,
    /// The optional priority. Background pushes default to `ConservePower`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<ApnsPriority>,
    /// A visible ASCII identifier of at most 64 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapse_id: Option<String>,
}

impl ApnsRequest {
    /// Create an alert request with no per-notification header overrides.
    pub fn new(payload: ApnsPayload) -> Self {
        Self {
            payload,
            push_type: ApnsPushType::Alert,
            topic: None,
            apns_id: None,
            expiration: None,
            priority: None,
            collapse_id: None,
        }
    }

    /// Validate the requested headers and serialized payload before delivery or queueing.
    pub fn validate(&self) -> Result<(), ApnsError> {
        self.prepare(None).map(|_| ())
    }

    pub(crate) fn prepare(
        &self,
        default_topic: Option<&HeaderValue>,
    ) -> Result<(HeaderMap, Vec<u8>), ApnsError> {
        let mut headers = HeaderMap::new();
        if let Some(topic) = &self.topic {
            headers.insert("apns-topic", topic_header(topic)?);
        } else if let Some(topic) = default_topic {
            headers.insert("apns-topic", topic.clone());
        }
        headers.insert(
            "apns-push-type",
            HeaderValue::from_static(self.push_type.as_str()),
        );
        if let Some(id) = &self.apns_id {
            if id.len() != 36
                || !id.bytes().enumerate().all(|(index, byte)| match index {
                    8 | 13 | 18 | 23 => byte == b'-',
                    _ => byte.is_ascii_hexdigit(),
                })
            {
                return Err(ApnsError::InvalidRequest { field: "apns_id" });
            }
            headers.insert("apns-id", visible_header("apns_id", id)?);
        }
        if let Some(expiration) = self.expiration {
            headers.insert("apns-expiration", HeaderValue::from(expiration));
        }
        let priority = if self.push_type == ApnsPushType::Background {
            if matches!(self.priority, Some(ApnsPriority::Immediate | ApnsPriority::Low)) {
                return Err(ApnsError::InvalidRequest { field: "priority" });
            }
            let aps = self.payload.aps();
            if aps.content_available != Some(1)
                || aps.alert.is_some()
                || aps.sound.is_some()
                || aps.badge.is_some()
            {
                return Err(ApnsError::InvalidRequest { field: "payload" });
            }
            Some(self.priority.unwrap_or(ApnsPriority::ConservePower))
        } else {
            self.priority
        };
        if let Some(priority) = priority {
            headers.insert("apns-priority", priority.header_value());
        }
        if let Some(id) = &self.collapse_id {
            if id.len() > 64 {
                return Err(ApnsError::InvalidRequest { field: "collapse_id" });
            }
            headers.insert("apns-collapse-id", visible_header("collapse_id", id)?);
        }

        Ok((headers, self.payload.to_json_bytes(self.push_type)?))
    }
}

pub(crate) fn topic_header(topic: &str) -> Result<HeaderValue, ApnsError> {
    visible_header("topic", topic)
}

fn visible_header(field: &'static str, value: &str) -> Result<HeaderValue, ApnsError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(ApnsError::InvalidRequest { field });
    }
    HeaderValue::from_str(value).map_err(|_| ApnsError::InvalidRequest { field })
}
