use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{ApnsError, ApnsPushType};

/// The structured alert in an APNs payload.
///
/// Build an alert with [`ApnsPayload::alert`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApnsAlert {
    /// The notification title.
    pub title: String,
    /// The notification body.
    pub body: String,
    /// The optional subtitle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
}

/// Apple's reserved `aps` dictionary.
///
/// Inspect the dictionary with [`ApnsPayload::aps`].
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ApsDictionary {
    /// The optional structured alert.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert: Option<ApnsAlert>,
    /// The optional badge number. Zero clears the badge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge: Option<u32>,
    /// The optional notification sound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sound: Option<String>,
    /// The identifier for grouping associated notifications.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    /// The registered notification category identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Whether a notification service extension may modify the notification, represented by 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutable_content: Option<u8>,
    /// Whether new background content is available, represented by 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_available: Option<u8>,
    /// Apple's interruption level string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interruption_level: Option<String>,
    /// The score used to rank the notification in a summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relevance_score: Option<f64>,
}

/// An APNs payload with Apple's dictionary and optional custom JSON fields.
///
/// ```
/// use laravel_rust_apn::{ApnsPayload, ApnsPushType};
/// let payload = ApnsPayload::alert("Example", "A new message").badge(1);
/// let bytes = payload.to_json_bytes(ApnsPushType::Alert)?;
/// assert!(!bytes.is_empty());
/// # Ok::<(), laravel_rust_apn::ApnsError>(())
/// ```
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApnsPayload {
    aps: ApsDictionary,
    #[serde(flatten)]
    custom: BTreeMap<String, Value>,
}

impl ApnsPayload {
    /// Create an alert with a title, body, and the default sound.
    pub fn alert(title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            aps: ApsDictionary {
                alert: Some(ApnsAlert {
                    title: title.into(),
                    body: body.into(),
                    subtitle: None,
                }),
                sound: Some("default".into()),
                ..ApsDictionary::default()
            },
            custom: BTreeMap::new(),
        }
    }

    /// Create a silent background payload with `content-available: 1`.
    pub fn background() -> Self {
        Self {
            aps: ApsDictionary {
                content_available: Some(1),
                ..ApsDictionary::default()
            },
            custom: BTreeMap::new(),
        }
    }

    /// Inspect Apple's dictionary.
    pub fn aps(&self) -> &ApsDictionary {
        &self.aps
    }

    /// Set the subtitle if the payload contains an alert.
    #[must_use]
    pub fn subtitle(mut self, subtitle: impl Into<String>) -> Self {
        if let Some(alert) = &mut self.aps.alert {
            alert.subtitle = Some(subtitle.into());
        }
        self
    }

    /// Set the app badge number.
    #[must_use]
    pub fn badge(mut self, badge: u32) -> Self {
        self.aps.badge = Some(badge);
        self
    }

    /// Set the notification sound.
    #[must_use]
    pub fn sound(mut self, sound: impl Into<String>) -> Self {
        self.aps.sound = Some(sound.into());
        self
    }

    /// Remove the sound field.
    #[must_use]
    pub fn without_sound(mut self) -> Self {
        self.aps.sound = None;
        self
    }

    /// Set the notification's grouping identifier.
    #[must_use]
    pub fn thread_id(mut self, id: impl Into<String>) -> Self {
        self.aps.thread_id = Some(id.into());
        self
    }

    /// Set the registered notification category.
    #[must_use]
    pub fn category(mut self, category: impl Into<String>) -> Self {
        self.aps.category = Some(category.into());
        self
    }

    /// Set or remove the mutable-content flag.
    #[must_use]
    pub fn mutable_content(mut self, enabled: bool) -> Self {
        self.aps.mutable_content = enabled.then_some(1);
        self
    }

    /// Set or remove the content-available flag.
    #[must_use]
    pub fn content_available(mut self, enabled: bool) -> Self {
        self.aps.content_available = enabled.then_some(1);
        self
    }

    /// Set Apple's interruption level string.
    #[must_use]
    pub fn interruption_level(mut self, level: impl Into<String>) -> Self {
        self.aps.interruption_level = Some(level.into());
        self
    }

    /// Set a finite relevance score from zero through one.
    pub fn relevance_score(mut self, score: f64) -> Result<Self, ApnsError> {
        check_score(score)?;
        self.aps.relevance_score = Some(score);
        Ok(self)
    }

    /// Insert or replace a custom top-level field. The key `aps` is reserved.
    pub fn custom_field(
        mut self,
        key: impl Into<String>,
        value: impl Into<Value>,
    ) -> Result<Self, ApnsError> {
        let key = key.into();
        if key == "aps" {
            return Err(ApnsError::ReservedPayloadKey);
        }
        self.custom.insert(key, value.into());
        Ok(self)
    }

    /// Serialize the payload as JSON and enforce the push type's byte limit.
    pub fn to_json_bytes(&self, push_type: ApnsPushType) -> Result<Vec<u8>, ApnsError> {
        if let Some(score) = self.aps.relevance_score {
            check_score(score)?;
        }
        for (field, flag) in [
            ("mutable_content", self.aps.mutable_content),
            ("content_available", self.aps.content_available),
        ] {
            if flag.is_some_and(|flag| flag != 1) {
                return Err(ApnsError::InvalidRequest { field });
            }
        }
        let bytes = serde_json::to_vec(self).map_err(|_| ApnsError::SerializationFailed)?;
        let max_bytes = push_type.max_payload_bytes();
        if bytes.len() > max_bytes {
            return Err(ApnsError::PayloadTooLarge {
                size: bytes.len(),
                max_bytes,
            });
        }
        Ok(bytes)
    }
}

fn check_score(score: f64) -> Result<(), ApnsError> {
    if (0.0..=1.0).contains(&score) {
        Ok(())
    } else {
        Err(ApnsError::InvalidRelevanceScore)
    }
}
