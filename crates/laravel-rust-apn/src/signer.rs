use std::{
    fmt,
    io::Cursor,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls_pki_types::pem::{self, SectionKind};
use serde::Serialize;

use crate::ApnsError;

/// Minimum provider token lifetime in seconds (20 minutes, matching Apple's refresh interval).
const MIN_TOKEN_TTL_SECS: u64 = 1_200;
/// Maximum provider token lifetime in seconds (59 minutes, inside Apple's 60-minute expiry).
const MAX_TOKEN_TTL_SECS: u64 = 3_540;
/// Default provider token lifetime in seconds (50 minutes).
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 3_000;

/// Signs APNs provider tokens with a P-256 private key.
///
/// Load a PKCS#8 key with [`Self::from_pkcs8_pem`] or [`Self::from_pkcs8_der`].
/// Debug output shows only the key and team identifiers.
///
/// ```
/// use aws_lc_rs::{
///     rand::SystemRandom,
///     signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
/// };
/// use laravel_rust_apn::ApnsSigner;
/// let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())?;
/// let signer = ApnsSigner::from_pkcs8_der(key.as_ref(), "EXAMPLEKEY", "EXAMPLETEAM")?;
/// let token = signer.sign_token(1_234)?;
/// assert_eq!(token.split('.').count(), 3);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct ApnsSigner {
    key: Arc<EcdsaKeyPair>,
    key_id: String,
    team_id: String,
}

impl ApnsSigner {
    /// Load a single-block PEM-encoded PKCS#8 private key, such as an APNs `.p8` file.
    pub fn from_pkcs8_pem(
        pem: &str,
        key_id: impl Into<String>,
        team_id: impl Into<String>,
    ) -> Result<Self, ApnsError> {
        let trimmed = pem.trim();
        if !trimmed.starts_with("-----BEGIN PRIVATE KEY-----")
            || !trimmed.ends_with("-----END PRIVATE KEY-----")
            || trimmed.matches("-----BEGIN ").count() != 1
            || trimmed.matches("-----END ").count() != 1
        {
            return Err(ApnsError::InvalidPrivateKey);
        }
        let mut cursor = Cursor::new(trimmed.as_bytes());
        let der = match pem::from_buf(&mut cursor) {
            Ok(Some((SectionKind::PrivateKey, der))) => der,
            _ => return Err(ApnsError::InvalidPrivateKey),
        };
        if !matches!(pem::from_buf(&mut cursor), Ok(None)) {
            return Err(ApnsError::InvalidPrivateKey);
        }
        Self::from_pkcs8_der(&der, key_id, team_id)
    }

    /// Load a DER-encoded PKCS#8 private key.
    pub fn from_pkcs8_der(
        der: &[u8],
        key_id: impl Into<String>,
        team_id: impl Into<String>,
    ) -> Result<Self, ApnsError> {
        let key_id = key_id.into();
        let team_id = team_id.into();
        for (field, value) in [("key_id", &key_id), ("team_id", &team_id)] {
            if !(1..=64).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                return Err(ApnsError::InvalidIdentifier { field });
            }
        }
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
            .map_err(|_| ApnsError::InvalidPrivateKey)?;
        Ok(Self {
            key: Arc::new(key),
            key_id,
            team_id,
        })
    }

    /// Sign a compact ES256 JWT for a non-negative Unix timestamp in seconds.
    pub fn sign_token(&self, issued_at_unix_secs: i64) -> Result<String, ApnsError> {
        if issued_at_unix_secs < 0 {
            return Err(ApnsError::InvalidIssuedAt);
        }

        #[derive(Serialize)]
        struct Header<'a> {
            alg: &'static str,
            kid: &'a str,
        }

        #[derive(Serialize)]
        struct Claims<'a> {
            iss: &'a str,
            iat: i64,
        }

        let header = encode_json(&Header {
            alg: "ES256",
            kid: &self.key_id,
        })?;
        let claims = encode_json(&Claims {
            iss: &self.team_id,
            iat: issued_at_unix_secs,
        })?;
        let mut token = format!("{header}.{claims}");
        let rng = SystemRandom::new();
        let signature = self
            .key
            .sign(&rng, token.as_bytes())
            .map_err(|_| ApnsError::SigningFailed)?;
        token.push('.');
        URL_SAFE_NO_PAD.encode_string(signature.as_ref(), &mut token);
        Ok(token)
    }
}

fn encode_json(value: &impl Serialize) -> Result<String, ApnsError> {
    let json = serde_json::to_vec(value).map_err(|_| ApnsError::SerializationFailed)?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

impl fmt::Debug for ApnsSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApnsSigner")
            .field("key_id", &self.key_id)
            .field("team_id", &self.team_id)
            .finish()
    }
}

/// A thread-safe provider token cache. Clones share the cached token and signing key.
///
/// Use [`Self::token`] to obtain a provider token for the current time.
///
/// ```
/// # fn example(signer: laravel_rust_apn::ApnsSigner) -> Result<(), laravel_rust_apn::ApnsError> {
/// use laravel_rust_apn::ApnsTokenCache;
/// let cache = ApnsTokenCache::new(signer);
/// let token = cache.token()?;
/// assert_eq!(token.split('.').count(), 3);
/// cache.invalidate()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ApnsTokenCache {
    signer: Arc<ApnsSigner>,
    ttl_secs: u64,
    cached: Arc<Mutex<Option<CachedToken>>>,
}

struct CachedToken {
    issued_at: i64,
    token: String,
}

impl ApnsTokenCache {
    /// Create a cache with the default 50-minute lifetime.
    pub fn new(signer: ApnsSigner) -> Self {
        Self {
            signer: Arc::new(signer),
            ttl_secs: DEFAULT_TOKEN_TTL_SECS,
            cached: Arc::default(),
        }
    }

    /// Set a lifetime between 1,200 (20 minutes) and 3,540 seconds (59 minutes).
    ///
    /// Changing the lifetime starts a fresh cache, so existing clones retain their own policy.
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Result<Self, ApnsError> {
        if !(MIN_TOKEN_TTL_SECS..=MAX_TOKEN_TTL_SECS).contains(&ttl_secs) {
            return Err(ApnsError::InvalidTokenTtl);
        }
        if self.ttl_secs != ttl_secs {
            self.ttl_secs = ttl_secs;
            self.cached = Arc::default();
        }
        Ok(self)
    }

    /// Reuse a current token or sign one for the given Unix time in seconds.
    pub fn token_at(&self, now_unix_secs: i64) -> Result<String, ApnsError> {
        if now_unix_secs < 0 {
            return Err(ApnsError::InvalidIssuedAt);
        }
        let mut cached = self.cached.lock().map_err(|_| ApnsError::CachePoisoned)?;
        if let Some(entry) = cached.as_ref()
            && now_unix_secs >= entry.issued_at
            && now_unix_secs.abs_diff(entry.issued_at) < self.ttl_secs
        {
            return Ok(entry.token.clone());
        }
        let token = self.signer.sign_token(now_unix_secs)?;
        *cached = Some(CachedToken {
            issued_at: now_unix_secs,
            token: token.clone(),
        });
        Ok(token)
    }

    /// Obtain a token for the current system time.
    pub fn token(&self) -> Result<String, ApnsError> {
        let age = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ApnsError::ClockUnavailable)?;
        self.token_at(i64::try_from(age.as_secs()).map_err(|_| ApnsError::ClockUnavailable)?)
    }

    /// Clear the cached token for all clones sharing this cache.
    pub fn invalidate(&self) -> Result<(), ApnsError> {
        *self.cached.lock().map_err(|_| ApnsError::CachePoisoned)? = None;
        Ok(())
    }
}

impl fmt::Debug for ApnsTokenCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApnsTokenCache")
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::expect_used)]
    fn poisoned_cache_returns_errors() -> Result<(), Box<dyn std::error::Error>> {
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())?;
        let cache = ApnsTokenCache::new(ApnsSigner::from_pkcs8_der(
            der.as_ref(),
            "EXAMPLEKEY",
            "EXAMPLETEAM",
        )?);
        let shared = cache.clone();
        let panic = std::thread::spawn(move || {
            let _guard = shared.cached.lock().expect("lock before poisoning");
            panic!("poison test cache");
        })
        .join();
        assert!(panic.is_err());
        assert!(matches!(cache.token_at(100), Err(ApnsError::CachePoisoned)));
        assert!(matches!(cache.invalidate(), Err(ApnsError::CachePoisoned)));
        Ok(())
    }
}
