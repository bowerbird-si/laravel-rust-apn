//! Signing, token lifetime, and local input validation.
#![allow(clippy::expect_used)]

use aws_lc_rs::{
    pkcs8::Document,
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
    },
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use laravel_rust_apn::{
    ApnsClient, ApnsEnvironment, ApnsError, ApnsPayload, ApnsPriority, ApnsPushType, ApnsReason,
    ApnsRejection, ApnsRequest, ApnsSigner, ApnsTokenCache, DEFAULT_TOKEN_TTL_SECS, DeviceToken,
    device_endpoint, validate_device_token,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn generate_key() -> Result<Document, Box<dyn std::error::Error>> {
    Ok(EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &SystemRandom::new(),
    )?)
}

fn to_pem(der: &[u8]) -> String {
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    let encoded = STANDARD.encode(der);
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("ASCII base64"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

fn signer(der: &[u8]) -> Result<ApnsSigner, Box<dyn std::error::Error>> {
    Ok(ApnsSigner::from_pkcs8_der(der, "EXAMPLEKEY", "EXAMPLETEAM")?)
}

fn verify_es256(der: &[u8], token: &str) -> TestResult {
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)?;
    let parts: Vec<_> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert!(parts.iter().all(|part| !part.contains('=')));
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0])?)?;
    assert_eq!(header, json!({"alg": "ES256", "kid": "EXAMPLEKEY"}));
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1])?)?;
    assert_eq!(claims, json!({"iss": "EXAMPLETEAM", "iat": 1234}));
    let signature = URL_SAFE_NO_PAD.decode(parts[2])?;
    assert_eq!(signature.len(), 64);
    let signed = format!("{}.{}", parts[0], parts[1]);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pair.public_key().as_ref())
        .verify(signed.as_bytes(), &signature)?;
    Ok(())
}

fn issued_at(token: &str) -> i64 {
    let claim_set = token.split('.').nth(1).expect("JWT claims");
    let bytes = URL_SAFE_NO_PAD.decode(claim_set).expect("base64url");
    let value: Value = serde_json::from_slice(&bytes).expect("JSON claim set");
    value["iat"].as_i64().expect("integer timestamp")
}

#[test]
fn pem_and_der_sign_valid_compact_es256() -> TestResult {
    let key = generate_key()?;
    let from_der = signer(key.as_ref())?;
    let pem = to_pem(key.as_ref());
    let from_pem = ApnsSigner::from_pkcs8_pem(&pem, "EXAMPLEKEY", "EXAMPLETEAM")?;
    verify_es256(key.as_ref(), &from_pem.sign_token(1_234)?)?;
    verify_es256(key.as_ref(), &from_der.sign_token(1_234)?)?;
    assert!(matches!(
        ApnsSigner::from_pkcs8_pem(&format!("{pem}{pem}"), "EXAMPLEKEY", "EXAMPLETEAM"),
        Err(ApnsError::InvalidPrivateKey)
    ));
    let extra_sec1 = format!("{pem}-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n");
    let extra_cert = format!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{pem}");
    for mixed in [extra_sec1, extra_cert] {
        assert!(matches!(
            ApnsSigner::from_pkcs8_pem(&mixed, "EXAMPLEKEY", "EXAMPLETEAM"),
            Err(ApnsError::InvalidPrivateKey)
        ));
    }
    Ok(())
}

#[test]
fn rejects_bad_keys_identifiers_and_negative_time() -> TestResult {
    let der = generate_key()?;
    for bad_id in ["", "with spaces", "new\nline", "a-b", "Ä", &"A".repeat(65)] {
        assert!(matches!(
            ApnsSigner::from_pkcs8_der(der.as_ref(), bad_id, "EXAMPLETEAM"),
            Err(ApnsError::InvalidIdentifier { field: "key_id" })
        ));
        assert!(matches!(
            ApnsSigner::from_pkcs8_der(der.as_ref(), "EXAMPLEKEY", bad_id),
            Err(ApnsError::InvalidIdentifier { field: "team_id" })
        ));
    }
    assert!(matches!(
        ApnsSigner::from_pkcs8_pem("invalid", "A", "B"),
        Err(ApnsError::InvalidPrivateKey)
    ));
    assert!(matches!(
        ApnsSigner::from_pkcs8_der(b"invalid", "A", "B"),
        Err(ApnsError::InvalidPrivateKey)
    ));
    assert!(matches!(
        signer(der.as_ref())?.sign_token(-1),
        Err(ApnsError::InvalidIssuedAt)
    ));
    Ok(())
}

#[test]
fn cache_hits_expires_recovers_from_clock_rollback_and_invalidates() -> TestResult {
    assert_eq!(DEFAULT_TOKEN_TTL_SECS, 3_000);
    let cache = ApnsTokenCache::new(signer(generate_key()?.as_ref())?);
    let clone = cache.clone();
    let first = cache.token_at(100)?;
    assert!(first == clone.token_at(3_099)?);
    assert_eq!(issued_at(&cache.token_at(3_100)?), 3_100);
    assert_eq!(issued_at(&clone.token_at(2_900)?), 2_900);
    cache.invalidate()?;
    assert_eq!(issued_at(&clone.token_at(2_901)?), 2_901);
    assert_eq!(issued_at(&cache.token_at(i64::MAX)?), i64::MAX);
    assert!(matches!(cache.token_at(-1), Err(ApnsError::InvalidIssuedAt)));
    Ok(())
}

#[test]
fn token_ttl_bounds_and_clone_lifetime() -> TestResult {
    let cache = ApnsTokenCache::new(signer(generate_key()?.as_ref())?);
    for invalid in [0, 1, 1_199, 3_541, u64::MAX] {
        assert!(matches!(
            cache.clone().with_ttl_secs(invalid),
            Err(ApnsError::InvalidTokenTtl)
        ));
    }
    cache.clone().with_ttl_secs(3_540)?;
    assert_eq!(issued_at(&cache.token_at(3)?), 3);
    let twenty_minutes = cache.clone().with_ttl_secs(1_200)?;
    assert_eq!(issued_at(&twenty_minutes.token_at(4)?), 4);
    assert_eq!(issued_at(&twenty_minutes.token_at(1_203)?), 4);
    assert_eq!(issued_at(&twenty_minutes.token_at(1_204)?), 1_204);
    assert_eq!(issued_at(&cache.token_at(1_204)?), 3);
    Ok(())
}

#[test]
fn token_and_environment_validation() -> TestResult {
    let token = "FA".repeat(32);
    let normalized = token.to_ascii_lowercase();
    assert_eq!(validate_device_token(&format!(" \t{token}\r\n"))?, normalized);
    assert_eq!(validate_device_token(&"12".repeat(128))?.len(), 256);
    for invalid in [
        String::new(),
        "a".repeat(62),
        "a".repeat(65),
        "a".repeat(258),
        "XX".repeat(32),
        format!("{}ａ", "a".repeat(63)),
        format!("\u{a0}{token}"),
    ] {
        assert!(matches!(
            DeviceToken::new(&invalid),
            Err(ApnsError::InvalidDeviceToken)
        ));
        assert!(serde_json::from_value::<DeviceToken>(json!(invalid)).is_err());
    }
    let decoded: DeviceToken = serde_json::from_value(json!(token))?;
    assert_eq!(decoded.as_str(), normalized);
    assert_eq!(serde_json::to_value(&decoded)?, json!(normalized));
    assert!(!format!("{decoded:?}").contains(&normalized));

    assert_eq!(ApnsEnvironment::parse("PrOd")?, ApnsEnvironment::Production);
    assert_eq!(ApnsEnvironment::parse("sandbox")?, ApnsEnvironment::Sandbox);
    assert_eq!(ApnsEnvironment::parse("DEVeloPment")?, ApnsEnvironment::Sandbox);
    assert!(matches!(
        ApnsEnvironment::parse("prodution"),
        Err(ApnsError::InvalidEnvironment)
    ));
    assert_eq!(
        device_endpoint(ApnsEnvironment::Sandbox, &token)?,
        format!("https://api.sandbox.push.apple.com/3/device/{normalized}")
    );
    Ok(())
}

#[test]
fn payload_fields_and_request_round_trip() -> TestResult {
    let payload = ApnsPayload::alert("Example", "Test")
        .subtitle("Details")
        .sound("example.aiff")
        .badge(0)
        .thread_id("example-thread")
        .category("EXAMPLE")
        .mutable_content(true)
        .content_available(true)
        .interruption_level("passive")
        .relevance_score(0.5)?
        .custom_field("count", json!(1))?;
    let request = ApnsRequest::new(payload);
    let serialized = serde_json::to_vec(&request)?;
    let decoded: ApnsRequest = serde_json::from_slice(&serialized)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&decoded.payload.to_json_bytes(decoded.push_type)?)?,
        json!({
            "aps": {
                "alert": {"title": "Example", "body": "Test", "subtitle": "Details"},
                "badge": 0, "sound": "example.aiff", "thread-id": "example-thread", "category": "EXAMPLE",
                "mutable-content": 1, "content-available": 1, "interruption-level": "passive",
                "relevance-score": 0.5
            },
            "count": 1
        })
    );

    let background = ApnsPayload::background();
    assert_eq!(
        serde_json::to_value(background)?,
        json!({"aps": {"content-available": 1}})
    );
    let silent_alert = ApnsPayload::alert("Example", "Test").without_sound();
    assert!(silent_alert.aps().sound.is_none());
    let minimal: ApnsRequest = serde_json::from_value(json!({"payload": {"aps": {}}}))?;
    assert_eq!(minimal.push_type, ApnsPushType::Alert);
    Ok(())
}

#[test]
fn payload_byte_boundaries_and_reserved_fields() -> TestResult {
    for (push_type, max_bytes) in [(ApnsPushType::Alert, 4_096), (ApnsPushType::Voip, 5_120)] {
        let empty = ApnsPayload::background().custom_field("data", "")?;
        let overhead = empty.to_json_bytes(push_type)?.len();
        let data = "a".repeat(max_bytes - overhead - "ü".len()) + "ü";
        let exact = empty.clone().custom_field("data", data.clone())?;
        assert_eq!(exact.to_json_bytes(push_type)?.len(), max_bytes);
        let oversized = empty.custom_field("data", data + "a")?;
        assert!(matches!(
            oversized.to_json_bytes(push_type),
            Err(ApnsError::PayloadTooLarge { size, max_bytes: limit }) if size == max_bytes + 1 && limit == max_bytes
        ));
    }
    assert!(matches!(
        ApnsPayload::background().custom_field("aps", json!({})),
        Err(ApnsError::ReservedPayloadKey)
    ));
    assert!(serde_json::from_str::<ApnsPayload>(r#"{"aps":{},"aps":{}}"#).is_err());
    for score in [f64::NAN, f64::INFINITY, -0.01, 1.01] {
        assert!(matches!(
            ApnsPayload::background().relevance_score(score),
            Err(ApnsError::InvalidRelevanceScore)
        ));
    }
    let deserialized: ApnsPayload = serde_json::from_value(json!({"aps": {"relevance-score": 1.01}}))?;
    assert!(matches!(
        deserialized.to_json_bytes(ApnsPushType::Alert),
        Err(ApnsError::InvalidRelevanceScore)
    ));
    Ok(())
}

#[test]
fn rejects_invalid_request_headers() -> TestResult {
    for bad_priority in [ApnsPriority::Immediate, ApnsPriority::Low] {
        let mut request = ApnsRequest::new(ApnsPayload::background());
        request.push_type = ApnsPushType::Background;
        request.priority = Some(bad_priority);
        assert!(matches!(
            request.validate(),
            Err(ApnsError::InvalidRequest { field: "priority" })
        ));
    }
    for bad_payload in [
        ApnsPayload::alert("Example", "Not silent"),
        ApnsPayload::background().sound("default"),
        ApnsPayload::background().badge(1),
        ApnsPayload::background().content_available(false),
    ] {
        let mut request = ApnsRequest::new(bad_payload);
        request.push_type = ApnsPushType::Background;
        assert!(matches!(
            request.validate(),
            Err(ApnsError::InvalidRequest { field: "payload" })
        ));
    }
    let mut request = ApnsRequest::new(ApnsPayload::background());
    request.push_type = ApnsPushType::Background;
    request.priority = Some(ApnsPriority::ConservePower);
    request.validate()?;
    request.priority = Some(ApnsPriority::Immediate);
    assert!(matches!(
        request.validate(),
        Err(ApnsError::InvalidRequest { field: "priority" })
    ));
    request.priority = Some(ApnsPriority::ConservePower);
    for bad in ["", "line\nbreak", "a b", "ü", &"a".repeat(65)] {
        request.collapse_id = Some(bad.into());
        assert!(matches!(
            request.validate(),
            Err(ApnsError::InvalidRequest { field: "collapse_id" })
        ));
    }
    request.collapse_id = Some("a".repeat(64));
    request.apns_id = Some("ffffffff-ffff-ffff-ffff-ffffffffffff".into());
    request.validate()?;
    request.apns_id = Some("ffffffffffff-ffff-ffff-ffffffff-ffff".into());
    assert!(matches!(
        request.validate(),
        Err(ApnsError::InvalidRequest { field: "apns_id" })
    ));
    request.apns_id = None;
    request.topic = Some("com.example.app\r\n".into());
    assert!(matches!(
        request.validate(),
        Err(ApnsError::InvalidRequest { field: "topic" })
    ));
    Ok(())
}

#[test]
fn validates_transport_configuration() -> TestResult {
    let signing = signer(generate_key()?.as_ref())?;
    let builder = || ApnsClient::builder(signing.clone(), "com.example.app");
    for url in [
        "http://example.test",
        "https:///example.test",
        "https://user@example.test",
        "https://@example.test",
        "https://example.test?test",
        "https://example.test#",
        "https://example.test\\path",
        "https://example.test\t",
        "https://",
    ] {
        assert!(
            matches!(
                builder().with_base_url(url).build(),
                Err(ApnsError::InvalidBaseUrl)
            ),
            "{url:?}"
        );
    }
    for url in [
        "http://example.test",
        "http://127.0.0.2",
        "http://127.1",
        "http://localhost.example.test",
        "http://%6cocalhost",
        "http://2130706433",
        "http://[::ffff:127.0.0.1]",
        "https://localhost",
    ] {
        assert!(
            matches!(
                builder().with_insecure_loopback_base_url(url).build(),
                Err(ApnsError::InvalidBaseUrl)
            ),
            "{url:?}"
        );
    }
    for url in [
        "http://localhost:443",
        "http://127.0.0.1",
        "http://[::1]:443/path",
    ] {
        builder().with_insecure_loopback_base_url(url).build()?;
    }
    builder()
        .with_base_url("https://example.test:443/prefix")
        .build()?;
    assert!(matches!(
        builder().with_max_response_bytes(0).build(),
        Err(ApnsError::InvalidResponseLimit)
    ));
    assert!(matches!(
        builder().with_token_ttl_secs(3_600).build(),
        Err(ApnsError::InvalidTokenTtl)
    ));
    Ok(())
}

#[test]
fn debug_output_omits_credentials_even_in_rejected_response() -> TestResult {
    let key = generate_key()?;
    let pem = to_pem(key.as_ref());
    let signing = signer(key.as_ref())?;
    let cache = ApnsTokenCache::new(signing.clone());
    let jwt = cache.token_at(1)?;
    let builder = ApnsClient::builder(signing.clone(), "com.example.app")
        .with_base_url(&format!("https://example.test/{jwt}"));
    let builder_debug = format!("{builder:?}");
    let client = builder.build()?;
    let failure = ApnsError::Rejected(ApnsRejection {
        status: reqwest::StatusCode::BAD_REQUEST,
        reason: ApnsReason::Other(jwt.clone()),
        timestamp: None,
        apns_id: Some(jwt.clone()),
    });
    let der_b64 = URL_SAFE_NO_PAD.encode(key.as_ref());
    for debug in [
        format!("{signing:?}"),
        format!("{cache:?}"),
        builder_debug,
        format!("{client:?}"),
        format!("{failure:?}"),
    ] {
        assert!(!debug.contains("PRIVATE KEY"));
        assert!(!debug.contains(pem.as_str()));
        assert!(!debug.contains(&der_b64));
        assert!(!debug.contains(&jwt));
    }
    Ok(())
}
