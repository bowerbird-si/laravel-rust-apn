//! Exercise the client over actual cleartext HTTP/2.
#![allow(clippy::expect_used)]

mod support;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{Method, Response, StatusCode, Version, body::Bytes};
use laravel_rust_apn::{
    ApnsClient, ApnsError, ApnsPayload, ApnsPriority, ApnsPushType, ApnsReason, ApnsRequest, ApnsSigner,
};
use serde_json::{Value, json};
use support::{Chunks, MockServer};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MESSAGE_ID: &str = "01234567-89ab-cdef-0123-456789abcdef";

fn random_signer() -> (ApnsSigner, Vec<u8>) {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .expect("generate synthetic key");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref())
        .expect("parse synthetic key");
    let signer =
        ApnsSigner::from_pkcs8_der(der.as_ref(), "EXAMPLEKEY", "EXAMPLETEAM").expect("synthetic signer");
    (signer, pair.public_key().as_ref().to_vec())
}

#[tokio::test]
async fn sends_signed_http2_request_with_all_headers() -> TestResult {
    let (signing, public) = random_signer();
    let token = "ab".repeat(32);
    let endpoint = format!("/prefix/3/device/{token}");
    let server = MockServer::start(move |request| {
        assert_eq!(request.version(), Version::HTTP_2);
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), endpoint);
        for (name, value) in [
            ("apns-topic", "com.example.app"),
            ("apns-push-type", "alert"),
            ("apns-priority", "10"),
            ("apns-collapse-id", "example-notification"),
            ("apns-id", MESSAGE_ID),
            ("apns-expiration", "1234"),
            ("content-type", "application/json"),
        ] {
            assert_eq!(request.headers()[name], value);
        }
        let jwt = request.headers()["authorization"]
            .to_str()
            .expect("ASCII authorization")
            .strip_prefix("bearer ")
            .expect("bearer authorization");
        let (signed, sig) = jwt.rsplit_once('.').expect("signature");
        let (header, claims) = signed.split_once('.').expect("claim set");
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("header base64url"))
                .expect("header JSON");
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).expect("claims base64url"))
                .expect("claims JSON");
        assert_eq!(header, json!({"alg": "ES256", "kid": "EXAMPLEKEY"}));
        assert_eq!(claims["iss"], "EXAMPLETEAM");
        assert!(claims["iat"].as_i64().is_some_and(|iat| iat > 0));
        let raw_signature = URL_SAFE_NO_PAD.decode(sig).expect("signature base64url");
        assert_eq!(raw_signature.len(), 64);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public)
            .verify(signed.as_bytes(), &raw_signature)
            .expect("valid ES256 signature");
        let payload: Value = serde_json::from_slice(request.body()).expect("payload JSON");
        assert_eq!(payload["aps"]["sound"], "default");
        Response::builder()
            .header("apns-id", MESSAGE_ID)
            .header("apns-unique-id", "example-server-id")
            .body(Chunks::default())
            .expect("response")
    })
    .await;
    let client = ApnsClient::builder(signing, "com.example.app")
        .with_insecure_loopback_base_url(&format!("{}/prefix/", server.base_url))
        .build()?;
    let mut request = ApnsRequest::new(ApnsPayload::alert("Example", "Test"));
    request.apns_id = Some(MESSAGE_ID.into());
    request.expiration = Some(1_234);
    request.priority = Some(ApnsPriority::Immediate);
    request.collapse_id = Some("example-notification".into());
    let result = client.send(&token.to_ascii_uppercase(), &request).await?;
    assert_eq!(result.apns_id.as_deref(), Some(MESSAGE_ID));
    assert_eq!(result.apns_unique_id.as_deref(), Some("example-server-id"));
    Ok(())
}

#[tokio::test]
async fn maps_apns_rejections_and_uses_background_priority() -> TestResult {
    let server = MockServer::start(|request| {
        assert_eq!(request.version(), Version::HTTP_2);
        assert_eq!(request.headers()["apns-topic"], "com.example.app.background");
        assert_eq!(request.headers()["apns-priority"], "5");
        assert_eq!(request.headers()["apns-push-type"], "background");
        let (status, body) = match &request.uri().path()["/3/device/".len()..][..2] {
            "aa" => (
                StatusCode::GONE,
                r#"{"reason":"Unregistered","timestamp":1234567890000}"#,
            ),
            "bb" => (StatusCode::BAD_REQUEST, r#"{"reason":"BadDeviceToken"}"#),
            "cc" => (StatusCode::FORBIDDEN, r#"{"reason":"ExpiredProviderToken"}"#),
            "dd" => (StatusCode::BAD_REQUEST, r#"{"reason":"DeviceTokenNotForTopic"}"#),
            _ => (
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"reason":"ExampleNewReason"}"#,
            ),
        };
        Response::builder()
            .status(status)
            .header("apns-id", MESSAGE_ID)
            .body(Chunks::new([Bytes::from_static(body.as_bytes())]))
            .expect("response")
    })
    .await;
    let client = ApnsClient::builder(random_signer().0, "com.example.app")
        .with_insecure_loopback_base_url(&server.base_url)
        .build()?;
    let mut request = ApnsRequest::new(ApnsPayload::background());
    request.push_type = ApnsPushType::Background;
    request.topic = Some("com.example.app.background".into());
    for (device, status, reason, timestamp, remove) in [
        ("aa", 410, ApnsReason::Unregistered, Some(1_234_567_890_000), true),
        ("bb", 400, ApnsReason::BadDeviceToken, None, true),
        ("cc", 403, ApnsReason::ExpiredProviderToken, None, false),
        ("dd", 400, ApnsReason::DeviceTokenNotForTopic, None, true),
        (
            "ee",
            503,
            ApnsReason::Other("ExampleNewReason".into()),
            None,
            false,
        ),
    ] {
        let Err(ApnsError::Rejected(rejection)) = client.send(&device.repeat(32), &request).await else {
            return Err("expected APNs rejection".into());
        };
        assert_eq!(rejection.status.as_u16(), status);
        assert_eq!(rejection.reason, reason);
        assert_eq!(rejection.timestamp, timestamp);
        assert_eq!(rejection.apns_id.as_deref(), Some(MESSAGE_ID));
        assert_eq!(rejection.should_remove_token(), remove);
    }
    Ok(())
}

#[tokio::test]
async fn redirect_target_receives_no_requests() -> TestResult {
    let redirected = Arc::new(AtomicUsize::new(0));
    let calls = redirected.clone();
    let other_origin = MockServer::start(move |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        Response::new(Chunks::default())
    })
    .await;
    let cross_origin_target = format!("{}/redirect-target", other_origin.base_url);
    let server = MockServer::start(move |_| {
        Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header("location", cross_origin_target.as_str())
            .body(Chunks::default())
            .expect("response")
    })
    .await;
    let client = ApnsClient::builder(random_signer().0, "com.example.app")
        .with_insecure_loopback_base_url(&server.base_url)
        .build()?;
    let request = ApnsRequest::new(ApnsPayload::alert("Example", "Test"));
    assert!(matches!(
        client.send(&"ab".repeat(32), &request).await,
        Err(ApnsError::Rejected(rejection)) if rejection.status == StatusCode::TEMPORARY_REDIRECT
    ));
    assert_eq!(redirected.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn limits_streamed_response_bytes_for_success_and_rejection() -> TestResult {
    let server = MockServer::start(|request| {
        let token = &request.uri().path()["/3/device/".len()..];
        let status = if token.starts_with("aa") {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::OK
        };
        let last_chunk = if token.starts_with("bb") { "34" } else { "345" };
        Response::builder()
            .status(status)
            .body(Chunks::new([
                Bytes::from_static(b"12"),
                Bytes::from_static(last_chunk.as_bytes()),
            ]))
            .expect("response")
    })
    .await;
    let client = ApnsClient::builder(random_signer().0, "com.example.app")
        .with_insecure_loopback_base_url(&server.base_url)
        .with_max_response_bytes(4)
        .build()?;
    let request = ApnsRequest::new(ApnsPayload::alert("Example", "Test"));
    for token in ["aa", "cc"] {
        assert!(matches!(
            client.send(&token.repeat(32), &request).await,
            Err(ApnsError::ResponseTooLarge { max_bytes: 4 })
        ));
    }
    assert!(client.send(&"bb".repeat(32), &request).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_request_before_contacting_server() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let received = calls.clone();
    let server = MockServer::start(move |_| {
        received.fetch_add(1, Ordering::SeqCst);
        Response::new(Chunks::default())
    })
    .await;
    let client = ApnsClient::builder(random_signer().0, "com.example.app")
        .with_insecure_loopback_base_url(&server.base_url)
        .build()?;
    let mut request = ApnsRequest::new(ApnsPayload::background());
    request.push_type = ApnsPushType::Background;
    request.priority = Some(ApnsPriority::Immediate);
    assert!(matches!(
        client.send("bad-token", &request).await,
        Err(ApnsError::InvalidDeviceToken)
    ));
    assert!(matches!(
        client.send(&"ab".repeat(32), &request).await,
        Err(ApnsError::InvalidRequest { field: "priority" })
    ));
    request.priority = None;
    request.payload = request.payload.custom_field("example", "a".repeat(4_096))?;
    assert!(matches!(
        client.send(&"ab".repeat(32), &request).await,
        Err(ApnsError::PayloadTooLarge { .. })
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    Ok(())
}
