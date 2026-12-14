//! Exercise notification preparation, the container binding, and queued delivery.
#![cfg(feature = "laravel")]
#![allow(clippy::expect_used)]

mod support;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::{Response, Version};
use laravel::{
    Application,
    config::Env,
    notification,
    notification::{Channel, Receives},
};
use laravel_rust_apn::{
    Apn, ApnsClient, ApnsError, ApnsPayload, ApnsPriority, ApnsPushType, ApnsRequest, ApnsRoute, DeviceToken,
};
use serde_json::json;
use support::{Chunks, MockServer};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

struct Device(ApnsRoute);

impl Receives<Apn> for Device {
    fn route(&self) -> Option<ApnsRoute> {
        Some(self.0.clone())
    }
}

struct ExampleNotification(ApnsRequest);

#[notification]
impl ExampleNotification {
    #[via(Apn)]
    fn apns(&self, _device: &Device) -> ApnsRequest {
        self.0.clone()
    }
}

#[tokio::test]
async fn resolves_client_for_immediate_and_queued_notifications() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let received = calls.clone();
    let server = MockServer::start(move |request| {
        assert_eq!(request.version(), Version::HTTP_2);
        assert_eq!(request.headers()["apns-topic"], "com.example.app.route");
        assert!(request.headers().contains_key("authorization"));
        assert!(matches!(
            &request.uri().path()["/3/device/".len()..][..2],
            "ab" | "cd"
        ));
        received.fetch_add(1, Ordering::SeqCst);
        Response::new(Chunks::new([]))
    })
    .await;
    let secret = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())?;
    let signer = laravel_rust_apn::ApnsSigner::from_pkcs8_der(secret.as_ref(), "EXAMPLEKEY", "EXAMPLETEAM")?;
    let client = ApnsClient::builder(signer, "com.example.app")
        .with_insecure_loopback_base_url(&server.base_url)
        .build()?;
    let env: Env = [
        (
            "APP_KEY".to_owned(),
            format!("base64:{}", STANDARD.encode([1; 32])),
        ),
        ("QUEUE_CONNECTION".to_owned(), "sync".to_owned()),
    ]
    .into_iter()
    .collect();
    let app = Application::configure()
        .replace_env(env)
        .with_services(move |services| {
            services.instance(client);
        })
        .create();
    let device = Device(
        ApnsRoute::new(vec![
            DeviceToken::new(&"ab".repeat(32))?,
            DeviceToken::new(&"cd".repeat(32))?,
        ])?
        .with_topic("com.example.app.route")?,
    );
    let mut request = ApnsRequest::new(ApnsPayload::alert("Example", "Test"));
    request.topic = Some("com.example.app.message".into());

    app.boot()
        .await
        .map_err(Box::<dyn std::error::Error + Send + Sync>::from)?;
    app.scope(async || -> laravel::Result<()> {
        notification::to(&device)
            .send(ExampleNotification(request.clone()))
            .await?;
        notification::to(&device)
            .queue(ExampleNotification(request))
            .await?;

        let mut invalid = ApnsRequest::new(ApnsPayload::background());
        invalid.push_type = ApnsPushType::Background;
        invalid.priority = Some(ApnsPriority::Immediate);
        let error = notification::to(&device)
            .send(ExampleNotification(invalid.clone()))
            .await
            .expect_err("bad priority");
        assert!(matches!(
            error.downcast_ref::<ApnsError>(),
            Some(ApnsError::InvalidRequest { field: "priority" })
        ));
        assert!(
            notification::to(&device)
                .queue(ExampleNotification(invalid))
                .await
                .is_err()
        );
        Ok(())
    })
    .await
    .map_err(Box::<dyn std::error::Error + Send + Sync>::from)?;
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    Ok(())
}

#[test]
fn route_deserialization_validates_tokens_and_topic() -> TestResult {
    let token = "AB".repeat(32);
    let route: ApnsRoute =
        serde_json::from_value(json!({"device_tokens": [token], "topic": "com.example.app"}))?;
    assert_eq!(route.device_tokens()[0].as_str(), "ab".repeat(32));
    assert_eq!(route.topic(), Some("com.example.app"));
    for value in [
        json!({"device_tokens": []}),
        json!({"device_tokens": ["invalid"]}),
        json!({"device_tokens": [token], "topic": "com.example.app\n"}),
    ] {
        assert!(serde_json::from_value::<ApnsRoute>(value).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn calling_channel_outside_context_returns_an_error() -> TestResult {
    let route = ApnsRoute::single(&"ab".repeat(32))?;
    let request = ApnsRequest::new(ApnsPayload::alert("Example", "Test"));
    assert!(<Apn as Channel>::send(route, request).await.is_err());
    Ok(())
}
