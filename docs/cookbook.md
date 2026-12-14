# Cookbook

## Send directly with `ApnsClient` and prune invalid tokens

Use `ApnsClient::send` directly when you want structured `ApnsResponse` headers (`apns_id`, `apns_unique_id`) or immediate token-pruning decisions from `ApnsRejection::should_remove_token()`:

```rust
use laravel_rust_apn::{ApnsClient, ApnsError, ApnsPayload, ApnsPriority, ApnsRequest};

async fn send_alert(client: &ApnsClient, device_token: &str) -> Result<(), ApnsError> {
    let mut request = ApnsRequest::new(
        ApnsPayload::alert("Build finished", "Deployment succeeded")
            .badge(1)
            .thread_id("deployments")
            .custom_field("release", serde_json::json!("0.1.0"))?,
    );
    request.priority = Some(ApnsPriority::Immediate);
    request.collapse_id = Some("deploy-status".to_owned());

    match client.send(device_token, &request).await {
        Ok(response) => {
            let _ids = (response.apns_id, response.apns_unique_id);
            Ok(())
        }
        Err(ApnsError::Rejected(rejection)) if rejection.should_remove_token() => {
            // Delete the dead token (`BadDeviceToken`, `Unregistered`, or `DeviceTokenNotForTopic`).
            Ok(())
        }
        Err(error) => Err(error),
    }
}
```

## Send a silent background notification

Apple forbids priority `10` (`ApnsPriority::Immediate`) on background pushes. Use `ApnsPayload::background()` with `ApnsPushType::Background` and `ApnsPriority::ConservePower`:

```rust
use laravel_rust_apn::{ApnsPayload, ApnsPriority, ApnsPushType, ApnsRequest};

fn background_sync_request() -> Result<ApnsRequest, laravel_rust_apn::ApnsError> {
    let payload = ApnsPayload::background().custom_field("sync", serde_json::json!(true))?;
    let mut request = ApnsRequest::new(payload);
    request.push_type = ApnsPushType::Background;
    request.priority = Some(ApnsPriority::ConservePower);
    request.validate()?;
    Ok(request)
}
```

## Use without Laravel (`--no-default-features`)

Disable default features to use `ApnsSigner`, `ApnsTokenCache`, `ApnsPayload`, `ApnsRequest`, and `ApnsClient` without depending on `laravel-rust`:

```shellscript
cargo add laravel-rust-apn --no-default-features --git https://github.com/bowerbird-si/laravel-rust-apn
```

```rust
use laravel_rust_apn::{ApnsClient, ApnsEnvironment, ApnsError, ApnsSigner};

fn build_standalone_client(pem: &str, env_name: &str) -> Result<ApnsClient, ApnsError> {
    let environment = ApnsEnvironment::parse(env_name)?;
    let signer = ApnsSigner::from_pkcs8_pem(pem, "EXAMPLEKEY", "EXAMPLETEAM")?;
    ApnsClient::builder(signer, "com.example.app")
        .with_environment(environment)
        .with_token_ttl_secs(2_700)?
        .build()
}
```
