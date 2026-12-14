# Cookbook

## Send directly with `ApnsClient` and prune invalid tokens

Use `ApnsClient::send` directly when you want structured `ApnsResponse` headers (`apns_id`, `apns_unique_id`) or token-pruning decisions from `ApnsRejection::should_remove_token()` (this example also depends on `serde_json`):

```rust
use laravel_rust_apn::{ApnsClient, ApnsError, ApnsPayload, ApnsPriority, ApnsReason, ApnsRequest};

async fn send_alert(
    client: &ApnsClient,
    device_token: &str,
    registered_at_ms: u64,
) -> Result<(), ApnsError> {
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
            // Confirm the token belongs to the configured environment and topic before deleting.
            // For `410 Unregistered`, require `rejection.timestamp` and compare it against your
            // stored registration timestamp so a freshly re-registered token is not removed.
            let stale_unregistered = rejection.reason != ApnsReason::Unregistered
                || rejection
                    .timestamp
                    .is_some_and(|ts| ts >= registered_at_ms);
            let _should_prune = stale_unregistered;
            Ok(())
        }
        Err(error) => Err(error),
    }
}
```

## Send a silent background notification

Apple requires `apns-priority: 5` (`ApnsPriority::ConservePower`) and `content-available: 1` without `alert`, `sound`, or `badge` on background pushes (this example also depends on `serde_json`):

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
cargo add laravel-rust-apn --no-default-features
```

```rust
use laravel_rust_apn::{ApnsClient, ApnsEnvironment, ApnsError, ApnsSigner};

fn build_standalone_client(pem: &str, env_name: &str) -> Result<ApnsClient, ApnsError> {
    let environment = ApnsEnvironment::parse(env_name)?;
    let signer = ApnsSigner::from_pkcs8_pem(pem, "EXAMPLEKEY", "EXAMPLETEAM")?;
    ApnsClient::builder(signer, "com.example.app")
        .with_environment(environment)
        .with_token_ttl_secs(2_700)
        .build()
}
```
