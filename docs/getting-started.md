# Getting started

Install `laravel-rust-apn` alongside Laravel for Rust 0.3:

```shellscript
cargo add laravel-rust-apn --git https://github.com/bowerbird-si/laravel-rust-apn
```

## Register `ApnsClient` and send a Laravel notification

Load your Apple `.p8` key with `ApnsSigner::from_pkcs8_pem` (or `from_pkcs8_der`), register a shared `ApnsClient` instance in the Laravel service container, and route notifications through the `Apn` channel:

```rust
use laravel::{Application, config::Env, notification, notification::Receives};
use laravel_rust_apn::{Apn, ApnsClient, ApnsEnvironment, ApnsPayload, ApnsRequest, ApnsRoute, ApnsSigner};

struct Device(ApnsRoute);

impl Receives<Apn> for Device {
    fn route(&self) -> Option<ApnsRoute> {
        Some(self.0.clone())
    }
}

struct NewMessage;

#[notification]
impl NewMessage {
    #[via(Apn)]
    fn apns(&self, _device: &Device) -> ApnsRequest {
        ApnsRequest::new(ApnsPayload::alert("Example", "A new message"))
    }
}

async fn configure_and_send(pem: &str, device_token: &str) -> laravel::Result<()> {
    let signer = ApnsSigner::from_pkcs8_pem(pem, "EXAMPLEKEY", "EXAMPLETEAM")?;
    let client = ApnsClient::builder(signer, "com.example.app")
        .with_environment(ApnsEnvironment::Sandbox)
        .build()?;
    let app = Application::configure()
        .replace_env(Env::default())
        .with_services(move |services| {
            services.instance(client);
        })
        .create();
    let device = Device(ApnsRoute::single(device_token)?);
    app.boot().await?;
    app.scope(async || {
        notification::to(&device).send(NewMessage).await
    })
    .await
}
```

`Apn` validates every `ApnsRequest` in `Channel::check` before sending or queueing. For multi-device routes, note that a Laravel queue retry re-attempts the route from the beginning; use `ApnsRoute::single` when each device needs independent retry isolation.

See the [compiled Laravel example](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/crates/laravel-rust-apn/examples/laravel.rs) and the [security guide](security.md).
