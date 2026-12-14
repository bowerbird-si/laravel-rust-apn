//! Register an APNs client and define a Laravel notification.

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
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

#[tokio::main]
async fn main() -> laravel::Result<()> {
    let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())?;
    let signer = ApnsSigner::from_pkcs8_der(key.as_ref(), "EXAMPLEKEY", "EXAMPLETEAM")?;
    let client = ApnsClient::builder(signer, "com.example.app")
        .with_environment(ApnsEnvironment::Sandbox)
        .build()?;
    let app = Application::configure()
        .replace_env(Env::default())
        .with_services(move |services| {
            services.instance(client);
        })
        .create();
    let device = Device(ApnsRoute::single(&"ab".repeat(32))?);
    app.boot().await?;
    app.scope(async || {
        let pending = notification::to(&device);
        // Deliver to a real device with `pending.send(NewMessage).await?`.
        drop((pending, NewMessage));
    })
    .await;
    Ok(())
}
