//! Generate a synthetic P-256 key, verify a provider token, and prepare a notification.

use std::{error::Error, io};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use laravel_rust_apn::{
    ApnsEnvironment, ApnsPayload, ApnsRequest, ApnsSigner, ApnsTokenCache, DeviceToken, device_endpoint,
};

fn main() -> Result<(), Box<dyn Error>> {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref())?;
    let signer = ApnsSigner::from_pkcs8_der(der.as_ref(), "EXAMPLEKEY", "EXAMPLETEAM")?;
    let jwt = ApnsTokenCache::new(signer).token()?;
    let (claims, raw_signature) = jwt
        .rsplit_once('.')
        .ok_or_else(|| io::Error::other("missing JWT signature"))?;
    let signature = URL_SAFE_NO_PAD.decode(raw_signature)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pair.public_key().as_ref())
        .verify(claims.as_bytes(), &signature)?;

    let request = ApnsRequest::new(ApnsPayload::alert("Example", "A new message").badge(1));
    request.validate()?;
    let device = DeviceToken::new(&"ab".repeat(32))?;
    let _endpoint = device_endpoint(ApnsEnvironment::Sandbox, device.as_str())?;
    println!("Verified a synthetic ES256 token and validated a sandbox notification.");
    Ok(())
}
