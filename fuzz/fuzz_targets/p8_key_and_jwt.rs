#![no_main]

use std::sync::OnceLock;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
    },
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use laravel_rust_apn::{ApnsSigner, ApnsTokenCache};
use libfuzzer_sys::fuzz_target;

fn synthetic_key() -> &'static (String, Vec<u8>) {
    static KEY: OnceLock<(String, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| {
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("synthetic P-256 key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref())
            .expect("parse synthetic key");
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        let encoded = STANDARD.encode(der.as_ref());
        for chunk in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).expect("ASCII base64"));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        (pem, pair.public_key().as_ref().to_vec())
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = ApnsSigner::from_pkcs8_der(data, "EXAMPLEKEY", "EXAMPLETEAM");
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = ApnsSigner::from_pkcs8_pem(text, "EXAMPLEKEY", "EXAMPLETEAM");
    }

    let Some((bytes, ids)) = data.split_first_chunk::<8>() else {
        return;
    };
    let time = i64::from_le_bytes(*bytes);
    let text = String::from_utf8_lossy(ids);
    let mut ids = text.splitn(2, ':');
    let key_id = ids.next().unwrap_or_default();
    let team_id = ids.next().unwrap_or("EXAMPLETEAM");

    let (pem, public_key) = synthetic_key();
    let Ok(signer) = ApnsSigner::from_pkcs8_pem(pem, key_id, team_id) else {
        return;
    };
    let cache = ApnsTokenCache::new(signer);
    let jwt = cache.token_at(time);
    if time < 0 {
        assert!(jwt.is_err());
        return;
    }
    let jwt = jwt.unwrap();
    let (signed, sig) = jwt.rsplit_once('.').unwrap();
    let raw = URL_SAFE_NO_PAD.decode(sig).unwrap();
    assert_eq!(raw.len(), 64);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(signed.as_bytes(), &raw)
        .unwrap();
    assert!(jwt == cache.token_at(time.saturating_add(1)).unwrap());
});
