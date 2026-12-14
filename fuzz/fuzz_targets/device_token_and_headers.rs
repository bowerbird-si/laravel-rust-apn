#![no_main]

use laravel_rust_apn::{
    ApnsEnvironment, ApnsPayload, ApnsPushType, ApnsRequest, DeviceToken, device_endpoint,
    validate_device_token,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let mut fields = input.splitn(4, '\n');
    let token = fields.next().unwrap_or_default();
    if let Ok(normalized) = validate_device_token(token) {
        assert!((64..=256).contains(&normalized.len()));
        assert!(normalized.len().is_multiple_of(2));
        assert!(
            normalized
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'f' | b'0'..=b'9'))
        );
        assert_eq!(DeviceToken::new(token).unwrap().as_str(), normalized);
        let endpoint = device_endpoint(ApnsEnvironment::Sandbox, token).unwrap();
        assert!(endpoint.ends_with(&normalized));
    }

    let mut request = ApnsRequest::new(ApnsPayload::background());
    request.push_type = ApnsPushType::Background;
    request.topic = fields.next().map(str::to_owned);
    request.apns_id = fields.next().map(str::to_owned);
    request.collapse_id = fields.next().map(str::to_owned);
    if request.validate().is_ok() {
        let wire = serde_json::to_vec(&request).unwrap();
        let decoded: ApnsRequest = serde_json::from_slice(&wire).unwrap();
        assert!(decoded.validate().is_ok());
    }
    let _ = ApnsEnvironment::parse(input);
    let _ = serde_json::from_str::<DeviceToken>(input);
});
