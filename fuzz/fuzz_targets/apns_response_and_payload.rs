#![no_main]

use laravel_rust_apn::{ApnsPayload, ApnsPushType, ApnsReason, ApnsRejection, ApnsRequest};
use libfuzzer_sys::fuzz_target;
use reqwest::StatusCode;

fuzz_target!(|data: &[u8]| {
    let rejection = ApnsRejection::from_response(StatusCode::GONE, None, data);
    if rejection.should_remove_token() {
        assert!(matches!(
            rejection.reason,
            ApnsReason::Unregistered | ApnsReason::BadDeviceToken | ApnsReason::DeviceTokenNotForTopic
        ));
    }
    if let Ok(payload) = serde_json::from_slice::<ApnsPayload>(data) {
        for push_type in [ApnsPushType::Alert, ApnsPushType::Voip] {
            if let Ok(bytes) = payload.to_json_bytes(push_type) {
                assert!(bytes.len() <= push_type.max_payload_bytes());
                let decoded: ApnsPayload = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(decoded.to_json_bytes(push_type).unwrap(), bytes);
            }
        }
    }
    if let Ok(request) = serde_json::from_slice::<ApnsRequest>(data) {
        let _ = request.validate();
    }
});
