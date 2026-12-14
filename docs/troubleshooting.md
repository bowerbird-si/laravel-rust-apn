# Troubleshooting

## `ApnsError::InvalidPrivateKey` when loading a `.p8` file

- Confirm the file is an unencrypted PKCS#8 P-256 private key (`-----BEGIN PRIVATE KEY-----` ... `-----END PRIVATE KEY-----`) downloaded from Apple Developer Portal.
- `ApnsSigner::from_pkcs8_pem` rejects PEM files containing multiple key blocks or non-P-256 keys.

## `ApnsError::Rejected` with `ApnsReason::ExpiredProviderToken` or `TooManyProviderTokenUpdates`

- Check that your server clock is synchronized via NTP. Apple rejects tokens whose `iat` timestamp is more than 60 minutes old or far in the future.
- Share a single `ApnsClient` instance across requests so `ApnsTokenCache` reuses the signed JWT for 50 minutes (`DEFAULT_TOKEN_TTL_SECS = 3_000`) rather than signing a fresh token on every push.

## `ApnsError::Rejected` with `ApnsReason::BadDeviceToken` or `Unregistered`

- Verify you are targeting the matching `ApnsEnvironment` (`Sandbox` for Xcode/development builds, `Production` for App Store/TestFlight builds).
- Check `rejection.should_remove_token()` (`BadDeviceToken`, `Unregistered`, `DeviceTokenNotForTopic`) and prune dead device tokens from your store.

## `ApnsError::InvalidRequest { field: "priority" }` on background pushes

Apple prohibits `apns-priority: 10` (`ApnsPriority::Immediate`) when `apns-push-type` is `background`. Set `request.priority = Some(ApnsPriority::ConservePower)` (priority `5`) or leave `priority` unset.

## `ApnsError::PayloadTooLarge`

APNs enforces a 4,096-byte serialized JSON limit for standard notifications and 5,120 bytes for `ApnsPushType::Voip`. Keep alert text and custom fields concise and fetch large data from your API when the app wakes.
