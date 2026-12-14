# Security

`laravel-rust-apn` signs provider JWTs with your Apple `.p8` private key and transmits bearer tokens over HTTP/2 to APNs. Follow these practices in production:

## `.p8` key and provider token protection

- Store your APNs `.p8` key in a secret manager or mode-`0600` file outside source control. `ApnsSigner::from_pkcs8_pem` requires a single valid PKCS#8 `PRIVATE KEY` block.
- Share one `ApnsClient` (and its internal `ApnsTokenCache`) across your application so signed JWTs are reused for 50 minutes (`DEFAULT_TOKEN_TTL_SECS = 3_000`) instead of signing per notification, which avoids Apple's `TooManyProviderTokenUpdates` rate limit.
- Keep your host clock synchronized via NTP so JWT `iat` timestamps remain within Apple's 60-minute validity window.
- Never log raw `.p8` keys, signed JWTs, or push notification secrets. `ApnsSigner`, `ApnsTokenCache`, `ApnsClient`, `ApnsClientBuilder`, and `ApnsError` redact credentials and raw upstream bodies from `Debug` and `Display`.

## Transport and device token hygiene

- Use `ApnsEnvironment::Production` (`https://api.push.apple.com`) or `ApnsEnvironment::Sandbox` (`https://api.sandbox.push.apple.com`). Only use `with_base_url` with a trusted `https://` origin; `with_insecure_loopback_base_url` is strictly for local HTTP/2 mock tests.
- `ApnsClient` disables HTTP redirects (`Policy::none()`) so your provider JWT is never forwarded to another origin, and caps response reads (64 KiB default).
- Validate device tokens with `DeviceToken::new` when registering devices and bind tokens to authenticated users. When `ApnsRejection::should_remove_token()` returns `true` (`BadDeviceToken`, `Unregistered`, or `DeviceTokenNotForTopic`), scope removal to the failed registration's topic and environment (since `BadDeviceToken` can indicate an environment mismatch and `DeviceTokenNotForTopic` is topic-specific), and for `410 Unregistered` check `rejection.timestamp` so a token refreshed after that timestamp is preserved.
- Treat APNs push payloads as visible on lock screens and routed through Apple's infrastructure: avoid placing secrets or sensitive personal data in alert text or custom fields.

See the [threat model](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/design/threat-model.md) for the full asset and control breakdown.
