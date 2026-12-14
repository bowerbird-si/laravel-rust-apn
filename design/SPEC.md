# Specification: `laravel-rust-apn`

## Purpose

`laravel-rust-apn` provides an Apple Push Notification service (APNs) HTTP/2 provider client with ES256 `.p8` PKCS#8 JWT signing, a 50-minute thread-safe provider token cache, strict device token, header, and payload validation, typed APNs rejection handling, and a Laravel for Rust 0.3 notification channel (`Apn`).

## Design goals

- **Real ES256 `.p8` JWT signing.** `ApnsSigner` parses single-block PKCS#8 PEM (`.p8`) or DER P-256 private keys using `rustls-pki-types` and `aws-lc-rs`, validates `key_id` and `team_id`, and produces RFC 7515 compact JWS tokens with fixed 64-byte IEEE P1363 `(r || s)` signatures (`ECDSA_P256_SHA256_FIXED_SIGNING`).
- **50-minute provider token cache.** `ApnsTokenCache` shares a signed JWT across clones for `DEFAULT_TOKEN_TTL_SECS` (3,000 seconds / 50 minutes, configurable within `1_200..=3_540` seconds to respect Apple's 20-minute refresh floor and 60-minute expiry), handles clock rollbacks safely, returns `ApnsError::CachePoisoned` if the lock is poisoned, and supports explicit `invalidate()`.
- **Hardened HTTP/2 transport.** `ApnsClient` targets `https://api.push.apple.com` (Production) or `https://api.sandbox.push.apple.com` (Sandbox) over HTTP/2 (`reqwest` with `rustls` + `http2`), disables HTTP redirects (`Policy::none()`) so provider JWTs never leak cross-origin, caps response streaming (default 64 KiB), enforces HTTPS base URLs (with loopback-only proxy-bypass `h2c` mode for local testing), and redacts keys and tokens from `Debug` and `ApnsError`.
- **Protocol validation before sending.** Validates hex device tokens (crate-enforced 64–256 even-length hex characters, normalized lowercase), payload byte caps (4,096 B standard, 5,120 B VoIP), reserved `"aps"` custom keys, background push rules (`apns-priority: 5`, `content-available: 1`, and no `alert`/`sound`/`badge`), `apns-id` UUID format, `apns-collapse-id` (max 64 UTF-8 bytes), and typed `ApnsRejection::should_remove_token()` (`BadDeviceToken`, `Unregistered`, `DeviceTokenNotForTopic`). Supported push types in v0.1.0 are `Alert`, `Background`, `Location`, `Voip`, `Complication`, `Fileprovider`, and `Pushtotalk`.
- **Laravel 0.3 notification channel + standalone core.** Default `laravel` feature implements `laravel::notification::Channel` on `Apn` with `ApnsRoute` and pre-send/pre-queue `Channel::check`. Disabling default features (`--no-default-features`) keeps the full signer, cache, payload/request builders, and HTTP/2 client without `laravel-rust`.
