# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update both dependencies if you use the Laravel adapter.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-apn = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-apn = "0.4"
```

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The README and the guides name the current framework version.

### Migration from 0.2

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-apn = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-apn = "0.3"
```

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-apn = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-apn = "0.2"
```


## [0.1.0] - 2026-12-14

### Added

- `ApnsSigner` and `ApnsTokenCache` implementing constant-time ES256 P-256 `.p8` PKCS#8 (PEM/DER) JWT signing (`aws-lc-rs` + `rustls-pki-types`) with fixed 64-byte `(r || s)` signatures and a thread-safe 50-minute provider token cache (`DEFAULT_TOKEN_TTL_SECS = 3_000`).
- `ApnsClient` and `ApnsClientBuilder` targeting APNs Production and Sandbox over HTTP/2 (`reqwest` with `rustls` + `http2`), with redirects disabled (`Policy::none()`), bounded response streaming (64 KiB default), HTTPS base-URL validation, loopback-only `h2c` test mode, and redacted `Debug` output.
- `DeviceToken`, `validate_device_token`, `device_endpoint`, `ApnsEnvironment`, `ApnsPushType`, `ApnsPriority`, `ApnsAlert`, `ApsDictionary`, `ApnsPayload`, `ApnsRequest`, `ApnsResponse`, `ApnsRejection`, `ApnsReason`, and `ApnsError` with pre-send payload size (4,096 B / 5,120 B VoIP), header, and background-priority validation plus `ApnsRejection::should_remove_token()`.
- Default `laravel` feature adding the `Apn` notification channel (`laravel::notification::Channel`) and validated `ApnsRoute` resolving `ApnsClient` from the Laravel service container.
- Threat model (`design/threat-model.md`) and three libFuzzer targets (`device_token_and_headers`, `p8_key_and_jwt`, `apns_response_and_payload`) with 18 committed synthetic seed corpus files.
