# laravel-rust-apn

Apple Push Notification service (APNs) HTTP/2 client with ES256 `.p8` JWT signing and token caching for Laravel for Rust.

Community package, not affiliated with Laravel.

- [Getting started](getting-started.md) — install the crate, register `ApnsClient`, and send notifications through the Laravel `Apn` channel.
- [Cookbook](cookbook.md) — direct `ApnsClient::send` with token pruning, silent background pushes, and standalone `--no-default-features` usage.
- [Security](security.md) — `.p8` key hygiene, 50-minute JWT caching, redirect and SSRF protections, and device token management.
- [Troubleshooting](troubleshooting.md) — diagnosing `.p8` key errors, provider token expiry, environment mismatches, background priority rejections, and payload limits.
