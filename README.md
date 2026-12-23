# laravel-rust-apn

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-apn/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-apn/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![crates.io](https://img.shields.io/crates/v/laravel-rust-apn?style=flat&logo=rust&label=crates.io)](https://crates.io/crates/laravel-rust-apn) [![docs.rs](https://img.shields.io/docsrs/laravel-rust-apn?style=flat&logo=docsdotrs&label=docs.rs)](https://docs.rs/laravel-rust-apn) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Apple Push Notification service (APNs) HTTP/2 client with ES256 `.p8` JWT signing, a 50-minute provider token cache, pre-send payload and header validation, typed APNs rejection handling, and a Laravel for Rust 0.5 notification channel (`Apn`).

## Quick start

```shellscript
cargo add laravel-rust-apn
```

```rust
use laravel_rust_apn::{
    ApnsClient, ApnsEnvironment, ApnsError, ApnsPayload, ApnsRequest, ApnsSigner,
};

async fn send_push(pem: &str, device_token: &str) -> Result<(), ApnsError> {
    let signer = ApnsSigner::from_pkcs8_pem(pem, "EXAMPLEKEY", "EXAMPLETEAM")?;
    let client = ApnsClient::builder(signer, "com.example.app")
        .with_environment(ApnsEnvironment::Sandbox)
        .build()?;
    let request = ApnsRequest::new(ApnsPayload::alert("Example", "A new message").badge(1));
    let _response = client.send(device_token, &request).await?;
    Ok(())
}
```

See the [compiled quick-start example](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/crates/laravel-rust-apn/examples/quickstart.rs) and the [Laravel channel example](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/crates/laravel-rust-apn/examples/laravel.rs).

## Installation and configuration

See the [getting started guide](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/docs/getting-started.md) for Laravel for Rust 0.5 `Apn` channel setup, [cookbook](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/docs/cookbook.md) for direct client usage and `--no-default-features`, and [security guide](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/docs/security.md) for `.p8` key and token hardening.

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-apn` | `laravel-rust` 0.5 | 0.5.0 | 0.5.0 | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
20 tests · 3 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-apn`](https://github.com/bowerbird-si/laravel-go-apn): the Go version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](https://github.com/bowerbird-si/laravel-rust-apn/blob/main/CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Built for Laravel for Rust. Implements Apple's [APNs HTTP/2 Provider API](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns).

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE).

Community package, not affiliated with Laravel.
