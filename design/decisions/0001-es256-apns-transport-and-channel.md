# ADR 0001: ES256 Provider Signing with `aws-lc-rs`, Token Caching, and Laravel Channel

## Status

Accepted

## Context

APNs HTTP/2 token-based authentication requires ES256 (ECDSA P-256 with SHA-256) compact JWTs signed with an Apple `.p8` PKCS#8 private key, producing fixed 64-byte raw `(r || s)` signatures. Apple rejects tokens older than 60 minutes (`ExpiredProviderToken`) and rate-limits refreshes more frequent than once every 20 minutes (`TooManyProviderTokenUpdates`). Pure-Rust `p256 0.13` pulls `crypto-bigint 0.5.5`, which is affected by `RUSTSEC-2026-0387`.

## Decision

1. **Sign with `aws-lc-rs` and parse PEM with `rustls-pki-types`.** Both crates are already present via `reqwest`'s `rustls` stack. `ECDSA_P256_SHA256_FIXED_SIGNING` emits constant-time 64-byte IEEE P1363 signatures directly, and `PrivatePkcs8KeyDer::pem_slice_iter` enforces a single valid PKCS#8 PEM block.
2. **Cache provider tokens for 50 minutes by default.** `ApnsTokenCache` caches signed JWTs across clones for 3,000 seconds (configurable up to 3,540 seconds), re-signs on expiry or backward clock jumps, and exposes `invalidate()` for recovery after `ExpiredProviderToken`.
3. **Implement `laravel::notification::Channel` on `Apn`.** Resolve the shared `ApnsClient` from Laravel's service container (`services.instance(client)`), validate requests in `Channel::check` before sending or queueing, and document single-device vs multi-device queue retry semantics.

## Consequences

- `cargo deny check` passes with zero advisories while sharing the same cryptography backend as the TLS transport.
- Provider tokens are reused across concurrent requests without hitting APNs `TooManyProviderTokenUpdates`.
