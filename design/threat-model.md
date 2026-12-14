# Threat Model: `laravel-rust-apn`

## Assets and trust boundaries

1. **APNs `.p8` P-256 PKCS#8 private key** — grants push-notification sending privileges for the team's topics in Apple Push Notification service. Must never be logged, leaked via `Debug` or errors, or parsed ambiguously.
2. **Signed ES256 provider JWT (`authorization: bearer <jwt>`)** — valid for up to 60 minutes against APNs. Must never leak into `Debug` output, errors, logs, or third-party hosts via HTTP redirects or insecure base URLs.
3. **Device tokens (`DeviceToken`) and APNs topic/header values** — often supplied from application databases or mobile client registrations; untrusted input could attempt path traversal, CRLF header injection, or oversized payloads.
4. **APNs HTTP responses** — network input that must be streamed with a strict byte cap and parsed safely without panics.

## Threats and mitigations

| Threat | Mitigation in crate | Application responsibility |
|---|---|---|
| **Private key or JWT leakage in logs/traces** | Custom `Debug` implementations on `ApnsSigner`, `ApnsTokenCache`, `ApnsClient`, `ApnsClientBuilder`, and `ApnsError` omit private keys, JWTs, request URLs, and raw response bodies. `authorization` header is marked sensitive. | Load `.p8` keys from a secret manager or mode-0600 file; never log raw JWT strings or PEM contents. |
| **Ambiguous or malformed `.p8` key files** | `from_pkcs8_pem` enforces a single `PRIVATE KEY` PEM block across the entire input via `rustls_pki_types::pem::from_buf` and strict PEM boundary checks, rejecting missing, malformed, or mixed/multi-block PEM files; `aws-lc-rs` validates P-256 PKCS#8 key material (`ECDSA_P256_SHA256_FIXED_SIGNING`). | Restrict `.p8` key permissions and rotate keys in Apple Developer Portal if compromised. |
| **Provider JWT leakage on HTTP redirects** | `ApnsClient` configures `reqwest::redirect::Policy::none()`. Any 3xx response fails as `ApnsError::Rejected` without contacting the redirect target. | Do not manually follow redirects with APNs bearer tokens. |
| **Plaintext JWT transmission / SSRF via base URL** | `with_base_url` requires `https://` with non-empty host and rejects userinfo, query, fragment, backslashes, and control chars. `with_insecure_loopback_base_url` allows `http://` strictly on `127.0.0.1`, `[::1]`, or `localhost` with `no_proxy()` and `http2_prior_knowledge()`. | Never pass untrusted user input to `with_base_url` or `with_insecure_loopback_base_url`. |
| **Path traversal or header injection via device tokens & headers** | `DeviceToken` / `validate_device_token` enforces a crate limit of even-length 64–256 ASCII hex characters only (normalized lowercase). Topics, `apns-id` (UUID format), and `apns-collapse-id` (<= 64 bytes, valid header value) are validated before hitting the network. | Associate device tokens with authenticated user accounts and prune tokens scoped to the failed environment/topic (checking `410` timestamps) when `ApnsRejection::should_remove_token()` returns `true`. |
| **APNs token expiry or refresh throttling** | `ApnsTokenCache` caches tokens for 50 minutes (`3_000` s) by default, bounds configurable TTL to `1_200..=3_540` s (respecting Apple's 20-minute refresh floor and 60-minute expiry), handles clock rollbacks safely, and returns `ApnsError::CachePoisoned` on poisoned mutexes without panicking. | Keep host clocks synchronized via NTP and share one `ApnsClient` instance across workers so tokens are reused. |
| **Memory exhaustion from upstream responses or oversized payloads** | `ApnsClient` streams response chunks incrementally against `max_response_bytes` (default 64 KiB) for both 200 and error responses. `ApnsPayload::to_json_bytes` enforces 4,096 B (5,120 B for VoIP) before connecting. | Keep `max_response_bytes` small and avoid placing sensitive secrets inside push notification payloads. |
| **Unsafe code or parser panics** | `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, denied library `unwrap`/`expect`, and three libFuzzer targets seeded with 18 committed synthetic inputs. | Handle `ApnsError` variants cleanly without panicking. |

## Fuzzing

The `fuzz/` workspace (excluded from the root workspace) provides three libFuzzer targets with 18 committed synthetic seed corpus files under `fuzz/corpus/`:
- `device_token_and_headers` — exercises `validate_device_token`, `DeviceToken::new`, `device_endpoint`, `ApnsRequest::validate` and JSON round-trip, `ApnsEnvironment::parse`, and `DeviceToken` deserialization.
- `p8_key_and_jwt` — exercises `ApnsSigner::from_pkcs8_der`, `ApnsSigner::from_pkcs8_pem`, `key_id`/`team_id` validation, `ApnsTokenCache::token_at`, and cryptographic ES256 signature verification via `aws-lc-rs`.
- `apns_response_and_payload` — exercises `ApnsRejection::from_response` and `should_remove_token()`, `ApnsPayload` JSON deserialization and size-bounded serialization (`Alert` and `Voip`), and `ApnsRequest` deserialization/validation.
