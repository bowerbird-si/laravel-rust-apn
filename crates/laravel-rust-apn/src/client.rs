use std::{fmt, net::SocketAddr, time::Duration};

use reqwest::{
    Client, StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    redirect::Policy,
};
use url::Url;

use crate::{
    ApnsEnvironment, ApnsError, ApnsRejection, ApnsRequest, ApnsResponse, ApnsSigner, ApnsTokenCache,
    DEFAULT_TOKEN_TTL_SECS, DeviceToken, request::topic_header,
};

/// An HTTP/2 APNs client. Clones share connections and the provider token cache.
///
/// Configure it with [`Self::builder`].
///
/// ```no_run
/// # async fn deliver(signer: laravel_rust_apn::ApnsSigner) -> Result<(), laravel_rust_apn::ApnsError> {
/// use laravel_rust_apn::{ApnsClient, ApnsEnvironment, ApnsPayload, ApnsRequest};
/// let client = ApnsClient::builder(signer, "com.example.app")
///     .with_environment(ApnsEnvironment::Sandbox)
///     .build()?;
/// let request = ApnsRequest::new(ApnsPayload::alert("Example", "A new message"));
/// let _receipt = client.send(&"ab".repeat(32), &request).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ApnsClient {
    http: Client,
    base_url: Url,
    default_topic: HeaderValue,
    max_response_bytes: usize,
    tokens: ApnsTokenCache,
}

/// Options for an APNs client. Call [`Self::build`] to validate them.
pub struct ApnsClientBuilder {
    signer: ApnsSigner,
    environment: ApnsEnvironment,
    base_url: Option<Result<Url, ApnsError>>,
    default_topic: String,
    ttl_secs: u64,
    timeout: Duration,
    connect_timeout: Duration,
    max_response_bytes: usize,
}

impl ApnsClient {
    /// Configure an APNs client with a signer and default topic.
    pub fn builder(signer: ApnsSigner, default_topic: impl Into<String>) -> ApnsClientBuilder {
        ApnsClientBuilder {
            signer,
            environment: ApnsEnvironment::Production,
            base_url: None,
            default_topic: default_topic.into(),
            ttl_secs: DEFAULT_TOKEN_TTL_SECS,
            timeout: Duration::from_secs(15),
            connect_timeout: Duration::from_secs(5),
            max_response_bytes: 65_536,
        }
    }

    /// Validate and send a notification to a single device.
    pub async fn send(&self, device_token: &str, request: &ApnsRequest) -> Result<ApnsResponse, ApnsError> {
        let device = DeviceToken::new(device_token)?;
        let (mut headers, payload) = request.prepare(Some(&self.default_topic))?;
        let mut endpoint = self.base_url.clone();
        endpoint
            .path_segments_mut()
            .map_err(|()| ApnsError::InvalidBaseUrl)?
            .pop_if_empty()
            .extend(["3", "device", device.as_str()]);

        let mut bearer = HeaderValue::from_str(&format!("bearer {}", self.tokens.token()?))
            .map_err(|_| ApnsError::SigningFailed)?;
        bearer.set_sensitive(true);
        headers.insert(AUTHORIZATION, bearer);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let mut response = self
            .http
            .post(endpoint)
            .version(reqwest::Version::HTTP_2)
            .headers(headers)
            .body(payload)
            .send()
            .await
            .map_err(|_| ApnsError::TransportFailed)?;
        let status = response.status();
        let response_header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let apns_id = response_header("apns-id");
        let apns_unique_id = response_header("apns-unique-id");

        let max_bytes = self.max_response_bytes;
        let mut body = Vec::new();
        let mut bytes_read = 0;
        while let Some(chunk) = response.chunk().await.map_err(|_| ApnsError::TransportFailed)? {
            if chunk.len() > max_bytes - bytes_read {
                return Err(ApnsError::ResponseTooLarge { max_bytes });
            }
            bytes_read += chunk.len();
            if status != StatusCode::OK {
                body.extend_from_slice(&chunk);
            }
        }
        if status == StatusCode::OK {
            Ok(ApnsResponse {
                apns_id,
                apns_unique_id,
            })
        } else {
            Err(ApnsError::Rejected(ApnsRejection::from_response(
                status, apns_id, &body,
            )))
        }
    }
}

impl ApnsClientBuilder {
    /// Select production or sandbox. An explicit base URL takes precedence.
    #[must_use]
    pub fn with_environment(mut self, environment: ApnsEnvironment) -> Self {
        self.environment = environment;
        self
    }

    /// Override the APNs origin with an HTTPS base URL.
    ///
    /// Build rejects userinfo, query strings, and fragments. The path, if present, acts as a prefix.
    #[must_use]
    pub fn with_base_url(mut self, url: &str) -> Self {
        self.base_url = Some(parse_base_url(url, false));
        self
    }

    /// Use a plaintext HTTP/2 loopback server for local testing.
    ///
    /// Build accepts only HTTP on `127.0.0.1`, `[::1]`, or `localhost` and disables proxies.
    #[must_use]
    pub fn with_insecure_loopback_base_url(mut self, url: &str) -> Self {
        self.base_url = Some(parse_base_url(url, true));
        self
    }

    /// Customize the provider token lifetime, in seconds.
    #[must_use]
    pub fn with_token_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    /// Set a timeout for the entire request, including the response body.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the connection establishment timeout.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the maximum number of response body bytes to read.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Validate the options and build a client with redirects disabled.
    pub fn build(self) -> Result<ApnsClient, ApnsError> {
        let base_url = match self.base_url {
            Some(url) => url?,
            None => parse_base_url(self.environment.host(), false)?,
        };
        let default_topic = topic_header(&self.default_topic)?;
        let tokens = ApnsTokenCache::new(self.signer).with_ttl_secs(self.ttl_secs)?;
        if self.max_response_bytes == 0 {
            return Err(ApnsError::InvalidResponseLimit);
        }

        let mut http = Client::builder()
            .redirect(Policy::none())
            .timeout(self.timeout)
            .connect_timeout(self.connect_timeout);
        if base_url.scheme() == "http" {
            http = http.no_proxy().http2_prior_knowledge();
            if base_url.host_str() == Some("localhost") {
                http = http.resolve_to_addrs(
                    "localhost",
                    &[
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0)),
                    ],
                );
            }
        } else {
            // Let rustls negotiate HTTP/2 over TLS using ALPN.
            http = http.https_only(true);
        }
        Ok(ApnsClient {
            http: http.build().map_err(|_| ApnsError::ClientBuildFailed)?,
            base_url,
            default_topic,
            max_response_bytes: self.max_response_bytes,
            tokens,
        })
    }
}

fn parse_base_url(raw: &str, loopback: bool) -> Result<Url, ApnsError> {
    let (scheme, address) = raw.split_once("://").ok_or(ApnsError::InvalidBaseUrl)?;
    let required_scheme = if loopback { "http" } else { "https" };
    let authority = address.split('/').next().unwrap_or_default();
    if !scheme.eq_ignore_ascii_case(required_scheme)
        || authority.is_empty()
        || authority.contains('@')
        || raw.contains(['?', '#', '\\'])
        || raw.bytes().any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(ApnsError::InvalidBaseUrl);
    }

    let url = Url::parse(raw).map_err(|_| ApnsError::InvalidBaseUrl)?;
    let host = url.host_str().ok_or(ApnsError::InvalidBaseUrl)?;
    if loopback
        && (!matches!(host, "127.0.0.1" | "[::1]" | "localhost")
            || !(authority.eq_ignore_ascii_case(host)
                || authority
                    .rsplit_once(':')
                    .is_some_and(|(raw_host, _)| raw_host.eq_ignore_ascii_case(host))))
    {
        return Err(ApnsError::InvalidBaseUrl);
    }
    Ok(url)
}

impl fmt::Debug for ApnsClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApnsClient")
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ApnsClientBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApnsClientBuilder")
            .field("environment", &self.environment)
            .field("ttl_secs", &self.ttl_secs)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}
