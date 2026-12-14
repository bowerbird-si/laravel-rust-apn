use laravel::{context::Context, notification};
use serde::{Deserialize, Serialize};

use crate::{ApnsClient, ApnsError, ApnsRequest, DeviceToken, request::topic_header};

/// One or more device tokens and an optional topic override for a Laravel notifiable.
///
/// ```
/// use laravel_rust_apn::ApnsRoute;
/// let route = ApnsRoute::single(&"ab".repeat(32))?.with_topic("com.example.app")?;
/// assert_eq!(route.device_tokens().len(), 1);
/// # Ok::<(), laravel_rust_apn::ApnsError>(())
/// ```
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "RouteFields")]
pub struct ApnsRoute {
    device_tokens: Vec<DeviceToken>,
    #[serde(skip_serializing_if = "Option::is_none")]
    topic: Option<String>,
}

#[derive(Deserialize)]
struct RouteFields {
    device_tokens: Vec<DeviceToken>,
    topic: Option<String>,
}

impl TryFrom<RouteFields> for ApnsRoute {
    type Error = ApnsError;

    fn try_from(fields: RouteFields) -> Result<Self, Self::Error> {
        let route = Self::new(fields.device_tokens)?;
        match fields.topic {
            Some(topic) => route.with_topic(topic),
            None => Ok(route),
        }
    }
}

impl ApnsRoute {
    /// Create a route with a nonempty collection of validated tokens.
    pub fn new(device_tokens: Vec<DeviceToken>) -> Result<Self, ApnsError> {
        if device_tokens.is_empty() {
            return Err(ApnsError::InvalidRequest {
                field: "device_tokens",
            });
        }
        Ok(Self {
            device_tokens,
            topic: None,
        })
    }

    /// Validate a device token and create a route for it.
    pub fn single(device_token: &str) -> Result<Self, ApnsError> {
        Self::new(vec![DeviceToken::new(device_token)?])
    }

    /// Set a topic for every token on the route, overriding the message and client topic.
    pub fn with_topic(mut self, topic: impl Into<String>) -> Result<Self, ApnsError> {
        let topic = topic.into();
        topic_header(&topic)?;
        self.topic = Some(topic);
        Ok(self)
    }

    /// The validated devices in delivery order.
    pub fn device_tokens(&self) -> &[DeviceToken] {
        &self.device_tokens
    }

    /// The topic override for the route, if present.
    pub fn topic(&self) -> Option<&str> {
        self.topic.as_deref()
    }
}

/// Laravel's APNs notification channel.
///
/// Register an [`ApnsClient`] using
/// `Application::configure().with_services(move |services| { services.instance(client); })`.
/// Return an [`ApnsRoute`] from `Receives<Apn>` and an [`ApnsRequest`] from `#[via(Apn)]`.
///
/// Each token is attempted in order and the first error is returned. A Laravel queue retry can
/// repeat successful deliveries in a multi-device route. Use a single-device route when each
/// device requires independent retry handling.
#[derive(Clone, Copy, Debug)]
pub struct Apn;

#[notification::channel(name = "laravel-rust-apn")]
impl Apn {
    fn check(message: &ApnsRequest) -> laravel::Result<()> {
        Ok(message.validate()?)
    }

    async fn send(route: ApnsRoute, mut message: ApnsRequest) -> laravel::Result<()> {
        Self::check(&message)?;
        if Context::current().is_none() {
            return Err(laravel::Error::msg(
                "APNs delivery requires a Laravel application context",
            ));
        }

        let client = laravel::container::resolve::<ApnsClient>().await?;
        if route.topic.is_some() {
            message.topic = route.topic;
        }
        let mut first_error = None;
        for token in route.device_tokens {
            if let Err(error) = client.send(token.as_str(), &message).await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), |error| Err(error.into()))
    }
}
