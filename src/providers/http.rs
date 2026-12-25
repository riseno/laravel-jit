//! What the built-in providers share: retries, rate limits, errors, pagination, and tokens that
//! expire.

#[cfg(any(feature = "github", feature = "bitbucket"))]
use std::collections::HashMap;
#[cfg(any(feature = "github", feature = "bitbucket"))]
use std::sync::Mutex;

use laravel::http::Method;
use laravel::http::client::{self, Backoff, PendingRequest, Response};
use laravel::time::{Timestamp, ToSpan};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{Error, Receipt, Result};

/// Send a provider's request: retried after a rate limit's `Retry-After` or a `503`, and, when
/// sending it again can't change anything twice, after a dropped connection, a `502` or a `504`.
/// The retries and their waits fit in a minute. An answer outside `2xx` is an [`Error`].
pub(crate) async fn send(provider: &str, request: PendingRequest) -> Result<Response> {
    let idempotent = !matches!(*request.method(), Method::POST | Method::PATCH);
    request
        .retry(3, Backoff::exponential(500.milliseconds()))
        .retry_when(move |error, _attempt| retryable(error, idempotent))
        .total_timeout(1.minute())
        .send()
        .await
        .map_err(|error| failure(provider, error))
}

/// Send the request and read its JSON.
pub(crate) async fn json<T: DeserializeOwned>(
    provider: &str,
    request: PendingRequest,
) -> Result<T> {
    let response = send(provider, request).await?;
    decode(provider, &response)
}

#[cfg(any(feature = "github", feature = "bitbucket"))]
/// Send a request for an access token and read its JSON. An answer that can't be read fails
/// without its body, which holds the token, so the token stays out of errors and logs.
pub(crate) async fn token<T: DeserializeOwned>(
    provider: &str,
    request: PendingRequest,
) -> Result<T> {
    let response = send(provider, request).await?;
    response.json().map_err(|_| Error::Api {
        provider: provider.to_owned(),
        status: response.status().as_u16(),
        message: "its access token's answer can't be read".to_owned(),
    })
}

pub(crate) fn decode<T: DeserializeOwned>(provider: &str, response: &Response) -> Result<T> {
    response.json().map_err(|source| Error::Http {
        provider: provider.to_owned(),
        source,
    })
}

#[cfg(any(feature = "github", feature = "gitlab"))]
/// Every page of a list. `next` builds the request for the page after a page's response, as from
/// its `Link` header, or `None` after the last.
pub(crate) async fn pages<T: DeserializeOwned>(
    provider: &str,
    first: PendingRequest,
    next: impl Fn(&Response) -> Option<PendingRequest>,
) -> Result<Vec<T>> {
    let mut items = Vec::new();
    let mut request = first;
    loop {
        let response = send(provider, request).await?;
        items.extend(decode::<Vec<T>>(provider, &response)?);
        match next(&response) {
            Some(after) => request = after,
            None => return Ok(items),
        }
    }
}

#[cfg(any(feature = "github", feature = "gitlab"))]
/// The `rel="next"` URL of a `Link` header.
pub(crate) fn next_link(response: &Response) -> Option<String> {
    next_in(response.header("link")?)
}

#[cfg(any(feature = "github", feature = "gitlab"))]
fn next_in(header: &str) -> Option<String> {
    header.split(',').find_map(|link| {
        let (url, params) = link.split_once(';')?;
        params
            .split(';')
            .any(|param| param.trim() == r#"rel="next""#)
            .then(|| {
                url.trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_owned()
            })
    })
}

/// The receipt of a change: the provider's request ID, and the ID of what it created.
pub(crate) fn receipt(response: &Response, id: Option<String>) -> Receipt {
    Receipt {
        request_id: request_id(response),
        id,
    }
}

/// The provider's ID for the request: GitHub's `X-GitHub-Request-Id`, or `X-Request-Id`.
pub(crate) fn request_id(response: &Response) -> Option<String> {
    response
        .header("x-github-request-id")
        .or_else(|| response.header("x-request-id"))
        .map(str::to_owned)
}

/// A JSON string, or any other JSON value as it's written, such as an ID.
pub(crate) fn text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

/// A secret as `Debug` shows it: whether it's set, never what it is.
pub(crate) fn redacted(secret: &Option<String>) -> Option<&'static str> {
    secret.as_ref().map(|_| "[redacted]")
}

/// A setting that's set to something other than blanks.
pub(crate) fn filled(value: &Option<String>) -> Option<String> {
    value.clone().filter(|value| !value.trim().is_empty())
}

#[cfg(any(feature = "github", feature = "gitlab"))]
/// A JSON object without its `null` fields, so what isn't set isn't sent: GitHub refuses a `null`
/// where it takes a string, and GitLab clears the setting.
pub(crate) fn without_nulls(mut body: Value) -> Value {
    if let Some(fields) = body.as_object_mut() {
        fields.retain(|_, value| !value.is_null());
    }
    body
}

/// Removing what's already gone isn't an error: a `404` becomes an empty receipt.
pub(crate) fn gone(result: Result<Response>) -> Result<Receipt> {
    match result {
        Ok(response) => Ok(receipt(&response, None)),
        Err(error) if error.is_status(404) => Ok(Receipt::default()),
        Err(error) => Err(error),
    }
}

#[cfg(feature = "github")]
/// Whether the provider refused a change because it's already made, as GitHub's "already a part of
/// this organization" and GitLab's "Member already exists" say.
pub(crate) fn already(error: &Error) -> bool {
    matches!(error, Error::Conflict { message, .. } | Error::Rejected { message, .. } if message.contains("already"))
}

fn retryable(error: &client::Error, idempotent: bool) -> bool {
    match error {
        client::Error::Connection(_) => idempotent,
        client::Error::Status(response) => match response.status().as_u16() {
            429 | 503 => true,
            502 | 504 => idempotent,
            _ => false,
        },
        _ => false,
    }
}

fn failure(provider: &str, error: client::Error) -> Error {
    let Some(response) = error.response() else {
        return Error::Http {
            provider: provider.to_owned(),
            source: error,
        };
    };
    let status = response.status().as_u16();
    let exhausted = ["x-ratelimit-remaining", "ratelimit-remaining"]
        .iter()
        .any(|name| response.header(name) == Some("0"));
    if status == 429 || (status == 403 && (exhausted || response.header("retry-after").is_some())) {
        return Error::RateLimited {
            provider: provider.to_owned(),
            reset_at: reset_at(response),
        };
    }

    let (provider, message) = (provider.to_owned(), message(response));
    match status {
        401 => Error::Unauthorized { provider, message },
        403 => Error::Forbidden { provider, message },
        404 => Error::NotFound { provider, message },
        409 => Error::Conflict { provider, message },
        422 => Error::Rejected { provider, message },
        status => Error::Api {
            provider,
            status,
            message,
        },
    }
}

/// When a rate limit resets: GitHub's `X-RateLimit-Reset` or GitLab's `RateLimit-Reset`, in Unix
/// seconds, or `Retry-After` seconds from now.
fn reset_at(response: &Response) -> Option<Timestamp> {
    let header = |name| response.header(name)?.trim().parse::<i64>().ok();
    if let Some(second) = header("x-ratelimit-reset").or_else(|| header("ratelimit-reset")) {
        return Timestamp::from_second(second).ok();
    }
    let seconds = header("retry-after")?;
    laravel::now()
        .timestamp()
        .checked_add(seconds.seconds())
        .ok()
}

/// What the provider said went wrong: GitHub's and GitLab's `message`, GitLab's `error`, or
/// Bitbucket's `error.message`, else the start of the body.
fn message(response: &Response) -> String {
    let text = response.text();
    let Ok(body) = serde_json::from_str::<Value>(&text) else {
        return text.chars().take(200).collect();
    };
    let found = [&body["message"], &body["error"]["message"], &body["error"]]
        .into_iter()
        .find(|value| !value.is_null())
        .map(|value| {
            value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned)
        });
    let mut message = found.unwrap_or_else(|| body.to_string());
    if let Some(errors) = body["errors"].as_array() {
        // GitHub's details, such as "Invitee is already a part of this organization"...
        for error in errors {
            if let Some(detail) = error["message"].as_str().or_else(|| error.as_str()) {
                message.push_str(": ");
                message.push_str(detail);
            }
        }
    }
    message
}

#[cfg(any(feature = "github", feature = "bitbucket"))]
/// Access tokens that expire, by what they're for, such as a GitHub App installation's
/// organization.
#[cfg(any(feature = "github", feature = "bitbucket"))]
#[derive(Default)]
pub(crate) struct Tokens(Mutex<HashMap<String, (String, Timestamp)>>);

#[cfg(any(feature = "github", feature = "bitbucket"))]
impl Tokens {
    /// The token for `key`, unless it expires within the next minute.
    pub(crate) fn get(&self, key: &str) -> Option<String> {
        let soon = laravel::now().timestamp().checked_add(1.minute()).ok()?;
        let tokens = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokens
            .get(key)
            .filter(|(_, expires_at)| *expires_at > soon)
            .map(|(token, _)| token.clone())
    }

    pub(crate) fn put(&self, key: &str, token: &str, expires_at: Timestamp) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), (token.to_owned(), expires_at));
    }
}

#[cfg(all(test, any(feature = "github", feature = "gitlab")))]
mod tests {
    use super::*;

    #[test]
    fn the_next_link_is_found_among_the_others() {
        let link = r#"<https://api.github.com/orgs/acme/members?page=1>; rel="prev", <https://api.github.com/orgs/acme/members?page=3>; rel="next", <https://api.github.com/orgs/acme/members?page=5>; rel="last""#;
        assert_eq!(
            next_in(link).as_deref(),
            Some("https://api.github.com/orgs/acme/members?page=3")
        );
        assert_eq!(
            next_in(r#"<https://gitlab.test/api/v4/groups?page=1>; rel="first""#),
            None
        );
    }
}
