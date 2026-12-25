//! What the built-in providers share: retries, rate limits, errors, pagination, and tokens that
//! expire.

#[cfg(any(feature = "github", feature = "bitbucket"))]
use std::collections::HashMap;
#[cfg(any(feature = "github", feature = "bitbucket"))]
use std::sync::Mutex;

use std::time::{Duration, Instant};

use laravel::http::Method;
use laravel::http::client::reqwest::Url;
use laravel::http::client::reqwest::header::HeaderMap;
use laravel::http::client::reqwest::redirect::Policy;
use laravel::http::client::{self, Backoff, PendingRequest};
use laravel::stream::StreamExt as _;
use laravel::time::{Timestamp, ToSpan};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::plain;
use crate::{Error, Page, Receipt, Result};

/// The most a host may answer with. A page of a hundred members is well under one.
const MAX_BODY: usize = 10 * 1024 * 1024;

/// The most pages a list may have, and the longest it may take, so a host can't hold a change up
/// for good.
const MAX_PAGES: usize = 1000;
const MAX_TIME: Duration = Duration::from_secs(120);

/// A host's successful answer, read whole.
pub(crate) struct Answer {
    pub(crate) status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }
}

/// Send a provider's request: retried after a rate limit's `Retry-After` or a `503`, and, when
/// sending it again can't change anything twice, after a dropped connection, a `502` or a `504`.
/// The retries and their waits fit in a minute. An answer outside `2xx` is an [`Error`], a
/// redirect too: following one would take the request wherever the host says, and turn a removal
/// into a `GET`.
pub(crate) async fn send(provider: &str, request: PendingRequest) -> Result<Answer> {
    send_retrying(provider, request, 3).await
}

#[cfg(feature = "gitlab")]
/// [`send`] without any retry, for a change that would undo itself the second time.
pub(crate) async fn send_once(provider: &str, request: PendingRequest) -> Result<Answer> {
    send_retrying(provider, request, 1).await
}

async fn send_retrying(provider: &str, request: PendingRequest, tries: u32) -> Result<Answer> {
    let idempotent = !matches!(*request.method(), Method::POST | Method::PATCH);
    let secret = request
        .header_value("authorization")
        .and_then(|value| value.split_once(' '))
        .map(|(_, secret)| secret.to_owned());
    let started = Instant::now();
    // ponytail: a transport per request, so no connection is reused; share one if grants are many.
    let response = request
        .configure_transport(|transport| transport.redirect(Policy::none()))
        .retry(tries, Backoff::exponential(500.milliseconds()))
        .retry_when(move |error, _attempt| retryable(error, idempotent))
        .total_timeout(1.minute())
        .stream()
        .await
        .map_err(|error| failure(provider, error, secret.as_deref()))?;

    let (status, headers) = (response.status().as_u16(), response.headers().clone());
    let mut body = Vec::new();
    let mut chunks = response.chunks();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|error| failure(provider, error, secret.as_deref()))?;
        if body.len() + chunk.len() > MAX_BODY || started.elapsed() > MAX_TIME {
            return Err(unreadable(provider, status, "is too large, or too slow"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Answer {
        status,
        headers,
        body,
    })
}

/// Send the request and read its JSON.
pub(crate) async fn json<T: DeserializeOwned>(
    provider: &str,
    request: PendingRequest,
) -> Result<T> {
    decode(provider, &send(provider, request).await?)
}

/// An answer that can't be read fails without its body, which may hold a token, so what's in it
/// stays out of errors, logs and the audit log.
pub(crate) fn decode<T: DeserializeOwned>(provider: &str, answer: &Answer) -> Result<T> {
    serde_json::from_slice(&answer.body)
        .map_err(|_| unreadable(provider, answer.status, "can't be read"))
}

fn unreadable(provider: &str, status: u16, why: &str) -> Error {
    Error::Api {
        provider: provider.to_owned(),
        status,
        message: format!("its answer {why}"),
    }
}

/// Follows a list's pages, on the list's own host and only so many: the host says where the next
/// one is, and the request for it carries the token.
pub(crate) struct Pager {
    provider: &'static str,
    origin: Url,
    started: Instant,
    left: usize,
}

impl Pager {
    pub(crate) fn new(provider: &'static str, first: &PendingRequest) -> Result<Self> {
        Ok(Self {
            provider,
            origin: url(provider, first)?,
            started: Instant::now(),
            left: MAX_PAGES,
        })
    }

    /// The request for the next page, unless it leaves the host or there are too many.
    pub(crate) fn follow(&mut self, next: PendingRequest) -> Result<PendingRequest> {
        self.left -= 1;
        if self.left == 0 || self.started.elapsed() > MAX_TIME {
            return Err(Error::Invalid(format!(
                "{}'s list has no end in sight, so it wasn't read",
                self.provider
            )));
        }
        if url(self.provider, &next)?.origin() != self.origin.origin() {
            return Err(Error::Invalid(format!(
                "{}'s next page is on another host, so the token wasn't sent there: check the host's URL, and the external URL it's set up with",
                self.provider
            )));
        }
        Ok(next)
    }
}

fn url(provider: &str, request: &PendingRequest) -> Result<Url> {
    request.url().map_err(|source| Error::Http {
        provider: provider.to_owned(),
        source,
    })
}

#[cfg(any(feature = "github", feature = "gitlab"))]
/// Every page of a list. `next` builds the request for the page after a page's answer, as from
/// its `Link` header, or `None` after the last.
pub(crate) async fn pages<T: DeserializeOwned>(
    provider: &'static str,
    first: PendingRequest,
    next: impl Fn(&Answer) -> Option<PendingRequest>,
) -> Result<Vec<T>> {
    let mut pager = Pager::new(provider, &first)?;
    let mut items = Vec::new();
    let mut request = first;
    loop {
        let answer = send(provider, request).await?;
        items.extend(decode::<Vec<T>>(provider, &answer)?);
        match next(&answer) {
            Some(after) => request = pager.follow(after)?,
            None => return Ok(items),
        }
    }
}

#[cfg(any(feature = "github", feature = "gitlab"))]
/// The `rel="next"` URL of a `Link` header.
pub(crate) fn next_link(response: &Answer) -> Option<String> {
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

/// The page a list's cursor names: its number, so a cursor can't send the token elsewhere. A host
/// that always has another page can't hold up whoever reads every one.
pub(crate) fn page(cursor: Option<&str>) -> Result<u32> {
    let Some(cursor) = cursor else { return Ok(1) };
    match cursor.parse() {
        Ok(page) if page as usize > MAX_PAGES => Err(Error::Invalid(format!(
            "a list is read up to page {MAX_PAGES}, and this one has no end in sight"
        ))),
        Ok(page) if page > 0 => Ok(page),
        _ => Err(Error::Invalid(format!(
            "`{cursor}` isn't a cursor a list gave"
        ))),
    }
}

/// A page of `items`, with the next one's cursor when there's more.
pub(crate) fn paged<T>(items: Vec<T>, page: u32, more: bool) -> Page<T> {
    Page {
        items,
        next: page
            .checked_add(1)
            .filter(|_| more)
            .map(|next| next.to_string()),
    }
}

/// One email address that can go into a search or an invitation: nothing that could change what's
/// searched for, and no list, as GitLab invites everyone on one.
pub(crate) fn email(email: &str) -> Result<&str> {
    let plain = email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
        && !email.chars().any(|char| {
            char.is_whitespace()
                || char.is_control()
                || matches!(char, '"' | '\\' | ',' | ';' | '<' | '>')
        });
    if plain {
        Ok(email)
    } else {
        // Without the address, which stays out of logs...
        Err(Error::Invalid("that isn't an email address".to_owned()))
    }
}

/// The receipt of a change: the provider's request ID, and the ID of what it created.
pub(crate) fn receipt(response: &Answer, id: Option<String>) -> Receipt {
    Receipt {
        request_id: request_id(response),
        id,
        already: false,
    }
}

/// The receipt of a change that was so already.
pub(crate) fn unchanged() -> Receipt {
    Receipt {
        already: true,
        ..Receipt::default()
    }
}

/// The provider's ID for the request: GitHub's `X-GitHub-Request-Id`, or `X-Request-Id`.
pub(crate) fn request_id(response: &Answer) -> Option<String> {
    response
        .header("x-github-request-id")
        .or_else(|| response.header("x-request-id"))
        .map(str::to_owned)
}

/// A JSON string, any other JSON value as it's written, such as an ID, or nothing for `null`.
pub(crate) fn text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// A string that says something, or `None`.
pub(crate) fn optional(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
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

/// Removing what's already gone isn't an error. But a host answers `404` for what the
/// credentials can't see too, so `left` lists what's there, which fails if they can't, and says
/// whether what was to go is in it.
pub(crate) async fn gone(
    result: Result<Answer>,
    left: impl Future<Output = Result<bool>>,
) -> Result<Receipt> {
    match result {
        Ok(response) => Ok(receipt(&response, None)),
        Err(error) if error.is_status(404) => {
            if left.await? {
                Err(error)
            } else {
                Ok(unchanged())
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(any(feature = "github", feature = "gitlab"))]
/// The host's numeric ID for something, which a rename doesn't change.
pub(crate) fn id(provider: &str, value: &Value) -> Result<String> {
    value["id"]
        .as_i64()
        .map(|id| id.to_string())
        .ok_or_else(|| unreadable(provider, 200, "has no ID"))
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

fn failure(provider: &str, error: client::Error, secret: Option<&str>) -> Error {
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
    let mut message = message(response);
    // GitHub's secondary rate limit can be a `403` that only its message tells from a refusal...
    let secondary = provider == "github" && {
        let message = message.to_ascii_lowercase();
        message.contains("rate limit") || message.contains("abuse detection")
    };
    if status == 429
        || (status == 403 && (exhausted || secondary || response.header("retry-after").is_some()))
    {
        return Error::RateLimited {
            provider: provider.to_owned(),
            reset_at: reset_at(provider, response, exhausted),
        };
    }

    if let Some(secret) = secret {
        // A host, or a proxy in front of it, may repeat the request's headers...
        message = message.replace(secret, "[redacted]");
    }
    let (provider, message) = (provider.to_owned(), plain(&message, 500));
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

/// When a rate limit lets the next request through: GitHub's `X-RateLimit-Reset` or GitLab's
/// `RateLimit-Reset`, in Unix seconds, or `Retry-After` seconds from now. GitHub sends its reset
/// with every answer, so with requests left it's a secondary limit, which `Retry-After` or else a
/// minute ends.
fn reset_at(provider: &str, response: &client::Response, exhausted: bool) -> Option<Timestamp> {
    let header = |name| response.header(name)?.trim().parse::<i64>().ok();
    let secondary = provider == "github" && !exhausted;
    let reset = header("x-ratelimit-reset").or_else(|| header("ratelimit-reset"));
    if let Some(second) = reset.filter(|_| !secondary) {
        return Timestamp::from_second(second).ok();
    }
    let seconds = header("retry-after").or(secondary.then_some(60))?;
    laravel::now()
        .timestamp()
        .checked_add(seconds.seconds())
        .ok()
}

/// What the provider said went wrong: GitHub's and GitLab's `message`, GitLab's `error`, or
/// Bitbucket's `error.message`, else the start of a body that isn't JSON. JSON without any of them
/// isn't quoted, as it may be what was asked for, such as a new token.
fn message(response: &client::Response) -> String {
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
    let mut message = found.unwrap_or_else(|| "it didn't say why".to_owned());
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
