//! Client for the delivery service in `sotto-server`. Everything sent through here is
//! already MLS ciphertext or public key material; this module never sees plaintext.
//!
//! The wire types mirror `sotto_delivery::wire` in the server repo. The end-to-end test
//! (`tests/dm.rs`) runs this client against the real server to keep them in step.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sotto_identity::{DeviceCertificate, DeviceKey};
use tokio::sync::Mutex;

use crate::error::{CoreError, Result};

/// Domain separator for signing the server's login challenge. Frozen; the server
/// checks the same bytes.
const AUTH_CONTEXT: &[u8] = b"sotto/delivery-auth/v1";

/// Prefix of errors where the server understood the request and said no, so sending
/// the same thing again won't help.
const REFUSED: &str = "server refused: ";

/// True if the server turned the request down for good (as opposed to being
/// unreachable or failing).
pub fn is_refusal(e: &CoreError) -> bool {
    matches!(e, CoreError::Network { message } if message.starts_with(REFUSED))
}

/// Ordinary requests give up after this long.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

mod wire {
    use serde::{Deserialize, Serialize};
    use sotto_identity::DeviceCertificate;

    #[derive(Deserialize)]
    pub struct Challenge {
        pub challenge: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SessionRequest<'a> {
        pub device_key: String,
        pub challenge: &'a str,
        pub signature: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SessionResponse {
        pub token: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UploadKeyPackages<'a> {
        pub certificate: &'a DeviceCertificate,
        pub key_packages: Vec<String>,
    }
    #[derive(Deserialize)]
    pub struct Count {
        pub count: usize,
    }
    #[derive(Serialize)]
    pub struct Claim<'a> {
        pub account: &'a str,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Claimed {
        pub key_package: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ClaimedList {
        pub key_packages: Vec<Claimed>,
    }
    #[derive(Serialize)]
    pub struct Outgoing {
        pub to: String,
        pub payload: String,
    }
    #[derive(Serialize)]
    pub struct Send {
        pub messages: Vec<Outgoing>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Delivered {
        pub id: String,
        pub payload: String,
    }
    #[derive(Deserialize)]
    pub struct Mailbox {
        pub messages: Vec<Delivered>,
    }
    #[derive(Serialize)]
    pub struct Ack<'a> {
        pub ids: &'a [String],
    }
    #[derive(Deserialize)]
    pub struct Ignored {}
    #[derive(Deserialize)]
    pub struct Error {
        pub error: String,
    }
}

/// One payload from this device's mailbox.
#[derive(Debug, Clone)]
pub struct Incoming {
    pub id: String,
    pub payload: Vec<u8>,
}

/// Talks to one delivery server as this device. Signs in lazily and again whenever
/// the session expires.
#[derive(Debug)]
pub struct Delivery {
    http: reqwest::Client,
    base: String,
    device_key: DeviceKey,
    certificate: DeviceCertificate,
    token: Mutex<Option<String>>,
}

/// Checks a server URL: http(s) only, and plain http only to this machine, where
/// nothing crosses a network.
pub fn check_server_url(url: &str) -> Result<String> {
    let url = url.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| CoreError::invalid_input(format!("not a valid server address: {e}")))?;
    let host = parsed.host_str().unwrap_or_default();
    match parsed.scheme() {
        "https" => {}
        "http" if matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1") => {}
        "http" => return Err(CoreError::invalid_input(
            "use https for a server on another machine (plain http is only allowed for localhost)",
        )),
        other => {
            return Err(CoreError::invalid_input(format!(
                "server address must start with https:// (got {other}://)"
            )))
        }
    }
    if host.is_empty() {
        return Err(CoreError::invalid_input("server address has no host"));
    }
    Ok(url.to_owned())
}

fn net_err(e: reqwest::Error) -> CoreError {
    if e.is_connect() {
        CoreError::network("can't reach the server")
    } else if e.is_timeout() {
        CoreError::network("the server took too long to answer")
    } else {
        CoreError::network(e.to_string())
    }
}

impl Delivery {
    pub fn new(base: &str, device_key: DeviceKey, certificate: DeviceCertificate) -> Result<Self> {
        let base = check_server_url(base)?;
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            // The http/https rule is checked on the configured address only, so never
            // let the server send us somewhere else.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| CoreError::network(e.to_string()))?;
        Ok(Self {
            http,
            base,
            device_key,
            certificate,
            token: Mutex::new(None),
        })
    }

    async fn decode<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
        let status = resp.status();
        if status.is_success() {
            return resp.json().await.map_err(net_err);
        }
        let msg = resp
            .json::<wire::Error>()
            .await
            .map(|e| e.error)
            .unwrap_or_else(|_| status.to_string());
        if status.is_client_error()
            && status != reqwest::StatusCode::REQUEST_TIMEOUT
            && status != reqwest::StatusCode::TOO_MANY_REQUESTS
        {
            Err(CoreError::network(format!("{REFUSED}{msg}")))
        } else {
            Err(CoreError::network(format!("server error: {msg}")))
        }
    }

    async fn sign_in(&self) -> Result<String> {
        let c: wire::Challenge = Self::decode(
            self.http
                .post(format!("{}/v1/auth/challenge", self.base))
                .timeout(REQUEST_TIMEOUT)
                .send()
                .await
                .map_err(net_err)?,
        )
        .await?;
        let challenge = STANDARD
            .decode(&c.challenge)
            .map_err(|_| CoreError::network("server sent a malformed challenge"))?;
        let mut msg = AUTH_CONTEXT.to_vec();
        msg.extend_from_slice(&challenge);
        let req = wire::SessionRequest {
            device_key: String::from(self.device_key.public()),
            challenge: &c.challenge,
            signature: STANDARD.encode(self.device_key.sign(&msg)),
        };
        let s: wire::SessionResponse = Self::decode(
            self.http
                .post(format!("{}/v1/auth/session", self.base))
                .timeout(REQUEST_TIMEOUT)
                .json(&req)
                .send()
                .await
                .map_err(net_err)?,
        )
        .await?;
        Ok(s.token)
    }

    async fn token(&self, renew: bool) -> Result<String> {
        let mut t = self.token.lock().await;
        if renew || t.is_none() {
            *t = Some(self.sign_in().await?);
        }
        Ok(t.clone().expect("set above"))
    }

    /// Makes an authenticated request, signing in again once if the session expired.
    async fn call<B: Serialize, T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
    ) -> Result<T> {
        let mut renew = false;
        loop {
            let token = self.token(renew).await?;
            let mut req = self
                .http
                .request(method.clone(), format!("{}{path}", self.base))
                .bearer_auth(token)
                .timeout(timeout);
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = req.send().await.map_err(net_err)?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && !renew {
                renew = true;
                continue;
            }
            return Self::decode(resp).await;
        }
    }

    /// Checks the server is there and signs in.
    pub async fn connect(&self) -> Result<()> {
        self.token(true).await.map(|_| ())
    }

    pub async fn key_package_count(&self) -> Result<usize> {
        let c: wire::Count = self
            .call::<(), _>(
                reqwest::Method::GET,
                "/v1/key-packages/count",
                None,
                REQUEST_TIMEOUT,
            )
            .await?;
        Ok(c.count)
    }

    pub async fn upload_key_packages(&self, packages: &[Vec<u8>]) -> Result<usize> {
        let body = wire::UploadKeyPackages {
            certificate: &self.certificate,
            key_packages: packages.iter().map(|p| STANDARD.encode(p)).collect(),
        };
        let c: wire::Count = self
            .call(
                reqwest::Method::PUT,
                "/v1/key-packages",
                Some(&body),
                REQUEST_TIMEOUT,
            )
            .await?;
        Ok(c.count)
    }

    /// One key package per device of `account`, as the server hands them out.
    /// Unverified: the caller checks each one.
    pub async fn claim_key_packages(&self, account: &str) -> Result<Vec<Vec<u8>>> {
        let list: wire::ClaimedList = self
            .call(
                reqwest::Method::POST,
                "/v1/key-packages/claim",
                Some(&wire::Claim { account }),
                REQUEST_TIMEOUT,
            )
            .await?;
        Ok(list
            .key_packages
            .into_iter()
            .filter_map(|k| STANDARD.decode(k.key_package).ok())
            .collect())
    }

    /// Queues `payload` in each listed device's mailbox.
    pub async fn send(&self, to_devices: &[String], payload: &[u8]) -> Result<()> {
        if to_devices.is_empty() {
            return Ok(());
        }
        let encoded = STANDARD.encode(payload);
        let body = wire::Send {
            messages: to_devices
                .iter()
                .map(|d| wire::Outgoing {
                    to: d.clone(),
                    payload: encoded.clone(),
                })
                .collect(),
        };
        let _: wire::Ignored = self
            .call(
                reqwest::Method::POST,
                "/v1/messages",
                Some(&body),
                REQUEST_TIMEOUT,
            )
            .await?;
        Ok(())
    }

    /// Fetches this device's mail, waiting up to `wait` for something to arrive.
    pub async fn fetch(&self, wait: Duration) -> Result<Vec<Incoming>> {
        let m: wire::Mailbox = self
            .call::<(), _>(
                reqwest::Method::GET,
                &format!("/v1/mailbox?wait={}", wait.as_secs()),
                None,
                wait + REQUEST_TIMEOUT,
            )
            .await?;
        Ok(m.messages
            .into_iter()
            .filter_map(|d| {
                Some(Incoming {
                    payload: STANDARD.decode(d.payload).ok()?,
                    id: d.id,
                })
            })
            .collect())
    }

    /// Tells the server these are handled, so it deletes them.
    pub async fn ack(&self, ids: &[String]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let _: wire::Ignored = self
            .call(
                reqwest::Method::POST,
                "/v1/mailbox/ack",
                Some(&wire::Ack { ids }),
                REQUEST_TIMEOUT,
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls() {
        assert_eq!(
            check_server_url(" http://127.0.0.1:8787/ ").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(check_server_url("http://localhost:8787").is_ok());
        assert!(check_server_url("https://chat.example.org").is_ok());
        assert!(check_server_url("http://chat.example.org").is_err());
        assert!(check_server_url("ftp://x").is_err());
        assert!(check_server_url("nonsense").is_err());
    }
}
