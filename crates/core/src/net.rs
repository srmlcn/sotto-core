//! Client for the delivery service in `sotto-server`. Everything sent through here is
//! already MLS ciphertext or public key material; this module never sees plaintext.
//!
//! Transport is QUIC (TLS 1.3, always encrypted). Each request is one bidirectional
//! stream carrying JSON; the wire types mirror `sotto_delivery::wire` in the server
//! repo, and the end-to-end test (`tests/dm.rs`) runs this client against the real
//! server to keep them in step.
//!
//! Which server to trust (see [`ServerTrust`]):
//!
//! 1. Sotto's own hosted server ([`PRODUCTION_HOST`]): only a key in
//!    [`PRODUCTION_PINS`], the live key or the offline backup. Nothing else, not even a
//!    CA certificate.
//! 2. A pin in the address (`sotto://host:port#pin`): only that key.
//! 3. A certificate from a public CA for the host name (a self-hoster with a domain).
//! 4. A server on this machine: whatever key it shows the first time, pinned from then
//!    on, like SSH.
//!
//! Anything else is refused.
//!
//! **Sealed sender** (milestone 5). Signing in tells the server which device it's
//! talking to, so the signed-in connection is used only for this device's own business:
//! its mailbox, its key packages, key log lookups, and friend requests (rate-limited,
//! so they need a sender). Everything sent *to* a conversation goes over a second QUIC
//! connection that never signs in, and carries each recipient's delivery token instead:
//! the server sees where a message goes, not who sent it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sotto_identity::{DeviceCertificate, DeviceKey};
use sotto_kt::wire as kt;
use tokio::sync::Mutex;

use crate::error::{CoreError, Result};

/// Domain separator for signing the server's login challenge. Frozen; the server
/// checks the same bytes.
const AUTH_CONTEXT: &[u8] = b"sotto/delivery-auth/v1";

/// ALPN protocol name; must match the server's.
const ALPN: &[u8] = b"sotto/1";

/// Host name of Sotto's hosted delivery server. Placeholder until hosting is decided;
/// while it's `None`, no address gets the production rule.
pub const PRODUCTION_HOST: Option<&str> = None;

/// Pins (base64url SHA-256 of the SubjectPublicKeyInfo) the hosted server may present:
/// the key it runs with, and an offline backup kept off every machine until the day
/// the live key has to be replaced. Generate both with `sotto-server keygen` on your
/// own machine and paste the printed pins here; see RELEASING.md in sotto-desktop for
/// the rotation procedure. Empty until hosting exists.
pub const PRODUCTION_PINS: &[&str] = &[];

/// Scheme of server addresses, and the port when none is given.
const SCHEME: &str = "sotto://";
const DEFAULT_PORT: u16 = 8787;

/// Ordinary requests give up after this long.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Largest response accepted on one stream.
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

/// Prefix of errors where the server understood the request and said no, so sending
/// the same thing again won't help.
const REFUSED: &str = "server refused: ";

/// Prefix of errors where another member's change to a group reached the server first.
const CONFLICT: &str = "group changed: ";

/// Prefix of errors where a limit was hit; the same request may work later.
const LIMITED: &str = "limit reached: ";

/// True if another member's commit for the same epoch won (HTTP 409).
pub fn is_conflict(e: &CoreError) -> bool {
    matches!(e, CoreError::Network { message } if message.starts_with(CONFLICT))
}

/// True if a rate limit refused the request (HTTP 429).
pub fn is_rate_limited(e: &CoreError) -> bool {
    matches!(e, CoreError::Network { message } if message.starts_with(LIMITED))
}

/// True if the server turned the request down for good (as opposed to being
/// unreachable or failing).
pub fn is_refusal(e: &CoreError) -> bool {
    matches!(e, CoreError::Network { message } if message.starts_with(REFUSED))
}

/// The server's reason, when it refused a request for good.
pub fn refusal_reason(e: &CoreError) -> Option<&str> {
    match e {
        CoreError::Network { message } => message.strip_prefix(REFUSED),
        _ => None,
    }
}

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
    #[derive(Serialize)]
    pub struct SealedOutgoing {
        pub to: String,
        pub token: String,
        pub payload: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SealedSend {
        pub messages: Vec<SealedOutgoing>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub epoch_key: Option<EpochKey>,
    }
    /// A commit's proof that its sender is in the group: the epoch's key, and the
    /// SHA-256 of the next epoch's. Both base64.
    #[derive(Serialize)]
    pub struct EpochKey {
        pub key: String,
        pub next: String,
    }
    #[derive(Deserialize)]
    pub struct SealedAccepted {
        #[serde(default)]
        pub rejected: Vec<String>,
        #[serde(default)]
        pub committed: bool,
    }
    #[derive(Serialize)]
    pub struct SetToken {
        pub verifier: String,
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

    /// One request on a QUIC stream. Mirrors `sotto_delivery::wire::Request`.
    #[derive(Serialize)]
    pub struct Request<'a> {
        pub method: &'a str,
        pub path: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub token: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub body: Option<serde_json::Value>,
    }

    #[derive(Deserialize)]
    pub struct Response {
        pub status: u16,
        pub body: serde_json::Value,
    }
}

/// One payload from this device's mailbox.
#[derive(Debug, Clone)]
pub struct Incoming {
    pub id: String,
    pub payload: Vec<u8>,
}

/// A parsed server address: `sotto://host[:port][#pin]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAddress {
    pub host: String,
    pub port: u16,
    /// base64url SHA-256 of the server's public key, if the address pins one.
    pub pin: Option<String>,
}

impl ServerAddress {
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        if s.starts_with("http://") || s.starts_with("https://") {
            return Err(CoreError::invalid_input(
                "Sotto servers use sotto://host:port addresses (they speak QUIC, not HTTP)",
            ));
        }
        let s = s.strip_prefix(SCHEME).unwrap_or(s);
        if s.contains("://") {
            return Err(CoreError::invalid_input(
                "server address must start with sotto://",
            ));
        }
        let (rest, pin) = match s.split_once('#') {
            Some((r, p)) => (r, Some(p.trim())),
            None => (s, None),
        };
        let pin = match pin {
            None | Some("") => None,
            Some(p) => {
                let ok = URL_SAFE_NO_PAD.decode(p).is_ok_and(|b| b.len() == 32);
                if !ok {
                    return Err(CoreError::invalid_input(
                        "the pin after # isn't a server key pin (43 characters, from the server's startup message)",
                    ));
                }
                Some(p.to_owned())
            }
        };
        let rest = rest.trim_end_matches('/');
        let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .ok_or_else(|| CoreError::invalid_input("server address has an unclosed ["))?;
            (h, after.strip_prefix(':'))
        } else {
            match rest.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') => (h, Some(p)),
                _ => (rest, None),
            }
        };
        let port = match port {
            None => DEFAULT_PORT,
            Some(p) => p
                .parse()
                .map_err(|_| CoreError::invalid_input("server port must be a number"))?,
        };
        let valid_host = !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
        if !valid_host {
            return Err(CoreError::invalid_input("server address has no valid host"));
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            pin,
        })
    }

    /// `sotto://host:port`, without the pin: the key for remembered pins.
    pub fn base(&self) -> String {
        if self.host.contains(':') {
            format!("{SCHEME}[{}]:{}", self.host, self.port)
        } else {
            format!("{SCHEME}{}:{}", self.host, self.port)
        }
    }

    /// The canonical form, with the pin if there is one.
    pub fn to_url(&self) -> String {
        match &self.pin {
            Some(p) => format!("{}#{p}", self.base()),
            None => self.base(),
        }
    }

    /// Sotto's hosted server, which only accepts [`PRODUCTION_PINS`].
    pub fn is_production(&self) -> bool {
        PRODUCTION_HOST.is_some_and(|h| h.eq_ignore_ascii_case(&self.host))
    }

    /// On this machine, where trusting the first key seen is safe enough.
    pub fn is_loopback(&self) -> bool {
        // Only literal loopback addresses (and the name `localhost`): a DNS name like
        // `127.example.com` can point anywhere.
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }
}

/// Checks a server address and returns its canonical form.
pub fn check_server_url(url: &str) -> Result<String> {
    ServerAddress::parse(url).map(|a| a.to_url())
}

/// base64url SHA-256 of a certificate's SubjectPublicKeyInfo: the server key pin.
pub fn pin_of(cert: &CertificateDer<'_>) -> Option<String> {
    let ee = webpki::EndEntityCert::try_from(cert).ok()?;
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(ee.subject_public_key_info().as_ref())))
}

/// How the TLS handshake decides whether to trust the server.
#[derive(Debug)]
struct ServerTrust {
    /// Keys accepted outright: the production pins, the address's pin, or one
    /// remembered from a first connection. When set, nothing else is accepted.
    pins: Vec<String>,
    /// Accept a certificate from a public CA (never for the production server).
    allow_ca: bool,
    first_use: bool,
    webpki: Arc<rustls::client::WebPkiServerVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// The pin of the last key the server showed, for error messages.
    seen: StdMutex<Option<String>>,
    /// A key trusted on first use, for the caller to remember.
    learned: StdMutex<Option<String>>,
}

impl ServerCertVerifier for ServerTrust {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let pin = pin_of(end_entity).ok_or(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ))?;
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(pin.clone());
        let learned = self
            .learned
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if !self.pins.is_empty() || learned.is_some() {
            return if self.pins.contains(&pin) || learned.as_ref() == Some(&pin) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(
                    "server key does not match the pin".into(),
                ))
            };
        }
        if self.allow_ca
            && self
                .webpki
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                .is_ok()
        {
            return Ok(ServerCertVerified::assertion());
        }
        if self.first_use {
            *self.learned.lock().unwrap_or_else(|p| p.into_inner()) = Some(pin);
            return Ok(ServerCertVerified::assertion());
        }
        Err(rustls::Error::General("server is not trusted".into()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        // QUIC is TLS 1.3 only.
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Which of the two connections a request goes on.
#[derive(Debug, Clone, Copy)]
enum Conn {
    SignedIn,
    Sealed,
}

/// Talks to one delivery server as this device, over one QUIC connection that it
/// reopens as needed. Signs in lazily and again whenever the session expires.
#[derive(Debug)]
pub struct Delivery {
    address: ServerAddress,
    trust: Arc<ServerTrust>,
    client_config: quinn::ClientConfig,
    conn: Mutex<Option<(quinn::Endpoint, quinn::Connection)>>,
    /// The connection for sealed sends. Never signed in, and on its own endpoint (its
    /// own UDP port), so the server can't tie it to the signed-in one by connection.
    sealed: Mutex<Option<(quinn::Endpoint, quinn::Connection)>>,
    device_key: DeviceKey,
    certificate: DeviceCertificate,
    token: Mutex<Option<String>>,
}

fn net_err(e: impl std::fmt::Display) -> CoreError {
    CoreError::network(e.to_string())
}

impl Delivery {
    /// `remembered_pin` is a key pinned on an earlier first connection to this
    /// address; a pin in the address itself takes precedence.
    pub fn new(
        server: &str,
        remembered_pin: Option<String>,
        device_key: DeviceKey,
        certificate: DeviceCertificate,
    ) -> Result<Self> {
        let address = ServerAddress::parse(server)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(net_err)?;
        let production = address.is_production();
        let pins: Vec<String> = if production {
            PRODUCTION_PINS.iter().map(|p| (*p).to_owned()).collect()
        } else {
            address.pin.clone().or(remembered_pin).into_iter().collect()
        };
        if production && pins.is_empty() {
            return Err(CoreError::invalid_state(
                "this build has no pinned keys for Sotto's server",
            ));
        }
        let trust = Arc::new(ServerTrust {
            pins,
            allow_ca: !production,
            first_use: !production && address.is_loopback(),
            webpki,
            provider: provider.clone(),
            seen: StdMutex::new(None),
            learned: StdMutex::new(None),
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(net_err)?
            .dangerous()
            .with_custom_certificate_verifier(trust.clone())
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(net_err)?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        // Pings keep a quiet connection open; a server that stops answering them
        // (crashed, network gone) is noticed within the idle timeout.
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        transport.max_idle_timeout(Some(Duration::from_secs(20).try_into().expect("fits")));
        client_config.transport_config(Arc::new(transport));
        Ok(Self {
            address,
            trust,
            client_config,
            conn: Mutex::new(None),
            sealed: Mutex::new(None),
            device_key,
            certificate,
            token: Mutex::new(None),
        })
    }

    /// The address without its pin: what a remembered pin is filed under.
    pub fn address_base(&self) -> String {
        self.address.base()
    }

    /// A key trusted on first use during this session, which the caller should
    /// remember for next time.
    pub fn learned_pin(&self) -> Option<String> {
        self.trust
            .learned
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Explains a failed handshake in words a person can act on.
    fn connect_error(&self, e: impl std::fmt::Display) -> CoreError {
        let seen = self
            .trust
            .seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let text = e.to_string();
        match seen {
            Some(seen) if text.contains("does not match the pin") => CoreError::network(format!(
                "the server's key has changed (it now shows {seen}). If the server was reset on purpose, add the new pin to its address: {}#{seen}",
                self.address.base()
            )),
            Some(seen) if text.contains("not trusted") => CoreError::network(format!(
                "can't verify this server. If you trust it, add its key pin to the address: {}#{seen}",
                self.address.base()
            )),
            _ => CoreError::network(format!("can't reach the server ({text})")),
        }
    }

    async fn resolve(&self) -> Result<SocketAddr> {
        tokio::net::lookup_host((self.address.host.as_str(), self.address.port))
            .await
            .map_err(|e| CoreError::network(format!("can't find the server: {e}")))?
            .next()
            .ok_or_else(|| CoreError::network("can't find the server"))
    }

    fn slot(&self, which: Conn) -> &Mutex<Option<(quinn::Endpoint, quinn::Connection)>> {
        match which {
            Conn::SignedIn => &self.conn,
            Conn::Sealed => &self.sealed,
        }
    }

    /// The open connection, or a new one.
    async fn connection(&self, which: Conn) -> Result<quinn::Connection> {
        let mut slot = self.slot(which).lock().await;
        if let Some((_, c)) = slot.as_ref() {
            if c.close_reason().is_none() {
                return Ok(c.clone());
            }
        }
        let addr = self.resolve().await?;
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().expect("valid")
        } else {
            "0.0.0.0:0".parse().expect("valid")
        };
        let mut endpoint = quinn::Endpoint::client(bind).map_err(net_err)?;
        endpoint.set_default_client_config(self.client_config.clone());
        // Only checked for a CA certificate; pinned and first-use servers are judged by
        // their key alone.
        let name = if self.address.host.contains(':')
            || self.address.host.parse::<std::net::IpAddr>().is_ok()
        {
            "localhost".to_owned()
        } else {
            self.address.host.clone()
        };
        let connecting = endpoint
            .connect(addr, &name)
            .map_err(|e| self.connect_error(e))?;
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| CoreError::network("can't reach the server (no answer)"))?
            .map_err(|e| self.connect_error(e))?;
        *slot = Some((endpoint, conn.clone()));
        Ok(conn)
    }

    /// Sends one request on its own stream of the signed-in connection.
    async fn roundtrip(
        &self,
        req: &wire::Request<'_>,
        timeout: Duration,
    ) -> Result<wire::Response> {
        self.roundtrip_on(Conn::SignedIn, req, timeout).await
    }

    /// Sends one request on its own stream and reads the answer.
    async fn roundtrip_on(
        &self,
        which: Conn,
        req: &wire::Request<'_>,
        timeout: Duration,
    ) -> Result<wire::Response> {
        let conn = self.connection(which).await?;
        let bytes = serde_json::to_vec(req).map_err(net_err)?;
        let exchange = async {
            let (mut send, mut recv) = conn.open_bi().await.map_err(net_err)?;
            send.write_all(&bytes).await.map_err(net_err)?;
            send.finish().map_err(net_err)?;
            let answer = recv.read_to_end(MAX_RESPONSE).await.map_err(net_err)?;
            serde_json::from_slice::<wire::Response>(&answer)
                .map_err(|_| CoreError::network("the server sent a malformed answer"))
        };
        let result = match tokio::time::timeout(timeout, exchange).await {
            Ok(r) => r,
            Err(_) => Err(CoreError::network("the server took too long to answer")),
        };
        if let Err(CoreError::Network { message }) = &result {
            if !message.contains("malformed") {
                // The connection may be dead without knowing it yet (the server went
                // away without closing it). Start fresh next time.
                self.forget(which, &conn).await;
            }
        }
        result
    }

    async fn forget(&self, which: Conn, conn: &quinn::Connection) {
        let mut slot = self.slot(which).lock().await;
        if slot
            .as_ref()
            .is_some_and(|(_, c)| c.stable_id() == conn.stable_id())
        {
            conn.close(0u32.into(), b"giving up");
            *slot = None;
        }
    }

    fn decode<T: DeserializeOwned>(resp: wire::Response) -> Result<T> {
        if (200..300).contains(&resp.status) {
            return serde_json::from_value(resp.body)
                .map_err(|_| CoreError::network("the server sent a malformed answer"));
        }
        let msg = serde_json::from_value::<wire::Error>(resp.body)
            .map(|e| e.error)
            .unwrap_or_else(|_| format!("status {}", resp.status));
        if resp.status == 429 {
            Err(CoreError::network(format!("{LIMITED}{msg}")))
        } else if (400..500).contains(&resp.status) && resp.status != 408 {
            Err(CoreError::network(format!("{REFUSED}{msg}")))
        } else {
            Err(CoreError::network(format!("server error: {msg}")))
        }
    }

    async fn sign_in(&self) -> Result<String> {
        let c: wire::Challenge = Self::decode(
            self.roundtrip(
                &wire::Request {
                    method: "POST",
                    path: "/v1/auth/challenge",
                    token: None,
                    body: None,
                },
                REQUEST_TIMEOUT,
            )
            .await?,
        )?;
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
            self.roundtrip(
                &wire::Request {
                    method: "POST",
                    path: "/v1/auth/session",
                    token: None,
                    body: Some(serde_json::to_value(&req).map_err(net_err)?),
                },
                REQUEST_TIMEOUT,
            )
            .await?,
        )?;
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
        method: &str,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
    ) -> Result<T> {
        let body = body
            .map(serde_json::to_value)
            .transpose()
            .map_err(net_err)?;
        let mut renew = false;
        loop {
            let token = self.token(renew).await?;
            let resp = self
                .roundtrip(
                    &wire::Request {
                        method,
                        path,
                        token: Some(&token),
                        body: body.clone(),
                    },
                    timeout,
                )
                .await?;
            if resp.status == 401 && !renew {
                renew = true;
                continue;
            }
            return Self::decode(resp);
        }
    }

    /// Checks the server is there and signs in.
    pub async fn connect(&self) -> Result<()> {
        self.token(true).await.map(|_| ())
    }

    pub async fn key_package_count(&self) -> Result<usize> {
        let c: wire::Count = self
            .call::<(), _>("GET", "/v1/key-packages/count", None, REQUEST_TIMEOUT)
            .await?;
        Ok(c.count)
    }

    pub async fn upload_key_packages(&self, packages: &[Vec<u8>]) -> Result<usize> {
        let body = wire::UploadKeyPackages {
            certificate: &self.certificate,
            key_packages: packages.iter().map(|p| STANDARD.encode(p)).collect(),
        };
        let c: wire::Count = self
            .call("PUT", "/v1/key-packages", Some(&body), REQUEST_TIMEOUT)
            .await?;
        Ok(c.count)
    }

    /// One key package per device of `account`, as the server hands them out.
    /// Unverified: the caller checks each one.
    pub async fn claim_key_packages(&self, account: &str) -> Result<Vec<Vec<u8>>> {
        let list: wire::ClaimedList = self
            .call(
                "POST",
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

    /// Sets this device's delivery-token verifier (the SHA-256 of `token`), which sealed
    /// senders must match.
    pub async fn set_token(&self, token: &[u8]) -> Result<()> {
        let body = wire::SetToken {
            verifier: STANDARD.encode(Sha256::digest(token)),
        };
        let _: wire::Ignored = self
            .call("PUT", "/v1/mailbox/token", Some(&body), REQUEST_TIMEOUT)
            .await?;
        Ok(())
    }

    /// Sends a friend request: `payloads`, in order, to each listed device. Signed in
    /// and rate-limited by the server.
    pub async fn send_request(&self, to_devices: &[String], payloads: &[Vec<u8>]) -> Result<()> {
        if to_devices.is_empty() || payloads.is_empty() {
            return Ok(());
        }
        let encoded: Vec<String> = payloads.iter().map(|p| STANDARD.encode(p)).collect();
        let body = wire::Send {
            messages: to_devices
                .iter()
                .flat_map(|d| {
                    encoded.iter().map(|p| wire::Outgoing {
                        to: d.clone(),
                        payload: p.clone(),
                    })
                })
                .collect(),
        };
        let _: wire::Ignored = self
            .call("POST", "/v1/requests", Some(&body), REQUEST_TIMEOUT)
            .await?;
        Ok(())
    }

    /// Sends payloads sealed: each to one device, with that device's delivery token and
    /// no session. Returns the devices the server didn't reach (wrong token, or a full
    /// mailbox), and, for a send with a commit, whether the commit now holds its epoch.
    ///
    /// A send that claims a group's next epoch (a new commit) carries `epoch_key`: the
    /// current epoch's key and the next one's (see `sotto_mls::Client::epoch_keys`).
    /// Only the next one's hash leaves the device.
    pub async fn send_sealed(
        &self,
        items: &[(String, Vec<u8>, Vec<u8>)],
        epoch_key: Option<(&[u8], &[u8])>,
    ) -> Result<(Vec<String>, bool)> {
        if items.is_empty() {
            return Ok((Vec::new(), false));
        }
        let body = wire::SealedSend {
            messages: items
                .iter()
                .map(|(to, token, payload)| wire::SealedOutgoing {
                    to: to.clone(),
                    token: STANDARD.encode(token),
                    payload: STANDARD.encode(payload),
                })
                .collect(),
            epoch_key: epoch_key.map(|(now, next)| wire::EpochKey {
                key: STANDARD.encode(now),
                next: STANDARD.encode(Sha256::digest(next)),
            }),
        };
        let resp = self
            .roundtrip_on(
                Conn::Sealed,
                &wire::Request {
                    method: "POST",
                    path: "/v1/sealed",
                    token: None,
                    body: Some(serde_json::to_value(&body).map_err(net_err)?),
                },
                REQUEST_TIMEOUT,
            )
            .await?;
        if resp.status == 409 {
            return Err(CoreError::network(format!(
                "{CONFLICT}another change to this group came first"
            )));
        }
        let a: wire::SealedAccepted = Self::decode(resp)?;
        Ok((a.rejected, a.committed))
    }

    /// Fetches this device's mail, waiting up to `wait` for something to arrive.
    pub async fn fetch(&self, wait: Duration) -> Result<Vec<Incoming>> {
        let m: wire::Mailbox = self
            .call::<(), _>(
                "GET",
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

    // ---- Key transparency ----------------------------------------------------------

    /// The log's current head, with a consistency proof from `since`.
    pub async fn kt_head(&self, since: u64) -> Result<kt::View> {
        self.call::<(), _>(
            "GET",
            &format!("/v1/kt/head?since={since}"),
            None,
            REQUEST_TIMEOUT,
        )
        .await
    }

    pub async fn kt_lookup(&self, req: &kt::Lookup) -> Result<kt::LookupResult> {
        self.call("POST", "/v1/kt/lookup", Some(req), REQUEST_TIMEOUT)
            .await
    }

    pub async fn kt_claim(&self, req: &kt::ClaimRequest) -> Result<kt::LookupResult> {
        self.call("POST", "/v1/kt/username", Some(req), REQUEST_TIMEOUT)
            .await
    }

    pub async fn kt_consistency(&self, from: u64, to: u64) -> Result<Vec<[u8; 32]>> {
        let c: kt::Consistency = self
            .call::<(), _>(
                "GET",
                &format!("/v1/kt/consistency?from={from}&to={to}"),
                None,
                REQUEST_TIMEOUT,
            )
            .await?;
        c.proof
            .iter()
            .map(|p| {
                STANDARD
                    .decode(p)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| CoreError::network("the server sent a malformed answer"))
            })
            .collect()
    }

    /// Raw log entries from `start`: the exact bytes the server hashed.
    pub async fn kt_entries(&self, start: u64, count: u64) -> Result<Vec<Vec<u8>>> {
        let e: kt::Entries = self
            .call::<(), _>(
                "GET",
                &format!("/v1/kt/entries?start={start}&count={count}"),
                None,
                REQUEST_TIMEOUT,
            )
            .await?;
        e.entries
            .iter()
            .map(|p| {
                STANDARD
                    .decode(p)
                    .map_err(|_| CoreError::network("the server sent a malformed answer"))
            })
            .collect()
    }

    /// Tells the server these are handled, so it deletes them.
    pub async fn ack(&self, ids: &[String]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let _: wire::Ignored = self
            .call(
                "POST",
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
    use sotto_delivery::quic::Identity;

    fn trust(pins: Vec<String>, first_use: bool) -> ServerTrust {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ServerTrust {
            pins,
            allow_ca: false,
            first_use,
            webpki: rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .unwrap(),
            provider,
            seen: StdMutex::new(None),
            learned: StdMutex::new(None),
        }
    }

    fn accepts(t: &ServerTrust, id: &Identity) -> bool {
        let cert = CertificateDer::from(id.certificate().to_vec());
        assert_eq!(pin_of(&cert).as_deref(), Some(id.pin.as_str()));
        t.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from("localhost").unwrap(),
            &[],
            UnixTime::now(),
        )
        .is_ok()
    }

    #[test]
    fn the_live_key_or_the_backup_and_nothing_else() {
        let (live, backup, other) = (
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
        );
        let t = trust(vec![live.pin.clone(), backup.pin.clone()], false);
        assert!(accepts(&t, &live));
        assert!(accepts(&t, &backup));
        assert!(!accepts(&t, &other));
    }

    #[test]
    fn first_use_pins_the_first_key_seen() {
        let (first, second) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let t = trust(Vec::new(), true);
        assert!(accepts(&t, &first));
        assert!(!accepts(&t, &second));
        assert!(accepts(&t, &first));
        // Without first use, an unpinned self-signed key is refused.
        assert!(!accepts(&trust(Vec::new(), false), &first));
    }

    #[test]
    fn server_addresses() {
        let a = ServerAddress::parse(" sotto://127.0.0.1:8787/ ").unwrap();
        assert_eq!(a.to_url(), "sotto://127.0.0.1:8787");
        assert!(a.is_loopback());
        assert_eq!(
            check_server_url("localhost").unwrap(),
            "sotto://localhost:8787"
        );
        assert_eq!(
            check_server_url("chat.Example.org:9000").unwrap(),
            "sotto://chat.example.org:9000"
        );
        let pin = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let p = ServerAddress::parse(&format!("sotto://chat.example.org#{pin}")).unwrap();
        assert_eq!(p.pin.as_deref(), Some(pin.as_str()));
        assert_eq!(p.base(), "sotto://chat.example.org:8787");
        assert!(!p.is_loopback());
        for host in ["sotto://127.attacker.example", "sotto://localhost.evil.org"] {
            assert!(!ServerAddress::parse(host).unwrap().is_loopback(), "{host}");
        }
        for host in ["sotto://127.0.0.2", "sotto://[::1]", "sotto://LOCALHOST"] {
            assert!(ServerAddress::parse(host).unwrap().is_loopback(), "{host}");
        }
        assert_eq!(
            check_server_url("sotto://[::1]:8787").unwrap(),
            "sotto://[::1]:8787"
        );
        assert!(check_server_url("http://127.0.0.1:8787").is_err());
        assert!(check_server_url("https://chat.example.org").is_err());
        assert!(check_server_url("ftp://x").is_err());
        assert!(check_server_url("sotto://x#notapin").is_err());
        assert!(check_server_url("sotto://x:port").is_err());
        assert!(check_server_url("").is_err());
    }
}
