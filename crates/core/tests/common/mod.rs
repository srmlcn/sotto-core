//! What the end-to-end tests share: an in-process delivery service and people on it.
#![allow(dead_code)]

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use sotto_core::types::*;
use sotto_core::{Core, CoreConfig, KdfCost};
use sotto_delivery::quic::{self, Identity};
use sotto_delivery::{debug_router, router, Config, KtLog, KtSigningKey, Service};

pub const CHEAP: KdfCost = KdfCost {
    memory_kib: 8 * 1024,
    iterations: 1,
    lanes: 1,
};

pub struct Server {
    pub url: String,
    pub debug_url: String,
    pub pin: String,
    pub service: Arc<Service>,
    /// The key log's signing key, so a test can play an operator who rewrites the log.
    pub kt_key: KtSigningKey,
    pub endpoint: quinn::Endpoint,
    pub task: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn start() -> Self {
        Self::start_on(
            "127.0.0.1:0".parse().unwrap(),
            Identity::generate().unwrap(),
        )
        .await
    }

    pub async fn start_with(config: Config) -> Self {
        Self::start_full(
            "127.0.0.1:0".parse().unwrap(),
            Identity::generate().unwrap(),
            config,
        )
        .await
    }

    pub async fn start_on(addr: std::net::SocketAddr, id: Identity) -> Self {
        Self::start_full(addr, id, Config::default()).await
    }

    async fn start_full(addr: std::net::SocketAddr, id: Identity, config: Config) -> Self {
        let kt_key = KtSigningKey::from_bytes(&rand_seed());
        let service = Service::with_log(
            Config {
                debug_view: true,
                ..config
            },
            KtLog::in_memory(kt_key.clone()),
        );
        // A just-closed endpoint can take a moment to let go of its port.
        let mut tries = 0;
        let endpoint = loop {
            match quic::endpoint(addr, &id) {
                Ok(e) => break e,
                Err(_) if tries < 40 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("{e}"),
            }
        };
        let url = format!("sotto://{}", endpoint.local_addr().unwrap());
        let task = tokio::spawn(quic::serve(endpoint.clone(), router(service.clone())));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let debug_url = format!("http://{}", listener.local_addr().unwrap());
        let app = debug_router(service.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            url,
            debug_url,
            pin: id.pin.clone(),
            service,
            kt_key,
            endpoint,
            task,
        }
    }

    /// Stops the server and tells connected clients.
    pub async fn stop(self) -> std::net::SocketAddr {
        let addr = self.endpoint.local_addr().unwrap();
        self.endpoint.close(0u32.into(), b"bye");
        self.endpoint.wait_idle().await;
        self.task.abort();
        let _ = self.task.await;
        drop(self.endpoint);
        addr
    }

    /// The debug view, as raw JSON text.
    pub async fn debug_json(&self) -> String {
        reqwest::get(format!("{}/debug.json", self.debug_url))
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }

    pub fn queued_for(&self, device: &str) -> Vec<Vec<u8>> {
        self.service
            .store
            .snapshot()
            .mailboxes
            .into_iter()
            .filter(|(d, _)| d == device)
            .flat_map(|(_, q)| q.into_iter().map(|m| m.payload))
            .collect()
    }
}

pub struct Person {
    pub core: Core,
    pub account: AccountId,
    pub device: String,
    pub _dir: tempfile::TempDir,
}

pub fn pass() -> Passphrase {
    "correct horse battery".into()
}

/// A new identity on `server`, with key packages published and `username` claimed.
pub async fn person(server: &Server, username: &str) -> Person {
    let p = person_without_username(server).await;
    p.core.set_username(Some(username.into())).await.unwrap();
    p
}

pub async fn person_without_username(server: &Server) -> Person {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = CoreConfig::new(dir.path(), "Test laptop");
    cfg.kdf_cost = CHEAP;
    let core = Core::new(cfg);
    let new = core
        .create_identity(DeviceProtection::Passphrase(pass()))
        .await
        .unwrap();
    let answers = new
        .confirm_positions
        .iter()
        .map(|p| new.recovery_phrase[usize::from(*p) - 1].clone())
        .collect();
    core.confirm_recovery_phrase(answers).await.unwrap();
    core.set_server_url(server.url.clone()).await.unwrap();
    let device = core.devices().await.unwrap()[0].id.to_string();
    // Online once the server has this device's key packages.
    let s = server.service.clone();
    let d = device.clone();
    eventually("key packages published", || {
        let s = s.clone();
        let d = d.clone();
        async move { s.store.key_package_count(&d) > 0 }
    })
    .await;
    Person {
        account: new.account,
        core,
        device,
        _dir: dir,
    }
}

pub async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    for _ in 0..200 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

pub async fn texts(
    core: &Core,
    conv: &ConversationId,
) -> Vec<(Option<AccountId>, String, Option<DeliveryStatus>)> {
    core.messages(conv.clone(), None, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|m| match m.body {
            MessageBody::Text { text } => (m.sender, text, m.delivery),
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

fn rand_seed() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let mut out = [0u8; 32];
    for chunk in out.chunks_mut(8) {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(7);
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// Trust warnings the core has emitted so far.
pub fn drain_warnings(
    rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
    into: &mut Vec<String>,
) {
    while let Ok(e) = rx.try_recv() {
        if let CoreEvent::TrustWarning { text } = e {
            into.push(text);
        }
    }
}

/// The system messages in a conversation.
pub async fn system_notes(core: &Core, conv: &ConversationId) -> Vec<String> {
    core.messages(conv.clone(), None, 200)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|m| match m.body {
            MessageBody::System { text } => Some(text),
            _ => None,
        })
        .collect()
}

/// Makes `a` and `b` friends: `a` asks, `b` accepts. Returns `a`'s DM with `b`.
pub async fn befriend(a: &Person, b: &Person) -> ConversationSummary {
    befriend_cores(&a.core, &a.account, &b.core, &b.account).await
}

pub async fn befriend_cores(
    a: &Core,
    a_account: &AccountId,
    b: &Core,
    b_account: &AccountId,
) -> ConversationSummary {
    let c = a.send_friend_request(b_account.clone()).await.unwrap();
    assert_eq!(c.friend, FriendState::RequestSent);
    eventually("the friend request arrives", || async {
        friend_state(b, a_account).await == FriendState::RequestReceived
    })
    .await;
    b.accept_friend_request(a_account.clone()).await.unwrap();
    eventually("the accept arrives", || async {
        friend_state(a, b_account).await == FriendState::Friends
    })
    .await;
    a.start_dm(b_account.clone()).await.unwrap()
}

pub async fn friend_state(core: &Core, account: &AccountId) -> FriendState {
    core.contacts()
        .await
        .unwrap()
        .into_iter()
        .find(|c| &c.account == account)
        .map_or(FriendState::None, |c| c.friend)
}

/// The text messages in a conversation (system notes left out), oldest first.
pub async fn just_texts(core: &Core, conv: &ConversationId) -> Vec<(Option<AccountId>, String)> {
    core.messages(conv.clone(), None, 500)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|m| match m.body {
            MessageBody::Text { text } => Some((m.sender, text)),
            _ => None,
        })
        .collect()
}
