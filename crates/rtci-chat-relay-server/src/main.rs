use rtci_chat_relay_server::challenge::{
    CertAnswer, DeviceRegisterAnswer, RegisterAnswer, RegisterChallenge, RelayNames,
    verify_device_register, verify_register,
};
use rtci_chat_relay_server::devices::{DeviceSlot, Registry, RegistryError, RevocationStore};
use rtci_chat_relay_server::frames::{IncomingMessage, MlsWelcomeTarget, OutgoingMessage};
use rtci_chat_relay_server::mailbox::{
    MAILBOX_SUBMIT_PER_MINUTE_PER_IP, MailboxEnvelopeJson, MailboxState, mailbox_router,
    open_mailbox_store_from_env, parse_verifiers, unix_now_ms,
};
use rtci_chat_relay_server::mls_ds::{
    CommitConflictResponse, CommitEntryJson, FetchCommitsResponse, FetchKeyPackagesResponse,
    KeyPackageEntryJson, MlsDeliveryService, MlsDsError, SubmitCommitRequest, SubmitCommitResponse,
    UploadKeyPackagesRequest, UploadKeyPackagesResponse, decode_opaque_mls_b64,
    encode_opaque_mls_b64, parse_hex32,
};
use rtci_chat_relay_server::outbound::{Outbound, SendError};
use rtci_chat_relay_server::peers_auth::{FederationPeers, PeersAuthError, authenticate, may_ask};
use rtci_chat_relay_server::policy::{
    BinaryAdmission, Budget, FrameBudget, IpSlots, MAX_CIRCUITS_PER_CONN, MAX_REGISTER_ATTEMPTS,
    MAX_TOKENS_PER_ISSUE, PEERS_LOOKUP_PATH, PEERS_PRESENCE_PATH, PeerSlotGuard, PeerSlots,
    REGISTER_CHALLENGE_TTL_SECS, RelayPolicy, SignalReject, SignalingLimiter, SlotGuard,
    TOKEN_ISSUE_PER_MINUTE_PER_IP, WatchRegistry,
};
use rtci_chat_relay_server::rate_limit::{
    ConnRateLimiter, LOOKUP_RATE_LIMIT, LOOKUP_RATE_WINDOW_SECS, LookupRateLimiter, MSG_RATE_LIMIT,
    MSG_RATE_WINDOW_SECS, MsgRateLimiter, PUSH_RATE_LIMIT, PUSH_RATE_WINDOW_SECS, PushRateLimiter,
    RateLimiter, WS_CONN_RATE_WINDOW_SECS,
};
use rtci_chat_relay_server::sfu::{
    SFU_BINARY_RTP_MAGIC, SfuForwardResult, SfuJoinRequest, SfuLayersRequest, SfuRosterRequest,
    SfuService, decode_binary_sfu_rtp, encode_binary_sfu_rtp, sfu_router,
};
use rtci_chat_sfu::ParticipantRole;
use rtci_chat_relay_server::storage::{RelayMessageStore, SealedMailboxStore, StoreOutcome};
use rtci_chat_relay_server::telemetry::{ClientStats, TelemetryBatch, handle_telemetry};
use rtci_chat_relay_server::ws_conn::WsConnection;

use axum::{
    Json, Router,
    extract::{
        Path, Query,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use rand::seq::SliceRandom;
use rtci_chat_mesh::peer_manager::PeerManager;
use rtci_chat_protocol::address::PeerId;
use rtci_chat_protocol::relay_auth::{PeersAuthorization, PeersRequest, RelayName};
use rtci_chat_relay::authority::EndorsedDescriptor;
use rtci_chat_relay::bridge::{
    COVER_CONTENT_TYPE, COVER_PAGE_HTML, DisclosureLimiter, DisclosureScope,
    IP_LOG_SCRUBBER_INTERVAL_SECS, IpAuditLog,
};
use rtci_chat_relay::directory::{RelayDescriptor, RelayDirectory};
use rtci_chat_relay::federation_codec::{CLOSE_OVERSIZE, CLOSE_UNKNOWN_TYPE, FEDERATION_LINK_PATH};
use rtci_chat_relay::presence::{PresenceAuthority, PresenceConfig, PresenceEntry};
use rtci_chat_relay::tokens::{Suite, Token, TokenAuthority, TokenConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::info;

/// One registered client socket: where frames for it go, and how another task closes it
/// (a revocation, RCP-014-MUST-062).
#[derive(Clone)]
struct Socket {
    /// The bounded outbound queue (RCP-001-MUST-093).
    tx: Outbound,
    kill: Arc<tokio::sync::Notify>,
    /// Unique per socket; also the socket's key in the [`WatchRegistry`].
    conn: u64,
}

impl Socket {
    /// Queue a frame for this socket; dropped when the client does not read
    /// (`Outbound::send`), closed by the socket's own task after a run of drops.
    fn send_text(&self, text: &str) {
        let _ = self.tx.send(Message::Text(text.to_owned().into()));
    }

    /// Queue an SFU media frame gracefully (no WS close 1008 on slow viewer backpressure).
    fn send_media(&self, msg: Message, is_keyframe: bool) -> Result<(), SendError> {
        self.tx.send_media(msg, is_keyframe)
    }
}

/// The registered sockets, per PeerId and device (RCP-014 §8.1).
type PeerMap = Arc<Mutex<Registry<Socket>>>;
/// O(1) concurrent socket index keyed by unique `conn_id` for zero-scan SFU media fanout.
type ConnMap = Arc<std::sync::RwLock<HashMap<u64, Socket>>>;

/// Deliver forwarded SFU RTP packets, room-coalesced PLIs, and active-speaker events using O(1)
/// `ConnMap` lookups and graceful slow-viewer layer down-switching (never WS-1008 disconnect).
fn deliver_sfu_forward(
    sfu: &SfuService,
    conns: &ConnMap,
    room_id: [u8; 32],
    room_id_hex: &str,
    track_id: &str,
    rid: &str,
    keyframe_start: bool,
    fwd: SfuForwardResult,
) {
    let mut backpressured: Vec<String> = Vec::new();
    {
        let map = conns.read().unwrap_or_else(|e| e.into_inner());
        for target in fwd.forwarded {
            let Some(conn_id) = target.conn_id else {
                continue;
            };
            let Some(sock) = map.get(&conn_id) else {
                continue;
            };
            let msg = if target.binary_rtp {
                match encode_binary_sfu_rtp(
                    &room_id,
                    track_id,
                    rid,
                    keyframe_start,
                    &target.rtp_bytes,
                ) {
                    Ok(bin) => Message::Binary(bin.into()),
                    Err(_) => continue,
                }
            } else {
                let json = OutgoingMessage {
                    msg_type: "sfu_rtp".into(),
                    room_id: Some(room_id_hex.to_owned()),
                    track_id: Some(track_id.to_owned()),
                    participant_id: Some(target.subscriber_id.clone()),
                    payload: Some(base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &target.rtp_bytes,
                    )),
                    ..Default::default()
                }
                .to_json();
                Message::Text(json.into())
            };
            if sock.send_media(msg, keyframe_start) == Err(SendError::Dropped) {
                backpressured.push(target.subscriber_id);
            }
        }
        for pli in fwd.keyframe_requests {
            let Some(conn_id) = pli.conn_id else {
                continue;
            };
            if let Some(sock) = map.get(&conn_id) {
                let pli_msg = OutgoingMessage {
                    msg_type: "sfu_pli".into(),
                    room_id: Some(room_id_hex.to_owned()),
                    track_id: Some(pli.track_id),
                    rid: if pli.rid.is_empty() {
                        None
                    } else {
                        Some(pli.rid)
                    },
                    participant_id: Some(pli.publisher_id),
                    ..Default::default()
                }
                .to_json();
                sock.send_text(&pli_msg);
            }
        }
        if let Some(speaker) = fwd.dominant_speaker {
            let spk_msg = OutgoingMessage {
                msg_type: "sfu_speaker".into(),
                room_id: Some(room_id_hex.to_owned()),
                speaker: Some(speaker),
                ..Default::default()
            }
            .to_json();
            for (_, conn_id) in fwd.room_conns {
                if let Some(sock) = map.get(&conn_id) {
                    sock.send_text(&spk_msg);
                }
            }
        }
    }
    // Trigger simulcast/SVC layer down-switch for any backpressured slow viewer.
    for sub_id in backpressured {
        let _ = sfu.on_subscriber_backpressure(room_id, &sub_id);
    }
}

/// Connection numbers, one per client socket.
static NEXT_CONN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// WebSocket close code: policy violation (RFC 6455 §7.4.1).
const CLOSE_POLICY: u16 = 1008;
/// WebSocket close code: going away (RFC 6455 §7.4.1), sent on shutdown.
const CLOSE_GOING_AWAY: u16 = 1001;
/// WebSocket close code: unsupported data (binary frames on a
/// signaling-only relay).
const CLOSE_UNSUPPORTED: u16 = 1003;

/// Maximum number of dynamically discovered peer relay URLs.
const MAX_DISCOVERED_PEERS: usize = 50;

// --- Analytics module (real implementation when feature enabled) ---
#[cfg(feature = "analytics")]
mod analytics {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    pub struct Stats {
        pub start_time: Instant,
        pub total_connections: AtomicU64,
        pub total_messages_routed: AtomicU64,
        pub total_messages_queued: AtomicU64,
        pub total_disconnections: AtomicU64,
    }

    impl Stats {
        pub fn new() -> Self {
            Self {
                start_time: Instant::now(),
                total_connections: AtomicU64::new(0),
                total_messages_routed: AtomicU64::new(0),
                total_messages_queued: AtomicU64::new(0),
                total_disconnections: AtomicU64::new(0),
            }
        }

        pub fn record_connection(&self) {
            self.total_connections.fetch_add(1, Ordering::Relaxed);
        }

        pub fn record_message_routed(&self) {
            self.total_messages_routed.fetch_add(1, Ordering::Relaxed);
        }

        pub fn record_message_queued(&self) {
            self.total_messages_queued.fetch_add(1, Ordering::Relaxed);
        }

        pub fn record_disconnection(&self) {
            self.total_disconnections.fetch_add(1, Ordering::Relaxed);
        }

        pub fn to_json(&self, online_peers: usize) -> String {
            let uptime = self.start_time.elapsed();
            let total_routed = self.total_messages_routed.load(Ordering::Relaxed);
            let uptime_secs = uptime.as_secs();
            let messages_per_minute = if uptime_secs > 0 {
                (total_routed as f64 / uptime_secs as f64) * 60.0
            } else {
                0.0
            };
            format!(
                r#"{{"uptime_secs":{},"online_peers":{},"total_connections":{},"total_messages_routed":{},"total_messages_queued":{},"total_disconnections":{},"messages_per_minute":{:.2}}}"#,
                uptime_secs,
                online_peers,
                self.total_connections.load(Ordering::Relaxed),
                total_routed,
                self.total_messages_queued.load(Ordering::Relaxed),
                self.total_disconnections.load(Ordering::Relaxed),
                messages_per_minute,
            )
        }
    }
}

// --- Analytics module (no-op when feature disabled — zero cost) ---
#[cfg(not(feature = "analytics"))]
mod analytics {
    pub struct Stats;

    impl Stats {
        pub fn new() -> Self {
            Self
        }

        pub fn record_connection(&self) {}
        pub fn record_message_routed(&self) {}
        pub fn record_message_queued(&self) {}
        pub fn record_disconnection(&self) {}
    }
}

/// Validate the admin token from the Authorization header.
/// Returns true if the ADMIN_TOKEN env var is set and the request
/// includes a matching `Authorization: Bearer <token>` header.
fn check_admin_token(headers: &axum::http::HeaderMap) -> bool {
    let Some(expected) = std::env::var("ADMIN_TOKEN").ok().filter(|s| !s.is_empty()) else {
        return false;
    };
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|token| admin_token_matches(token, &expected))
        .unwrap_or(false)
}

/// Compare a presented admin token with the configured one in constant time.
/// Both are hashed first, so neither the position of the first differing
/// byte nor the configured token's length shows in the timing.
fn admin_token_matches(presented: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    Sha256::digest(presented.as_bytes())
        .as_slice()
        .ct_eq(Sha256::digest(expected.as_bytes()).as_slice())
        .into()
}

/// The address every per-client limit is keyed on: the proxy-reported client address when
/// the connection comes from a trusted proxy (`client_ip::client_ip`, RCP-001-MUST-075),
/// the connecting address otherwise; IPv6 on its /64 (`client_ip::limiter_key`).
fn get_client_ip(
    connecting_ip: IpAddr,
    headers: &axum::http::HeaderMap,
    trusted_proxies: &HashSet<IpAddr>,
) -> IpAddr {
    rtci_chat_relay_server::client_ip::limiter_key(rtci_chat_relay_server::client_ip::client_ip(
        connecting_ip,
        headers,
        trusted_proxies,
    ))
}

/// GET /bridge-info — returns bridge configuration JSON, rate-limited per
/// (scope_kind, scope_value) by an ephemeral in-memory disclosure counter
/// (RCP-008-MUST-089). Only active when BRIDGE_MODE=true.
///
/// Query string: `?scope=email&id=<email>` or `?scope=qr&id=<session_id>`.
async fn handle_bridge_info(
    params: HashMap<String, String>,
    bridge_front_domain: Option<String>,
    relay_fingerprint: String,
    limiter: Arc<Mutex<DisclosureLimiter>>,
) -> impl IntoResponse {
    let scope_kind = params.get("scope").map(|s| s.as_str()).unwrap_or("");
    let scope_id = params.get("id").cloned().unwrap_or_default();
    let scope = match (scope_kind, scope_id.as_str()) {
        ("email", id) if !id.is_empty() => DisclosureScope::Email(id.to_string()),
        ("qr", id) if !id.is_empty() => DisclosureScope::QrSession(id.to_string()),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; charset=utf-8",
                )],
                "scope and id required\n".to_string(),
            );
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    {
        let mut lim = limiter.lock().await;
        if !lim.try_disclose(scope, now) {
            // MUST-089: per-window cap reached — reject without leaking count.
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                "{\"error\":\"disclosure limit reached\"}".to_string(),
            );
        }
    }
    let json = serde_json::json!({
        "bridge": true,
        "front_domain": bridge_front_domain,
        "fingerprint": relay_fingerprint,
    });
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        json.to_string(),
    )
}

/// The front page of every relay (RCP-006-MUST-033 / MUST-040) and the fallback route of a
/// bridge-mode relay (RCP-008-MUST-085..088).
///
/// Any request that does not hit a known RTCI Chat endpoint is served the
/// generic cover page — plain HTTP 200, `text/html`, body ≥ 256 B, no
/// `RtciChat`/`bridge` tokens. Served without inspecting the request IP, so
/// no per-source state is retained (MUST-088).
async fn handle_cover_page() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, COVER_CONTENT_TYPE)],
        COVER_PAGE_HTML,
    )
}

/// GET /directory — serve the current relay directory as CBOR-encoded endorsed descriptors.
///
/// Returns a CBOR-serialized `Vec<RelayDescriptor>` of all known descriptors.
/// This is a public endpoint (no auth required) so any relay or client can
/// discover the full network.
async fn handle_directory(directory: Arc<Mutex<RelayDirectory>>) -> impl IntoResponse {
    let dir = directory.lock().await;
    let descriptors: Vec<&RelayDescriptor> = dir.descriptors().values().collect();
    let mut cbor_buf = Vec::new();
    if let Err(e) = ciborium::into_writer(&descriptors, &mut cbor_buf) {
        tracing::error!(error = %e, "Failed to serialize directory to CBOR");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(axum::http::header::CONTENT_TYPE, "application/cbor")],
            Vec::new(),
        );
    }
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/cbor")],
        cbor_buf,
    )
}

/// POST /endorse — accept a CBOR-encoded `EndorsedDescriptor`, verify authority
/// endorsements meet threshold, then add to directory.
async fn handle_endorse(
    directory: Arc<Mutex<RelayDirectory>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let endorsed: EndorsedDescriptor = match ciborium::from_reader(body.as_ref()) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "Invalid CBOR in /endorse request");
            return StatusCode::BAD_REQUEST;
        }
    };
    let mut dir = directory.lock().await;
    match dir.handle_endorsed_descriptor(endorsed) {
        Ok(()) => {
            tracing::info!("Accepted endorsed descriptor via /endorse");
            StatusCode::OK
        }
        Err(e) => {
            tracing::warn!(error = %e, "Rejected endorsed descriptor");
            StatusCode::FORBIDDEN
        }
    }
}

/// POST /directory/push — accept CBOR-encoded `Vec<RelayDescriptor>` pushed from peer relays.
///
/// Merges the descriptors into our local directory via gossip validation
/// (timestamp, Ed25519 signature, freshness). Rate-limited to 10 pushes per
/// minute per source IP.
async fn handle_directory_push(
    directory: Arc<Mutex<RelayDirectory>>,
    our_peer_id: PeerId,
    push_rl: PushRateLimiter,
    client_ip: IpAddr,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if push_rl.is_limited(&client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error": "rate limited"})),
        )
            .into_response();
    }

    let descriptors: Vec<RelayDescriptor> = match ciborium::from_reader(body.as_ref()) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "Invalid CBOR in /directory/push request");
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid CBOR"})),
            )
                .into_response();
        }
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut dir = directory.lock().await;
    let merged = dir.merge_descriptors(descriptors, &our_peer_id, now);
    drop(dir);

    if merged > 0 {
        tracing::info!(merged, source = %client_ip, "Merged descriptors from /directory/push");
    }

    (StatusCode::OK, Json(serde_json::json!({"merged": merged}))).into_response()
}

// ---- H12 Phase 2 presence + peer lookup ----------------------------------
//
// `LookupRateLimiter` and its constants live in `rate_limit` now; they
// implement RCP-008-MUST-066 (10 req/s per client) via the shared limiter.
//
// Both endpoints say who is online, so neither is answered to an anonymous
// caller (RCP-008 §10.8). A signaling-only relay does not register them at
// all; a relay-profile relay requires the request signature checked by
// `peers_auth::authenticate`.

/// What the `/peers/*` handlers need to tell who is asking.
#[derive(Clone)]
struct PeersAccess {
    names: Arc<RelayNames>,
    federation_peers: Arc<FederationPeers>,
    peers: PeerMap,
}

impl PeersAccess {
    /// The Ed25519 key that signed this request for this relay. Nothing
    /// about any peer is read before this passes.
    fn authenticate(
        &self,
        headers: &axum::http::HeaderMap,
        request: PeersRequest,
    ) -> Result<[u8; 32], PeersAuthError> {
        let authorization = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        authenticate(authorization, request, &self.names, unix_now())
    }

    /// Whether `key` is the identity of a peer registered here right now.
    async fn is_registered_peer(&self, key: &[u8; 32]) -> bool {
        let peer_id = hex::encode(PeerId::from_public_key(key).0);
        self.peers.lock().await.is_online(&peer_id)
    }
}

/// The 401 a `/peers/*` request without valid credentials gets. It depends
/// on the credentials alone, never on the peer asked about.
fn peers_auth_refusal(e: PeersAuthError) -> axum::response::Response {
    let reason = match e {
        PeersAuthError::Missing => "authentication required",
        PeersAuthError::Malformed => "malformed authorization",
        PeersAuthError::WrongRelay => "signed for another relay name",
        PeersAuthError::Stale => "stale or future timestamp",
        PeersAuthError::BadSignature => "signature verification failed",
    };
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            rtci_chat_protocol::relay_auth::PEERS_AUTH_SCHEME,
        )],
        reason,
    )
        .into_response()
}

/// GET /peers/presence — return the locally-connected peers of this relay,
/// CBOR-encoded as `Vec<PresenceEntry>`. Relay profile only, and only to a
/// federation peer listed in `FEDERATION_PEER_KEYS`. Rate-limited per client
/// IP.
///
/// Clauses: RCP-008-MUST-063 (endpoint shape), RCP-008-MUST-064 (signatures),
/// RCP-008-MUST-066 (rate limit), RCP-008-MUST-099 / MUST-102 (who may ask).
async fn handle_peers_presence(
    presence: Arc<Mutex<PresenceAuthority>>,
    access: PeersAccess,
    rl: LookupRateLimiter,
    client_ip: IpAddr,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if rl.is_limited(&client_ip) {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
    }
    let key = match access.authenticate(&headers, PeersRequest::Presence) {
        Ok(key) => key,
        Err(e) => return peers_auth_refusal(e),
    };
    if !may_ask(
        PeersRequest::Presence,
        access.federation_peers.contains(&key),
        false,
    ) {
        return (StatusCode::FORBIDDEN, "not a federation peer of this relay").into_response();
    }
    let rows: Vec<PresenceEntry> = presence.lock().await.local_presence();
    let mut cbor_buf = Vec::new();
    if let Err(e) = ciborium::into_writer(&rows, &mut cbor_buf) {
        tracing::error!(error = %e, "Failed to serialize presence to CBOR");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/cbor")],
        cbor_buf,
    )
        .into_response()
}

/// GET /peers/lookup?id=<peer_id_hex> — resolve the home relay of `peer_id`.
/// Relay profile only, and only to a peer registered on this relay at that
/// moment or to a federation peer.
///
/// Returns 200 + CBOR `LookupResult` on hit; 404 on miss; 400 on malformed id;
/// 401 / 403 when the caller may not ask; 429 on rate limit. The refusals are
/// decided before the presence map is read, so they are the same whether or
/// not the peer is online.
///
/// Clauses: RCP-008-MUST-065 (local-first, federation-second), RCP-008-MUST-066
/// (rate limit), RCP-008-MUST-099 / MUST-102 (who may ask).
async fn handle_peers_lookup(
    presence: Arc<Mutex<PresenceAuthority>>,
    access: PeersAccess,
    rl: LookupRateLimiter,
    client_ip: IpAddr,
    headers: axum::http::HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> axum::response::Response {
    if rl.is_limited(&client_ip) {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
    }
    let Some(id_hex) = params.get("id") else {
        return (StatusCode::BAD_REQUEST, "missing id").into_response();
    };
    let Some(peer_id) = parse_peer_id(id_hex) else {
        return (StatusCode::BAD_REQUEST, "invalid id").into_response();
    };
    let key = match access.authenticate(&headers, PeersRequest::Lookup(peer_id)) {
        Ok(key) => key,
        Err(e) => return peers_auth_refusal(e),
    };
    let request = PeersRequest::Lookup(peer_id);
    if !may_ask(
        request,
        access.federation_peers.contains(&key),
        access.is_registered_peer(&key).await,
    ) {
        return (StatusCode::FORBIDDEN, "not registered on this relay").into_response();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let Some(res) = presence.lock().await.lookup(&peer_id, now) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut cbor_buf = Vec::new();
    if let Err(e) = ciborium::into_writer(&res, &mut cbor_buf) {
        tracing::error!(error = %e, "Failed to serialize LookupResult to CBOR");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/cbor")],
        cbor_buf,
    )
        .into_response()
}

/// Background task: every `poll_interval_secs` (default 300 s, RCP-008-MUST-069),
/// fetch `/peers/presence` from every `PEER_RELAY_URLS` entry, resolve each
/// peer relay's Ed25519 pubkey via the authority-verified directory, verify
/// each `PresenceEntry` signature, and merge into the local federation cache.
/// Expired entries are evicted on every tick (RCP-008-MUST-070).
///
/// Each request is signed with this relay's identity key for the relay it is
/// sent to (RCP-008 §10.8); the peer answers only if its operator listed that
/// key in `FEDERATION_PEER_KEYS`.
async fn federation_presence_fetch(
    presence: Arc<Mutex<PresenceAuthority>>,
    directory: Arc<Mutex<RelayDirectory>>,
    peer_relay_urls: Arc<Mutex<Vec<String>>>,
    poll_interval_secs: u64,
    signing_key: ed25519_dalek::SigningKey,
) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "presence: HTTP client init failed");
            return;
        }
    };

    let mut interval = tokio::time::interval(Duration::from_secs(poll_interval_secs));
    loop {
        interval.tick().await;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Evict expired federation entries opportunistically.
        presence.lock().await.tick_evict(now);

        let urls: Vec<String> = {
            let known = peer_relay_urls.lock().await;
            known.clone()
        };
        if urls.is_empty() {
            continue;
        }

        // Snapshot the directory so we can resolve each peer relay's pubkey
        // without holding the lock across HTTP I/O.
        let directory_snapshot: HashMap<
            std::net::SocketAddr,
            ([u8; 32], rtci_chat_protocol::address::PeerId),
        > = {
            let dir = directory.lock().await;
            dir.descriptors()
                .values()
                .map(|d| (d.addr, (d.identity_key, d.peer_id)))
                .collect()
        };

        for url in &urls {
            let presence_url = format!("{}/peers/presence", url.trim_end_matches('/'));

            // Resolve the home relay's Ed25519 pubkey by matching the URL's
            // host:port against the directory's `addr` field. Without a
            // trusted directory entry for the peer relay we refuse to merge,
            // because the presence signature must be verifiable (MUST-064).
            let Some((pubkey, home_peer_id)) =
                resolve_peer_relay_identity(url, &directory_snapshot)
            else {
                tracing::debug!(
                    url = %presence_url,
                    "presence fetch skipped: peer relay identity not yet in authority-verified directory"
                );
                continue;
            };
            let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(&pubkey) else {
                tracing::debug!(url = %presence_url, "presence fetch skipped: invalid pubkey bytes");
                continue;
            };

            // The relay name the request is signed for: the one this relay
            // dials. A URL without a usable name cannot be asked.
            let Ok(peer_name) = RelayName::from_url(url) else {
                tracing::debug!(url = %presence_url, "presence fetch skipped: URL has no relay name");
                continue;
            };
            let authorization = PeersAuthorization::sign(
                PeersRequest::Presence,
                signing_key.verifying_key().to_bytes(),
                unix_now(),
                peer_name,
                |m| ed25519_dalek::Signer::sign(&signing_key, m).to_bytes(),
            )
            .to_header();

            match client
                .get(&presence_url)
                .header(reqwest::header::AUTHORIZATION, authorization)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(body) => {
                        let entries: Vec<PresenceEntry> = match ciborium::from_reader(body.as_ref())
                        {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::warn!(
                                    url = %presence_url,
                                    error = %e,
                                    "invalid CBOR in /peers/presence response"
                                );
                                continue;
                            }
                        };
                        let stats = presence.lock().await.merge_federation_presence(
                            url,
                            home_peer_id,
                            &verifying_key,
                            entries,
                            now,
                        );
                        if stats.accepted > 0 || stats.rejected > 0 {
                            tracing::debug!(
                                url = %presence_url,
                                accepted = stats.accepted,
                                rejected = stats.rejected,
                                "merged federation presence"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::debug!(url = %presence_url, error = %e, "presence read failed");
                    }
                },
                Ok(resp) => {
                    tracing::debug!(
                        url = %presence_url,
                        status = %resp.status(),
                        "peer relay non-success for /peers/presence"
                    );
                }
                Err(e) => {
                    tracing::debug!(url = %presence_url, error = %e, "presence fetch error");
                }
            }
        }
    }
}

/// Resolve a peer relay URL (e.g. `http://1.2.3.4:9000`) to its Ed25519
/// verifying key + PeerId by matching the URL's `host:port` against the
/// directory's `addr` field. Returns `None` if no matching descriptor exists
/// (which means the authority-verified directory hasn't converged yet — we
/// wait rather than accept unverified presence entries).
fn resolve_peer_relay_identity(
    url: &str,
    directory_snapshot: &HashMap<
        std::net::SocketAddr,
        ([u8; 32], rtci_chat_protocol::address::PeerId),
    >,
) -> Option<([u8; 32], rtci_chat_protocol::address::PeerId)> {
    // Strip scheme, then expect host:port.
    let without_scheme = url
        .trim_end_matches('/')
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let addr: std::net::SocketAddr = without_scheme.parse().ok()?;
    directory_snapshot.get(&addr).copied()
}

// ---- H9 Privacy Pass token issuance --------------------------------------

/// Per-client-IP issuance limiter (relay profile). Identity creation is
/// free, so a per-identity budget does not stop anyone; the Ed25519 gate
/// (RCP-001-MUST-052) and the spent-set (MUST-050) stop forgery and replay
/// but not volume. Without a per-IP limit any client could mint 8192 tokens
/// per request without bound, which made the token gate no abuse control
/// at all.
type IssueLimiter = Arc<RateLimiter<IpAddr>>;
/// `GET /turn-credentials` requests per client address (RCP-001-MUST-092).
type TurnRateLimiter = Arc<RateLimiter<IpAddr>>;

/// CBOR shape of an inbound `POST /tokens/issue` request body.
#[derive(Deserialize)]
struct TokenIssueRequest {
    /// Hex-encoded Ed25519 public key (32 bytes).
    ed25519_pubkey_hex: String,
    /// Hex-encoded Ed25519 signature (64 bytes) over the challenge nonce.
    ed25519_sig_hex: String,
    /// Hex-encoded challenge nonce (32 bytes) the client just signed.
    challenge_nonce_hex: String,
    /// Raw VOPRF `BlindedElement` bytes, one per requested token.
    /// Each element is 32 bytes (compressed Ristretto255).
    blinded_bytes_list: Vec<serde_bytes::ByteBuf>,
}

/// CBOR shape of a `POST /tokens/issue` response.
#[derive(Serialize)]
struct TokenIssueResponse {
    /// 4-byte epoch identifier.
    #[serde(with = "serde_bytes")]
    epoch_id: Vec<u8>,
    /// Unix seconds at which the active epoch started.
    activated_at: u64,
    /// Unix seconds at which the active epoch fully expires (past grace).
    expires_at: u64,
    /// Ciphersuite name, per RFC 9497 §4.1 ("ristretto255-SHA512").
    ciphersuite: &'static str,
    /// Per-epoch budget the client is authorized to claim.
    budget: u32,
    /// VOPRF `EvaluationElement` bytes, one per request entry.
    evaluated: Vec<serde_bytes::ByteBuf>,
}

/// `POST /tokens/issue` — mint a batch of blind-evaluated Privacy Pass tokens.
///
/// Flow:
///   1. Decode CBOR body.
///   2. Verify Ed25519(challenge_nonce) under the supplied pubkey
///      (RCP-001-MUST-052 — authenticated issuance).
///   3. Per-IP request limit and a per-request element cap.
///   4. Deserialize each `BlindedElement` (32-byte Ristretto255).
///   5. Call `TokenAuthority::issue` and return evaluated elements.
///
/// The nonce here is chosen by the client (RCP-001 §10.2 has no step in which
/// the relay issues one), so the signature shows only that the request was
/// made by someone who once held, or once saw a request of, some Ed25519 key:
/// a captured request body can be replayed. Nothing is keyed on that identity
/// (no per-identity budget is kept, RCP-001-MAY-005), so a replay obtains
/// only what a freshly generated key obtains; volume is bounded per client
/// address. Binding the signature to a relay-issued nonce needs a wire change.
async fn handle_tokens_issue(
    authority: Arc<Mutex<TokenAuthority>>,
    issue_limiter: IssueLimiter,
    client_ip: IpAddr,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if issue_limiter.is_limited(&client_ip) {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
    }
    let req: TokenIssueRequest = match ciborium::from_reader(body.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "Invalid CBOR in /tokens/issue request");
            return (StatusCode::BAD_REQUEST, "invalid CBOR").into_response();
        }
    };

    if req.blinded_bytes_list.len() > MAX_TOKENS_PER_ISSUE {
        return (StatusCode::BAD_REQUEST, "too many blinded elements").into_response();
    }

    // 1. Decode Ed25519 material.
    let pubkey_bytes = match hex::decode(&req.ed25519_pubkey_hex) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid pubkey hex").into_response(),
    };
    let sig_bytes = match hex::decode(&req.ed25519_sig_hex) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid signature hex").into_response(),
    };
    let nonce_bytes = match hex::decode(&req.challenge_nonce_hex) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid nonce hex").into_response(),
    };

    let vk_arr: [u8; 32] = match pubkey_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return (StatusCode::BAD_REQUEST, "pubkey must be 32 bytes").into_response(),
    };
    let verifying_key = match ed25519_dalek::VerifyingKey::from_bytes(&vk_arr) {
        Ok(k) => k,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid Ed25519 key").into_response(),
    };
    let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return (StatusCode::BAD_REQUEST, "sig must be 64 bytes").into_response(),
    };
    let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);

    // 2. Verify signature. RCP-001-MUST-052.
    use ed25519_dalek::Verifier;
    if verifying_key.verify(&nonce_bytes, &signature).is_err() {
        tracing::warn!("Rejected /tokens/issue — signature verify failed");
        return (StatusCode::UNAUTHORIZED, "signature verify failed").into_response();
    }

    // Advance and snapshot epoch state under the authority mutex.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Advance the authority state. Volume is bounded by the per-IP
    // `IssueLimiter` and `MAX_TOKENS_PER_ISSUE` checked above.
    let current_epoch: [u8; 4] = {
        let mut a = authority.lock().await;
        a.tick(now);
        a.current_epoch()
    };

    // 4. Deserialize blinded elements and 5. issue.
    let mut blinded_vec = Vec::with_capacity(req.blinded_bytes_list.len());
    for (i, bb) in req.blinded_bytes_list.iter().enumerate() {
        match voprf::BlindedElement::<Suite>::deserialize(bb.as_ref()) {
            Ok(b) => blinded_vec.push(b),
            Err(e) => {
                tracing::warn!(idx = i, error = %e, "bad BlindedElement");
                return (
                    StatusCode::BAD_REQUEST,
                    format!("bad BlindedElement at index {i}"),
                )
                    .into_response();
            }
        }
    }

    let (evaluated, activated_at, expires_at) = {
        let a = authority.lock().await;
        let eval = a.issue(&blinded_vec);
        (eval, a.current_activated_at(), a.current_expires_at())
    };

    let evaluated_bytes: Vec<serde_bytes::ByteBuf> = evaluated
        .iter()
        .map(|e| serde_bytes::ByteBuf::from(e.serialize().to_vec()))
        .collect();

    let resp = TokenIssueResponse {
        epoch_id: current_epoch.to_vec(),
        activated_at,
        expires_at,
        ciphersuite: "ristretto255-SHA512",
        budget: {
            let a = authority.lock().await;
            a.budget_per_epoch()
        },
        evaluated: evaluated_bytes,
    };

    let mut cbor = Vec::new();
    if ciborium::into_writer(&resp, &mut cbor).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "encode failed").into_response();
    }

    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/cbor")],
        cbor,
    )
        .into_response()
}

/// Parse a hex-encoded CBOR-serialized [`Token`] (what rides in the outer
/// frame's `token` field).
fn parse_outer_token(hex_str: &str) -> Option<Token> {
    let bytes = hex::decode(hex_str).ok()?;
    ciborium::from_reader(bytes.as_slice()).ok()
}

/// ICE servers for WebRTC. On a signaling-only relay this serves only the
/// STUN URIs from `STUN_URIS` and never mints a TURN credential, whatever
/// `TURN_SECRET` holds: TURN would carry user traffic.
fn stun_only_response(policy: &RelayPolicy) -> axum::response::Response {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "username": "",
            "credential": "",
            "ttl": 86400,
            "uris": policy.stun_uris,
            "profile": policy.profile(),
        })),
    )
        .into_response()
}

/// `GET /turn-credentials` (RCP-001-MUST-070, MUST-092; `rtci_chat_relay_server::turn`).
/// Signaling-only: STUN URIs. Relay profile: TURN credentials to a request signed
/// (`RCP-Ed25519`, kind 0x03) by a peer registered here now, rate-limited per address, an
/// hour long; STUN URIs only to a request without credentials; 401 / 403 / 429 otherwise.
async fn handle_turn_credentials(
    policy: Arc<RelayPolicy>,
    access: PeersAccess,
    rl: TurnRateLimiter,
    client_ip: IpAddr,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use rtci_chat_relay_server::turn::{self, TurnAnswer};
    if policy.signaling_only {
        return stun_only_response(&policy);
    }
    let authentication = headers
        .get(axum::http::header::AUTHORIZATION)
        .map(|_| access.authenticate(&headers, PeersRequest::TurnCredentials));
    let registered = match &authentication {
        Some(Ok(key)) => access.is_registered_peer(key).await,
        _ => false,
    };
    let rate_limited = rl.is_limited(&client_ip);
    let explicit = std::env::var("TURN_URIS").ok();
    let domain = std::env::var("TURN_DOMAIN").ok();
    let external_ip = std::env::var("TURN_EXTERNAL_IP").ok();
    let uris = turn::turn_uris(
        explicit.as_deref(),
        domain.as_deref(),
        external_ip.as_deref(),
    );
    match turn::turn_answer(false, rate_limited, authentication, |_| registered) {
        TurnAnswer::StunOnly => {
            // No credentials offered: what a signaling-only relay would say, the STUN URIs
            // of STUN_URIS and of the TURN set.
            let mut stun = policy.stun_uris.clone();
            stun.extend(turn::stun_only(&uris));
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "username": "",
                    "credential": "",
                    "ttl": turn::credential_ttl_secs(),
                    "uris": stun,
                    "profile": policy.profile(),
                })),
            )
                .into_response()
        }
        TurnAnswer::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response(),
        TurnAnswer::Unauthorized(e) => peers_auth_refusal(e),
        TurnAnswer::NotRegistered => {
            (StatusCode::FORBIDDEN, "not registered on this relay").into_response()
        }
        TurnAnswer::Credentials => {
            let Some(secret) = std::env::var("TURN_SECRET").ok().filter(|s| !s.is_empty()) else {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "TURN not configured"})),
                )
                    .into_response();
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let (username, credential, ttl) = turn::mint_credentials(&secret, now, rand::random());
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "username": username,
                    "credential": credential,
                    "ttl": ttl,
                    "uris": uris,
                    "profile": policy.profile(),
                })),
            )
                .into_response()
        }
    }
}

/// Background task: periodically pull `/directory` from peer relays, merge,
/// then push our directory to peers for bidirectional gossip propagation.
///
/// Also performs dynamic peer discovery: when merging descriptors, newly
/// discovered relay addresses are added to the peer URL list (capped at
/// `MAX_DISCOVERED_PEERS`).
async fn relay_directory_sync(
    directory: Arc<Mutex<RelayDirectory>>,
    our_peer_id: PeerId,
    peer_relay_urls: Arc<Mutex<Vec<String>>>,
) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "Failed to create HTTP client for directory sync");
            return;
        }
    };

    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;

        // Collect peer relay URLs to sync from
        let urls: Vec<String> = {
            let known_urls = peer_relay_urls.lock().await;
            known_urls.clone()
        };

        if urls.is_empty() {
            tracing::debug!("No peer relay URLs configured for directory sync");
            continue;
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // --- Phase 1: Pull from peers ---
        for url in &urls {
            let directory_url = format!("{}/directory", url.trim_end_matches('/'));
            match client.get(&directory_url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    match resp.bytes().await {
                        Ok(body) => {
                            let descriptors: Vec<RelayDescriptor> =
                                match ciborium::from_reader(body.as_ref()) {
                                    Ok(d) => d,
                                    Err(e) => {
                                        tracing::warn!(
                                            url = %directory_url,
                                            error = %e,
                                            "Failed to parse CBOR from peer relay"
                                        );
                                        continue;
                                    }
                                };

                            // Dynamic peer discovery: collect new relay addresses
                            // before merging (we need the addrs from descriptors).
                            let mut new_peer_urls: Vec<String> = Vec::new();
                            {
                                let known_urls = peer_relay_urls.lock().await;
                                for desc in &descriptors {
                                    if desc.peer_id == our_peer_id {
                                        continue;
                                    }
                                    let candidate_url = format!("http://{}", desc.addr);
                                    if known_urls.len() + new_peer_urls.len() < MAX_DISCOVERED_PEERS
                                        && !known_urls.contains(&candidate_url)
                                        && !new_peer_urls.contains(&candidate_url)
                                    {
                                        new_peer_urls.push(candidate_url);
                                    }
                                }
                            }

                            // Merge descriptors
                            let mut dir = directory.lock().await;
                            let merged = dir.merge_descriptors(descriptors, &our_peer_id, now);
                            drop(dir);

                            if merged > 0 {
                                tracing::info!(
                                    url = %directory_url,
                                    merged,
                                    "Merged descriptors from peer relay"
                                );
                            }

                            // Add discovered peers
                            if !new_peer_urls.is_empty() {
                                let mut known_urls = peer_relay_urls.lock().await;
                                for new_url in new_peer_urls {
                                    if known_urls.len() < MAX_DISCOVERED_PEERS
                                        && !known_urls.contains(&new_url)
                                    {
                                        tracing::info!(
                                            url = %new_url,
                                            "Discovered new peer relay from directory"
                                        );
                                        known_urls.push(new_url);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            tracing::debug!(
                                url = %directory_url,
                                error = %e,
                                "Failed to read response body from peer relay"
                            );
                        }
                    }
                }
                Ok(resp) => {
                    tracing::debug!(
                        url = %directory_url,
                        status = %resp.status(),
                        "Peer relay returned non-success status"
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        url = %directory_url,
                        error = %e,
                        "Failed to reach peer relay"
                    );
                }
            }
        }

        // --- Phase 2: Push our directory to peers ---
        let our_descriptors: Vec<RelayDescriptor> = {
            let dir = directory.lock().await;
            dir.descriptors().values().cloned().collect()
        };

        if our_descriptors.is_empty() {
            continue;
        }

        let mut cbor_buf = Vec::new();
        if let Err(e) = ciborium::into_writer(&our_descriptors, &mut cbor_buf) {
            tracing::error!(error = %e, "Failed to serialize directory for push");
            continue;
        }

        // Re-read URLs in case new peers were discovered during pull phase
        let push_urls: Vec<String> = {
            let known_urls = peer_relay_urls.lock().await;
            known_urls.clone()
        };

        for url in &push_urls {
            let push_url = format!("{}/directory/push", url.trim_end_matches('/'));
            match client
                .post(&push_url)
                .header("Content-Type", "application/cbor")
                .body(cbor_buf.clone())
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    tracing::debug!(url = %push_url, "Pushed directory to peer relay");
                }
                Ok(resp) => {
                    tracing::debug!(
                        url = %push_url,
                        status = %resp.status(),
                        "Peer relay rejected directory push"
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        url = %push_url,
                        error = %e,
                        "Failed to push directory to peer relay"
                    );
                }
            }
        }
    }
}

/// WSS `/federation/v1` — accepts inbound federation links (RCP-008 §5.5).
///
/// Every binary frame goes to the shared
/// [`FederationEndpoint`](rtci_chat_relay_server::federation::FederationEndpoint),
/// which authenticates it by its signature under a configured federation
/// peer's key (`FEDERATION_PEER_KEYS`; MUST-007, MUST-107, MUST-113), runs
/// the replay, window, dedup and rate checks (MUST-006, MUST-008, MUST-083,
/// MUST-022), ingests returned descriptors with their endorsements
/// (MUST-109) and answers with this relay's `FederationSync` (MUST-081,
/// MUST-009, MUST-108). The endpoint's answer is what is sent; its close
/// decision is sent as the WebSocket close frame (MUST-084). RCP-002's
/// handshake inside the camouflage (MUST-018) is not wired yet; the module's
/// docs say what stands in for it.
///
/// No admission-by-header: a header-claimed peer_id has no cryptographic
/// proof, and admitting on it would let any prober dedup-kick a legitimate
/// peer's link (claim their id, get kicked, repeat).
async fn handle_federation_link(
    mut socket: WebSocket,
    peer_addr: std::net::SocketAddr,
    endpoint: Arc<Mutex<rtci_chat_relay_server::federation::FederationEndpoint>>,
    directory: Arc<Mutex<RelayDirectory>>,
) {
    tracing::debug!("federation link upgrade accepted from {peer_addr}");
    let link = endpoint.lock().await.open_link();

    while let Some(msg) = socket.recv().await {
        let data = match msg {
            Ok(Message::Binary(b)) => b,
            Ok(Message::Close(_)) => {
                // The peer's clean close (MUST-084): the close reply tungstenite queued
                // on reading the frame is written and flushed, so the peer sees the
                // acknowledgement instead of a dropped connection.
                let _ = futures_util::SinkExt::close(&mut socket).await;
                break;
            }
            Err(_) => break,
            Ok(_) => continue,
        };
        let handled = {
            let mut dir = directory.lock().await;
            endpoint
                .lock()
                .await
                .handle_frame(link, &mut dir, &data, unix_now())
        };
        if let Some(peer) = handled.peer {
            tracing::debug!(
                peer = %hex::encode(peer.0),
                replies = handled.replies.len(),
                dropped = ?handled.dropped,
                "federation frame"
            );
        }
        for reply in handled.replies {
            if socket.send(Message::Binary(reply.into())).await.is_err() {
                break;
            }
        }
        if let Some((code, reason)) = handled.close {
            let reason = match code {
                CLOSE_OVERSIZE => "frame exceeds 2 MiB cap",
                CLOSE_UNKNOWN_TYPE => "unknown federation payload type",
                _ => reason,
            };
            let _ = socket
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code,
                    reason: reason.into(),
                })))
                .await;
            break;
        }
    }
    endpoint.lock().await.link_closed(link, unix_now());
}

/// GET /peers — returns JSON list of currently connected peer IDs.
/// Requires ADMIN_TOKEN authentication. Returns 404 if ADMIN_TOKEN is not set,
/// 403 if the token is missing or invalid.
async fn handle_peers(
    headers: axum::http::HeaderMap,
    peers: PeerMap,
) -> Result<Json<Vec<String>>, StatusCode> {
    if std::env::var("ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    if !check_admin_token(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let peer_ids: Vec<String> = peers.lock().await.peer_ids().cloned().collect();
    Ok(Json(peer_ids))
}

/// GET /bootstrap — always an empty list.
///
/// It used to hand any caller up to 20 PeerIds online on a relay-profile
/// relay: an anonymous enumeration of who is connected, the same disclosure
/// `/peers/presence` made (RCP-008-MUST-099). Clients find their contacts
/// through `watch` / `presence` on their registered socket in both profiles,
/// so the list is gone and the endpoint stays only so that older clients get
/// a well-formed answer. The `exclude` parameter is ignored: no PeerId needs
/// to ride in a URL (RCP-001-SHOULD-017).
async fn handle_bootstrap() -> Json<Vec<String>> {
    Json(Vec::new())
}

/// Build the VOPRF token authority (relay profile only). Loads and persists
/// its keys under `RELAY_AUTHORITY_KEY_FILE` and spawns the rotation ticker.
fn start_token_authority() -> Arc<Mutex<TokenAuthority>> {
    // H9 Privacy Pass token authority. The VOPRF secret is generated once on
    // boot and rotated on every 1-hour epoch boundary (RCP-001-MUST-051).
    //
    // Persistence: the authority keys are loaded from and atomically
    // written back to a mode-0600 file (default `/data/relay-authority.cbor`,
    // override via `RELAY_AUTHORITY_KEY_FILE`). Without this, a mid-epoch
    // restart rotated the VOPRF secret under the same (wall-clock-derived)
    // epoch_id and silently invalidated every client's in-pool tokens —
    // sends appeared to succeed but never delivered.
    let startup_secs = unix_now();
    let authority_key_path = rtci_chat_relay_server::authority_keys::key_file_path();
    let (persisted_keys, authority_source) =
        rtci_chat_relay_server::authority_keys::load_or_empty(&authority_key_path)
            .expect("failed to load persisted authority keys");
    match authority_source {
        rtci_chat_relay_server::authority_keys::AuthorityKeySource::ExistingFile => {
            info!(
                path = %authority_key_path.display(),
                keys = persisted_keys.len(),
                "Loaded persisted VOPRF authority keys"
            );
        }
        rtci_chat_relay_server::authority_keys::AuthorityKeySource::FreshGenerated => {
            info!(
                path = %authority_key_path.display(),
                "No persisted VOPRF authority keys — generating fresh"
            );
        }
    }
    let mut authority =
        TokenAuthority::from_persisted(TokenConfig::default(), startup_secs, persisted_keys)
            .expect("failed to reconstruct TokenAuthority from persisted keys");
    // Install the persist hook. Fires once immediately with the loaded/fresh
    // state so the on-disk file exists before we accept traffic, and then on
    // every subsequent rotation.
    let persist_path = authority_key_path.clone();
    authority.set_on_rotate(Box::new(move |keys| {
        if let Err(e) = rtci_chat_relay_server::authority_keys::persist(&persist_path, keys) {
            tracing::warn!(
                path = %persist_path.display(),
                error = %e,
                "Failed to persist VOPRF authority keys"
            );
        }
    }));
    let token_authority: Arc<Mutex<TokenAuthority>> = Arc::new(Mutex::new(authority));
    // Spawn a ticker so rotation happens even when there's no /tokens/issue
    // traffic to drive it.
    {
        let ta = token_authority.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await;
            loop {
                interval.tick().await;
                ta.lock().await.tick(unix_now());
            }
        });
    }
    token_authority
}

#[tokio::main]
async fn main() {
    // Install rustls crypto provider for reqwest TLS support. aws-lc-rs's default groups put
    // X25519MLKEM768 first (rustls's `prefer-post-quantum`, a default feature; tested below).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // `info` unless RUST_LOG says otherwise. `fmt::init()` alone gave `info` when the binary
    // was built by itself but `error` when a workspace build unified tracing-subscriber's
    // `env-filter` feature in (rtci-chat-app enables it), so the default log differed by build.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let version = relay_version();
    info!("RTCI Chat relay {version} starting");

    // `RELAY_PORT=0` lets the OS pick a free port. The socket is bound here, before
    // anything else reads `port`, so everything below sees the port actually bound. A value
    // that is not a port refuses to start (production-readiness S6), as does a port in use.
    let requested_port: u16 = match std::env::var("RELAY_PORT") {
        Err(_) => 9000,
        Ok(p) => match p.trim().parse() {
            Ok(p) => p,
            Err(_) => {
                eprintln!("RELAY_PORT={p:?} is not a port number (0 to 65535; 0 picks a free one)");
                std::process::exit(2);
            }
        },
    };
    let listener = match tokio::net::TcpListener::bind(("0.0.0.0", requested_port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on port {requested_port}: {e}");
            std::process::exit(2);
        }
    };
    let bound = listener.local_addr().unwrap();
    let port = bound.port();

    // Operating profile. Signaling-only is the default; the relay profile
    // (mailbox, tokens, onion cells, gossip, TURN credentials, federation)
    // needs SIGNALING_ONLY=0. A malformed limit or STUN URI refuses to start.
    // Opt-in SFU (RCP-013) is enabled only via `--sfu` or `RELAY_SFU=1`.
    let cli_sfu = std::env::args().any(|a| a == "--sfu");
    let policy = match RelayPolicy::from_env() {
        Ok(mut p) => {
            if cli_sfu {
                p.sfu_enabled = true;
            }
            Arc::new(p)
        }
        Err(e) => {
            eprintln!("configuration error: {e}");
            std::process::exit(2);
        }
    };
    info!("Effective limits: {}", policy.summary());
    warn_about_unresolvable_stun_hosts(&policy.stun_uris).await;
    if policy.signaling_only {
        info!(
            "Relay profile: signaling-only (no message relay, mailbox, tokens, onion, gossip, TURN or federation; set SIGNALING_ONLY=0 for the relay profile)"
        );
    } else {
        info!("Relay profile: relay (SIGNALING_ONLY=0)");
    }
    if policy.sfu_enabled {
        info!("Opt-in zero-plaintext SFU enabled (--sfu / RELAY_SFU=1)");
    }

    // The names clients dial this relay under. A register answer is accepted
    // only when it was signed for one of them (RCP-001 §10.7), so a public
    // relay without RELAY_PUBLIC_NAMES registers nobody but local clients.
    let relay_names = match RelayNames::from_config(
        std::env::var("RELAY_PUBLIC_NAMES").ok().as_deref(),
    ) {
        Ok(names) => Arc::new(names),
        Err((entry, e)) => {
            eprintln!(
                "RELAY_PUBLIC_NAMES: {entry:?} is not a relay name ({e}); expected host or host:port, comma-separated"
            );
            std::process::exit(2);
        }
    };
    if relay_names.configured().is_empty() {
        tracing::warn!(
            "RELAY_PUBLIC_NAMES is not set: only clients that dialed this relay by a loopback address (localhost, 127.0.0.1, [::1]) can register. Set it to the host[:port] clients connect to, e.g. RELAY_PUBLIC_NAMES=relay.example.org"
        );
    } else {
        let names: Vec<&str> = relay_names
            .configured()
            .iter()
            .map(|n| n.as_str())
            .collect();
        info!("Relay public names: {}", names.join(", "));
    }
    // Federation peers that may read this relay's presence (relay profile).
    let federation_peers = match FederationPeers::from_config(
        std::env::var("FEDERATION_PEER_KEYS").ok().as_deref(),
    ) {
        Ok(peers) => Arc::new(peers),
        Err(entry) => {
            eprintln!(
                "FEDERATION_PEER_KEYS: {entry:?} is not an Ed25519 public key (64 hex characters)"
            );
            std::process::exit(2);
        }
    };
    if !policy.signaling_only {
        info!(
            "Federation peers allowed to read presence: {}",
            federation_peers.len()
        );
    }

    // Bridge mode configuration
    let bridge_mode = std::env::var("BRIDGE_MODE").unwrap_or_default() == "true";
    let bridge_front_domain: Option<String> = std::env::var("BRIDGE_FRONT_DOMAIN")
        .ok()
        .filter(|s| !s.is_empty());
    let trusted_proxies: Arc<HashSet<IpAddr>> = {
        let mut ips: HashSet<IpAddr> = HashSet::new();
        for entry in std::env::var("TRUSTED_PROXY_IPS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match entry.parse::<IpAddr>() {
                Ok(ip) => {
                    ips.insert(ip);
                }
                Err(_) => {
                    eprintln!("TRUSTED_PROXY_IPS: {entry:?} is not an IP address");
                    std::process::exit(2);
                }
            }
        }
        if !ips.is_empty() {
            info!(
                "Configured {} trusted proxy IPs (X-Real-IP, else the rightmost untrusted X-Forwarded-For entry)",
                ips.len()
            );
        }
        Arc::new(ips)
    };
    if bridge_mode {
        info!("Bridge mode enabled — relay will NOT join public directory");
        if let Some(ref fd) = bridge_front_domain {
            info!("Bridge front domain: {fd}");
        }
    }

    let peers: PeerMap = Arc::new(Mutex::new(Registry::new()));
    let conn_map: ConnMap = Arc::new(std::sync::RwLock::new(HashMap::new()));
    // Revoked devices (RCP-014 §8.4), in both profiles.
    let revocations = Arc::new(Mutex::new(RevocationStore::with_limits(
        rtci_chat_relay_server::devices::MAX_REVOCATIONS_PER_PEER,
        policy.max_revocations,
        rtci_chat_relay_server::devices::REVOCATION_TTL,
    )));
    // Forget revocations past their time once no device of the account is registered
    // (RCP-014-MUST-062); checked hourly.
    {
        let peers = peers.clone();
        let revocations = revocations.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3600));
            loop {
                interval.tick().await;
                let online: HashSet<String> = peers.lock().await.peer_ids().cloned().collect();
                let n = revocations
                    .lock()
                    .await
                    .expire(unix_now(), |p| online.contains(p));
                if n > 0 {
                    tracing::debug!(n, "forgot expired device revocations");
                }
            }
        });
    }
    let store: Option<Arc<Mutex<RelayMessageStore>>> = if policy.signaling_only {
        None
    } else {
        Some(Arc::new(Mutex::new(RelayMessageStore::new())))
    };
    let stats = Arc::new(analytics::Stats::new());
    let client_stats = Arc::new(ClientStats::new());
    let directory: Arc<Mutex<RelayDirectory>> = Arc::new(Mutex::new(RelayDirectory::new()));

    // Bridge disclosure counter (RCP-008-MUST-089). In-memory only — a
    // process restart zeroes it, which is the whole point: a seized bridge
    // yields no disclosure history.
    let bridge_disclosure_limiter: Arc<Mutex<DisclosureLimiter>> =
        Arc::new(Mutex::new(DisclosureLimiter::new()));

    // Bridge IP audit log (RCP-008-MUST-054 / MUST-090). Scheduled scrubber
    // runs independently of request traffic.
    let bridge_ip_audit: Arc<Mutex<IpAuditLog>> = Arc::new(Mutex::new(IpAuditLog::new()));
    if bridge_mode {
        let audit = bridge_ip_audit.clone();
        let limiter = bridge_disclosure_limiter.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(IP_LOG_SCRUBBER_INTERVAL_SECS));
            interval.tick().await;
            loop {
                interval.tick().await;
                let evicted = audit.lock().await.purge(unix_now());
                limiter.lock().await.gc();
                if evicted > 0 {
                    info!("bridge IP audit log purged {evicted} stale entries");
                }
            }
        });
    }

    // Token authority: relay profile only. A signaling-only relay has
    // nothing to spend tokens on and writes no authority key file.
    let token_authority: Option<Arc<Mutex<TokenAuthority>>> = if policy.signaling_only {
        None
    } else {
        Some(start_token_authority())
    };
    let issue_limiter: IssueLimiter = Arc::new(RateLimiter::new(TOKEN_ISSUE_PER_MINUTE_PER_IP, 60));

    // Parse peer relay URLs from PEER_RELAY_URLS env var (comma-separated)
    let peer_relay_urls: Arc<Mutex<Vec<String>>> = {
        let urls: Vec<String> = std::env::var("PEER_RELAY_URLS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !urls.is_empty() {
            info!(
                "Configured {} peer relay URLs for directory sync",
                urls.len()
            );
        }
        Arc::new(Mutex::new(urls))
    };

    let conn_rate_limiter: ConnRateLimiter = Arc::new(RateLimiter::new(
        policy.conn_per_minute_per_ip,
        WS_CONN_RATE_WINDOW_SECS,
    ));
    let msg_rate_limiter: MsgRateLimiter =
        Arc::new(RateLimiter::new(MSG_RATE_LIMIT, MSG_RATE_WINDOW_SECS));
    let push_rate_limiter: PushRateLimiter =
        Arc::new(RateLimiter::new(PUSH_RATE_LIMIT, PUSH_RATE_WINDOW_SECS));
    let signal_limiter = Arc::new(SignalingLimiter::new(&policy));
    // Concurrent sockets per client IP and in total; registered PeerIds per
    // client IP.
    let conn_slots = IpSlots::new(policy.max_conns_per_ip, policy.max_conns_global);
    let peer_slots = PeerSlots::new(policy.max_peers_per_ip);
    let watches = Arc::new(Mutex::new(WatchRegistry::new()));

    // Spawn periodic rate limiter cleanup (every 5 minutes)
    {
        let conn_rl = conn_rate_limiter.clone();
        let msg_rl = msg_rate_limiter.clone();
        let push_rl = push_rate_limiter.clone();
        let sig_rl = signal_limiter.clone();
        let issue_rl = issue_limiter.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                interval.tick().await;
                conn_rl.cleanup();
                msg_rl.cleanup();
                push_rl.cleanup();
                sig_rl.cleanup();
                issue_rl.cleanup();
            }
        });
    }

    // Initialize mesh PeerManager as a gossip supernode.
    //
    // Identity priority (see `rtci_chat_relay_server::identity`):
    //   1. RELAY_SECRET_KEY env var (hex) — never touches disk.
    //   2. File at RELAY_KEY_FILE (default /data/relay.key).
    //   3. Generate fresh + persist to that file (mode 0600).
    let key_file = rtci_chat_relay_server::identity::key_file_path();
    let (key_bytes, identity_source) =
        rtci_chat_relay_server::identity::load_or_generate_relay_identity(&key_file)
            .expect("failed to load or generate relay identity");
    let relay_signing_key = ed25519_dalek::SigningKey::from_bytes(&key_bytes);
    match identity_source {
        rtci_chat_relay_server::identity::IdentitySource::EnvVar => {
            info!("Loaded relay identity from RELAY_SECRET_KEY env var (not persisted to disk)");
        }
        rtci_chat_relay_server::identity::IdentitySource::ExistingFile => {
            info!(
                "Loaded persistent relay identity from {}",
                key_file.display()
            );
        }
        rtci_chat_relay_server::identity::IdentitySource::GeneratedAndPersisted => {
            info!(
                "Generated new persistent relay identity and wrote it to {} (mode 0600)",
                key_file.display()
            );
        }
    }
    let pubkey_bytes = relay_signing_key.verifying_key().to_bytes();
    info!(
        "Relay Ed25519 public key (authority-verification identity): {}",
        hex::encode(pubkey_bytes)
    );
    let our_peer_id = {
        use sha2::{Digest, Sha256};
        PeerId(Sha256::digest(pubkey_bytes).into())
    };
    info!("Relay PeerId: {}", hex::encode(our_peer_id.0));
    // The federation receiver (RCP-008 §4 to §6): the configured peers'
    // keys authenticate inbound links, the compiled-in authorities judge the
    // descriptors they return.
    let federation_endpoint = Arc::new(Mutex::new(
        rtci_chat_relay_server::federation::FederationEndpoint::new(
            relay_signing_key.clone(),
            federation_peers.keys().to_vec(),
            rtci_chat_relay::trust_roots::AUTHORITY_PUBKEYS.to_vec(),
            rtci_chat_relay::trust_roots::AUTHORITY_THRESHOLD,
        ),
    ));

    // H12 Phase 2 presence authority. Clones the signing key bytes into a
    // zeroizing wrapper so the long-lived relay identity can be re-used here
    // without widening the lifetime of the original SigningKey.
    let presence_authority: Arc<Mutex<PresenceAuthority>> = Arc::new(Mutex::new({
        let mut pa = PresenceAuthority::new(
            our_peer_id,
            relay_signing_key.clone(),
            PresenceConfig::default(),
        );
        // Resolve the public URL this relay advertises as its `home_relay_url`.
        // Falls back to "http://<bind>:<port>" which matches the descriptor
        // addr format used by the federation directory sync task.
        let public_url = std::env::var("RELAY_PUBLIC_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("http://0.0.0.0:{port}"));
        pa.set_own_public_url(public_url);
        pa
    }));

    // Signs this relay's presence requests to its federation peers.
    let federation_signing_key = relay_signing_key.clone();

    // Gossip supernode: relay profile only.
    let peer_manager: Option<Arc<PeerManager>> = if policy.signaling_only {
        None
    } else {
        Some(Arc::new(PeerManager::new(our_peer_id, relay_signing_key)))
    };

    // Spawn periodic maintenance (dedup rotation, stored-message expiry)
    if let Some(ref pm) = peer_manager {
        let pm = pm.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(43200)); // 12 hours
            loop {
                interval.tick().await;
                if let Err(e) = pm.run_maintenance().await {
                    tracing::warn!(error = %e, "PeerManager maintenance failed");
                } else {
                    tracing::info!("PeerManager maintenance completed");
                }
            }
        });
    }

    // Spawn periodic message store expiry (every hour)
    if let Some(ref store) = store {
        let store = store.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3600));
            loop {
                interval.tick().await;
                let expired = store.lock().await.expire();
                if expired > 0 {
                    tracing::info!(expired, "Expired stale buffered relay messages");
                }
            }
        });
    }

    // Spawn relay-to-relay directory sync (every 60s)
    // In bridge mode, skip sync — bridge relays must not appear in or push to the public directory.
    // A signaling-only relay does not federate: `/directory` stays read-only.
    if !bridge_mode && !policy.signaling_only {
        let dir = directory.clone();
        let urls = peer_relay_urls.clone();
        tokio::spawn(relay_directory_sync(dir, our_peer_id, urls));
    } else {
        info!("Directory sync disabled (bridge mode or signaling-only profile)");
    }

    // Spawn federation presence fetch (every 300 s, RCP-008-MUST-069).
    // Also skipped in bridge mode so bridges don't leak their federation peers.
    if !bridge_mode && !policy.signaling_only {
        let pa = presence_authority.clone();
        let dir = directory.clone();
        let urls = peer_relay_urls.clone();
        let poll = presence_authority
            .lock()
            .await
            .config()
            .federation_poll_interval_secs;
        tokio::spawn(federation_presence_fetch(
            pa,
            dir,
            urls,
            poll,
            federation_signing_key,
        ));
    }

    // Rate limiter for presence + lookup endpoints (10 req/s per IP,
    // RCP-008-MUST-066). A 1-second window of 10 events is the policy.
    let lookup_rate_limiter: LookupRateLimiter =
        Arc::new(RateLimiter::new(LOOKUP_RATE_LIMIT, LOOKUP_RATE_WINDOW_SECS));
    let turn_rate_limiter: TurnRateLimiter = Arc::new(RateLimiter::new(
        rtci_chat_relay_server::policy::TURN_CREDENTIALS_PER_MINUTE_PER_IP,
        60,
    ));
    {
        let rl = lookup_rate_limiter.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                rl.cleanup();
            }
        });
    }

    // Determine whether the /stats endpoint should be active
    #[cfg(feature = "analytics")]
    let analytics_enabled =
        !policy.signaling_only && std::env::var("RTCI_CHAT_ANALYTICS").unwrap_or_default() == "1";

    #[cfg(feature = "analytics")]
    if analytics_enabled {
        info!("Analytics enabled");
    } else {
        info!(
            "Analytics compiled in but disabled (relay profile + RTCI_CHAT_ANALYTICS=1 to enable)"
        );
    }

    // Flipped to `true` on SIGTERM: every socket task closes its client (S4).
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mls_ds: Option<Arc<Mutex<MlsDeliveryService>>> = if policy.signaling_only {
        None
    } else {
        Some(Arc::new(Mutex::new(MlsDeliveryService::new())))
    };
    let sealed_mailbox: Option<Arc<Mutex<SealedMailboxStore>>> = if policy.signaling_only {
        None
    } else {
        let store = match open_mailbox_store_from_env(unix_now_ms()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("sealed mailbox configuration error: {e}");
                std::process::exit(2);
            }
        };
        let shared = Arc::new(Mutex::new(store));
        let exp_store = shared.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let _ = exp_store.lock().await.expire(unix_now_ms());
            }
        });
        Some(shared)
    };
    let sfu_service: Option<Arc<SfuService>> = if policy.sfu_enabled {
        Some(Arc::new(SfuService::new()))
    } else {
        None
    };
    let ws_ctx = WsCtx {
        shutdown: shutdown_rx,
        policy: policy.clone(),
        peers: peers.clone(),
        conn_map: conn_map.clone(),
        store: store.clone(),
        stats: stats.clone(),
        peer_manager: peer_manager.clone(),
        msg_rate_limiter: msg_rate_limiter.clone(),
        token_authority: token_authority.clone(),
        presence_authority: presence_authority.clone(),
        signal_limiter: signal_limiter.clone(),
        peer_slots: peer_slots.clone(),
        watches: watches.clone(),
        revocations: revocations.clone(),
        relay_names: relay_names.clone(),
        relay_pubkey: pubkey_bytes,
        mls_ds: mls_ds.clone(),
        sealed_mailbox: sealed_mailbox.clone(),
        sfu_service: sfu_service.clone(),
    };

    // Who may ask what over HTTP with a `RCP-Ed25519` signature (RCP-008 §10.8; TURN
    // credentials, RCP-001-MUST-092).
    let peers_access = PeersAccess {
        names: relay_names.clone(),
        federation_peers: federation_peers.clone(),
        peers: peers.clone(),
    };
    #[allow(unused_mut)]
    let mut app = Router::new()
        .route(
            "/ws",
            get({
                let ctx = ws_ctx.clone();
                let conn_rl = conn_rate_limiter.clone();
                let conn_slots = conn_slots.clone();
                let tp = trusted_proxies.clone();
                move |ws: WebSocketUpgrade,
                      headers: axum::http::HeaderMap,
                      connect_info: axum::extract::ConnectInfo<std::net::SocketAddr>| async move {
                    // Per-IP connection rate limiting (respecting trusted proxies)
                    let client_ip = get_client_ip(connect_info.0.ip(), &headers, &tp);
                    if conn_rl.is_limited(&client_ip) {
                        return StatusCode::TOO_MANY_REQUESTS.into_response();
                    }
                    // Concurrent sockets per IP and in total.
                    let Some(slot) = conn_slots.try_acquire(client_ip) else {
                        return StatusCode::TOO_MANY_REQUESTS.into_response();
                    };
                    let max = ctx.policy.max_ws_message_bytes;
                    ws.max_message_size(max)
                        .max_frame_size(max)
                        .on_upgrade(move |socket| handle_socket(socket, ctx, client_ip, slot))
                        .into_response()
                }
            }),
        )
        .route(
            "/health",
            get(|| async {
                // Reached through nginx by the image's HEALTHCHECK: a relay that is gone makes
                // the container unhealthy. The version and the commit say what is running
                // (S12): `scripts/deploy.sh` compares `commit` with the commit it built and
                // fails when they differ. `commit` and `built` are null for an image built
                // without them.
                Json(serde_json::json!({
                    "status": "ok",
                    "version": relay_version(),
                    "commit": build_env("RTCI_CHAT_BUILD_COMMIT"),
                    "built": build_env("RTCI_CHAT_BUILD_DATE"),
                }))
            }),
        )
        .route(
            "/turn-credentials",
            get({
                let policy = policy.clone();
                let access = peers_access.clone();
                let rl = turn_rate_limiter.clone();
                let tp = trusted_proxies.clone();
                move |headers: axum::http::HeaderMap,
                      connect_info: axum::extract::ConnectInfo<std::net::SocketAddr>| {
                    let policy = policy.clone();
                    let access = access.clone();
                    let rl = rl.clone();
                    let client_ip = get_client_ip(connect_info.0.ip(), &headers, &tp);
                    async move {
                        handle_turn_credentials(policy, access, rl, client_ip, headers).await
                    }
                }
            }),
        )
        .route(
            "/peers",
            get({
                let peers = peers.clone();
                move |headers: axum::http::HeaderMap| {
                    let peers = peers.clone();
                    async move { handle_peers(headers, peers).await }
                }
            }),
        )
        .route("/bootstrap", get(handle_bootstrap))
        .route(
            "/directory",
            get({
                let directory = directory.clone();
                move || {
                    let directory = directory.clone();
                    async move { handle_directory(directory).await }
                }
            }),
        );

    // Presence and lookup say who is online. A signaling-only relay does not
    // register them (404): there, that is learned only over a registered
    // socket (`presence` between mutual watchers, `peer_offline` in answer to
    // an offer). A relay-profile relay answers signed requests only
    // (RCP-008 §10.8).
    if policy.serves_endpoint(PEERS_PRESENCE_PATH) && policy.serves_endpoint(PEERS_LOOKUP_PATH) {
        app = app
            .route(
                PEERS_PRESENCE_PATH,
                get({
                    let pa = presence_authority.clone();
                    let access = peers_access.clone();
                    let rl = lookup_rate_limiter.clone();
                    let tp = trusted_proxies.clone();
                    move |headers: axum::http::HeaderMap,
                          connect_info: axum::extract::ConnectInfo<std::net::SocketAddr>| {
                        let pa = pa.clone();
                        let access = access.clone();
                        let rl = rl.clone();
                        let client_ip = get_client_ip(connect_info.0.ip(), &headers, &tp);
                        async move {
                            handle_peers_presence(pa, access, rl, client_ip, headers).await
                        }
                    }
                }),
            )
            .route(
                PEERS_LOOKUP_PATH,
                get({
                    let pa = presence_authority.clone();
                    let access = peers_access.clone();
                    let rl = lookup_rate_limiter.clone();
                    let tp = trusted_proxies.clone();
                    move |headers: axum::http::HeaderMap,
                          connect_info: axum::extract::ConnectInfo<std::net::SocketAddr>,
                          query: Query<HashMap<String, String>>| {
                        let pa = pa.clone();
                        let access = access.clone();
                        let rl = rl.clone();
                        let client_ip = get_client_ip(connect_info.0.ip(), &headers, &tp);
                        async move {
                            handle_peers_lookup(pa, access, rl, client_ip, headers, query).await
                        }
                    }
                }),
            );
    }

    // The other relay-profile endpoints. A signaling-only relay does not
    // register them at all (404): no federation link, telemetry,
    // endorsement, directory push or token minting.
    if let Some(ref ta) = token_authority {
        app = app
            .route(
                FEDERATION_LINK_PATH,
                get({
                    let endpoint = federation_endpoint.clone();
                    let directory = directory.clone();
                    move |ws: WebSocketUpgrade,
                          connect_info: axum::extract::ConnectInfo<std::net::SocketAddr>| async move {
                        let peer_addr = connect_info.0;
                        ws.on_upgrade(move |socket| {
                            handle_federation_link(socket, peer_addr, endpoint, directory)
                        })
                        .into_response()
                    }
                }),
            )
            .route(
                "/telemetry",
                post({
                    let client_stats = client_stats.clone();
                    move |body: Json<TelemetryBatch>| {
                        let client_stats = client_stats.clone();
                        async move { handle_telemetry(client_stats, body).await }
                    }
                }),
            )
            .route(
                "/endorse",
                post({
                    let directory = directory.clone();
                    move |body: axum::body::Bytes| {
                        let directory = directory.clone();
                        async move { handle_endorse(directory, body).await }
                    }
                }),
            )
            .route(
                "/directory/push",
                post({
                    let directory = directory.clone();
                    let push_rl = push_rate_limiter.clone();
                    let tp = trusted_proxies.clone();
                    move |headers: axum::http::HeaderMap,
                          connect_info: axum::extract::ConnectInfo<std::net::SocketAddr>,
                          body: axum::body::Bytes| {
                        let directory = directory.clone();
                        let push_rl = push_rl.clone();
                        let client_ip = get_client_ip(connect_info.0.ip(), &headers, &tp);
                        async move {
                            handle_directory_push(directory, our_peer_id, push_rl, client_ip, body)
                                .await
                        }
                    }
                }),
            )
            .route(
                "/tokens/issue",
                post({
                    let ta = ta.clone();
                    let il = issue_limiter.clone();
                    let tp = trusted_proxies.clone();
                    move |headers: axum::http::HeaderMap,
                          connect_info: axum::extract::ConnectInfo<std::net::SocketAddr>,
                          body: axum::body::Bytes| {
                        let ta = ta.clone();
                        let il = il.clone();
                        let client_ip = get_client_ip(connect_info.0.ip(), &headers, &tp);
                        async move { handle_tokens_issue(ta, il, client_ip, body).await }
                    }
                }),
            );
    }

    // Opaque MLS Delivery Service endpoints (RCP-012 §6.3, relay profile only).
    if let Some(ref ds) = mls_ds {
        app = app
            .route(
                "/v1/mls/key-packages",
                post({
                    let ds = ds.clone();
                    move |body: Json<UploadKeyPackagesRequest>| {
                        let ds = ds.clone();
                        async move { handle_mls_upload_key_packages(ds, body).await }
                    }
                }),
            )
            .route(
                "/v1/mls/key-packages/{peer_id}",
                get({
                    let ds = ds.clone();
                    move |Path(peer_id): Path<String>| {
                        let ds = ds.clone();
                        async move { handle_mls_fetch_key_packages(ds, peer_id).await }
                    }
                }),
            )
            .route(
                "/v1/mls/groups/{group_id}/commit",
                post({
                    let ds = ds.clone();
                    let peers = peers.clone();
                    move |Path(group_id): Path<String>, body: Json<SubmitCommitRequest>| {
                        let ds = ds.clone();
                        let peers = peers.clone();
                        async move { handle_mls_submit_commit(ds, peers, group_id, body).await }
                    }
                }),
            )
            .route(
                "/v1/mls/groups/{group_id}/commits",
                get({
                    let ds = ds.clone();
                    move |Path(group_id): Path<String>, query: Query<HashMap<String, String>>| {
                        let ds = ds.clone();
                        async move { handle_mls_fetch_commits(ds, group_id, query).await }
                    }
                }),
            );
    }

    // Hardened RCP-016 Sealed Sender Mailbox endpoints (relay profile only).
    if let Some(ref mbx) = sealed_mailbox {
        let mbx_limiter = Arc::new(RateLimiter::new(MAILBOX_SUBMIT_PER_MINUTE_PER_IP, 60));
        app = app.merge(mailbox_router(MailboxState::new(
            mbx.clone(),
            mbx_limiter,
            trusted_proxies.clone(),
        )));
    }

    // Opt-in RCP-013 zero-plaintext SFU endpoints (--sfu / RELAY_SFU=1 only).
    if let Some(ref sfu) = sfu_service {
        app = app.merge(sfu_router(sfu.clone()));
    }

    app = app.layer({
        let cors_origins = std::env::var("CORS_ORIGINS").unwrap_or_default();
        if cors_origins.is_empty() {
            tower_http::cors::CorsLayer::permissive()
        } else {
            use tower_http::cors::{AllowOrigin, CorsLayer};
            let origins: Vec<axum::http::HeaderValue> = cors_origins
                .split(',')
                .filter_map(|o| o.trim().parse().ok())
                .collect();
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods(tower_http::cors::Any)
                .allow_headers(tower_http::cors::Any)
        }
    });

    // Add /bridge-info endpoint when bridge mode is enabled
    if bridge_mode {
        let bfd = bridge_front_domain.clone();
        let relay_fp = hex::encode(pubkey_bytes);
        let limiter = bridge_disclosure_limiter.clone();
        app = app.route(
            "/bridge-info",
            get(move |Query(params): Query<HashMap<String, String>>| {
                let bfd = bfd.clone();
                let fp = relay_fp.clone();
                let limiter = limiter.clone();
                async move { handle_bridge_info(params, bfd, fp, limiter).await }
            }),
        );
        // MUST-085..088: serve the generic cover page for every other path.
        app = app.fallback(get(handle_cover_page));
    }
    // In every profile the site's front page is the generic cover page: a client that is
    // not RTCI Chat and asks what is here sees a plain web server (RCP-006-MUST-033 /
    // MUST-040). Paths that are not endpoints stay 404, as on any web server (a bridge
    // answers those with the page too, above).
    app = app.route("/", get(handle_cover_page));

    // Add /stats endpoint only when feature is enabled AND env var is set
    // (relay profile only).
    #[cfg(feature = "analytics")]
    {
        if analytics_enabled && let Some(ref pm) = peer_manager {
            let stats_clone = stats.clone();
            let peers_clone = peers.clone();
            let client_stats_clone = client_stats.clone();
            let pm_clone = pm.clone();
            app = app.route(
                "/stats",
                get(move || {
                    let s = stats_clone.clone();
                    let p = peers_clone.clone();
                    let cs = client_stats_clone.clone();
                    let pm = pm_clone.clone();
                    async move {
                        let online = p.lock().await.len();
                        let server_json = s.to_json(online);
                        let client_json = cs.to_json();
                        let mesh_peers = pm.peer_count().await;
                        let combined = format!(
                            r#"{{"server":{},"client":{},"mesh":{{"connected_peers":{}}}}}"#,
                            server_json, client_json, mesh_peers
                        );
                        (
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            combined,
                        )
                    }
                }),
            );
        }
    }

    info!("RTCI Chat relay listening on {bound}");
    // One machine-readable line on stdout, whatever the log level, once the relay is about
    // to serve: whoever started the relay with `RELAY_PORT=0` learns the port from it and
    // knows the relay is up (the test harnesses wait for this line).
    {
        use std::io::Write as _;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(
            out,
            "RTCI_CHAT_RELAY_PUBLIC_KEY={}",
            hex::encode(pubkey_bytes)
        );
        let _ = writeln!(out, "RTCI_CHAT_RELAY_LISTENING={bound}");
        let _ = out.flush();
    }

    let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    // Graceful shutdown (production-readiness S4): on SIGTERM / SIGINT stop accepting, tell
    // every client socket to close with 1001 (going away) so clients reconnect at once, and
    // return when the connections are gone.
    let shutdown_signal = async move {
        wait_for_shutdown_signal().await;
        info!("shutdown signal: closing client sockets (1001 going away)");
        let _ = shutdown_tx.send(true);
    };
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal)
        .await
    {
        tracing::error!(error = %e, "server error");
    }
    info!("RTCI Chat relay stopped");
}

/// The version in the startup banner and `/health`: the crate version, and the build
/// commit when the image was built with one (`RTCI_CHAT_BUILD_COMMIT`, production-readiness
/// S12).
fn relay_version() -> String {
    let version = env!("CARGO_PKG_VERSION");
    match build_env("RTCI_CHAT_BUILD_COMMIT") {
        Some(commit) => format!("{version} ({commit})"),
        None => version.to_string(),
    }
}

/// A build-metadata variable the image bakes in (`RTCI_CHAT_BUILD_COMMIT`,
/// `RTCI_CHAT_BUILD_DATE`), trimmed; `None` when it is unset or empty.
fn build_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// SIGTERM (what `docker stop` sends) or SIGINT.
async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// The host and port of a `stun:` / `stuns:` URI (RFC 7064): `stun:host[:port]`, an IPv6
/// host in brackets. Default ports 3478 and 5349.
fn stun_host_port(uri: &str) -> Option<(String, u16)> {
    let lower = uri.to_ascii_lowercase();
    let (rest, default_port) = if lower.starts_with("stuns:") {
        (&uri[6..], 5349u16)
    } else if lower.starts_with("stun:") {
        (&uri[5..], 3478u16)
    } else {
        return None;
    };
    let rest = rest.split(['?', '/']).next().unwrap_or(rest);
    if let Some(v6) = rest.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default_port,
        };
        return Some((host.to_string(), port));
    }
    match rest.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => Some((host.to_string(), port.parse().ok()?)),
        _ if !rest.is_empty() => Some((rest.to_string(), default_port)),
        _ => None,
    }
}

/// Warn at startup about a STUN host that does not resolve (production-readiness B1 / S6):
/// clients would get no server-reflexive candidates and two peers behind NAT could not
/// connect. A warning, not an error: DNS may be late at boot.
async fn warn_about_unresolvable_stun_hosts(stun_uris: &[String]) {
    for uri in stun_uris {
        let Some((host, port)) = stun_host_port(uri) else {
            tracing::warn!(uri, "STUN_URIS entry is not a stun:host[:port] URI");
            continue;
        };
        if host.parse::<IpAddr>().is_ok() {
            continue;
        }
        let lookup = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await;
        match lookup.map(|r| r.map(|addrs| addrs.count())) {
            Ok(Ok(n)) if n > 0 => {}
            Ok(Ok(_)) => tracing::warn!(
                uri,
                "STUN host {host} has no address: clients behind NAT will get no server-reflexive candidates"
            ),
            Ok(Err(e)) => tracing::warn!(
                uri,
                error = %e,
                "STUN host {host} does not resolve: clients behind NAT will get no server-reflexive candidates"
            ),
            Err(_) => tracing::warn!(uri, "resolving STUN host {host} timed out"),
        }
    }
}

/// Forward a gossip message to up to `fanout` random connected peers,
/// excluding the sender and any peers in the exclude list.
async fn forward_gossip(
    peers: &PeerMap,
    sender: &str,
    exclude: &[String],
    payload: &str,
    fanout: usize,
) {
    let peers_lock = peers.lock().await;

    // Collect eligible peers (not sender, not in exclude list); a peer is an
    // account, and its every registered device gets the frame.
    let eligible: Vec<(&String, Vec<&Socket>)> = peers_lock
        .accounts()
        .filter(|(id, _)| *id != sender && !exclude.contains(id))
        .map(|(id, socks)| (id, socks.collect()))
        .collect();

    // Pick up to `fanout` random peers
    let mut rng = rand::thread_rng();
    let selected: Vec<_> = if eligible.len() <= fanout {
        eligible
    } else {
        eligible
            .choose_multiple(&mut rng, fanout)
            .cloned()
            .collect()
    };

    let gossip_msg = serde_json::to_string(&OutgoingMessage {
        msg_type: "gossip".into(),
        from: Some(sender.to_string()),
        payload: Some(payload.to_string()),
        ..Default::default()
    })
    .unwrap();

    for (_id, socks) in selected {
        for sock in socks {
            sock.send_text(&gossip_msg);
        }
    }
}

/// Try to parse a hex-encoded peer ID string into a `PeerId`.
/// Returns `None` if the string is not valid 64-char hex (32 bytes).
fn parse_peer_id(hex_str: &str) -> Option<PeerId> {
    let bytes = hex::decode(hex_str).ok()?;
    if bytes.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Some(PeerId(arr))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Circuit routing state for onion relay cells
// ---------------------------------------------------------------------------

/// Per-circuit state held by the relay server.
struct CircuitState {
    /// Keys derived from the CREATE/EXTEND handshake.
    keys: rtci_chat_relay::onion::HopKeys,
    /// Forward (client -> relay) counter for onion nonce derivation.
    forward_counter: u32,
    /// Backward (relay -> client) counter for onion nonce derivation.
    /// Currently unused in single-relay MVP; reserved for reverse-direction routing.
    #[allow(dead_code)]
    backward_counter: u32,
}

type CircuitTable = Arc<std::sync::Mutex<HashMap<u32, CircuitState>>>;

/// Handle a binary relay cell received from a WebSocket client.
///
/// Processes CREATE, EXTEND, DATA, and DESTROY cells. In single-relay MVP
/// mode, EXTEND is handled internally (the relay creates a new sub-circuit
/// for each hop rather than forwarding to another relay).
///
/// Returns `Some((to, json))` when a DATA cell carries a frame for another
/// peer; the caller routes it (async lock on the peer map). The previous
/// in-place `blocking_lock()` panicked inside the async runtime and killed
/// the socket task before its cleanup ran.
///
/// A socket may hold at most [`MAX_CIRCUITS_PER_CONN`] circuits; CREATE and
/// EXTEND beyond that are ignored.
fn handle_relay_cell(
    cell: rtci_chat_relay::RelayCell,
    tx: &Outbound,
    circuit_table: &CircuitTable,
) -> Option<(String, String)> {
    use rtci_chat_relay::CellType;
    use rtci_chat_relay::handshake::CircuitHandshake;
    use rtci_chat_relay::onion::HopKeys;

    match cell.cell_type {
        CellType::Create => {
            if circuit_table.lock().unwrap().len() >= MAX_CIRCUITS_PER_CONN {
                tracing::debug!("CREATE ignored: per-connection circuit cap");
                return None;
            }
            // Generate ephemeral X25519 key, do DH, derive keys, respond CREATED
            let relay_secret = rtci_chat_crypto::random_x25519_secret();
            match CircuitHandshake::handle_create(&cell, &relay_secret) {
                Ok((created_cell, keys)) => {
                    let mut table = circuit_table.lock().unwrap();
                    table.insert(
                        cell.circuit_id,
                        CircuitState {
                            keys,
                            forward_counter: 0,
                            backward_counter: 0,
                        },
                    );
                    let _ = tx.send(Message::Binary(created_cell.to_bytes().to_vec().into()));
                    tracing::debug!(circuit_id = cell.circuit_id, "circuit CREATE handled");
                }
                Err(e) => {
                    tracing::warn!(circuit_id = cell.circuit_id, error = %e, "CREATE failed");
                }
            }
        }

        CellType::Extend => {
            // In single-relay MVP mode: handle EXTEND internally.
            // Peel the onion layer from the EXTEND payload, then create a new
            // sub-circuit with fresh DH keys.
            let mut table = circuit_table.lock().unwrap();
            if table.len() >= MAX_CIRCUITS_PER_CONN {
                tracing::debug!("EXTEND ignored: per-connection circuit cap");
                return None;
            }
            if let Some(state) = table.get_mut(&cell.circuit_id) {
                // Peel the onion layer from the EXTEND payload. The counter is spent whether
                // or not the cell authenticates; at its limit the circuit is destroyed
                // (RCP-004-MUST-019 / MUST-056) and the counter never wraps.
                let Ok(counter) = rtci_chat_relay::onion::next_counter(&mut state.forward_counter)
                else {
                    table.remove(&cell.circuit_id);
                    tracing::warn!(
                        circuit_id = cell.circuit_id,
                        "onion counter exhausted: circuit destroyed"
                    );
                    return None;
                };
                let payload_data = &cell.payload[..cell.payload_len as usize];
                let peeled = rtci_chat_relay::onion::onion_peel(
                    payload_data,
                    &state.keys.forward_key,
                    &state.keys.forward_nonce_seed,
                    counter,
                );

                match peeled {
                    Ok(inner) => {
                        // Parse the inner EXTEND payload: peer_id[32] + client_pubkey[32]
                        if inner.len() >= 64 {
                            let mut client_pub = [0u8; 32];
                            client_pub.copy_from_slice(&inner[32..64]);
                            let client_public = x25519_dalek::PublicKey::from(client_pub);

                            // Generate new DH keys for this sub-hop
                            let hop_secret = rtci_chat_crypto::random_x25519_secret();
                            let hop_public = x25519_dalek::PublicKey::from(&hop_secret);
                            let shared = hop_secret.diffie_hellman(&client_public);

                            if let Ok(hop_keys) = HopKeys::from_shared_secret(shared.as_bytes()) {
                                // Register the new sub-circuit hop — use a derived circuit_id
                                // to avoid collision. We use circuit_id + hop_index.
                                let sub_id =
                                    cell.circuit_id.wrapping_add(table.len() as u32 + 1000);
                                table.insert(
                                    sub_id,
                                    CircuitState {
                                        keys: hop_keys,
                                        forward_counter: 0,
                                        backward_counter: 0,
                                    },
                                );

                                // Respond with EXTENDED containing the hop's public key
                                let extended = CircuitHandshake::extended_cell(
                                    cell.circuit_id,
                                    hop_public.as_bytes(),
                                );
                                let _ =
                                    tx.send(Message::Binary(extended.to_bytes().to_vec().into()));
                                tracing::debug!(
                                    circuit_id = cell.circuit_id,
                                    "circuit EXTEND handled (single-relay MVP)"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            circuit_id = cell.circuit_id,
                            error = %e,
                            "EXTEND onion peel failed"
                        );
                    }
                }
            } else {
                tracing::warn!(circuit_id = cell.circuit_id, "EXTEND for unknown circuit");
            }
        }

        CellType::Data => {
            // Peel one onion layer and deliver the payload
            let mut table = circuit_table.lock().unwrap();
            if let Some(state) = table.get_mut(&cell.circuit_id) {
                // As for EXTEND: one counter value per cell, and no wrap (RCP-004-MUST-019 /
                // MUST-056).
                let Ok(counter) = rtci_chat_relay::onion::next_counter(&mut state.forward_counter)
                else {
                    table.remove(&cell.circuit_id);
                    tracing::warn!(
                        circuit_id = cell.circuit_id,
                        "onion counter exhausted: circuit destroyed"
                    );
                    return None;
                };
                let payload_data = &cell.payload[..cell.payload_len as usize];
                let peeled = rtci_chat_relay::onion::onion_peel(
                    payload_data,
                    &state.keys.forward_key,
                    &state.keys.forward_nonce_seed,
                    counter,
                );

                match peeled {
                    Ok(plaintext) => {
                        // Convert the decrypted payload to a JSON message and route
                        // to the target peer using the existing PeerMap routing.
                        // The plaintext is expected to be a UTF-8 JSON message.
                        tracing::debug!(circuit_id = cell.circuit_id, "DATA cell peeled");
                        if let Ok(text) = String::from_utf8(plaintext)
                            && let Ok(incoming) = serde_json::from_str::<serde_json::Value>(&text)
                            && let Some(to) = incoming.get("to").and_then(|v| v.as_str())
                        {
                            return Some((to.to_string(), text));
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            circuit_id = cell.circuit_id,
                            error = %e,
                            "DATA onion peel failed"
                        );
                    }
                }
            }
        }

        CellType::Destroy => {
            let mut table = circuit_table.lock().unwrap();
            table.remove(&cell.circuit_id);
            tracing::debug!(circuit_id = cell.circuit_id, "circuit destroyed");
        }

        _ => {
            tracing::debug!(
                circuit_id = cell.circuit_id,
                cell_type = ?cell.cell_type,
                "ignoring unhandled cell type"
            );
        }
    }
    None
}

/// Shared state handed to every client WebSocket task.
#[derive(Clone)]
struct WsCtx {
    /// `true` once the relay is shutting down (S4): the socket closes with 1001.
    shutdown: tokio::sync::watch::Receiver<bool>,
    policy: Arc<RelayPolicy>,
    peers: PeerMap,
    /// O(1) concurrent socket lookup by `conn_id` for SFU fanout.
    conn_map: ConnMap,
    /// Store-and-forward mailbox. `None` on a signaling-only relay: no user
    /// payload is ever held.
    store: Option<Arc<Mutex<RelayMessageStore>>>,
    stats: Arc<analytics::Stats>,
    /// Mesh gossip supernode. `None` on a signaling-only relay.
    peer_manager: Option<Arc<PeerManager>>,
    msg_rate_limiter: MsgRateLimiter,
    /// Privacy Pass authority. `None` on a signaling-only relay.
    token_authority: Option<Arc<Mutex<TokenAuthority>>>,
    presence_authority: Arc<Mutex<PresenceAuthority>>,
    signal_limiter: Arc<SignalingLimiter>,
    /// Registered PeerIds per client IP.
    peer_slots: PeerSlots,
    watches: Arc<Mutex<WatchRegistry>>,
    /// Revoked devices (RCP-014 §8.4).
    revocations: Arc<Mutex<RevocationStore>>,
    /// Names a register answer may be signed for (RCP-001 §10.7).
    relay_names: Arc<RelayNames>,
    /// This relay's Ed25519 identity key, for clients that pin it.
    relay_pubkey: [u8; 32],
    /// Opaque MLS Delivery Service (RCP-012 §6.3). `None` on a signaling-only relay.
    mls_ds: Option<Arc<Mutex<MlsDeliveryService>>>,
    /// Hardened RCP-016 Sealed Sender Mailbox store. `None` on a signaling-only relay.
    sealed_mailbox: Option<Arc<Mutex<SealedMailboxStore>>>,
    /// Opt-in RCP-013 zero-plaintext SFU service (sharded per-room locks). `None` unless `--sfu` / `RELAY_SFU=1`.
    sfu_service: Option<Arc<SfuService>>,
}

fn mls_ds_error_response(err: MlsDsError) -> axum::response::Response {
    match err {
        MlsDsError::BadRequest(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response(),
        MlsDsError::PayloadTooLarge(msg) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response(),
        MlsDsError::CapacityReached(msg) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response(),
        MlsDsError::Conflict { current_epoch, .. } => (
            StatusCode::CONFLICT,
            Json(CommitConflictResponse {
                error: "commit_conflict".into(),
                current_epoch,
            }),
        )
            .into_response(),
    }
}

async fn handle_mls_upload_key_packages(
    ds: Arc<Mutex<MlsDeliveryService>>,
    Json(req): Json<UploadKeyPackagesRequest>,
) -> axum::response::Response {
    let mut decoded = Vec::with_capacity(req.key_packages.len());
    for kp_b64 in &req.key_packages {
        match decode_opaque_mls_b64(kp_b64) {
            Ok(bytes) => decoded.push(bytes),
            Err(e) => return mls_ds_error_response(e),
        }
    }
    let res = ds
        .lock()
        .await
        .upload_key_packages(&req.peer_id, &req.device_id, decoded);
    match res {
        Ok(stored) => (StatusCode::OK, Json(UploadKeyPackagesResponse { stored })).into_response(),
        Err(e) => mls_ds_error_response(e),
    }
}

async fn handle_mls_fetch_key_packages(
    ds: Arc<Mutex<MlsDeliveryService>>,
    peer_id: String,
) -> axum::response::Response {
    if parse_hex32(&peer_id).is_none() {
        return mls_ds_error_response(MlsDsError::BadRequest("invalid peer_id"));
    }
    let popped = ds.lock().await.pop_key_packages_for_peer(&peer_id);
    let key_packages = popped
        .into_iter()
        .map(|entry| KeyPackageEntryJson {
            device_id: entry.device_id,
            key_package: encode_opaque_mls_b64(&entry.key_package),
        })
        .collect();
    (
        StatusCode::OK,
        Json(FetchKeyPackagesResponse {
            peer_id,
            key_packages,
        }),
    )
        .into_response()
}

/// Fan out an accepted opaque MLS Commit to subscribed WS clients and deliver optional Welcome.
#[allow(clippy::too_many_arguments)]
async fn fanout_mls_commit_and_welcome(
    ds: &Arc<Mutex<MlsDeliveryService>>,
    peers: &PeerMap,
    group_id: [u8; 32],
    group_id_hex: &str,
    epoch_before: u64,
    epoch_after: u64,
    commit_digest_hex: &str,
    commit_b64: &str,
    welcome_b64: Option<&str>,
    welcome_targets: &[MlsWelcomeTarget],
    exclude_conn: Option<u64>,
) {
    let commit_frame = OutgoingMessage {
        msg_type: "mls_commit".into(),
        group_id: Some(group_id_hex.to_owned()),
        epoch: Some(epoch_before),
        commit_digest: Some(commit_digest_hex.to_owned()),
        payload: Some(commit_b64.to_owned()),
        ..Default::default()
    }
    .to_json();

    let subscribers = ds.lock().await.subscribers_for(&group_id);
    {
        let reg = peers.lock().await;
        for sub in subscribers {
            if exclude_conn == Some(sub.conn) {
                continue;
            }
            if let Some(sock) = reg.by_conn(&sub.peer_id, sub.conn) {
                sock.send_text(&commit_frame);
            }
        }
    }

    if let Some(wb64) = welcome_b64
        && !welcome_targets.is_empty()
    {
        let welcome_frame = OutgoingMessage {
            msg_type: "mls_welcome".into(),
            group_id: Some(group_id_hex.to_owned()),
            epoch: Some(epoch_after),
            payload: Some(wb64.to_owned()),
            ..Default::default()
        }
        .to_json();
        for target in welcome_targets {
            if parse_hex32(&target.peer_id).is_none() {
                continue;
            }
            let dev_slot = match target.device_id.as_deref() {
                None => None,
                Some(h) => match parse_id_hex(h) {
                    Some(d) => Some(d),
                    None => continue,
                },
            };
            let recipients: Vec<Socket> = {
                let reg = peers.lock().await;
                match dev_slot {
                    Some(d) => reg
                        .device(&target.peer_id, DeviceSlot::Named(d))
                        .cloned()
                        .into_iter()
                        .collect(),
                    None => reg.sockets(&target.peer_id).cloned().collect(),
                }
            };
            if !recipients.is_empty() {
                let mut guard = ds.lock().await;
                for sock in &recipients {
                    sock.send_text(&welcome_frame);
                    guard.subscribe(
                        group_id,
                        target.peer_id.clone(),
                        target.device_id.clone(),
                        sock.conn,
                    );
                }
            } else {
                ds.lock().await.queue_offline(
                    target.peer_id.clone(),
                    target.device_id.clone(),
                    welcome_frame.clone(),
                );
            }
        }
    }
}

async fn handle_mls_submit_commit(
    ds: Arc<Mutex<MlsDeliveryService>>,
    peers: PeerMap,
    group_id_hex: String,
    Json(req): Json<SubmitCommitRequest>,
) -> axum::response::Response {
    let Some(group_id) = parse_hex32(&group_id_hex) else {
        return mls_ds_error_response(MlsDsError::BadRequest("invalid group_id"));
    };
    let commit_bytes = match decode_opaque_mls_b64(&req.commit) {
        Ok(b) => b,
        Err(e) => return mls_ds_error_response(e),
    };
    if let Some(ref w) = req.welcome
        && let Err(e) = decode_opaque_mls_b64(w)
    {
        return mls_ds_error_response(e);
    }

    let submit_res = ds
        .lock()
        .await
        .submit_commit(group_id, req.epoch, commit_bytes);
    let sequenced = match submit_res {
        Ok(s) => s,
        Err(e) => return mls_ds_error_response(e),
    };

    let digest_hex = hex::encode(sequenced.commit_digest);
    fanout_mls_commit_and_welcome(
        &ds,
        &peers,
        group_id,
        &group_id_hex,
        sequenced.epoch_before,
        sequenced.epoch_after,
        &digest_hex,
        &req.commit,
        req.welcome.as_deref(),
        &req.welcome_targets,
        None,
    )
    .await;

    (
        StatusCode::OK,
        Json(SubmitCommitResponse {
            group_id: group_id_hex,
            epoch_before: sequenced.epoch_before,
            epoch_after: sequenced.epoch_after,
            commit_digest: digest_hex,
        }),
    )
        .into_response()
}

async fn handle_mls_fetch_commits(
    ds: Arc<Mutex<MlsDeliveryService>>,
    group_id_hex: String,
    Query(params): Query<HashMap<String, String>>,
) -> axum::response::Response {
    let Some(group_id) = parse_hex32(&group_id_hex) else {
        return mls_ds_error_response(MlsDsError::BadRequest("invalid group_id"));
    };
    let since_epoch = match params.get("since_epoch") {
        None => 0,
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                return mls_ds_error_response(MlsDsError::BadRequest("invalid since_epoch"));
            }
        },
    };
    let (current_epoch, entries) = {
        let guard = ds.lock().await;
        (
            guard.current_epoch(&group_id),
            guard.commits_since(&group_id, since_epoch),
        )
    };
    let commits = entries
        .into_iter()
        .map(|c| CommitEntryJson {
            epoch_before: c.epoch_before,
            epoch_after: c.epoch_after,
            commit_digest: hex::encode(c.commit_digest),
            commit: encode_opaque_mls_b64(&c.commit_bytes),
        })
        .collect();
    (
        StatusCode::OK,
        Json(FetchCommitsResponse {
            group_id: group_id_hex,
            current_epoch,
            commits,
        }),
    )
        .into_response()
}

fn send_json(tx: &Outbound, msg: &OutgoingMessage) {
    let _ = tx.send(Message::Text(msg.to_json().into()));
}

/// An `error` frame: on the control lane, never behind queued data.
fn send_error(tx: &Outbound, code: &str, message: &str) {
    let _ = tx.control(Message::Text(
        OutgoingMessage::error(code, message).to_json().into(),
    ));
}

/// The `presence` frame for `peer_id` as it stands in `reg`: `online:true` with the
/// registered device ids while any device is registered, `online:false` once none is
/// (RCP-014-MUST-061). An account whose only device is the unnamed one of an earlier
/// revision gets the frame of RCP-001-MUST-076, without `devices`.
fn presence_frame(reg: &Registry<Socket>, peer_id: &str) -> OutgoingMessage {
    let online = reg.is_online(peer_id);
    let devices: Vec<String> = reg.device_ids(peer_id).iter().map(hex::encode).collect();
    OutgoingMessage {
        msg_type: "presence".into(),
        peer_id: Some(peer_id.to_string()),
        online: Some(online),
        devices: (online && !devices.is_empty()).then_some(devices),
        ..Default::default()
    }
}

/// The `presence` frame an account's own socket `conn` gets for its account (RCP-014
/// MUST-105): the account's OTHER registered devices, the watcher's own left out, and
/// `online:false` when no other device (named or unnamed) is registered.
fn own_presence_frame(reg: &Registry<Socket>, peer_id: &str, conn: u64) -> OutgoingMessage {
    let mine = reg.slot_of_conn(peer_id, conn);
    let others = reg
        .device_count(peer_id)
        .saturating_sub(usize::from(mine.is_some()));
    let online = others > 0;
    let devices: Vec<String> = reg
        .device_ids(peer_id)
        .iter()
        .filter(|id| mine.and_then(|s| s.id().copied()).as_ref() != Some(id))
        .map(hex::encode)
        .collect();
    OutgoingMessage {
        msg_type: "presence".into(),
        peer_id: Some(peer_id.to_string()),
        online: Some(online),
        devices: (online && !devices.is_empty()).then_some(devices),
        ..Default::default()
    }
}

/// Tell every account that is a mutual watcher of `peer_id` (RCP-014-MUST-061: at the
/// account level) where `peer_id`'s registered devices now stand. The push goes to the
/// watcher's sockets that watch `peer_id`.
async fn push_presence(peers: &PeerMap, watches: &Mutex<WatchRegistry>, peer_id: &str) {
    let targets: Vec<(String, Vec<String>)> = {
        let w = watches.lock().await;
        w.mutual_of(peer_id)
            .into_iter()
            .map(|other| {
                let socks = w.sockets_watching(&other, peer_id);
                (other, socks)
            })
            .collect()
    };
    if targets.is_empty() {
        return;
    }
    let reg = peers.lock().await;
    let frame = presence_frame(&reg, peer_id).to_json();
    for (other, socks) in targets {
        for key in socks {
            if let Ok(conn) = key.parse::<u64>()
                && let Some(sock) = reg.by_conn(&other, conn)
            {
                if other == peer_id {
                    // The account's own device: its siblings, not itself (MUST-105).
                    sock.send_text(&own_presence_frame(&reg, peer_id, conn).to_json());
                } else {
                    sock.send_text(&frame);
                }
            }
        }
    }
}

/// A 32-byte id in the lowercase hex the relay keys its tables by.
fn parse_id_hex(s: &str) -> Option<[u8; 32]> {
    let bytes: [u8; 32] = hex::decode(s).ok()?.try_into().ok()?;
    (hex::encode(bytes) == s).then_some(bytes)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn handle_socket(socket: WebSocket, ctx: WsCtx, client_ip: IpAddr, _conn_slot: SlotGuard) {
    let WsCtx {
        mut shutdown,
        policy,
        peers,
        conn_map,
        store,
        stats,
        peer_manager,
        msg_rate_limiter,
        token_authority,
        presence_authority,
        signal_limiter,
        peer_slots,
        watches,
        revocations,
        relay_names,
        relay_pubkey,
        mls_ds,
        sealed_mailbox,
        sfu_service,
    } = ctx;

    let (mut sender, mut receiver) = socket.split();
    // Bounded (RCP-001-MUST-093): a client that does not read gets frames dropped and,
    // after a run of drops, its socket closed, instead of the relay buffering without end.
    let (tx, mut rx) = Outbound::channel();
    let me = Socket {
        tx: tx.clone(),
        kill: Arc::new(tokio::sync::Notify::new()),
        conn: NEXT_CONN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    };
    // This socket's key in the watch registry.
    let watch_key = me.conn.to_string();

    let mut my_peer_id: Option<String> = None;
    // The device this socket registered as (RCP-014 §8.1), and for a named device the
    // account key its certificate names: a `device_revoke` here verifies under it.
    let mut my_slot: Option<DeviceSlot> = None;
    let mut my_account_key: Option<[u8; 32]> = None;
    // Released on drop when the socket ends, whatever the reason.
    let mut _peer_slot: Option<PeerSlotGuard> = None;
    let mut register_attempts: u32 = 0;
    // The one challenge this socket has outstanding. A credentialed
    // `register` is accepted only against it, once.
    let mut register_challenge =
        RegisterChallenge::new(Duration::from_secs(REGISTER_CHALLENGE_TTL_SECS));
    let mut frame_budget = FrameBudget::new(policy.frames_per_minute);

    // Circuit routing state for onion relay cells (relay profile only).
    let circuit_table: CircuitTable = Arc::new(std::sync::Mutex::new(HashMap::new()));

    // Spawn task to forward messages from channel to WebSocket
    let send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let closing = matches!(msg, Message::Close(_));
            if sender.send(msg).await.is_err() || closing {
                break;
            }
        }
    });

    // Ping interval to keep the WebSocket connection alive
    let mut ping_interval = tokio::time::interval(Duration::from_secs(30));
    ping_interval.tick().await; // consume the immediate first tick

    // A socket that has not registered by this deadline is closed. Without
    // it an anonymous socket could hold a connection slot forever.
    let register_deadline = tokio::time::Instant::now() + policy.register_timeout;

    // RCP-001 §10.3 SHOULD-014 + MUST-067: the relay SHOULD close client
    // WebSockets idle ≥60s and MUST reap presence within 60s of close. We
    // track the time of the last inbound text or binary frame (any type) and
    // let the idle watchdog break the loop if it's been silent too long.
    // The normal close path below already calls `remove_local`, so breaking
    // the loop on idle suffices to honor both clauses.
    let mut last_inbound = std::time::Instant::now();
    const CLIENT_IDLE_CLOSE_SECS: u64 = 60;

    let close = |code: u16, reason: &str| {
        let _ = tx.control(Message::Close(Some(axum::extract::ws::CloseFrame {
            code,
            reason: reason.to_string().into(),
        })));
    };

    // Read messages from WebSocket, multiplexed with ping keepalive
    loop {
        let ws_msg = tokio::select! {
            msg_opt = receiver.next() => {
                match msg_opt {
                    Some(Ok(msg @ Message::Text(_))) => { last_inbound = std::time::Instant::now(); msg }
                    Some(Ok(msg @ Message::Binary(_))) => { last_inbound = std::time::Instant::now(); msg }
                    // WebSocket control frames are not client frames: a browser answers our
                    // pings by itself while the page behind it is suspended, which is the
                    // zombie SHOULD-014 exists to remove. Only what the client sent counts.
                    Some(Ok(Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => continue,
                    // Includes a frame over the message-size cap.
                    Some(Err(_)) => break,
                }
            }
            // Another socket revoked the device this one registered as (RCP-014-MUST-062).
            _ = me.kill.notified() => {
                close(CLOSE_POLICY, "device revoked");
                break;
            }
            // The relay is shutting down (SIGTERM): 1001 going away, so the client reconnects
            // at once rather than waiting out a dead socket.
            _ = shutdown.changed() => {
                close(CLOSE_GOING_AWAY, "relay shutting down");
                break;
            }
            // The client holds the socket open but does not read it: its queue overflowed
            // OUTBOUND_DROPS_BEFORE_CLOSE frames in a row (RCP-001-MUST-093).
            _ = tx.overflowed() => {
                tracing::info!("closing client WS that does not read (outbound queue overflow)");
                close(CLOSE_POLICY, "outbound queue overflow");
                break;
            }
            _ = tokio::time::sleep_until(register_deadline), if my_peer_id.is_none() => {
                tracing::debug!("closing WS that did not register in time");
                close(CLOSE_POLICY, "register timeout");
                break;
            }
            _ = ping_interval.tick() => {
                // SHOULD-014: close if the client hasn't spoken in ≥60s.
                if my_peer_id.is_some()
                    && last_inbound.elapsed() > Duration::from_secs(CLIENT_IDLE_CLOSE_SECS)
                {
                    tracing::info!(
                        "closing idle client WS (no inbound frame in {}s)",
                        CLIENT_IDLE_CLOSE_SECS
                    );
                    break;
                }
                // Send a ping through the channel to the send task
                if tx.send(Message::Ping(vec![].into())) == Err(SendError::Closed) {
                    break; // send task died, connection is dead
                }
                continue;
            }
        };

        // Every frame, registered or not, spends from the socket's budget.
        match frame_budget.take() {
            Budget::Ok => {}
            Budget::LimitedNotify => {
                send_error(&tx, "rate_limited", "rate limited");
                continue;
            }
            Budget::Limited => continue,
        }

        // Handle binary frames (SFU binary RTP or onion relay cells)
        if let Message::Binary(ref bin) = ws_msg {
            match policy.admit_binary(my_peer_id.is_some()) {
                BinaryAdmission::Accept => {}
                BinaryAdmission::Refuse(code) => {
                    send_error(&tx, code, "register first");
                    continue;
                }
                BinaryAdmission::Close => {
                    // Onion cells carry user content; a signaling-only relay
                    // refuses them outright.
                    close(CLOSE_UNSUPPORTED, "binary frames not accepted");
                    break;
                }
            }
            if bin.len() >= SFU_BINARY_RTP_MAGIC.len() && &bin[..4] == SFU_BINARY_RTP_MAGIC {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                match decode_binary_sfu_rtp(bin) {
                    Ok(frame) => {
                        sfu.mark_conn_binary_rtp(frame.room_id, me.conn);
                        let room_id_hex = hex::encode(frame.room_id);
                        match sfu.ingest_rtp_bytes(
                            frame.room_id,
                            frame.track_id,
                            frame.rid,
                            frame.keyframe_start,
                            frame.rtp_bytes,
                        ) {
                            Ok(fwd) => {
                                deliver_sfu_forward(
                                    sfu,
                                    &conn_map,
                                    frame.room_id,
                                    &room_id_hex,
                                    frame.track_id,
                                    frame.rid,
                                    frame.keyframe_start,
                                    fwd,
                                );
                            }
                            Err(_) => send_error(&tx, "sfu_rtp_failed", "SFU RTP forward failed"),
                        }
                    }
                    Err(_) => send_error(&tx, "invalid_sfu_frame", "malformed binary SFU RTP"),
                }
                continue;
            }
            if bin.len() == rtci_chat_relay::CELL_SIZE {
                let mut buf = [0u8; rtci_chat_relay::CELL_SIZE];
                buf.copy_from_slice(bin);
                if let Ok(cell) = rtci_chat_relay::RelayCell::from_bytes(&buf)
                    && let Some((to, text)) = handle_relay_cell(cell, &tx, &circuit_table)
                {
                    let peers_guard = peers.lock().await;
                    for sock in peers_guard.sockets(&to) {
                        sock.send_text(&text);
                    }
                }
            }
            continue;
        }

        let text = match ws_msg {
            Message::Text(t) => t.to_string(),
            _ => continue,
        };

        let Ok(incoming) = serde_json::from_str::<IncomingMessage>(&text) else {
            send_error(&tx, "invalid_json", "invalid JSON");
            continue;
        };

        if let Err(code) = policy.admit_frame(my_peer_id.is_some(), &incoming.msg_type) {
            let text = if code == "signaling_only" {
                "frame type not accepted by a signaling-only relay"
            } else {
                "register first"
            };
            send_error(&tx, code, text);
            continue;
        }

        // Per-peer message rate limiting
        if let Some(ref pid) = my_peer_id
            && msg_rate_limiter.is_limited(pid)
        {
            send_error(&tx, "rate_limited", "rate limited");
            continue;
        }

        match incoming.msg_type.as_str() {
            "register" => {
                register_attempts += 1;
                if register_attempts > MAX_REGISTER_ATTEMPTS {
                    close(CLOSE_POLICY, "too many register attempts");
                    break;
                }
                let Some(peer_id) = incoming.peer_id else {
                    continue;
                };
                // With `device_id` the registration is a device's (RCP-014 §8.1); without, it
                // is RCP-001 §10.7's, the single unnamed device of the PeerId (MUST-056).
                let wanted_slot = match incoming.device_id.as_deref() {
                    None => Some(DeviceSlot::Unnamed),
                    Some(h) => parse_id_hex(h).map(DeviceSlot::Named),
                };
                if let Some(ref current) = my_peer_id {
                    if *current == peer_id && wanted_slot == my_slot {
                        // Re-register of the same device on the same socket:
                        // already done, nothing to change.
                        continue;
                    }
                    send_error(&tx, "already_registered", "socket already registered");
                    continue;
                }
                // Challenge-response: a plain `register` gets this socket's
                // challenge nonce; a `register` with pubkey + signature +
                // nonce must answer it.
                let (Some(pubkey_hex), Some(sig_hex), Some(nonce_hex)) =
                    (&incoming.pubkey, &incoming.signature, &incoming.nonce)
                else {
                    // The same nonce again while one is outstanding, so a
                    // client that asks twice before answering is not left
                    // holding a superseded challenge.
                    let nonce = register_challenge.issue(std::time::Instant::now());
                    let mut challenge = serde_json::json!({
                        "type": "challenge",
                        "nonce": hex::encode(nonce),
                        "peer_id": peer_id
                    });
                    if let Some(ref d) = incoming.device_id {
                        challenge["device_id"] = serde_json::Value::String(d.clone());
                    }
                    let _ = tx.send(Message::Text(challenge.to_string().into()));
                    continue;
                };

                // The nonce must be the one issued on this socket, alive and
                // not yet answered; the signature is then checked over the
                // register message built from the relay's copy of it and a
                // name this relay serves, so an answer the client made for
                // another relay does not register it here (RCP-001 §10.7).
                // Every credentialed `register` spends
                // the challenge, pass or fail, and a refusal carries no new
                // one: the client asks again with a plain `register`, which
                // counts against MAX_REGISTER_ATTEMPTS like any other.
                // A per-device answer is checked as RCP-014-MUST-054 says:
                // the certificate against the PeerId, the device id against
                // the key, and the device key's signature.
                let redeemed = hex::decode(nonce_hex)
                    .map_err(|e| format!("invalid nonce hex: {e}"))
                    .and_then(|echoed| {
                        register_challenge
                            .redeem(&echoed, std::time::Instant::now())
                            .map_err(|e| e.message().to_string())
                    })
                    .and_then(|nonce| match incoming.device_id.as_deref() {
                        None => verify_register(
                            RegisterAnswer {
                                peer_id: &peer_id,
                                alg: incoming.alg,
                                pubkey_hex,
                                signature_hex: sig_hex,
                                relay: incoming.relay.as_deref(),
                                relay_key_hex: incoming.relay_key.as_deref(),
                            },
                            &nonce,
                            &relay_names,
                            &relay_pubkey,
                        )
                        .map(|()| None)
                        .map_err(|e| e.message()),
                        Some(device_id) => verify_device_register(
                            DeviceRegisterAnswer {
                                peer_id: &peer_id,
                                device_id,
                                alg: incoming.alg,
                                pubkey_hex,
                                signature_hex: sig_hex,
                                relay: incoming.relay.as_deref(),
                                relay_key_hex: incoming.relay_key.as_deref(),
                                cert: incoming.cert.as_ref().map(|c| CertAnswer {
                                    alg: c.alg,
                                    ak_hex: &c.ak,
                                    dk_alg: c.dk_alg,
                                    created: c.created,
                                    sig_hex: &c.sig,
                                }),
                            },
                            &nonce,
                            &relay_names,
                            &relay_pubkey,
                        )
                        .map(Some)
                        .map_err(|e| e.message()),
                    });
                let verified = match redeemed {
                    Ok(v) => v,
                    Err(err_msg) => {
                        send_error(
                            &tx,
                            "register_failed",
                            &format!("register auth failed: {err_msg}"),
                        );
                        continue;
                    }
                };
                let slot = match verified {
                    None => DeviceSlot::Unnamed,
                    Some(v) => DeviceSlot::Named(v.device_id),
                };

                // A revoked device stays out for as long as the relay
                // remembers the revocation (RCP-014-MUST-054, MUST-062). Asked
                // only once the device proved it holds the key, so that
                // nobody else learns whether it was revoked.
                if let DeviceSlot::Named(ref d) = slot
                    && revocations.lock().await.is_revoked(&peer_id, d)
                {
                    let mut e = OutgoingMessage::error("device_revoked", "device revoked");
                    e.peer_id = Some(peer_id.clone());
                    e.device_id = Some(hex::encode(d));
                    send_json(&tx, &e);
                    continue;
                }

                // At most so many PeerIds from one address; an account's
                // devices count once (RCP-014-MUST-064).
                let Some(peer_slot) = peer_slots.try_acquire(client_ip, &peer_id) else {
                    send_error(
                        &tx,
                        "too_many_peers",
                        "too many identities registered from this address",
                    );
                    continue;
                };

                // Authenticated — complete registration. A second socket of
                // the same device replaces the first; a device beyond the
                // account's limit is refused (RCP-014-MUST-055).
                let registered = peers
                    .lock()
                    .await
                    .register(&peer_id, slot, me.conn, me.clone());
                match registered {
                    Ok(replaced) => {
                        let mut map = conn_map.write().unwrap_or_else(|e| e.into_inner());
                        if let Some((old_conn, _)) = replaced {
                            map.remove(&old_conn);
                        }
                        map.insert(me.conn, me.clone());
                    }
                    Err(RegistryError::TooManyDevices) => {
                        send_error(
                            &tx,
                            "register_failed",
                            "too many devices registered for this peer_id",
                        );
                        continue;
                    }
                }
                _peer_slot = Some(peer_slot);
                my_peer_id = Some(peer_id.clone());
                my_slot = Some(slot);
                my_account_key = verified.map(|v| v.account_key);
                stats.record_connection();

                if let Some(ref pm) = peer_manager
                    && let Some(mesh_pid) = parse_peer_id(&peer_id)
                {
                    let ws_conn = Arc::new(WsConnection { tx: tx.clone() });
                    if let Err(e) = pm.add_peer(mesh_pid, ws_conn).await {
                        tracing::warn!(error = %e, "failed to add peer to mesh PeerManager");
                    }
                }

                let online = peers.lock().await.len();
                send_json(
                    &tx,
                    &OutgoingMessage {
                        msg_type: "registered".into(),
                        peer_id: Some(peer_id.clone()),
                        device_id: slot.id().map(hex::encode),
                        online_peers: Some(online),
                        profile: Some(policy.profile().into()),
                        ..Default::default()
                    },
                );

                info!("Peer registered ({} online)", online);

                // Record presence (RCP-008-MUST-063): this peer is now
                // authoritatively connected here. A relay-profile relay
                // serves it to its federation peers; a signaling-only
                // relay serves it to nobody.
                if let Some(mesh_pid) = parse_peer_id(&peer_id) {
                    presence_authority
                        .lock()
                        .await
                        .upsert_local(mesh_pid, unix_now());
                }

                // The account's set of devices changed: tell its mutual
                // watchers (RCP-014-MUST-061).
                push_presence(&peers, &watches, &peer_id).await;

                // Deliver buffered opaque MLS frames (e.g., Welcomes queued while offline).
                if let Some(ref ds) = mls_ds {
                    let dev_hex = slot.id().map(hex::encode);
                    let pending_mls = ds.lock().await.drain_offline(&peer_id, dev_hex.as_deref());
                    for frame in pending_mls {
                        let _ = tx.send(Message::Text(frame.into()));
                    }
                }

                // Deliver stored messages (relay profile only): the
                // account's and this device's (RCP-014-MUST-057, MUST-058).
                if let Some(ref store) = store
                    && let Some(mesh_pid) = parse_peer_id(&peer_id)
                {
                    let pending = store.lock().await.retrieve_for(&mesh_pid, slot.id());
                    let drained = pending.len();
                    if drained > 0 {
                        tracing::info!(drained, "drained stored messages on reconnect");
                    }
                    for msg in pending {
                        let _ = tx.send(Message::Text(msg.into()));
                    }

                    // Second-pass drain: a message addressed to this peer
                    // can land in `store` during the ~50–500 ms register
                    // challenge-response window AFTER the synchronous
                    // drain above has already run. Without this pass it
                    // would sit until the peer reconnects again (which
                    // might be never). Schedule a short delayed drain on
                    // the same connection — but only if this socket is still
                    // registered, so a fast disconnect is a no-op.
                    let store_cloned = store.clone();
                    let peers_cloned = peers.clone();
                    let peer_id_cloned = peer_id.clone();
                    let conn = me.conn;
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        let sock = {
                            let peers_guard = peers_cloned.lock().await;
                            peers_guard.by_conn(&peer_id_cloned, conn).cloned()
                        };
                        let Some(sock) = sock else {
                            return;
                        };
                        let pending = store_cloned.lock().await.retrieve_for(&mesh_pid, slot.id());
                        if pending.is_empty() {
                            return;
                        }
                        let delivered = pending.len();
                        for msg in pending {
                            sock.send_text(&msg);
                        }
                        tracing::info!(
                            delivered,
                            "second-pass drain delivered frames stored during register handshake"
                        );
                    });
                }
            }

            "device_revoke" => {
                // RCP-014 §8.4: only on a socket registered as a device of
                // `peer_id`, signed by that account's key (the `cert.ak` of
                // this socket's registration).
                let revoke_failed = |why: &str| {
                    send_error(&tx, "revoke_failed", why);
                };
                let (Some(me_pid), Some(ak)) = (my_peer_id.clone(), my_account_key) else {
                    revoke_failed("only a registered device of the account may revoke");
                    continue;
                };
                if incoming.peer_id.as_deref() != Some(me_pid.as_str()) {
                    revoke_failed("peer_id is not this socket's account");
                    continue;
                }
                let Some(device_id) = incoming.device_id.as_deref().and_then(parse_id_hex) else {
                    revoke_failed("device_id must be 32 bytes of lowercase hex");
                    continue;
                };
                let Some(signature) = incoming
                    .signature
                    .as_deref()
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| <[u8; 64]>::try_from(b).ok())
                else {
                    revoke_failed("signature must be 64 bytes of hex");
                    continue;
                };
                let Some(peer_bytes) = parse_id_hex(&me_pid) else {
                    revoke_failed("peer_id must be 32 bytes of hex");
                    continue;
                };
                if rtci_chat_protocol::device::verify_device_revoke(
                    &ak,
                    &peer_bytes,
                    &device_id,
                    &signature,
                )
                .is_err()
                {
                    revoke_failed("signature does not verify under the account key");
                    continue;
                }
                // A revocation of an account with a registered device is never
                // evicted for room (RCP-014-MUST-062); when the store holds only
                // such, the new one is refused and the revoker retries later.
                // Lock order: registry, then revocations (nothing takes them the
                // other way round).
                let stored = {
                    let reg = peers.lock().await;
                    revocations
                        .lock()
                        .await
                        .revoke(&me_pid, &device_id, unix_now(), |p| reg.is_online(p))
                };
                if stored.is_err() {
                    tracing::warn!(
                        "device revocation store is full of revocations of online accounts; refused"
                    );
                    // RCP-014-MUST-063: `reason` says the store is full, so the
                    // revoker retries later.
                    let mut e = OutgoingMessage::error(
                        "revoke_failed",
                        "revocation store full; retry later",
                    );
                    e.reason = Some("revocations_full".into());
                    send_json(&tx, &e);
                    continue;
                }
                send_json(
                    &tx,
                    &OutgoingMessage {
                        msg_type: "revoked".into(),
                        peer_id: Some(me_pid.clone()),
                        device_id: Some(hex::encode(device_id)),
                        ..Default::default()
                    },
                );
                // Close the revoked device's socket, if it has one here, and
                // tell the account's mutual watchers that it is gone.
                let removed = peers
                    .lock()
                    .await
                    .remove_device(&me_pid, DeviceSlot::Named(device_id));
                if let Some((conn, sock)) = removed {
                    watches.lock().await.remove(&conn.to_string());
                    push_presence(&peers, &watches, &me_pid).await;
                    sock.kill.notify_one();
                }
            }

            "message" => {
                // Relay profile only: `frame_type_allowed` refused it above
                // on a signaling-only relay.
                let (Some(token_authority), Some(store)) = (&token_authority, &store) else {
                    continue;
                };
                // RCP-001 "Outer Relay Frame" (§ Token Auth): the frame carries
                // a `token` field *instead of* a `from` field. The relay MUST
                // VOPRF-verify the token and MUST reject duplicates.
                //
                // Clauses:
                //   - RCP-001-MUST-048 — `token` field is mandatory.
                //   - RCP-001-MUST-049 — VOPRF verify under current / prior
                //     epoch key; drop otherwise (silent — no leak).
                //   - RCP-001-MUST-050 — spent-set enforcement.
                let (Some(to), Some(payload), Some(token_hex)) =
                    (incoming.to, incoming.payload, incoming.token)
                else {
                    tracing::warn!("dropping outer message frame missing token / to / payload");
                    continue;
                };

                let Some(token) = parse_outer_token(&token_hex) else {
                    tracing::warn!("dropping outer message frame with malformed token");
                    continue;
                };

                let now = unix_now();
                let verified = {
                    let mut a = token_authority.lock().await;
                    a.tick(now);
                    a.verify_and_spend(&token, now)
                };
                if let Err(e) = verified {
                    tracing::warn!(error = %e, "dropping outer message frame — token rejected");
                    continue;
                }

                // Refresh presence for the authenticated sender; every message
                // doubles as a liveness heartbeat so `/peers/presence` stays
                // current without a dedicated keepalive frame.
                if let Some(ref pid_hex) = my_peer_id
                    && let Some(mesh_pid) = parse_peer_id(pid_hex)
                {
                    presence_authority.lock().await.upsert_local(mesh_pid, now);
                }

                // Token passed — route the payload to `to`. The outbound frame
                // does NOT carry a `from` field; the relay is intentionally
                // blind to sender identity on the wire.
                let outgoing = OutgoingMessage {
                    msg_type: "message".into(),
                    payload: Some(payload),
                    ..Default::default()
                }
                .to_json();

                // With `to_device` the frame is for that device alone, and
                // waits for it; without, it goes to every device of `to` and
                // waits only when none is registered (RCP-014-MUST-057,
                // MUST-058).
                let to_device = match incoming.to_device.as_deref() {
                    None => None,
                    Some(h) => match parse_id_hex(h) {
                        Some(d) => Some(d),
                        None => {
                            tracing::debug!(
                                "dropping outer message frame with malformed to_device"
                            );
                            continue;
                        }
                    },
                };
                let recipients: Vec<Socket> = {
                    let reg = peers.lock().await;
                    match to_device {
                        Some(d) => reg
                            .device(&to, DeviceSlot::Named(d))
                            .cloned()
                            .into_iter()
                            .collect(),
                        None => reg.sockets(&to).cloned().collect(),
                    }
                };
                if !recipients.is_empty() {
                    for sock in &recipients {
                        sock.send_text(&outgoing);
                    }
                    stats.record_message_routed();
                    tracing::debug!("delivered to online peer");
                } else {
                    let Some(dest_pid) = parse_peer_id(&to) else {
                        tracing::debug!("recipient peer_id failed to parse — frame dropped");
                        continue;
                    };
                    let size = outgoing.len();
                    // One budget per account, whichever device a frame waits
                    // for (RCP-014-MUST-065).
                    match store.lock().await.store_for(dest_pid, to_device, outgoing) {
                        StoreOutcome::Stored => {
                            stats.record_message_queued();
                            tracing::debug!(size, "queued for offline peer (store-and-forward)");
                            send_json(
                                &tx,
                                &OutgoingMessage {
                                    msg_type: "queued".into(),
                                    message: Some("peer offline, message stored".into()),
                                    ..Default::default()
                                },
                            );
                        }
                        StoreOutcome::TooLarge => {
                            send_error(&tx, "payload_too_large", "message too large to store");
                        }
                        StoreOutcome::Full => {
                            send_error(&tx, "mailbox_full", "relay mailbox full");
                        }
                    }
                }
            }

            "gossip" => {
                // Relay profile only (refused above on a signaling-only
                // relay); sender is registered.
                let Some(ref pm) = peer_manager else {
                    continue;
                };
                let from = my_peer_id.clone().unwrap_or_default();
                if let Some(payload) = incoming.payload {
                    // Forward via existing relay mechanism (JSON, for browser clients)
                    forward_gossip(&peers, &from, &incoming.exclude, &payload, 3).await;
                    stats.record_message_routed();

                    // Also feed into PeerManager for proper gossip protocol processing
                    // (CBOR-based dedup, bloom filters, PoW validation, score tracking)
                    if let Ok(bytes) = hex::decode(&payload)
                        && let Some(sender) = parse_peer_id(&from)
                    {
                        let pm = pm.clone();
                        tokio::spawn(async move {
                            // The sending peer is named: it is the one left out of the
                            // fan-out and the one scored (RCP-005 §5.2, §5.8).
                            match pm.handle_incoming(&sender, &bytes).await {
                                Ok(Some(_delivered)) => {
                                    tracing::debug!("Gossip message delivered to relay");
                                }
                                Ok(None) => {} // forwarded or dropped by gossip protocol
                                Err(e) => {
                                    tracing::debug!(
                                        error = %e,
                                        "PeerManager gossip processing error (expected for non-CBOR payloads)"
                                    );
                                }
                            }
                        });
                    }
                }
            }

            "rtc_offer" | "rtc_answer" | "rtc_ice" => {
                // WebRTC signaling — forward to an online registered peer,
                // never queued (RCP-001 signaling-only profile). With
                // `to_device` it goes to that device only, without to every
                // device of `to` (RCP-014-MUST-057, MUST-058).
                let from = my_peer_id.clone().unwrap_or_default();
                let (Some(to), Some(payload)) = (incoming.to, incoming.payload) else {
                    continue;
                };
                // A `to_device` that is no device id names no registered
                // device: the answer is `peer_offline`, as for any other.
                let to_device: Option<Option<[u8; 32]>> =
                    incoming.to_device.as_deref().map(parse_id_hex);
                let recipients: Vec<Socket> = {
                    let reg = peers.lock().await;
                    match to_device {
                        None => reg.sockets(&to).cloned().collect(),
                        Some(Some(d)) => reg
                            .device(&to, DeviceSlot::Named(d))
                            .cloned()
                            .into_iter()
                            .collect(),
                        Some(None) => Vec::new(),
                    }
                };
                if let Err(r) = policy.admit_signal(
                    &signal_limiter,
                    &from,
                    &to,
                    !recipients.is_empty(),
                    &incoming.msg_type,
                    &payload,
                ) {
                    let mut e = OutgoingMessage::error(
                        r.code(),
                        match r {
                            SignalReject::PayloadTooLarge => "signaling payload too large",
                            SignalReject::RateLimited => "signaling rate limited",
                            SignalReject::PeerOffline => "peer offline",
                        },
                    );
                    if r == SignalReject::PeerOffline {
                        e.peer_id = Some(to);
                        e.device_id = to_device.flatten().map(hex::encode);
                    }
                    send_json(&tx, &e);
                    continue;
                }
                // `from` and `from_device` are the sender's registration,
                // never the client's word (RCP-014-MUST-059).
                let outgoing = OutgoingMessage {
                    msg_type: incoming.msg_type.clone(),
                    from: Some(from),
                    from_device: my_slot.and_then(|s| s.id().map(hex::encode)),
                    payload: Some(payload),
                    ..Default::default()
                }
                .to_json();
                for sock in &recipients {
                    sock.send_text(&outgoing);
                }
                stats.record_message_routed();
            }

            "watch" => {
                // The set is this socket's; mutuality is the account's
                // (RCP-014-MUST-061).
                let me_pid = my_peer_id.clone().unwrap_or_default();
                let mutual =
                    watches
                        .lock()
                        .await
                        .set_socket_watch(&watch_key, &me_pid, &incoming.peer_ids);
                for other in mutual {
                    let sockets_back = watches.lock().await.sockets_watching(&other, &me_pid);
                    let reg = peers.lock().await;
                    if !reg.is_online(&other) {
                        continue;
                    }
                    // An account watching itself hears which of its other
                    // devices are registered (MUST-105).
                    if other == me_pid {
                        if let Ok(conn) = watch_key.parse::<u64>() {
                            send_json(&tx, &own_presence_frame(&reg, &me_pid, conn));
                        }
                        continue;
                    }
                    // Tell me the contact is online, and the contact that I
                    // am (they may have watched me before I watched them
                    // back).
                    send_json(&tx, &presence_frame(&reg, &other));
                    let about_me = presence_frame(&reg, &me_pid).to_json();
                    for key in sockets_back {
                        if let Ok(conn) = key.parse::<u64>()
                            && let Some(sock) = reg.by_conn(&other, conn)
                        {
                            sock.send_text(&about_me);
                        }
                    }
                }
            }

            "ping" => {
                // RCP-001 §10.3 MUST-065: application-layer heartbeat.
                // Reply with {type:"pong","ts":<echoed client ts>}. The ts
                // echo is what lets the client match request↔response for
                // RTT measurement; we never compute anything from it
                // server-side. Any inbound frame (ping or not) already
                // refreshed `last_inbound` at the top of the loop, so the
                // idle-close timer is incidentally reset too.
                send_json(
                    &tx,
                    &OutgoingMessage {
                        msg_type: "pong".into(),
                        ts: incoming.ts,
                        ..Default::default()
                    },
                );
                // Refresh presence liveness on every ping so
                // /peers/presence stays current even if the user hasn't
                // sent a real message in a while.
                if let Some(ref pid_hex) = my_peer_id
                    && let Some(mesh_pid) = parse_peer_id(pid_hex)
                {
                    presence_authority
                        .lock()
                        .await
                        .upsert_local(mesh_pid, unix_now());
                }
            }

            "mls_upload_key_packages" => {
                let Some(ref ds) = mls_ds else {
                    continue;
                };
                let Some(ref peer_id) = my_peer_id else {
                    continue;
                };
                let device_id = my_slot
                    .and_then(|s| s.id().map(hex::encode))
                    .or(incoming.device_id)
                    .unwrap_or_else(|| peer_id.clone());
                let mut decoded = Vec::with_capacity(incoming.key_packages.len());
                let mut invalid: Option<(&'static str, &'static str)> = None;
                for kp_b64 in &incoming.key_packages {
                    match decode_opaque_mls_b64(kp_b64) {
                        Ok(bytes) => decoded.push(bytes),
                        Err(MlsDsError::PayloadTooLarge(msg)) => {
                            invalid = Some(("payload_too_large", msg));
                            break;
                        }
                        Err(_) => {
                            invalid = Some(("invalid_mls_frame", "malformed key package payload"));
                            break;
                        }
                    }
                }
                if let Some((code, msg)) = invalid {
                    send_error(&tx, code, msg);
                    continue;
                }
                match ds
                    .lock()
                    .await
                    .upload_key_packages(peer_id, &device_id, decoded)
                {
                    Ok(count) => send_json(
                        &tx,
                        &OutgoingMessage {
                            msg_type: "mls_key_packages_ack".into(),
                            count: Some(count),
                            ..Default::default()
                        },
                    ),
                    Err(MlsDsError::PayloadTooLarge(msg)) => {
                        send_error(&tx, "payload_too_large", msg);
                    }
                    Err(MlsDsError::CapacityReached(msg)) => {
                        send_error(&tx, "rate_limited", msg);
                    }
                    Err(_) => {
                        send_error(&tx, "invalid_mls_frame", "invalid key package upload");
                    }
                }
            }

            "mls_subscribe" => {
                let Some(ref ds) = mls_ds else {
                    continue;
                };
                let me_pid = my_peer_id.clone().unwrap_or_default();
                let my_dev = my_slot.and_then(|s| s.id().map(hex::encode));
                let mut gids = Vec::new();
                if let Some(ref g) = incoming.group_id
                    && let Some(parsed) = parse_hex32(g)
                {
                    gids.push(parsed);
                }
                for g in &incoming.group_ids {
                    if let Some(parsed) = parse_hex32(g) {
                        gids.push(parsed);
                    }
                }
                let mut guard = ds.lock().await;
                for gid in gids {
                    guard.subscribe(gid, me_pid.clone(), my_dev.clone(), me.conn);
                }
            }

            "mls_commit" => {
                let Some(ref ds) = mls_ds else {
                    continue;
                };
                let (Some(group_id_hex), Some(epoch), Some(commit_b64)) =
                    (incoming.group_id, incoming.epoch, incoming.payload)
                else {
                    send_error(
                        &tx,
                        "invalid_mls_frame",
                        "mls_commit requires group_id, epoch, and payload",
                    );
                    continue;
                };
                let Some(group_id) = parse_hex32(&group_id_hex) else {
                    send_error(&tx, "invalid_mls_frame", "invalid group_id");
                    continue;
                };
                let commit_bytes = match decode_opaque_mls_b64(&commit_b64) {
                    Ok(b) => b,
                    Err(MlsDsError::PayloadTooLarge(msg)) => {
                        send_error(&tx, "payload_too_large", msg);
                        continue;
                    }
                    Err(_) => {
                        send_error(&tx, "invalid_mls_frame", "malformed mls_commit payload");
                        continue;
                    }
                };
                if let Some(ref w) = incoming.welcome
                    && let Err(e) = decode_opaque_mls_b64(w)
                {
                    let code = match e {
                        MlsDsError::PayloadTooLarge(_) => "payload_too_large",
                        _ => "invalid_mls_frame",
                    };
                    send_error(&tx, code, "invalid mls welcome payload");
                    continue;
                }
                let submit_res = ds.lock().await.submit_commit(group_id, epoch, commit_bytes);
                match submit_res {
                    Ok(seq) => {
                        let digest_hex = hex::encode(seq.commit_digest);
                        send_json(
                            &tx,
                            &OutgoingMessage {
                                msg_type: "mls_commit_ack".into(),
                                group_id: Some(group_id_hex.clone()),
                                epoch: Some(seq.epoch_after),
                                commit_digest: Some(digest_hex.clone()),
                                ..Default::default()
                            },
                        );
                        fanout_mls_commit_and_welcome(
                            ds,
                            &peers,
                            group_id,
                            &group_id_hex,
                            seq.epoch_before,
                            seq.epoch_after,
                            &digest_hex,
                            &commit_b64,
                            incoming.welcome.as_deref(),
                            &incoming.welcome_targets,
                            Some(me.conn),
                        )
                        .await;
                    }
                    Err(MlsDsError::Conflict { current_epoch, .. }) => {
                        send_json(
                            &tx,
                            &OutgoingMessage {
                                msg_type: "mls_commit_conflict".into(),
                                group_id: Some(group_id_hex),
                                epoch: Some(current_epoch),
                                current_epoch: Some(current_epoch),
                                ..Default::default()
                            },
                        );
                    }
                    Err(MlsDsError::PayloadTooLarge(msg)) => {
                        send_error(&tx, "payload_too_large", msg);
                    }
                    Err(_) => {
                        send_error(&tx, "mls_commit_failed", "commit rejected");
                    }
                }
            }

            "mls_app" | "mls_proposal" => {
                let Some(ref ds) = mls_ds else {
                    continue;
                };
                let (Some(group_id_hex), Some(epoch), Some(payload_b64)) =
                    (incoming.group_id, incoming.epoch, incoming.payload)
                else {
                    send_error(
                        &tx,
                        "invalid_mls_frame",
                        "mls frame requires group_id, epoch, and payload",
                    );
                    continue;
                };
                let Some(group_id) = parse_hex32(&group_id_hex) else {
                    send_error(&tx, "invalid_mls_frame", "invalid group_id");
                    continue;
                };
                match decode_opaque_mls_b64(&payload_b64) {
                    Ok(_) => {}
                    Err(MlsDsError::PayloadTooLarge(msg)) => {
                        send_error(&tx, "payload_too_large", msg);
                        continue;
                    }
                    Err(_) => {
                        send_error(&tx, "invalid_mls_frame", "malformed mls payload");
                        continue;
                    }
                }
                let outgoing = OutgoingMessage {
                    msg_type: incoming.msg_type.clone(),
                    group_id: Some(group_id_hex),
                    epoch: Some(epoch),
                    payload: Some(payload_b64),
                    ..Default::default()
                }
                .to_json();
                let subscribers = ds.lock().await.subscribers_for(&group_id);
                let reg = peers.lock().await;
                for sub in subscribers {
                    if sub.conn == me.conn {
                        continue;
                    }
                    if let Some(sock) = reg.by_conn(&sub.peer_id, sub.conn) {
                        sock.send_text(&outgoing);
                    }
                }
                stats.record_message_routed();
            }

            "mailbox_fetch" => {
                let Some(ref mbx) = sealed_mailbox else {
                    continue;
                };
                let Some(mailbox_id_hex) = incoming.mailbox_id else {
                    send_error(
                        &tx,
                        "invalid_mailbox_frame",
                        "mailbox_fetch requires mailbox_id",
                    );
                    continue;
                };
                let Some(target) = parse_hex32(&mailbox_id_hex) else {
                    send_error(&tx, "invalid_mailbox_frame", "invalid mailbox_id");
                    continue;
                };
                let drain = incoming.drain.unwrap_or(false);
                let now_ms = unix_now_ms();
                let mut guard = mbx.lock().await;
                let envelopes = if drain {
                    match guard.fetch(&target, now_ms) {
                        Ok(items) => items
                            .into_iter()
                            .map(|raw| MailboxEnvelopeJson {
                                id: 0,
                                envelope_b64: base64::Engine::encode(
                                    &base64::engine::general_purpose::STANDARD,
                                    &*raw,
                                ),
                            })
                            .collect(),
                        Err(_) => {
                            send_error(&tx, "mailbox_error", "failed to fetch mailbox");
                            continue;
                        }
                    }
                } else {
                    match guard.peek_with_ids(&target, now_ms) {
                        Ok(items) => items
                            .into_iter()
                            .map(|(id, raw)| MailboxEnvelopeJson {
                                id,
                                envelope_b64: base64::Engine::encode(
                                    &base64::engine::general_purpose::STANDARD,
                                    &*raw,
                                ),
                            })
                            .collect(),
                        Err(_) => {
                            send_error(&tx, "mailbox_error", "failed to peek mailbox");
                            continue;
                        }
                    }
                };
                send_json(
                    &tx,
                    &OutgoingMessage {
                        msg_type: "mailbox_envelopes".into(),
                        mailbox_id: Some(mailbox_id_hex),
                        envelopes: Some(envelopes),
                        ..Default::default()
                    },
                );
            }

            "mailbox_ack" => {
                let Some(ref mbx) = sealed_mailbox else {
                    continue;
                };
                let Some(mailbox_id_hex) = incoming.mailbox_id else {
                    send_error(
                        &tx,
                        "invalid_mailbox_frame",
                        "mailbox_ack requires mailbox_id",
                    );
                    continue;
                };
                let Some(target) = parse_hex32(&mailbox_id_hex) else {
                    send_error(&tx, "invalid_mailbox_frame", "invalid mailbox_id");
                    continue;
                };
                match mbx.lock().await.ack(&target, &incoming.receipt_ids) {
                    Ok(acked) => {
                        send_json(
                            &tx,
                            &OutgoingMessage {
                                msg_type: "mailbox_acked".into(),
                                mailbox_id: Some(mailbox_id_hex),
                                acked: Some(acked),
                                ..Default::default()
                            },
                        );
                    }
                    Err(_) => send_error(&tx, "mailbox_error", "failed to ack mailbox receipts"),
                }
            }

            "mailbox_set_verifiers" => {
                let Some(ref mbx) = sealed_mailbox else {
                    continue;
                };
                let Some(mailbox_id_hex) = incoming.mailbox_id else {
                    send_error(
                        &tx,
                        "invalid_mailbox_frame",
                        "mailbox_set_verifiers requires mailbox_id",
                    );
                    continue;
                };
                let Some(target) = parse_hex32(&mailbox_id_hex) else {
                    send_error(&tx, "invalid_mailbox_frame", "invalid mailbox_id");
                    continue;
                };
                let Some(verifiers) = parse_verifiers(&incoming.verifiers) else {
                    send_error(&tx, "invalid_mailbox_frame", "invalid verifiers");
                    continue;
                };
                let count = verifiers.len();
                match mbx.lock().await.set_auth_verifiers(target, verifiers) {
                    Ok(()) => {
                        send_json(
                            &tx,
                            &OutgoingMessage {
                                msg_type: "mailbox_verifiers_set".into(),
                                mailbox_id: Some(mailbox_id_hex),
                                count: Some(count),
                                ..Default::default()
                            },
                        );
                    }
                    Err(_) => send_error(&tx, "mailbox_error", "failed to set verifiers"),
                }
            }

            "sfu_roster" => {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                let (Some(room_id_hex), Some(group_id_hex), Some(epoch)) =
                    (incoming.room_id, incoming.group_id, incoming.epoch)
                else {
                    send_error(
                        &tx,
                        "invalid_sfu_frame",
                        "sfu_roster requires room_id, group_id, and epoch",
                    );
                    continue;
                };
                let Some(room_id) = parse_hex32(&room_id_hex) else {
                    send_error(&tx, "invalid_sfu_frame", "invalid room_id");
                    continue;
                };
                let req = SfuRosterRequest {
                    group_id: group_id_hex,
                    epoch,
                    members: incoming.members,
                };
                let res = sfu.upsert_roster(room_id, req);
                match res {
                    Ok((resp, evicted_conns)) => {
                        send_json(
                            &tx,
                            &OutgoingMessage {
                                msg_type: "sfu_roster_updated".into(),
                                room_id: Some(resp.room_id.clone()),
                                epoch: Some(resp.epoch),
                                evicted: Some(resp.evicted),
                                ..Default::default()
                            },
                        );
                        if !evicted_conns.is_empty() {
                            let map = conn_map.read().unwrap_or_else(|e| e.into_inner());
                            for (pid, conn_id) in evicted_conns {
                                if let Some(sock) = map.get(&conn_id) {
                                    let ev_msg = OutgoingMessage {
                                        msg_type: "sfu_evicted".into(),
                                        room_id: Some(resp.room_id.clone()),
                                        participant_id: Some(pid),
                                        epoch: Some(resp.epoch),
                                        ..Default::default()
                                    }
                                    .to_json();
                                    sock.send_text(&ev_msg);
                                }
                            }
                        }
                    }
                    Err(_) => send_error(&tx, "sfu_roster_failed", "SFU roster update rejected"),
                }
            }

            "sfu_join" => {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                let (Some(room_id_hex), Some(token_b64)) = (incoming.room_id, incoming.token)
                else {
                    send_error(
                        &tx,
                        "invalid_sfu_frame",
                        "sfu_join requires room_id and token",
                    );
                    continue;
                };
                let Some(room_id) = parse_hex32(&room_id_hex) else {
                    send_error(&tx, "invalid_sfu_frame", "invalid room_id");
                    continue;
                };
                let req = SfuJoinRequest {
                    token_cbor_b64: token_b64,
                    tracks: incoming.tracks,
                    role: incoming.role.unwrap_or(ParticipantRole::Presenter),
                    binary_rtp: incoming.binary_rtp.unwrap_or(false),
                };
                match sfu.join(room_id, req, unix_now(), Some(me.conn)) {
                    Ok(resp) => {
                        send_json(
                            &tx,
                            &OutgoingMessage {
                                msg_type: "sfu_joined".into(),
                                room_id: Some(resp.room_id),
                                participant_id: Some(resp.participant_id),
                                epoch: Some(resp.epoch),
                                participants: Some(resp.participants),
                                ..Default::default()
                            },
                        );
                    }
                    Err(_) => send_error(&tx, "sfu_unauthorized", "SFU admission token rejected"),
                }
            }

            "sfu_leave" => {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                let (Some(room_id_hex), Some(pid)) = (incoming.room_id, incoming.participant_id)
                else {
                    send_error(
                        &tx,
                        "invalid_sfu_frame",
                        "sfu_leave requires room_id and participant_id",
                    );
                    continue;
                };
                let Some(room_id) = parse_hex32(&room_id_hex) else {
                    send_error(&tx, "invalid_sfu_frame", "invalid room_id");
                    continue;
                };
                sfu.leave(room_id, &pid);
                send_json(
                    &tx,
                    &OutgoingMessage {
                        msg_type: "sfu_left".into(),
                        room_id: Some(room_id_hex),
                        participant_id: Some(pid),
                        ..Default::default()
                    },
                );
            }

            "sfu_pause" | "sfu_resume" => {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                let (Some(room_id_hex), Some(pid), Some(track_id)) = (
                    incoming.room_id,
                    incoming.participant_id,
                    incoming.track_id,
                ) else {
                    send_error(
                        &tx,
                        "invalid_sfu_frame",
                        "sfu_pause/sfu_resume requires room_id, participant_id, and track_id",
                    );
                    continue;
                };
                let Some(room_id) = parse_hex32(&room_id_hex) else {
                    send_error(&tx, "invalid_sfu_frame", "invalid room_id");
                    continue;
                };
                let paused = incoming.msg_type == "sfu_pause";
                let res = if paused {
                    sfu.pause_subscription(room_id, &pid, &track_id)
                } else {
                    sfu.resume_subscription(room_id, &pid, &track_id)
                };
                match res {
                    Ok(_) => send_json(
                        &tx,
                        &OutgoingMessage {
                            msg_type: if paused {
                                "sfu_paused".into()
                            } else {
                                "sfu_resumed".into()
                            },
                            room_id: Some(room_id_hex),
                            participant_id: Some(pid),
                            track_id: Some(track_id),
                            ..Default::default()
                        },
                    ),
                    Err(_) => send_error(
                        &tx,
                        "sfu_subscription_failed",
                        "SFU subscription update rejected",
                    ),
                }
            }

            "sfu_pli" => {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                let (Some(room_id_hex), Some(track_id)) = (incoming.room_id, incoming.track_id)
                else {
                    send_error(
                        &tx,
                        "invalid_sfu_frame",
                        "sfu_pli requires room_id and track_id",
                    );
                    continue;
                };
                let Some(room_id) = parse_hex32(&room_id_hex) else {
                    send_error(&tx, "invalid_sfu_frame", "invalid room_id");
                    continue;
                };
                let rid = incoming.rid.unwrap_or_default();
                if let Ok(Some(pli)) = sfu.request_keyframe(room_id, &track_id, &rid)
                    && let Some(conn_id) = pli.conn_id
                {
                    let map = conn_map.read().unwrap_or_else(|e| e.into_inner());
                    if let Some(sock) = map.get(&conn_id) {
                        let pli_msg = OutgoingMessage {
                            msg_type: "sfu_pli".into(),
                            room_id: Some(room_id_hex),
                            track_id: Some(pli.track_id),
                            rid: if pli.rid.is_empty() {
                                None
                            } else {
                                Some(pli.rid)
                            },
                            participant_id: Some(pli.publisher_id),
                            ..Default::default()
                        }
                        .to_json();
                        sock.send_text(&pli_msg);
                    }
                }
            }

            "sfu_layers" => {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                let Some(room_id_hex) = incoming.room_id else {
                    send_error(&tx, "invalid_sfu_frame", "sfu_layers requires room_id");
                    continue;
                };
                let Some(room_id) = parse_hex32(&room_id_hex) else {
                    send_error(&tx, "invalid_sfu_frame", "invalid room_id");
                    continue;
                };
                let req = SfuLayersRequest {
                    track_id: incoming.track_id,
                    layers: incoming.layers,
                    subscriber_id: incoming.participant_id,
                    bwe_bps: incoming.bwe_bps,
                };
                match sfu.update_layers(room_id, req) {
                    Ok(_) => {
                        send_json(
                            &tx,
                            &OutgoingMessage {
                                msg_type: "sfu_layers_updated".into(),
                                room_id: Some(room_id_hex),
                                ..Default::default()
                            },
                        );
                    }
                    Err(_) => send_error(&tx, "sfu_layers_failed", "SFU layers update rejected"),
                }
            }

            "sfu_rtp" => {
                let Some(ref sfu) = sfu_service else {
                    send_error(&tx, "sfu_disabled", "SFU is disabled on this relay");
                    continue;
                };
                let (Some(room_id_hex), Some(track_id), Some(payload_b64)) =
                    (incoming.room_id, incoming.track_id, incoming.payload)
                else {
                    send_error(
                        &tx,
                        "invalid_sfu_frame",
                        "sfu_rtp requires room_id, track_id, and payload",
                    );
                    continue;
                };
                let Some(room_id) = parse_hex32(&room_id_hex) else {
                    send_error(&tx, "invalid_sfu_frame", "invalid room_id");
                    continue;
                };
                let Ok(raw_rtp) = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    payload_b64.as_bytes(),
                ) else {
                    send_error(&tx, "invalid_sfu_frame", "malformed sfu_rtp base64");
                    continue;
                };
                let rid = incoming.rid.unwrap_or_default();
                let kf = incoming.keyframe_start.unwrap_or(false);
                match sfu.ingest_rtp_bytes(room_id, &track_id, &rid, kf, &raw_rtp) {
                    Ok(fwd) => {
                        deliver_sfu_forward(
                            sfu,
                            &conn_map,
                            room_id,
                            &room_id_hex,
                            &track_id,
                            &rid,
                            kf,
                            fwd,
                        );
                    }
                    Err(_) => send_error(&tx, "sfu_rtp_failed", "SFU RTP forward failed"),
                }
            }

            _ => {
                send_error(&tx, "unknown_type", "unknown frame type");
            }
        }
    }

    // Cleanup on disconnect. A newer socket may have registered the same
    // device meanwhile, or a revocation removed this one; only the socket
    // that owns the registry entry removes it.
    if let Some(peer_id) = &my_peer_id {
        let (owned, still_online, remaining) = {
            let mut reg = peers.lock().await;
            let owned = reg.remove(peer_id, me.conn);
            let remaining = reg.sockets(peer_id).next().map(|s| s.tx.clone());
            (owned, reg.is_online(peer_id), remaining)
        };
        stats.record_disconnection();

        if owned {
            // One device fewer: `online:true` with the rest, or
            // `online:false` once none is left (RCP-014-MUST-061).
            push_presence(&peers, &watches, peer_id).await;
        }
        if let Some(mesh_pid) = parse_peer_id(peer_id) {
            if !still_online {
                if let Some(ref pm) = peer_manager {
                    pm.remove_peer(&mesh_pid).await;
                }
                // Drop from presence so `/peers/presence` no longer claims this
                // peer is locally connected.
                presence_authority.lock().await.remove_local(&mesh_pid);
            } else if owned && let (Some(pm), Some(tx)) = (&peer_manager, remaining) {
                // The mesh knows one connection per PeerId: hand it another
                // device's.
                let ws_conn = Arc::new(WsConnection { tx });
                if let Err(e) = pm.add_peer(mesh_pid, ws_conn).await {
                    tracing::warn!(error = %e, "failed to re-add peer to mesh PeerManager");
                }
            }
        }

        info!("Peer disconnected");
    }
    // The watch set is this socket's, gone with it.
    watches.lock().await.remove(&watch_key);
    if let Some(ref ds) = mls_ds {
        ds.lock().await.unsubscribe_conn(me.conn);
    }
    if let Some(ref sfu) = sfu_service {
        sfu.disconnect_ws(me.conn);
    }
    conn_map
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&me.conn);

    // Let a queued close frame go out before tearing down the writer.
    drop(tx);
    let mut send_task = send_task;
    let _ = tokio::time::timeout(Duration::from_millis(250), &mut send_task).await;
    send_task.abort();
}

#[cfg(test)]
mod tests {
    #[test]
    fn stun_uris_give_their_host_and_port() {
        use super::stun_host_port;
        assert_eq!(
            stun_host_port("stun:biscuits.brainwires.net:3478"),
            Some(("biscuits.brainwires.net".into(), 3478))
        );
        assert_eq!(
            stun_host_port("stun:a.example"),
            Some(("a.example".into(), 3478))
        );
        assert_eq!(
            stun_host_port("stuns:a.example"),
            Some(("a.example".into(), 5349))
        );
        assert_eq!(
            stun_host_port("STUN:a.example:19302"),
            Some(("a.example".into(), 19302))
        );
        assert_eq!(
            stun_host_port("stun:[2001:db8::1]:3478"),
            Some(("2001:db8::1".into(), 3478))
        );
        assert_eq!(
            stun_host_port("stun:[2001:db8::1]"),
            Some(("2001:db8::1".into(), 3478))
        );
        assert_eq!(stun_host_port("turn:a.example:3478"), None);
        assert_eq!(stun_host_port("stun:a.example:notaport"), None);
        assert_eq!(stun_host_port("stun:"), None);
    }

    #[test]
    fn the_version_string_names_the_crate_version() {
        assert!(super::relay_version().starts_with(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn an_unset_build_variable_is_none() {
        assert_eq!(super::build_env("RTCI_CHAT_BUILD_VARIABLE_NEVER_SET"), None);
    }

    /// The provider `main` installs for the server's outbound TLS offers the hybrid
    /// post-quantum group X25519MLKEM768 first.
    #[test]
    fn outbound_tls_offers_the_hybrid_group_first() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
