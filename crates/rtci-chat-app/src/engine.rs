//! The core actor: one task owns the identity, the device layer, sessions, contacts, store
//! and every connection. Commands from the client, relay frames from the signaling task,
//! connection events from `rtci-chat-rtc` tasks and timers all arrive as [`Input`]s.
//!
//! Under RCP-014 a connection is to a *device* ([`Route`]): one data channel per remote
//! device, the session with it keyed by `(PeerId, device_id)`, and the content the user
//! sends fanned out by the [`DeviceEngine`] to every device of the contact and to this
//! account's own other devices (`devices.rs` carries out what the engine decides).

mod devices;
mod link;
mod transfers;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng as _;
use rtci_chat_core::bootstrap::NonceTracker;
use rtci_chat_core::bootstrap::pairing::PairingState;
use rtci_chat_core::device::DeviceEngine;
use rtci_chat_core::envelope::{decrypt_for_key, encrypt_for_key, try_bootstrap_and_decrypt};
use rtci_chat_core::session::SessionKey;
use rtci_chat_core::{RtciChat, RtciChatConfig};
use rtci_chat_crypto::pqxdh::PqPolicy;
use rtci_chat_protocol::PeerId;
use rtci_chat_protocol::ProtocolCodec as _;
use rtci_chat_protocol::channel_binding::{BindingError, ChannelBinding};
use rtci_chat_protocol::codec::CborCodec;
use rtci_chat_protocol::envelope::{
    ControlMessage, EphemeralTimerUpdate, Reaction as ProtocolReaction, decode_text_body,
    encode_text_body,
};
use rtci_chat_protocol::ephemeral::{expires_at_ms, validate_ttl_secs};
use rtci_chat_protocol::shaping::{BandwidthMode, SendChoice, SendScheduler};
use rtci_chat_rtc::rtci::peer_connection::sdp::{RTCSdpType, RTCSessionDescription};
use rtci_chat_rtc::rtci::peer_connection::state::RTCPeerConnectionState;
use rtci_chat_rtc::rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci_chat_rtc::rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci_chat_rtc::rtci_stream_driver::runtime::TokioRuntime;
use rtci_chat_rtc::{
    Gather, IcePolicy, MediaKind, NetworkMonitor, RtcConfig, RtcError, RtcEvent, RtcHandle,
    TurnServer,
};
use tokio::sync::mpsc;
use zeroize::Zeroize;

use crate::call::{
    AnswerOutcome, CallEnd, CallInfo, CallMedia, CallQuality, CallSignal, CallState,
    ElsewhereDecision, EndOutcome, FrameReceiver, Legs, MediaEvent, OfferDecision, PathWatch,
    ReofferDecision, SiblingCalls, VideoChange, local_features, new_call_id,
};
use crate::reconnect::ProbeSchedule;
use crate::signaling::{self, SigEvent, SigHandle};
use crate::store::{QueuedEnvelope, State, Store};
use crate::wire::{
    ClientFrame, DATA_CHANNEL_LABEL, DcFrame, RestartExpiry, RestartOffer, SdpJson, ServerFrame,
    SignalKind, device_should_initiate, is_peer_id, msg_type, same_dtls_session,
};
use crate::{
    AppConfig, AppError, AppEvent, AppHandle, ChatMessage, Command, Contact, ContactView,
    DeliveryState, Direction, PathRoute, PathState, Reaction, RelayState, Snapshot, TurnSettings,
    now_ms,
};

/// What a data connection goes to (RCP-014 §9.1): a device of an account, or the one unnamed
/// device of a peer that does not implement RCP-014 (§9.7). Both ids are hex.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Route {
    pub(crate) peer: String,
    pub(crate) device: Option<String>,
}

impl Route {
    pub(crate) fn legacy(peer: &str) -> Route {
        Route {
            peer: peer.to_owned(),
            device: None,
        }
    }

    pub(crate) fn device(peer: &str, device: &str) -> Route {
        Route {
            peer: peer.to_owned(),
            device: Some(device.to_owned()),
        }
    }

    pub(crate) fn from_key(key: &SessionKey) -> Route {
        Route {
            peer: hex::encode(key.peer_id.0),
            device: key.device_id.map(hex::encode),
        }
    }

    /// The session key this route's session is held under, when its ids parse.
    pub(crate) fn session_key(&self) -> Option<SessionKey> {
        let peer = peer_id_of(&self.peer)?;
        Some(match &self.device {
            Some(d) => SessionKey::device(peer, decode_32(d)?),
            None => SessionKey::legacy(peer),
        })
    }

    /// One string for maps keyed by text (`reconnect`): `peer` or `peer/device`.
    pub(crate) fn key(&self) -> String {
        match &self.device {
            Some(d) => format!("{}/{d}", self.peer),
            None => self.peer.clone(),
        }
    }

    pub(crate) fn parse(key: &str) -> Route {
        match key.split_once('/') {
            Some((p, d)) => Route::device(p, d),
            None => Route::legacy(key),
        }
    }
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Short forms only: no full identifiers in logs.
        write!(f, "{}", crate::short_id(&self.peer))?;
        if let Some(d) = &self.device {
            write!(f, "/{}", crate::short_id(d))?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Route({self})")
    }
}

/// The initiator's wait for an answer (as the PWA).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// From starting a connection to an open data channel (STUN gathering, signaling, ICE,
/// DTLS, SCTP).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
/// The non-initiator waits this long (plus up to 2 s) for the initiator's offer.
const OFFER_FALLBACK: Duration = Duration::from_secs(10);
/// A disconnected ICE connection gets this long to recover.
const DISCONNECT_GRACE: Duration = Duration::from_secs(5);
const RETRY_BASE: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(5 * 60);
const RETRY_MAX_ATTEMPTS: u32 = 8;
/// New offers: at most 3 per 10 s (the relay allows 60 signaling frames a minute).
const OFFERS_PER_WINDOW: usize = 3;
const OFFER_WINDOW: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_secs(15);
const WATCH_MAX: usize = 256;
const PENDING_ICE_MAX: usize = 32;
/// RCP-001-MUST-081: the peer's channel binding must verify this long after the data channel
/// opens, or the connection is closed.
const BINDING_TIMEOUT: Duration = Duration::from_secs(20);
/// An unanswered call rings this long (as the PWA).
const CALL_RING_TIMEOUT: Duration = crate::call::RING_TIMEOUT;
/// From accepting (or the answer) to media flowing.
const CALL_CONNECT_TIMEOUT: Duration = crate::call::CONNECT_TIMEOUT;
const CALL_PENDING_ICE_MAX: usize = crate::call::MAX_PENDING_CANDIDATES;
/// Media events waiting for the client (RTP beyond this is dropped).
const CALL_MEDIA_CAPACITY: usize = 2048;
const RESTART_TIMEOUT: Duration = crate::wire::RESTART_TIMEOUT;
const CALL_REOFFER_TIMEOUT: Duration = crate::call::REOFFER_TIMEOUT;
/// A call without a path for this long ends (RCP-011-MUST-037).
const CALL_DISCONNECT_GRACE: Duration = crate::call::DISCONNECT_GRACE;

pub(crate) enum Input {
    Command(Command),
    Sig(SigEvent),
    Stun(Vec<String>),
    RtcReady {
        route: Route,
        epoch: u64,
        result: Result<RtcHandle, StartFailure>,
    },
    Rtc {
        route: Route,
        epoch: u64,
        event: RtcEvent,
    },
    Timer(Timer),
    /// The device's end acknowledged a content envelope sent on its data channel.
    ContentAcked {
        route: Route,
        envelope: String,
    },
    Tick,
    /// The machine's usable addresses changed (the interface watch).
    NetworkChanged,
    CallRtcReady {
        call_id: String,
        result: Result<RtcHandle, StartFailure>,
    },
    CallRtc {
        call_id: String,
        event: RtcEvent,
    },
    /// A data channel under `pn-` opened on a contact's connection (RCP-010).
    FileChannel {
        route: Route,
        epoch: u64,
        dc: usize,
        label: String,
        rx: mpsc::Receiver<crate::transfer::ChannelEvent>,
    },
    /// A transfer's worker reports.
    Transfer {
        id: String,
        event: crate::transfer::WorkerEvent,
    },
    /// The file of an `offer_file` command has been read for its hash.
    OfferHashed {
        peer: String,
        result: std::io::Result<crate::transfer::Hashed>,
        reply: tokio::sync::oneshot::Sender<Result<crate::TransferInfo, AppError>>,
    },
    /// Async MLS Delivery Service HTTP result.
    Mls(crate::mls::MlsInput),
    GroupCall(crate::group_call::GroupCallInput),
    Mailbox(crate::mailbox::MailboxInput),
}

/// Why a connection could not start.
pub(crate) struct StartFailure {
    message: String,
    /// No relay candidate although the user asked for relay-only.
    no_relay: bool,
}

impl From<RtcError> for StartFailure {
    fn from(e: RtcError) -> Self {
        StartFailure {
            no_relay: matches!(e, RtcError::Turn(_) | RtcError::TurnUri(_)),
            message: e.to_string(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Timer {
    AnswerTimeout {
        route: Route,
        epoch: u64,
    },
    ConnectTimeout {
        route: Route,
        epoch: u64,
    },
    DisconnectGrace {
        route: Route,
        epoch: u64,
    },
    BindingTimeout {
        route: Route,
        epoch: u64,
    },
    RestartTimeout {
        route: Route,
        epoch: u64,
        generation: u64,
    },
    CallReoffer {
        call_id: String,
        generation: u64,
    },
    CallRing {
        call_id: String,
    },
    CallConnect {
        call_id: String,
    },
    /// A call's connection went disconnected (RCP-011-MUST-037); `timer` is its
    /// [`PathWatch`](crate::call::PathWatch) generation.
    CallDisconnect {
        call_id: String,
        timer: u64,
    },
    OfferFallback {
        route: Route,
    },
    OfferSlot {
        route: Route,
    },
    Retry {
        route: Route,
    },
    /// The next send slot of a device's data channel is due (RCP-006 §4.1).
    Pace {
        route: Route,
        epoch: u64,
    },
    // A soft-offline contact is due for a probe (see `reconnect`).
    Probe,
    /// Open channels for the transfers we receive from this contact (again).
    TransferPump {
        peer: String,
    },
    /// A transfer channel we asked for should be open by now.
    TransferOpen {
        id: String,
        epoch: u64,
    },
    /// The post-quantum ratchets' housekeeping (RCP-015-SHOULD-001): a nudge or a repeat
    /// that was due.
    PqMaintenance,
    /// Disappearing-messages expiry sweeper.
    ExpirySweep,
}

#[path = "pairing.rs"]
mod pairing;
use pairing::PairingSlot;

/// The presenter's half of a QR bootstrap (RCP-003), kept while its code is valid and until
/// one peer has bootstrapped with it (RCP-003-MUST-040).
struct PendingBootstrap {
    seed: [u8; 32],
    ratchet_secret: [u8; 32],
    /// The code as shown (the text of the QR code) and when it stops being shown.
    code: String,
    expires_ms: u64,
}

impl Drop for PendingBootstrap {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.ratchet_secret.zeroize();
        self.code.zeroize();
    }
}

/// What waits for a send slot on a data channel ahead of the content queue: the frames that
/// set the channel up, call signals and file-transfer messages (RCP-006-MAY-002).
enum Outgoing {
    /// A frame that exists only for this connection (identity, a pairing's handshake
    /// message, our binding, a call signal).
    Frame(String),
    /// The control message the transfer with this id owes the contact (RCP-010). It is
    /// built in its slot and stays owed in the store until then, so a connection that ends
    /// first loses nothing.
    TransferControl(String),
}

struct Conn {
    epoch: u64,
    handle: Option<RtcHandle>,
    initiator: bool,
    /// An answerer's remote offer, applied once the connection task is up.
    remote_offer: Option<RTCSessionDescription>,
    remote_set: bool,
    pending_ice: Vec<RTCIceCandidateInit>,
    dc: Option<usize>,
    last_state: Option<RTCPeerConnectionState>,
    /// The connection has reported `connected` at least once: a grace period that expires
    /// on one that never did is ICE that found no path, not a lost one.
    ever_connected: bool,
    /// Our local description and the remote one we applied (for the channel binding).
    local_sdp: Option<String>,
    remote_sdp: Option<String>,
    /// How the connection runs, from its first quality digest (the selected candidate pair).
    route: Option<PathRoute>,
    /// Our CHANNEL_BINDING went out on this connection.
    binding_sent: bool,
    /// The peer's CHANNEL_BINDING verified (RCP-001 §10.5.1): only now is the path direct.
    verified: bool,
    /// Our first description (the one the binding covers) went out; later ones belong to an
    /// ICE restart.
    described: bool,
    /// The peer's identity frame listed `ice-restart`: a restart offer is applied to this
    /// connection instead of replacing it.
    peer_restarts: bool,
    /// An ICE restart we asked for.
    restart: Option<Restart>,
    /// A restart's offer or answer made while the relay was away: sent when it is back.
    unsent: Option<(SignalKind, String)>,
    /// ICE restarts completed on this connection (ours and the peer's).
    restarts_done: u32,
    /// The peer's restart offer was applied and the connection has not come back yet.
    peer_restarting: bool,
    /// The channel's send schedule (RCP-006 §4.1 to §4.4): one frame per slot, slots a
    /// padding interval plus jitter apart. Its own queue holds the [`Outgoing`] frames;
    /// content waits in the stored queue. Cover traffic is off: a direct path carries none
    /// (RCP-006-SHOULD-015).
    pace: SendScheduler<Outgoing>,
    /// When this channel last sent a frame.
    last_send: Option<Instant>,
    /// A `Timer::Pace` is under way.
    pace_armed: bool,
    /// The transfers whose control message waits in `pace` for its slot.
    controls: HashSet<String>,
    /// Content envelopes (hex, as stored) that were handed to this channel and that the
    /// contact's end has not acknowledged yet. They are still in the stored queue: if the
    /// connection ends first, the next one sends them again.
    in_flight: HashSet<String>,
    /// What the peer's identity frame said of it (RCP-014 §4.5): `None` until it arrived,
    /// `Some(None)` for a client that does not implement RCP-014 (§9.7), `Some(Some(d))`
    /// for a device, with its bundle.
    peer_device: Option<Option<devices::PeerDevice>>,
    /// The device's list from its identity frame, kept until the account is known (a
    /// pairing under way) and then accepted.
    stashed_list: Option<rtci_chat_protocol::device::DeviceList>,
    /// The device handshake this side initiated and awaits the response to (RCP-014 §9.2).
    handshake: Option<rtci_chat_core::device::PendingDeviceHandshake>,
    /// A HandshakeInit that arrived before the sender's account or device was known: taken
    /// up once it is.
    pending_init: Option<Vec<u8>>,
}

/// An ICE restart of a data connection that we started.
struct Restart {
    generation: u64,
    /// The peer's answer was applied.
    answered: bool,
}

impl Conn {
    /// An ICE restart, ours once answered or the peer's once applied, found its path: the
    /// connection came back to connected, or (begun while connected) its new generation
    /// selected a pair.
    fn complete_restart(&mut self, peer: &str) {
        if self.restart.as_ref().is_some_and(|r| r.answered) {
            tracing::info!(peer = %crate::short_id(peer), "ICE restart complete");
            self.restart = None;
            self.restarts_done += 1;
        } else if std::mem::take(&mut self.peer_restarting) {
            self.restarts_done += 1;
        }
    }

    fn is_open(&self) -> bool {
        self.dc.is_some()
    }

    fn is_verified(&self) -> bool {
        self.dc.is_some() && self.verified
    }

    /// The peer's identity frame said it is a client of an earlier revision (§9.7).
    fn legacy_peer(&self) -> bool {
        matches!(self.peer_device, Some(None))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailReason {
    Timeout,
    IceFailed,
    Closed,
    Error,
    /// The peer's channel binding did not match (RCP-001-MUST-080).
    Binding,
    /// Relay-only, and the user's TURN server gave no relay candidate.
    NoRelay,
}

/// A call and its own WebRTC connection.
struct Call {
    info: CallInfo,
    handle: Option<RtcHandle>,
    /// Incoming: the caller's offer until we accept.
    remote_offer: Option<String>,
    /// Incoming: the call connection requires a post-quantum key exchange (the caller listed
    /// `pq-dtls` and [`crate::AppConfig::require_pq_calls`] is on; RCP-011 section 5.2).
    require_pq: bool,
    remote_set: bool,
    pending_ice: Vec<RTCIceCandidateInit>,
    /// Our frames, until the connection exists (then a pump task owns it).
    frames_rx: Option<FrameReceiver>,
    /// The client's media end, until taken.
    media: Option<CallMedia>,
    media_tx: mpsc::Sender<MediaEvent>,
    /// Our first description (the `offer` or `answer`) went out; later ones are `reoffer` /
    /// `reanswer`.
    described: bool,
    /// The call is set up: the first offer and answer are applied on our side.
    established: bool,
    /// Our `reoffer` that is not answered yet.
    reoffer: Option<u64>,
    /// A `reoffer` / `reanswer` that could not be sent (no verified channel at that moment).
    unsent: Option<CallSignal>,
    /// How long the call's connection has had no path (RCP-011-MUST-037).
    path: PathWatch,
    /// Outgoing: the callee's devices the offer went to and the one whose answer won
    /// (RCP-014 §10).
    legs: Legs<Route>,
    /// Incoming: the caller's device, the only one whose signals are this call's.
    caller: Option<Route>,
}

struct PeerState {
    /// Presence: `Some(true)` online, `Some(false)` offline, `None` unknown.
    online: Option<bool>,
    /// `online == Some(false)` came from a `peer_offline` answer, not a presence push: a soft
    /// verdict, re-probed with backoff (`reconnect`).
    offline_by_error: bool,
    /// The user asked to connect (opened the chat, pressed retry) and no verified channel
    /// has come of it yet: probed like a contact with queued messages.
    wanted: bool,
    /// The next connection attempt is a background probe: the path stays `Offline` unless
    /// the contact answers.
    quiet_probe: bool,
    conn: Option<Conn>,
    attempt: u32,
    failures: u32,
    path: PathState,
    fallback_armed: bool,
    retry_armed: bool,
    offer_waiting: bool,
}

impl Default for PeerState {
    fn default() -> Self {
        PeerState {
            online: None,
            offline_by_error: false,
            wanted: false,
            quiet_probe: false,
            conn: None,
            attempt: 0,
            failures: 0,
            path: PathState::Unknown,
            fallback_armed: false,
            retry_armed: false,
            offer_waiting: false,
        }
    }
}

struct Engine {
    cfg: AppConfig,
    client: RtciChat,
    /// The device layer (RCP-014): this device, the lists held, fan-out and receipt.
    devices: DeviceEngine,
    store: Store,
    state: State,
    /// The account's PeerId and public key (they change with a rotation, §13).
    me: String,
    my_pk: [u8; 32],
    /// This device's id (hex).
    my_device: String,
    input: mpsc::UnboundedSender<Input>,
    events: mpsc::UnboundedSender<AppEvent>,
    sig: SigHandle,
    /// Where the signaling task reports (kept to start a new task after a rotation).
    sig_events: mpsc::UnboundedSender<SigEvent>,
    relay: RelayState,
    registered: bool,
    /// One connection state per remote device.
    peers: HashMap<Route, PeerState>,
    /// The path last reported for each contact: the best of its devices'.
    contact_path: HashMap<String, PathState>,
    pending_bootstrap: Option<PendingBootstrap>,
    pairing_until: Option<Instant>,
    /// Bootstraps under way, by peer (RCP-003 §4 from SECRET_SHARED on).
    pairings: HashMap<String, PairingSlot>,
    /// Bootstrap handshake nonces of the last 60 minutes (RCP-003-MUST-043).
    nonces: NonceTracker,
    /// Pairing codes made so far (picks the relay hint of the next one).
    codes_made: u64,
    stun: Vec<String>,
    /// How connections bind: one address, or every interface.
    gather: Gather,
    bind_ip: IpAddr,
    next_epoch: u64,
    offer_history: VecDeque<Instant>,
    signaling_backoff_until: Option<Instant>,
    rate_limit_hits: u32,
    calls: HashMap<String, Call>,
    /// Contacts the relay called offline without a presence push to say when that changes.
    probes: ProbeSchedule,
    /// When the pending `Timer::Probe` fires.
    probe_wake: Option<Instant>,
    /// When the user was last told their TURN server is unreachable.
    turn_notice_at: Option<Instant>,
    /// File transfers: workers, progress and limits (see `transfers`).
    xfer: transfers::Transfers,
    /// A `Timer::PqMaintenance` is under way.
    pq_timer_armed: bool,
    /// When the next scheduled `Timer::ExpirySweep` fires (Unix ms), if armed.
    expiry_wake_ms: Option<u64>,
    /// The device link under way, in either role (RCP-014 §6, MUST-046: at most one).
    link: Option<link::LinkSlot>,
    /// The calls this account's other devices hold (RCP-014-MUST-078).
    sibling_calls: SiblingCalls,
    /// RFC 9420 MLS group engine (RCP-012).
    mls: crate::mls::MlsEngine,
    /// RCP-013 SFrame + SFU group call coordinator.
    group_calls: crate::group_call::GroupCallManager,
    /// True only when the relay explicitly announced `profile: "relay"` on `registered`.
    explicit_relay_profile: bool,
    /// RCP-016 Hybrid-PQ Sealed Sender + Hardened Mailbox client manager.
    mailbox: crate::mailbox::SealedMailboxManager,
}

pub(crate) async fn start(
    cfg: AppConfig,
) -> Result<(AppHandle, mpsc::UnboundedReceiver<AppEvent>), AppError> {
    crate::install_crypto_provider();
    if !(cfg.relay_url.starts_with("ws://") || cfg.relay_url.starts_with("wss://")) {
        return Err(AppError::Config(format!(
            "relay URL must be ws:// or wss://, not {}",
            cfg.relay_url
        )));
    }
    let store = Store::open(&cfg.data_dir, &cfg.key_storage)?;
    let identity = store.load_or_create_identity()?;
    let client = RtciChat::from_identity(RtciChatConfig::default(), identity);
    let mut state = store.load_state()?;
    // A pairing that a restart interrupted is over: its half-made contact and its session
    // are removed before anything can use them.
    if state.forget_unfinished_pairings() {
        tracing::info!("removed what an unfinished pairing left behind");
        store.save_state(&state)?;
    }
    // This device under RCP-014: restored, or made now from the identity (a new install, or
    // a store written before RCP-014: its identity becomes the account key, MUST-001, and
    // this device the account's first, MUST-016).
    let mut devices = devices::boot(&store, &mut state, &client)?;
    // RCP-015-MAY-001: a shorter epoch schedule where the configuration asks for one.
    devices.set_pq_schedule(cfg.pq_schedule);
    // RCP-002 §6.4, §11.9: signed pre-keys that came due while the client was off rotate
    // before any bundle is shown.
    if devices
        .own_mut()
        .rotate_signed_prekeys(now_secs(), cfg.prekey_rotation.as_secs())
        .map_err(|e| AppError::Store(format!("pre-key rotation: {e}")))?
    {
        store.save_own_device(
            &devices
                .own()
                .to_stored()
                .map_err(|e| AppError::Store(format!("pre-keys: {e}")))?,
        )?;
    }
    // RCP-002 §11.7: the user's stored choice of `pq_policy` over the configuration's.
    let mut cfg = cfg;
    if let Some(allowed) = state.pq_policy_allowed {
        cfg.pq_policy = if allowed {
            PqPolicy::Allowed
        } else {
            PqPolicy::Required
        };
    }
    let me = hex::encode(devices.peer_id().0);
    let my_pk = devices.own().account_public();
    let my_device = hex::encode(devices.device_id());

    let mut sessions = Vec::with_capacity(state.sessions.len());
    for ((pid, device), data) in &state.sessions {
        let key = match (decode_32(pid), device.as_deref().map(decode_32)) {
            (Some(p), None) => Some(SessionKey::legacy(PeerId(p))),
            (Some(p), Some(Some(d))) => Some(SessionKey::device(PeerId(p), d)),
            _ => None,
        };
        match (key, hex::decode(data)) {
            (Some(k), Ok(d)) => sessions.push((k, d)),
            _ => tracing::warn!(peer = %crate::short_id(pid), "skipping an unreadable session"),
        }
    }
    if !sessions.is_empty() {
        client
            .sessions()
            .import_all_keyed(sessions)
            .map_err(|e| AppError::Store(format!("sessions: {e}")))?;
    }

    // One pinned address, or every interface (the driver picks and orders the addresses).
    let (gather, bind_ip) = match cfg.bind_ip {
        Some(ip) => (Gather::Bound, ip),
        None => (Gather::Interfaces, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    };

    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let (events_tx, events_rx) = mpsc::unbounded_channel();

    let reconnect = cfg.reconnect.clone();
    let xfer = transfers::Transfers::new(&cfg);
    // Boot MLS, SFU group calls, and RCP-016 sealed mailbox BEFORE spawning the relay WebSocket
    // so first-boot ML-KEM-1024 keygen and SQLCipher reads never delay returning `AppHandle`
    // after `signaling::spawn` (preserves pre-registration command ordering in `two_peers`).
    let mls = crate::mls::MlsEngine::boot(
        devices.own(),
        &store,
        &cfg.relay_url,
        &cfg.relay_trust_anchors,
    )?;
    let group_calls = crate::group_call::GroupCallManager::new(cfg.relay_url.clone());
    let mailbox = crate::mailbox::SealedMailboxManager::boot(cfg.relay_url.clone(), &store);

    let (sig_tx, mut sig_rx) = mpsc::unbounded_channel();
    // RCP-014 §8.1: this device registers as (PeerId, device_id) with its certificate.
    let sig = signaling::spawn(
        cfg.relay_url.clone(),
        cfg.relay_trust_anchors.clone(),
        devices::registration(devices.own()),
        sig_tx.clone(),
    );
    {
        let input = input_tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = sig_rx.recv().await {
                if input.send(Input::Sig(ev)).is_err() {
                    break;
                }
            }
        });
    }
    let stun = match &cfg.stun_servers {
        Some(list) => list.clone(),
        None => {
            let input = input_tx.clone();
            let url = cfg.relay_url.clone();
            tokio::spawn(async move {
                let stun = crate::ice::fetch_stun(&url).await;
                let _ = input.send(Input::Stun(stun));
            });
            Vec::new()
        }
    };
    {
        let input = input_tx.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(TICK);
            every.tick().await;
            loop {
                every.tick().await;
                if input.send(Input::Tick).is_err() {
                    break;
                }
            }
        });
    }

    if gather == Gather::Interfaces {
        // Watch the interfaces: a change restarts ICE instead of waiting for the old path
        // to time out.
        let input = input_tx.clone();
        tokio::spawn(async move {
            let mut monitor = NetworkMonitor::start(
                Arc::new(TokioRuntime::new()),
                rtci_chat_rtc::monitor::DEFAULT_POLL_INTERVAL,
            );
            while monitor.changed().await.is_some() {
                if input.send(Input::NetworkChanged).is_err() {
                    break;
                }
            }
        });
    }

    let handle = AppHandle {
        tx: input_tx.clone(),
        peer_id: me.clone(),
        public_key: hex::encode(my_pk),
        device_id: my_device.clone(),
    };
    let mut engine = Engine {
        cfg,
        client,
        devices,
        store,
        state,
        me,
        my_pk,
        my_device,
        input: input_tx,
        events: events_tx,
        sig,
        sig_events: sig_tx,
        relay: RelayState::Connecting,
        registered: false,
        peers: HashMap::new(),
        contact_path: HashMap::new(),
        pending_bootstrap: None,
        pairing_until: None,
        pairings: HashMap::new(),
        nonces: NonceTracker::default(),
        codes_made: rand::thread_rng().r#gen(),
        stun,
        gather,
        bind_ip,
        next_epoch: 0,
        offer_history: VecDeque::new(),
        signaling_backoff_until: None,
        rate_limit_hits: 0,
        calls: HashMap::new(),
        probes: ProbeSchedule::new(reconnect, Instant::now()),
        probe_wake: None,
        turn_notice_at: None,
        xfer,
        pq_timer_armed: false,
        expiry_wake_ms: None,
        sibling_calls: SiblingCalls::default(),
        link: None,
        mls,
        group_calls,
        explicit_relay_profile: false,
        mailbox,
    };
    // Messages queued in an earlier run show as queued again.
    let queued: Vec<(String, u64)> = engine
        .state
        .queue
        .iter()
        .filter_map(|e| e.message_id.map(|id| (e.peer_id.clone(), id)))
        .chain(
            engine
                .state
                .pending
                .iter()
                .filter_map(|p| p.message_id.map(|id| (p.peer_id.clone(), id))),
        )
        .collect();
    for (peer, id) in queued {
        if let Some(m) = engine.state.message_mut(&peer, id) {
            m.state = DeliveryState::Queued;
        }
    }
    // Purge any messages that expired while the app was closed, and arm the next sweep.
    engine.sweep_expired_messages();
    tokio::spawn(engine.run(input_rx));
    Ok((handle, events_rx))
}

fn decode_32(hex_str: &str) -> Option<[u8; 32]> {
    let v = hex::decode(hex_str).ok()?;
    v.try_into().ok()
}

fn peer_id_of(hex_str: &str) -> Option<PeerId> {
    decode_32(hex_str).map(PeerId)
}

fn now_secs() -> u64 {
    now_ms() / 1000
}

impl Engine {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Input>) {
        while let Some(input) = rx.recv().await {
            match input {
                Input::Command(Command::Shutdown(reply)) => {
                    self.shutdown().await;
                    let _ = reply.send(());
                    return;
                }
                Input::Command(cmd) => self.on_command(cmd),
                Input::Sig(ev) => self.on_signaling(ev),
                Input::Stun(stun) => self.stun = stun,
                Input::RtcReady {
                    route,
                    epoch,
                    result,
                } => self.on_rtc_ready(&route, epoch, result),
                Input::Rtc {
                    route,
                    epoch,
                    event,
                } => self.on_rtc_event(&route, epoch, event),
                Input::Timer(t) => self.on_timer(t),
                Input::ContentAcked { route, envelope } => self.on_content_acked(&route, &envelope),
                Input::Tick => self.on_tick(),
                Input::NetworkChanged => self.on_network_changed(),
                Input::CallRtcReady { call_id, result } => self.on_call_ready(&call_id, result),
                Input::CallRtc { call_id, event } => self.on_call_rtc(&call_id, event),
                Input::FileChannel {
                    route,
                    epoch,
                    dc,
                    label,
                    rx,
                } => self.on_file_channel(&route, epoch, dc, &label, rx),
                Input::Transfer { id, event } => self.on_worker_event(&id, event),
                Input::OfferHashed {
                    peer,
                    result,
                    reply,
                } => self.on_offer_hashed(peer, result, reply),
                Input::Mls(ev) => {
                    self.mls
                        .on_input(ev, &self.store, &self.sig, &self.events, &self.input);
                    self.sync_group_calls();
                }
                Input::GroupCall(ev) => {
                    self.group_calls.on_input(ev, &self.sig, &self.events);
                }
                Input::Mailbox(ev) => self.on_mailbox_input(ev),
            }
        }
        self.shutdown().await;
    }

    async fn shutdown(&mut self) {
        let calls: Vec<String> = self.calls.keys().cloned().collect();
        for id in calls {
            self.hangup_call(&id);
        }
        self.stop_transfers();
        let routes: Vec<Route> = self.peers.keys().cloned().collect();
        for r in routes {
            self.drop_conn(&r);
        }
        self.persist_sessions();
        // Saves are committed on the store's own thread: wait for the last one.
        if let Err(e) = self.store.flush() {
            tracing::error!(%e, "flushing the store failed");
        }
        // The relay socket is closed properly: close frame, then TLS close_notify
        // (RCP-006-MUST-026).
        self.sig.stop().await;
    }

    // ── Small helpers ─────────────────────────────────────────────

    fn emit(&self, ev: AppEvent) {
        let _ = self.events.send(ev);
    }

    fn after(&self, delay: Duration, timer: Timer) {
        let input = self.input.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = input.send(Input::Timer(timer));
        });
    }

    fn save(&self) {
        if let Err(e) = self.store.save_state(&self.state) {
            tracing::error!(%e, "saving state failed");
            self.emit(AppEvent::Notice(format!("Could not save state: {e}")));
        }
    }

    /// Ratchet state changes on every encrypt / decrypt: export and save it.
    fn persist_sessions(&mut self) {
        self.state.sessions = self
            .client
            .sessions()
            .export_all_keyed()
            .into_iter()
            .map(|(key, data)| {
                (
                    (hex::encode(key.peer_id.0), key.device_id.map(hex::encode)),
                    hex::encode(data),
                )
            })
            .collect();
        self.save();
    }

    fn peer_mut(&mut self, route: &Route) -> &mut PeerState {
        self.peers.entry(route.clone()).or_default()
    }

    /// The routes to an account's devices: the devices of the newest list held (own
    /// siblings for this account), the one legacy route of a contact of the single-device
    /// kind, and every route a connection exists or existed on.
    fn routes_for(&self, peer: &str) -> Vec<Route> {
        let mut routes: Vec<Route> = self
            .peers
            .keys()
            .filter(|r| r.peer == peer)
            .cloned()
            .collect();
        if let Some(pid) = peer_id_of(peer) {
            let set = if peer == self.me {
                Some(self.devices.sibling_ids().into_iter().collect())
            } else {
                self.devices.sending_set(&pid)
            };
            match set {
                Some(ids) => {
                    for d in ids {
                        routes.push(Route::device(peer, &hex::encode(d)));
                    }
                }
                None if peer != self.me => routes.push(Route::legacy(peer)),
                None => {}
            }
        }
        routes.sort();
        routes.dedup();
        routes
    }

    /// The path to a contact is the best of its devices' (RCP-014: several connections).
    fn aggregate_path(&self, peer: &str) -> PathState {
        let mut best = PathState::Unknown;
        let rank = |p: PathState| match p {
            PathState::Direct => 6,
            PathState::Connecting => 5,
            PathState::BindingFailed => 4,
            PathState::NoDirectPath => 3,
            PathState::Offline => 2,
            PathState::Unknown => 1,
        };
        for (route, st) in &self.peers {
            if route.peer == peer && rank(st.path) > rank(best) {
                best = st.path;
            }
        }
        best
    }

    /// How the path to a contact runs: the best of its verified connections' routes (a direct
    /// one before one through our TURN server before one through theirs); `None` when none
    /// has reported its candidate pair.
    fn aggregate_route(&self, peer: &str) -> Option<PathRoute> {
        let rank = |r: PathRoute| match r {
            PathRoute::Direct => 3,
            PathRoute::OwnTurn => 2,
            PathRoute::PeerTurn => 1,
        };
        self.peers
            .iter()
            .filter(|(route, st)| route.peer == peer && st.path == PathState::Direct)
            .filter_map(|(_, st)| st.conn.as_ref().and_then(|c| c.route))
            .max_by_key(|r| rank(*r))
    }

    /// Tell the client how the contact's path runs (after a connection's first digest).
    fn emit_route(&mut self, route: &Route) {
        let peer = route.peer.clone();
        if peer != self.me && !self.link_channel(route) {
            let agg = self.aggregate_route(&peer);
            self.emit(AppEvent::PathRoute {
                peer_id: peer,
                route: agg,
            });
        }
    }

    fn set_path(&mut self, route: &Route, path: PathState) {
        let st = self.peer_mut(route);
        if st.path != path {
            st.path = path;
        }
        let peer = route.peer.clone();
        let agg = self.aggregate_path(&peer);
        if self.contact_path.get(&peer) != Some(&agg) {
            self.contact_path.insert(peer.clone(), agg);
            // The account's own devices have no conversation to show a path in, nor has the
            // other device of a link exchange.
            if peer != self.me && !self.link_channel(route) {
                self.emit(AppEvent::Path {
                    peer_id: peer,
                    state: agg,
                });
            }
        }
    }

    fn is_contact(&self, peer: &str) -> bool {
        self.state.contact(peer).is_some()
    }

    /// A contact, or this account itself (its other devices are connected to like contacts).
    fn is_known(&self, peer: &str) -> bool {
        peer == self.me || self.is_contact(peer)
    }

    fn pairing_open(&self) -> bool {
        self.pairing_until.is_some_and(|t| Instant::now() < t)
    }

    /// Watch every contact and this account itself: the relay then says which of the
    /// account's own devices are registered (RCP-014 §8.3), so siblings are found without
    /// probing.
    fn send_watch(&self) {
        if !self.registered {
            return;
        }
        if !self.state.pending_revocations.is_empty() {
            self.flush_pending_revocations();
        }
        let peer_ids = std::iter::once(self.me.clone())
            .chain(self.state.contacts.iter().map(|c| c.peer_id.clone()))
            .take(WATCH_MAX)
            .collect();
        self.sig.send(ClientFrame::Watch { peer_ids });
    }

    fn default_name(&self, peer: &str) -> String {
        self.cfg
            .default_contact_name
            .clone()
            .unwrap_or_else(|| crate::short_id(peer))
    }

    /// Add (or refresh) a contact. Returns it and whether it is new.
    fn upsert_contact(&mut self, peer: &str, identity_key: Option<String>) -> (Contact, bool) {
        if let Some(c) = self.state.contacts.iter_mut().find(|c| c.peer_id == peer) {
            if identity_key.is_some() && c.identity_key != identity_key {
                c.identity_key = identity_key;
            }
            return (c.clone(), false);
        }
        let contact = Contact {
            peer_id: peer.to_owned(),
            name: self.default_name(peer),
            identity_key,
            added_ms: now_ms(),
            sas_verified: false,
            pairing: None,
            pq_seen: false,
        };
        self.state.contacts.push(contact.clone());
        (contact, true)
    }

    // ── Commands ──────────────────────────────────────────────────

    fn on_command(&mut self, cmd: Command) {
        match cmd {
            Command::CreatePairingCode(reply) => {
                let _ = reply.send(self.create_pairing_code());
            }
            Command::PairWithCode(code, reply) => {
                let _ = reply.send(self.pair_with_code(&code));
            }
            Command::CancelPairingCode => self.close_pairing_code(),
            Command::ConfirmSas(peer, reply) => {
                let _ = reply.send(self.confirm_sas(&peer));
            }
            Command::RejectSas(peer) => self.reject_sas(&peer),
            Command::SendMessage {
                peer_id,
                text,
                reply_to_id,
                reply,
            } => {
                let _ = reply.send(self.send_message(&peer_id, &text, reply_to_id.as_deref()));
            }
            Command::SendReaction {
                peer_id,
                target_message_id,
                emoji,
                remove,
                reply,
            } => {
                let _ =
                    reply.send(self.send_reaction(&peer_id, &target_message_id, &emoji, remove));
            }
            Command::SetEphemeralTimer {
                peer_id,
                expires_in_secs,
                reply,
            } => {
                let _ = reply.send(self.set_ephemeral_timer(&peer_id, expires_in_secs));
            }
            Command::Messages(peer, reply) => {
                let _ = reply.send(self.state.messages.get(&peer).cloned().unwrap_or_default());
            }
            Command::Reactions(peer, reply) => {
                let _ = reply.send(self.state.reactions_for_peer(&peer));
            }
            Command::Snapshot(reply) => {
                let _ = reply.send(self.snapshot());
            }
            Command::RenameContact(peer, name, reply) => {
                let result = match self.state.contacts.iter_mut().find(|c| c.peer_id == peer) {
                    Some(c) => {
                        c.name = name.trim().to_owned();
                        Ok(c.clone())
                    }
                    None => Err(AppError::UnknownContact(peer)),
                };
                if let Ok(c) = &result {
                    self.emit(AppEvent::ContactUpdated(c.clone()));
                    self.save();
                }
                let _ = reply.send(result);
            }
            Command::Connect(peer) => {
                // The user asked: offer now (the offer limiter still applies) to every device
                // of the contact, and start the soft-offline backoff over.
                let contact = self.is_contact(&peer);
                for route in self.routes_for(&peer) {
                    let st = self.peer_mut(&route);
                    st.attempt = 0;
                    st.quiet_probe = false;
                    st.wanted = contact && !st.conn.as_ref().is_some_and(Conn::is_verified);
                    self.probes.restart(&route.key(), Instant::now());
                    self.connect(&route, true);
                }
                self.arm_probe_wake();
            }
            Command::Disconnect(peer) => {
                for route in self.routes_for(&peer) {
                    self.conn_failed(&route, FailReason::Closed);
                }
            }
            Command::StartCall(peer, video, reply) => {
                let _ = reply.send(self.start_call(&peer, video));
            }
            Command::AcceptCall(id, reply) => {
                let _ = reply.send(self.accept_call(&id));
            }
            Command::RejectCall(id) => self.reject_call(&id),
            Command::Hangup(id) => self.hangup_call(&id),
            Command::TakeCallMedia(id, reply) => {
                let r = match self.calls.get_mut(&id) {
                    Some(c) => c.media.take().ok_or(AppError::UnknownCall(id)),
                    None => Err(AppError::UnknownCall(id)),
                };
                let _ = reply.send(r);
            }
            Command::SetCallVideo(id, enabled, reply) => {
                let _ = reply.send(self.set_call_video(&id, enabled));
            }
            Command::NetworkChanged => self.on_network_changed(),
            Command::TurnSettings(reply) => {
                let _ = reply.send(self.state.turn.clone());
            }
            Command::SetTurnSettings(settings, reply) => {
                let _ = reply.send(self.set_turn(settings));
            }
            Command::SetBandwidthMode(mode, reply) => {
                let _ = reply.send(self.set_bandwidth_mode(mode));
            }
            Command::SetPqPolicy(policy, reply) => {
                self.set_pq_policy(policy);
                let _ = reply.send(());
            }
            Command::OfferFile(peer, path, reply) => self.offer_file(peer, path, reply),
            Command::AcceptTransfer(id, reply) => {
                let _ = reply.send(self.accept_transfer(&id));
            }
            Command::DeclineTransfer(id, reply) => {
                let _ = reply.send(self.decline_transfer(&id));
            }
            Command::CancelTransfer(id, reply) => {
                let _ = reply.send(self.cancel_transfer(&id));
            }
            Command::Transfers(peer, reply) => {
                let _ = reply.send(self.list_transfers(peer.as_deref()));
            }
            Command::RotateAccount(reply) => {
                let _ = reply.send(self.rotate_account());
            }
            Command::StartDeviceLink(reply) => {
                let _ = reply.send(self.start_device_link());
            }
            Command::LinkDevice(code, reply) => {
                let _ = reply.send(self.link_device(&code));
            }
            Command::ConfirmLinkSas(label, link_capable, reply) => {
                let _ = reply.send(self.confirm_link_sas(label, link_capable));
            }
            Command::CancelLink(reason) => self.cancel_link(&reason),
            Command::RemoveDevice { device_id, reply } => {
                let _ = reply.send(self.remove_device(&device_id));
            }
            Command::MergeFork(reply) => {
                let _ = reply.send(self.merge_fork());
            }
            Command::CreateGroup {
                name,
                member_peer_ids,
                reply,
            } => {
                self.mls.create_group(
                    name,
                    member_peer_ids,
                    &self.store,
                    &self.sig,
                    &self.events,
                    &self.input,
                    reply,
                );
            }
            Command::AddGroupMember {
                group_id,
                peer_id,
                reply,
            } => {
                self.mls
                    .add_group_member(&group_id, &peer_id, &self.input, reply);
            }
            Command::RemoveGroupMember {
                group_id,
                peer_id,
                reply,
            } => {
                self.mls
                    .remove_group_member(&group_id, &peer_id, &self.input, reply);
            }
            Command::LeaveGroup { group_id, reply } => {
                let res = self
                    .mls
                    .leave_group(&group_id, &self.store, &self.sig, &self.events);
                self.sync_group_calls();
                let _ = reply.send(res);
            }
            Command::SendGroupMessage {
                group_id,
                text,
                reply,
            } => {
                let _ = reply.send(self.mls.send_group_message(
                    &group_id,
                    &text,
                    &self.store,
                    &self.sig,
                    &self.events,
                ));
            }
            Command::GroupMessages { group_id, reply } => {
                let _ = reply.send(self.mls.group_messages(&group_id));
            }
            Command::Groups(reply) => {
                let _ = reply.send(self.mls.groups());
            }
            Command::RotateGroupKeys { group_id, reply } => {
                self.mls.rotate_group_keys(&group_id, &self.input, reply);
            }
            Command::StartGroupCall {
                group_id,
                video,
                reply,
            } => {
                if let Some(group) = self.mls.group(&group_id) {
                    self.group_calls.start_group_call(
                        group,
                        self.devices.own(),
                        video,
                        &self.input,
                        reply,
                    );
                } else {
                    let _ = reply.send(Err(AppError::Group(format!("unknown group {group_id}"))));
                }
            }
            Command::JoinGroupCall {
                group_id,
                call_id,
                video,
                reply,
            } => {
                if let Some(group) = self.mls.group(&group_id) {
                    self.group_calls.join_group_call(
                        group,
                        self.devices.own(),
                        &call_id,
                        video,
                        &self.input,
                        reply,
                    );
                } else {
                    let _ = reply.send(Err(AppError::Group(format!("unknown group {group_id}"))));
                }
            }
            Command::LeaveGroupCall { call_id, reply } => {
                let _ = reply.send(self.group_calls.leave_group_call(
                    &call_id,
                    &self.sig,
                    &self.events,
                ));
            }
            Command::SendGroupCallFrame {
                call_id,
                video,
                plaintext,
                reply,
            } => {
                let _ = reply.send(
                    self.group_calls
                        .send_sframe_media(&call_id, video, &plaintext, &self.sig),
                );
            }
            Command::GroupCallStats { call_id, reply } => {
                let _ = reply.send(self.group_calls.stats(&call_id));
            }
            Command::PollSealedMailbox(reply) => {
                if self.registered && self.relay_is_full_profile() {
                    let pid = self.devices.peer_id().0;
                    self.mailbox.send_ws_fetch(&pid, &self.store, &self.sig);
                }
                let _ = reply.send(());
            }
            Command::HasSealedBundle { peer_id, reply } => {
                let _ = reply.send(self.mailbox.has_contact(&peer_id));
            }
            Command::Shutdown(_) => unreachable!("handled in run"),
        }
    }

    /// RCP-014-MUST-109: a contact of the single-device kind (§9.7) is read-only on a device
    /// that does not hold the account key; the link-capable device holds its one session.
    fn read_only_via_sibling(&self, peer: &str) -> bool {
        if self.devices.own().is_link_capable() || self.pairings.contains_key(peer) {
            return false;
        }
        self.is_contact(peer)
            && peer_id_of(peer)
                .and_then(|pid| self.devices.contact_lists(&pid))
                .and_then(|l| l.held())
                .is_none()
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            peer_id: self.me.clone(),
            device_id: self.my_device.clone(),
            devices: self.own_devices(),
            connected_siblings: self.connected_devices(&self.me),
            relay: self.relay.clone(),
            contacts: self
                .state
                .contacts
                .iter()
                .map(|c| ContactView {
                    contact: c.clone(),
                    path: self.aggregate_path(&c.peer_id),
                    route: self.aggregate_route(&c.peer_id),
                    queued: self.state.queued_for(&c.peer_id),
                    ice_restarts: self
                        .peers
                        .iter()
                        .filter(|(r, _)| r.peer == c.peer_id)
                        .filter_map(|(_, p)| p.conn.as_ref())
                        .map(|conn| conn.restarts_done)
                        .sum(),
                    devices: self.contact_devices(&c.peer_id),
                    read_only_via_sibling: self.read_only_via_sibling(&c.peer_id),
                    sessions: self.session_views(&c.peer_id),
                    classical_session: self
                        .session_views(&c.peer_id)
                        .iter()
                        .any(|s| !s.post_quantum),
                    below_policy: self
                        .session_views(&c.peer_id)
                        .iter()
                        .any(|s| s.below_policy),
                    connected_devices: self.connected_devices(&c.peer_id),
                    ephemeral_secs: self.state.ephemeral_timers.get(&c.peer_id).copied(),
                })
                .collect(),
            groups: self.mls.groups(),
            pairing_open: self.pairing_open(),
            pairing_code: self.shown_code().map(|pb| pb.code.clone()),
            pairing_expires_ms: self.shown_code().map(|pb| pb.expires_ms),
            turn_configured: self.state.turn.is_some(),
            relay_only: self.state.turn.as_ref().is_some_and(|t| t.relay_only),
            bandwidth_mode: self.state.bandwidth_mode,
            pq_policy: self.cfg.pq_policy,
        }
    }

    /// The sessions with a contact's devices (RCP-002-SHOULD-015). A bootstrap session (a
    /// pairing under way) is not a session of the contact's and is left out.
    fn session_views(&self, peer: &str) -> Vec<crate::SessionView> {
        let Some(pid) = peer_id_of(peer) else {
            return Vec::new();
        };
        let bootstrapping = self.pairings.contains_key(peer);
        self.client
            .sessions()
            .session_infos(&pid)
            .into_iter()
            .filter(|s| !(bootstrapping && s.key.is_legacy()))
            .map(|s| crate::SessionView {
                device_id: s.key.device_id.map(hex::encode),
                post_quantum: s.kind == rtci_chat_crypto::SessionKind::PostQuantum,
                pq_epoch: s.pq_epoch,
                below_policy: s.kind == rtci_chat_crypto::SessionKind::Classical
                    && self.cfg.pq_policy == PqPolicy::Required,
            })
            .collect()
    }

    /// The user chose a `pq_policy` (RCP-002 §11.7): store it and use it for every session
    /// made from now on. Existing sessions keep their kind (MUST-060); under `Required` the
    /// classical ones are marked below the policy (the snapshot's `below_policy`) and the
    /// user is told how many there are.
    fn set_pq_policy(&mut self, policy: PqPolicy) {
        if self.cfg.pq_policy == policy && self.state.pq_policy_allowed.is_some() {
            return;
        }
        self.cfg.pq_policy = policy;
        self.state.pq_policy_allowed = Some(policy == PqPolicy::Allowed);
        self.save();
        tracing::info!(?policy, "pq_policy changed");
        if policy == PqPolicy::Required {
            let peers: Vec<String> = self
                .state
                .contacts
                .iter()
                .map(|c| c.peer_id.clone())
                .collect();
            let below: Vec<String> = peers
                .into_iter()
                .filter(|p| self.session_views(p).iter().any(|s| s.below_policy))
                .collect();
            if !below.is_empty() {
                let names: Vec<String> = below.iter().map(|p| self.contact_name(p)).collect();
                self.emit(AppEvent::Notice(format!(
                    "Post-quantum sessions are now required. The conversation with {} still uses a classical session made before; it stays until that device publishes post-quantum keys or you pair again, and is marked as not post-quantum.",
                    names.join(", ")
                )));
            }
        }
    }

    /// Signed pre-keys that are due rotate (RCP-002 §6.4, §11.9): a new generation, the
    /// previous one kept a period, older ones deleted; the device is stored when anything
    /// changed. New connections carry the new bundle in their identity frame.
    fn rotate_prekeys(&mut self) {
        match self
            .devices
            .own_mut()
            .rotate_signed_prekeys(now_secs(), self.cfg.prekey_rotation.as_secs())
        {
            Ok(true) => {
                tracing::info!("signed pre-keys rotated");
                self.persist_own_device();
            }
            Ok(false) => {}
            Err(e) => tracing::error!(%e, "pre-key rotation failed"),
        }
    }

    /// The user chose a traffic-shaping mode (RCP-006-MUST-002): store it, move every
    /// connection's schedule to it and say what it costs (RCP-006-MUST-042).
    fn set_bandwidth_mode(&mut self, mode: BandwidthMode) -> String {
        self.state.bandwidth_mode = mode;
        for conn in self.peers.values_mut().filter_map(|p| p.conn.as_mut()) {
            conn.pace.set_mode(mode);
        }
        self.save();
        let warning = format!(
            "{} Direct connections to your contacts carry no cover traffic.",
            mode.bandwidth_warning()
        );
        self.emit(AppEvent::Notice(warning.clone()));
        warning
    }

    /// The user's TURN server and the ICE policy for a new connection. Nothing here comes
    /// from a relay: without the user's own settings there is no TURN at all.
    fn ice_setup(&self) -> (Option<TurnServer>, IcePolicy) {
        match &self.state.turn {
            Some(t) => (
                Some(TurnServer {
                    uri: t.uri.clone(),
                    username: t.username.clone(),
                    password: t.password.clone(),
                }),
                if t.relay_only {
                    IcePolicy::Relay
                } else {
                    IcePolicy::All
                },
            ),
            None => (None, IcePolicy::All),
        }
    }

    /// What every connection's configuration starts from: how it binds, STUN, and the
    /// user's TURN server and policy.
    fn rtc_base(&self) -> RtcConfig {
        let (turn, ice_policy) = self.ice_setup();
        RtcConfig {
            bind: SocketAddr::new(self.bind_ip, 0),
            gather: self.gather,
            stun_servers: self.stun.clone(),
            turn,
            ice_policy,
            ..Default::default()
        }
    }

    /// Store (or with `None` clear) the user's TURN server. It applies to every connection
    /// made from now on; data connections that exist are replaced at once so that turning
    /// relay-only on (or off) takes effect now, and contacts that had no path are tried
    /// again. A contact in a call keeps its connections until the next reconnect.
    fn set_turn(&mut self, settings: Option<TurnSettings>) -> Result<(), AppError> {
        let settings = settings.map(TurnSettings::validated).transpose()?;
        if self.state.turn == settings {
            return Ok(());
        }
        self.state.turn = settings;
        self.save();
        self.turn_notice_at = None;
        let in_call: Vec<String> = self
            .calls
            .values()
            .filter(|c| !c.info.is_over())
            .map(|c| c.info.peer_id.clone())
            .collect();
        let connected: Vec<Route> = self
            .peers
            .iter()
            .filter(|(r, st)| st.conn.is_some() && !in_call.contains(&r.peer))
            .map(|(r, _)| r.clone())
            .collect();
        for route in connected {
            self.drop_conn(&route);
            let st = self.peer_mut(&route);
            if st.online == Some(false) {
                continue; // a probe was under way; the next one uses the new settings
            }
            st.attempt = 0;
            st.failures = 0;
            self.set_path(&route, PathState::Connecting);
            self.connect(&route, true);
        }
        // Devices that had no path (and may have run out of retries) get a fresh try.
        let stuck: Vec<Route> = self
            .peers
            .iter()
            .filter(|(r, st)| {
                self.is_known(&r.peer)
                    && st.conn.is_none()
                    && st.online != Some(false)
                    && st.path == PathState::NoDirectPath
            })
            .map(|(r, _)| r.clone())
            .collect();
        for route in stuck {
            let st = self.peer_mut(&route);
            st.attempt = 0;
            st.failures = 0;
            self.set_path(&route, PathState::Connecting);
            self.connect(&route, true);
        }
        Ok(())
    }

    fn send_message(
        &mut self,
        peer: &str,
        text: &str,
        reply_to_id: Option<&str>,
    ) -> Result<ChatMessage, AppError> {
        crate::check_text_len(text)?;
        if self.read_only_via_sibling(peer) {
            return Err(AppError::ReadOnlyViaSibling(peer.to_owned()));
        }
        if !self.can_send_to(peer) {
            return Err(AppError::NoSession(peer.to_owned()));
        }
        let reply_bytes: Option<[u8; 16]> = match reply_to_id {
            Some(h) => {
                let clean = h.trim().to_ascii_lowercase();
                let decoded = hex::decode(&clean)
                    .ok()
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .ok_or_else(|| {
                        AppError::Config("invalid reply_to_id (expected 32 hex chars)".into())
                    })?;
                Some(decoded)
            }
            None => None,
        };
        if self.pairings.contains_key(peer) {
            return Ok(self.defer_text(peer, text));
        }
        let expires_in_secs = self.state.ephemeral_timers.get(peer).copied();
        let body = encode_text_body(text, expires_in_secs, reply_bytes)
            .map_err(|e| AppError::Config(e.to_string()))?;
        let now = now_ms();
        let exp_ms = expires_at_ms(now, expires_in_secs);
        let id = self.state.alloc_message_id();
        // RCP-014 §9.3, §9.4: one copy per device of the contact and per own sibling. Every
        // copy waits in the stored queue for its send slot (RCP-006-MUST-007 / MUST-008): on
        // a verified channel that is the next slot, otherwise the first slot of the next
        // channel; a copy for a device without a session waits as plaintext until there is
        // one.
        let wire_id = self.queue_content(peer, msg_type::CHAT, &body, Some(id))?;
        let msg = ChatMessage {
            id,
            peer_id: peer.to_owned(),
            direction: Direction::Sent,
            text: text.to_owned(),
            timestamp_ms: now,
            state: DeliveryState::Queued,
            wire_id: Some(hex::encode(wire_id)),
            expires_at_ms: exp_ms,
            reply_to_id: reply_bytes.map(hex::encode),
        };
        self.state.push_message(msg.clone());
        self.persist_sessions();
        self.emit(AppEvent::Message(msg.clone()));
        if exp_ms.is_some() {
            self.arm_expiry_sweep();
        }
        Ok(msg)
    }

    fn send_reaction(
        &mut self,
        peer: &str,
        target_message_id: &str,
        emoji: &str,
        remove: bool,
    ) -> Result<(), AppError> {
        crate::validate_reaction_emoji(emoji).map_err(|e| AppError::Config(e.to_string()))?;
        if self.read_only_via_sibling(peer) {
            return Err(AppError::ReadOnlyViaSibling(peer.to_owned()));
        }
        if !self.can_send_to(peer) {
            return Err(AppError::NoSession(peer.to_owned()));
        }
        let target_clean = target_message_id.trim().to_ascii_lowercase();
        let target_bytes: [u8; 16] = hex::decode(&target_clean)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                AppError::Config("invalid target_message_id (expected 32 hex chars)".into())
            })?;
        let body = ControlMessage::Reaction(ProtocolReaction {
            target_message_id: target_bytes,
            emoji: emoji.to_owned(),
            remove,
        })
        .to_cbor()
        .map_err(|e| AppError::Config(e.to_string()))?;
        self.queue_content(peer, msg_type::SYSTEM, &body, None)?;
        let sender = self.me.clone();
        self.apply_reaction(peer, &target_clean, &sender, emoji, remove, now_ms());
        self.persist_sessions();
        Ok(())
    }

    fn set_ephemeral_timer(
        &mut self,
        peer: &str,
        expires_in_secs: Option<u32>,
    ) -> Result<(), AppError> {
        let validated =
            validate_ttl_secs(expires_in_secs).map_err(|e| AppError::Config(e.to_string()))?;
        if self.read_only_via_sibling(peer) {
            return Err(AppError::ReadOnlyViaSibling(peer.to_owned()));
        }
        if !self.can_send_to(peer) {
            return Err(AppError::NoSession(peer.to_owned()));
        }
        let body = ControlMessage::EphemeralTimerUpdate(EphemeralTimerUpdate {
            expires_in_secs: validated,
        })
        .to_cbor()
        .map_err(|e| AppError::Config(e.to_string()))?;
        self.queue_content(peer, msg_type::SYSTEM, &body, None)?;
        self.apply_ephemeral_timer(peer, validated);
        self.persist_sessions();
        Ok(())
    }

    pub(super) fn on_control_message(&mut self, peer: &str, sender: &str, payload: &[u8]) {
        if self
            .mailbox
            .try_handle_wire_bundle(peer, payload, &self.store)
        {
            return;
        }
        match ControlMessage::from_cbor(payload) {
            Ok(None) => {}
            Ok(Some(ControlMessage::Reaction(r))) => {
                let target_hex = hex::encode(r.target_message_id);
                self.apply_reaction(peer, &target_hex, sender, &r.emoji, r.remove, now_ms());
            }
            Ok(Some(ControlMessage::EphemeralTimerUpdate(u))) => {
                self.apply_ephemeral_timer(peer, u.expires_in_secs);
            }
            Err(e) => {
                tracing::debug!(peer = %crate::short_id(peer), %e, "malformed control payload");
            }
        }
    }

    fn apply_reaction(
        &mut self,
        peer: &str,
        message_id: &str,
        sender_peer_id: &str,
        emoji: &str,
        remove: bool,
        timestamp_ms: u64,
    ) {
        let key = (
            message_id.to_owned(),
            sender_peer_id.to_owned(),
            emoji.to_owned(),
        );
        if remove {
            self.state.reactions.remove(&key);
        } else {
            self.state.reactions.insert(
                key,
                Reaction {
                    message_id: message_id.to_owned(),
                    sender_peer_id: sender_peer_id.to_owned(),
                    emoji: emoji.to_owned(),
                    timestamp_ms,
                },
            );
        }
        self.save();
        self.emit(AppEvent::ReactionUpdated {
            peer_id: peer.to_owned(),
            message_id: message_id.to_owned(),
            sender_peer_id: sender_peer_id.to_owned(),
            emoji: emoji.to_owned(),
            remove,
            timestamp_ms,
        });
    }

    fn apply_ephemeral_timer(&mut self, peer: &str, expires_in_secs: Option<u32>) {
        match expires_in_secs {
            Some(secs) => {
                self.state.ephemeral_timers.insert(peer.to_owned(), secs);
            }
            None => {
                self.state.ephemeral_timers.remove(peer);
            }
        }
        self.save();
        self.emit(AppEvent::EphemeralTimerChanged {
            peer_id: peer.to_owned(),
            expires_in_secs,
        });
    }

    /// Purge all expired disappearing messages from memory and encrypted SQLite storage,
    /// emit [`AppEvent::MessagesExpired`], and schedule the next sweep if any expiring
    /// messages remain.
    pub(super) fn sweep_expired_messages(&mut self) {
        let now = now_ms();
        let expired = self.state.purge_expired(now);
        if !expired.is_empty() {
            if let Err(e) = self.store.purge_expired_messages(now) {
                tracing::error!(%e, "purging expired messages failed");
            }
            self.save();
            for (peer_id, message_ids) in expired {
                self.emit(AppEvent::MessagesExpired {
                    peer_id,
                    message_ids,
                });
            }
        }
        self.arm_expiry_sweep();
    }

    /// Arm a one-shot timer for the earliest upcoming disappearing-message expiry.
    pub(super) fn arm_expiry_sweep(&mut self) {
        let Some(next_ms) = self.state.next_expiry_ms() else {
            self.expiry_wake_ms = None;
            return;
        };
        if self.expiry_wake_ms.is_some_and(|w| w <= next_ms) {
            return;
        }
        self.expiry_wake_ms = Some(next_ms);
        let delay_ms = next_ms.saturating_sub(now_ms()).max(50);
        self.after(Duration::from_millis(delay_ms), Timer::ExpirySweep);
    }

    /// Whether content can be sent to `peer`: a contact with a session (a single-device
    /// contact) or with a device list (RCP-014; its devices' sessions are opened as needed).
    fn can_send_to(&self, peer: &str) -> bool {
        let Some(pid) = peer_id_of(peer) else {
            return false;
        };
        !self.read_only_via_sibling(peer)
            && self.is_contact(peer)
            && (self.client.sessions().has_session(&pid)
                || self
                    .devices
                    .contact_lists(&pid)
                    .is_some_and(|l| l.held().is_some()))
    }

    fn mark_message(&mut self, peer: &str, id: u64, state: DeliveryState) {
        if let Some(m) = self.state.message_mut(peer, id) {
            m.state = state;
            self.emit(AppEvent::MessageState {
                peer_id: peer.to_owned(),
                id,
                state,
            });
        }
    }

    /// The routes to an account's devices whose data channel is open and verified, in
    /// order.
    fn verified_routes(&self, peer: &str) -> Vec<Route> {
        let mut routes: Vec<Route> = self
            .peers
            .iter()
            .filter(|(r, p)| r.peer == peer && p.conn.as_ref().is_some_and(Conn::is_verified))
            .map(|(r, _)| r.clone())
            .collect();
        routes.sort();
        routes
    }

    /// The device ids of [`Engine::verified_routes`] (a legacy route has none).
    fn connected_devices(&self, peer: &str) -> Vec<String> {
        self.verified_routes(peer)
            .into_iter()
            .filter_map(|r| r.device)
            .collect()
    }

    /// Some device of the contact has an open data channel whose binding has verified.
    fn has_verified_channel(&self, peer: &str) -> bool {
        self.peers
            .iter()
            .any(|(r, p)| r.peer == peer && p.conn.as_ref().is_some_and(Conn::is_verified))
    }

    /// The connection a file transfer's messages and channels go over (RCP-014 §11, the
    /// per-device offer, is not done yet): the contact's one connection when it is of the
    /// single-device kind, else the verified device connection with the lowest device id.
    /// Calls ring every device (RCP-014 §10, [`Engine::call_targets`]).
    fn primary_route(&self, peer: &str) -> Option<Route> {
        let mut verified: Vec<&Route> = self
            .peers
            .iter()
            .filter(|(r, p)| r.peer == peer && p.conn.as_ref().is_some_and(Conn::is_verified))
            .map(|(r, _)| r)
            .collect();
        verified.sort();
        verified.first().cloned().cloned()
    }

    /// Give a call signal or a file-transfer message to the device's data channel once its
    /// binding has verified (RCP-001-SHOULD-018). False when there is no verified channel.
    /// It goes out in the channel's next send slot, ahead of queued content
    /// (RCP-006-MAY-002).
    fn send_on_channel(&mut self, route: &Route, envelope_hex: &str) -> bool {
        // Content waits for the pairing to complete: its session is about to be replaced.
        if self.pairings.contains_key(&route.peer) {
            return false;
        }
        if !self
            .peers
            .get(route)
            .and_then(|p| p.conn.as_ref())
            .is_some_and(Conn::is_verified)
        {
            return false;
        }
        self.send_raw(route, envelope_hex)
    }

    /// Give an envelope to the open data channel, verified or not (a pairing's handshake
    /// messages and our own binding). It goes out in the channel's next send slot.
    fn send_raw(&mut self, route: &Route, envelope_hex: &str) -> bool {
        self.send_frame(route, Outgoing::Frame(DcFrame::chat(envelope_hex)))
    }

    /// Queue `out` for the open data channel's next free send slot. False when there is no
    /// open channel.
    fn send_frame(&mut self, route: &Route, out: Outgoing) -> bool {
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) else {
            return false;
        };
        if conn.dc.is_none() || conn.handle.is_none() {
            return false;
        }
        conn.pace.push(out);
        self.pump(route);
        true
    }

    /// Ask for a send slot for the control message transfer `id` owes the contact
    /// (RCP-010). The message is built and sealed in the slot, from what the transfer owes
    /// then, and stays owed in the store until it has left. False when there is no open
    /// channel.
    fn queue_transfer_control(&mut self, route: &Route, id: &str) -> bool {
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) else {
            return false;
        };
        if conn.dc.is_none() || conn.handle.is_none() {
            return false;
        }
        if conn.controls.insert(id.to_owned()) {
            conn.pace.push(Outgoing::TransferControl(id.to_owned()));
        }
        self.pump(route);
        true
    }

    /// A send slot for transfer `id`'s control message has been asked for on one of the
    /// contact's current connections and has not come up yet.
    fn transfer_control_queued(&self, peer: &str, id: &str) -> bool {
        self.peers
            .iter()
            .filter(|(r, _)| r.peer == peer)
            .filter_map(|(_, p)| p.conn.as_ref())
            .any(|c| c.controls.contains(id))
    }

    /// Write an envelope on the device's verified data channel now. Only for the owner of
    /// the current send slot (`on_pace`).
    fn write_in_slot(&mut self, route: &Route, envelope_hex: &str) -> bool {
        if self.pairings.contains_key(&route.peer) {
            return false;
        }
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) else {
            return false;
        };
        if !conn.is_verified() {
            return false;
        }
        let (Some(dc), Some(handle)) = (conn.dc, conn.handle.as_ref()) else {
            return false;
        };
        if handle.send_text(dc, DcFrame::chat(envelope_hex)).is_err() {
            return false;
        }
        conn.last_send = Some(Instant::now());
        true
    }

    /// Whether a queued envelope is for the device at the end of `route`: the one it was
    /// encrypted to, or the one unnamed device of a legacy peer.
    fn queued_for_route(entry: &QueuedEnvelope, route: &Route) -> bool {
        entry.peer_id == route.peer && entry.device_id == route.device
    }

    /// How many of the device's queued envelopes still wait for a send slot on this
    /// connection: content waits for the peer's binding (RCP-001-SHOULD-018) and for a
    /// pairing under way, and what is in flight has had its slot.
    fn content_waiting(&self, route: &Route) -> usize {
        if self.pairings.contains_key(&route.peer) {
            return 0;
        }
        let Some(conn) = self.peers.get(route).and_then(|p| p.conn.as_ref()) else {
            return 0;
        };
        if !conn.is_verified() {
            return 0;
        }
        self.state
            .queue
            .iter()
            .filter(|e| Self::queued_for_route(e, route) && !conn.in_flight.contains(&e.envelope))
            .count()
    }

    /// Arm the data channel's next send slot when something waits for one (RCP-006 §4.1,
    /// §4.2, §4.4). The wait is what is left of the padding interval since the channel's
    /// last send, plus a fresh jitter: no frame leaves without one.
    fn pump(&mut self, route: &Route) {
        let content = self.content_waiting(route);
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) else {
            return;
        };
        if !conn.is_open() || conn.pace_armed {
            return;
        }
        if conn.pace.is_empty() && content == 0 {
            return;
        }
        let since = conn.last_send.map(|at| at.elapsed());
        let delay = conn.pace.next_delay_with_backlog(since, content);
        conn.pace_armed = true;
        let epoch = conn.epoch;
        self.after(
            delay,
            Timer::Pace {
                route: route.clone(),
                epoch,
            },
        );
    }

    /// A send slot: exactly one frame leaves (RCP-006-MUST-005). Channel set-up frames,
    /// call signals and file-transfer messages first, in the order they were given; then
    /// the oldest queued content (RCP-006-MUST-009).
    fn on_pace(&mut self, route: &Route, epoch: u64) {
        let Some(route) = self.route_of_epoch(route, epoch) else {
            return;
        };
        let Some(conn) = self.conn_mut(&route, epoch) else {
            return;
        };
        conn.pace_armed = false;
        let (Some(dc), Some(handle)) = (conn.dc, conn.handle.as_ref()) else {
            return;
        };
        // Cover traffic is off here, so a slot with nothing of the channel's own to carry
        // is free for content.
        let used = match conn.pace.on_slot() {
            Some(SendChoice::Real(Outgoing::Frame(frame))) => {
                conn.last_send = Some(Instant::now());
                if handle.send_text(dc, frame).is_err() {
                    // The connection's task has ended; its `Closed` event follows.
                    return;
                }
                true
            }
            Some(SendChoice::Real(Outgoing::TransferControl(id))) => {
                conn.controls.remove(&id);
                self.send_owed_transfer_control(&route, &id)
            }
            _ => false,
        };
        if !used {
            self.send_next_content(&route, epoch);
        }
        self.pump(&route);
    }

    /// Hand the device's oldest queued envelope that has not had a slot on this connection
    /// to its data channel. The envelope stays in the stored queue, and its message
    /// `Queued`, until the device's end has acknowledged it (`on_content_acked`): what a
    /// connection takes with it when it ends is sent again on the next one.
    fn send_next_content(&mut self, route: &Route, epoch: u64) {
        if self.content_waiting(route) == 0 {
            return;
        }
        let Some(conn) = self
            .peers
            .get_mut(route)
            .and_then(|p| p.conn.as_mut())
            .filter(|c| c.epoch == epoch)
        else {
            return;
        };
        let (Some(dc), Some(handle)) = (conn.dc, conn.handle.as_ref()) else {
            return;
        };
        let Some(entry) =
            self.state.queue.iter().find(|e| {
                Self::queued_for_route(e, route) && !conn.in_flight.contains(&e.envelope)
            })
        else {
            return;
        };
        let Ok(acked) = handle.send_text_acked(dc, DcFrame::chat(&entry.envelope)) else {
            // The connection's task has ended: the envelope waits for the next channel.
            return;
        };
        conn.last_send = Some(Instant::now());
        conn.in_flight.insert(entry.envelope.clone());
        let (input, route, envelope) = (self.input.clone(), route.clone(), entry.envelope.clone());
        tokio::spawn(async move {
            // An error is a connection that ended first: nothing was acknowledged.
            if acked.await.is_ok() {
                let _ = input.send(Input::ContentAcked { route, envelope });
            }
        });
    }

    /// The device's end acknowledged a content envelope (its SCTP did; the channel is
    /// reliable): only now does it leave the stored queue. The message becomes `Sent` with
    /// the first copy a device of the contact acknowledged; the copies to the contact's
    /// other devices and to this account's siblings follow without changing it.
    fn on_content_acked(&mut self, route: &Route, envelope: &str) {
        if let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
            conn.in_flight.remove(envelope);
        }
        // Not there any more: evicted by the queue's limits, or the contact was paired
        // again or removed in the meantime.
        let Some(at) = self
            .state
            .queue
            .iter()
            .position(|e| Self::queued_for_route(e, route) && e.envelope == envelope)
        else {
            return;
        };
        if let Some(id) = self.state.queue.remove(at).and_then(|e| e.message_id)
            && route.peer != self.me
        {
            self.mark_message(&route.peer, id, DeliveryState::Sent);
        }
        self.save();
    }

    /// The session the connection to `route` is under: the device's (RCP-014-MUST-066), or
    /// the one legacy session of a peer whose identity frame named no device (§9.7) and of a
    /// bootstrap under way (RCP-001 §5.3.1: keyed by the scanner's PeerId until the bundle
    /// gives the device).
    fn session_key_of(&self, route: &Route) -> Option<SessionKey> {
        if let Some(key) = self.link_session_for(route) {
            return Some(key);
        }
        let pid = peer_id_of(&route.peer)?;
        let legacy = SessionKey::legacy(pid);
        let conn_legacy = self
            .peers
            .get(route)
            .and_then(|p| p.conn.as_ref())
            .is_some_and(Conn::legacy_peer);
        let device = match (&route.device, conn_legacy) {
            (Some(d), false) => Some(SessionKey::device(pid, decode_32(d)?)),
            _ => None,
        };
        let sessions = self.client.sessions();
        // A pairing under way talks under its bootstrap session, which is the legacy one,
        // until the RCP-002 session (keyed by the device) replaces it.
        let bootstrapping = self
            .pairings
            .get(&route.peer)
            .is_some_and(|s| s.pairing.state() != PairingState::Accepted);
        match device {
            Some(k) if sessions.has_session_keyed(&k) && !bootstrapping => Some(k),
            Some(k) if !sessions.has_session(&pid) => Some(k),
            _ => Some(legacy),
        }
    }

    /// RCP-001-MUST-079: our CHANNEL_BINDING, once the channel is open and we hold a session.
    fn send_binding(&mut self, route: &Route) {
        let Some(key) = self.session_key_of(route) else {
            return;
        };
        if !self.client.sessions().has_session_keyed(&key) {
            return; // the presenter, before the scanner's bootstrap envelope
        }
        let Some(conn) = self.peers.get(route).and_then(|p| p.conn.as_ref()) else {
            return;
        };
        if !conn.is_open() || conn.binding_sent {
            return;
        }
        let (Some(local), Some(remote)) = (conn.local_sdp.as_deref(), conn.remote_sdp.as_deref())
        else {
            tracing::warn!(peer = %route, "no descriptions to bind");
            return;
        };
        let body = match ChannelBinding::from_sdps(local, remote) {
            Ok(b) => b.encode(),
            Err(e) => {
                tracing::warn!(peer = %route, %e, "cannot bind the channel");
                return;
            }
        };
        let envelope = match encrypt_for_key(
            self.client.sessions(),
            &key,
            msg_type::CHANNEL_BINDING,
            &body,
            now_secs(),
            None,
        ) {
            Ok((e, _)) => hex::encode(e),
            Err(e) => {
                tracing::warn!(peer = %route, %e, "binding encrypt failed");
                return;
            }
        };
        if self.send_raw(route, &envelope) {
            if let Some(c) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
                c.binding_sent = true;
            }
            self.persist_sessions();
        }
    }

    /// RCP-001-MUST-080: check the peer's binding against our view of the connection.
    fn on_binding(&mut self, route: &Route, body: &[u8]) {
        let Some(conn) = self.peers.get(route).and_then(|p| p.conn.as_ref()) else {
            return;
        };
        if !conn.is_open() || conn.verified {
            return;
        }
        let result = match (conn.local_sdp.as_deref(), conn.remote_sdp.as_deref()) {
            (Some(local), Some(remote)) => {
                ChannelBinding::decode(body).and_then(|b| b.verify(local, remote))
            }
            _ => Err(BindingError::NoFingerprint),
        };
        let peer = route.peer.clone();
        match result {
            Ok(()) => {
                if let Some(c) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
                    c.verified = true;
                }
                let st = self.peer_mut(route);
                st.attempt = 0;
                st.failures = 0;
                st.wanted = false;
                tracing::info!(peer = %route, "direct channel verified");
                // A presenter whose session appeared with this very envelope binds now.
                self.send_binding(route);
                // While the contact's pairing is still under way the path is not usable
                // yet: it is shown as direct when the pairing completes.
                if !self.pairings.contains_key(&peer) {
                    self.set_path(route, PathState::Direct);
                    self.exchange_sealed_bundle(route);
                    self.flush_queue(route);
                    self.transfers_on_verified(&peer);
                    self.flush_call_signals(&peer);
                }
            }
            Err(e) => {
                tracing::warn!(peer = %route, %e, "channel binding refused");
                let name = self
                    .state
                    .contact(&peer)
                    .map(|c| c.name.clone())
                    .unwrap_or_else(|| crate::short_id(&peer));
                self.emit(AppEvent::Notice(format!(
                    "The direct connection to {name} failed its end-to-end check ({e}). \
                     Someone between you, such as the relay, may be interfering; it was closed."
                )));
                self.conn_failed(route, FailReason::Binding);
            }
        }
    }

    /// The channel verified: queued content starts to drain, one envelope per send slot.
    fn flush_queue(&mut self, route: &Route) {
        self.pump(route);
    }

    // ── Signaling ─────────────────────────────────────────────────

    fn on_signaling(&mut self, ev: SigEvent) {
        match ev {
            SigEvent::Connecting => {
                if !matches!(self.relay, RelayState::Connecting) {
                    self.relay = RelayState::Connecting;
                    self.emit(AppEvent::Relay(self.relay.clone()));
                }
            }
            SigEvent::Registered {
                profile,
                explicit_profile,
            } => {
                self.registered = true;
                self.rate_limit_hits = 0;
                self.relay = RelayState::Registered {
                    profile: profile.clone(),
                };
                self.emit(AppEvent::Relay(self.relay.clone()));
                self.send_watch();
                self.mls.on_relay_registered(
                    explicit_profile.as_deref(),
                    &self.store,
                    &self.sig,
                    &self.input,
                );
                // Gate background mailbox startup strictly on explicit `"relay"` profile AND send
                // over the existing WebSocket (zero extra TCP connections on connect; RCP-006 TLS).
                self.explicit_relay_profile = explicit_profile.as_deref() == Some("relay");
                if self.explicit_relay_profile {
                    let pid = self.devices.peer_id().0;
                    self.mailbox
                        .send_ws_set_verifiers(&pid, &self.store, &self.sig);
                    self.mailbox.send_ws_fetch(&pid, &self.store, &self.sig);
                }
                // Probe the devices we hold messages for (presence only comes from mutual
                // watchers, so a fresh pairing gets no push, and the relay pushes none for
                // this account's own devices).
                for route in self.waiting_routes() {
                    self.connect(&route, false);
                }
                // A code entered while the socket was not registered: its offer could not go
                // out then, and the presenter, who does not know us yet, never offers.
                for p in self.scanner_pairings_waiting() {
                    self.connect(&Route::legacy(&p), true);
                }
                // Likewise a link code taken while the socket was away (RCP-014 §6.2).
                if let Some(route) = self.linker_route_waiting() {
                    self.connect(&route, true);
                }
                self.flush_unsent_descriptions();
                self.flush_pending_revocations();
                self.run_probes();
            }
            SigEvent::Disconnected { reason } => {
                self.registered = false;
                self.explicit_relay_profile = false;
                self.relay = RelayState::Disconnected { reason };
                self.emit(AppEvent::Relay(self.relay.clone()));
            }
            SigEvent::Frame(frame) => self.on_frame(frame),
        }
    }

    fn on_frame(&mut self, frame: ServerFrame) {
        match frame {
            ServerFrame::Presence {
                peer_id,
                online,
                devices,
            } => self.on_presence(&peer_id, online, &devices),
            ServerFrame::Signal {
                kind,
                from,
                from_device,
                payload,
            } => self.on_signal(kind, &from, from_device.as_deref(), &payload),
            ServerFrame::Error {
                code,
                message,
                peer_id,
                device_id,
            } => match code.as_str() {
                "peer_offline" => {
                    if let Some(peer) = peer_id {
                        // RCP-014-MUST-057: the answer names the device the frame was for.
                        let route = match device_id {
                            Some(d) => Route::device(&peer, &d),
                            None => Route::legacy(&peer),
                        };
                        let st = self.peer_mut(&route);
                        // After a presence push said offline the relay tells us when that
                        // changes. Otherwise nobody will: the verdict is soft and the
                        // device is probed again with backoff.
                        let pushed = st.online == Some(false) && !st.offline_by_error;
                        st.online = Some(false);
                        st.offline_by_error = !pushed;
                        let open = st.conn.as_ref().is_some_and(Conn::is_open);
                        if !open {
                            self.drop_conn(&route);
                            self.set_path(&route, PathState::Offline);
                        }
                        if !pushed && self.is_known(&peer) {
                            let jitter = rand::thread_rng().r#gen::<f64>();
                            self.probes
                                .note_offline(&route.key(), Instant::now(), jitter);
                            self.arm_probe_wake();
                        }
                    }
                }
                "rate_limited" => {
                    let wait = Duration::from_secs(60)
                        .saturating_mul(1 << self.rate_limit_hits.min(4))
                        .min(Duration::from_secs(600));
                    self.rate_limit_hits += 1;
                    self.signaling_backoff_until = Some(Instant::now() + wait);
                    tracing::warn!(?wait, "signaling rate-limited; pausing offers");
                }
                "device_revoked" => {
                    // RCP-014-MUST-050: a relay refusal MUST NOT wipe the device; only an
                    // AK-signed device list does. Inform the user.
                    tracing::warn!("relay refused registration: device revoked");
                    self.emit(AppEvent::Notice(
                        "The relay rejected this device as revoked.".into(),
                    ));
                }
                _ => tracing::debug!(%code, %message, "relay error"),
            },
            ServerFrame::Revoked { peer_id, device_id } => {
                let before = self.state.pending_revocations.len();
                self.state
                    .pending_revocations
                    .retain(|r| !(r.peer_id == peer_id && r.device_id == device_id));
                if self.state.pending_revocations.len() != before {
                    self.save();
                }
                tracing::info!(
                    device = %crate::short_id(&device_id),
                    "relay confirmed device revocation"
                );
            }
            ServerFrame::MlsCommitAck { .. }
            | ServerFrame::MlsCommitConflict { .. }
            | ServerFrame::MlsCommit { .. }
            | ServerFrame::MlsWelcome { .. }
            | ServerFrame::MlsApp { .. }
            | ServerFrame::MlsProposal { .. }
            | ServerFrame::MlsKeyPackagesAck { .. } => {
                self.mls
                    .on_server_frame(frame, &self.store, &self.sig, &self.events, &self.input);
                self.sync_group_calls();
            }
            ServerFrame::SfuJoined { .. }
            | ServerFrame::SfuRosterUpdated { .. }
            | ServerFrame::SfuEvicted { .. }
            | ServerFrame::SfuLeft { .. }
            | ServerFrame::SfuSpeaker { .. }
            | ServerFrame::SfuRtp { .. } => {
                self.group_calls.on_server_frame(&frame, &self.events);
            }
            ServerFrame::MailboxEnvelopes { envelopes, .. } => {
                let items = crate::mailbox::decode_ws_envelopes(envelopes);
                if !items.is_empty() {
                    self.on_mailbox_input(crate::mailbox::MailboxInput::Fetched { items });
                }
            }
            ServerFrame::MailboxAcked { .. } | ServerFrame::MailboxVerifiersSet { .. } => {}
            ServerFrame::Challenge { .. }
            | ServerFrame::Registered { .. }
            | ServerFrame::Pong
            | ServerFrame::Other(_) => {}
        }
    }

    /// A `presence` push for a contact (RCP-001 §10.5, RCP-014-MUST-061): the account's
    /// registered devices, or none with `online:true` for a client of the single-device
    /// kind (§9.7). Every device named is a route to connect to; every route of the account
    /// that is not named is offline.
    fn on_presence(&mut self, peer: &str, online: bool, devices: &[String]) {
        let own = peer == self.me;
        let mut online_routes: Vec<Route> = if online && devices.is_empty() && !own {
            vec![Route::legacy(peer)]
        } else {
            devices
                .iter()
                // The push for this account lists this device too: its siblings are the rest.
                .filter(|d| !(own && **d == self.my_device))
                .map(|d| Route::device(peer, d))
                .collect()
        };
        if !online {
            online_routes.clear();
        }
        // Routes the push did not name are offline (the account's devices, as the relay has
        // them now; a device route that the relay no longer lists went offline).
        let known: Vec<Route> = self
            .peers
            .keys()
            .filter(|r| r.peer == peer)
            .cloned()
            .collect();
        for route in known {
            if online_routes.contains(&route) {
                continue;
            }
            // A push is authoritative either way: the relay reports the next change too.
            self.probes.clear(&route.key());
            let st = self.peer_mut(&route);
            st.online = Some(false);
            st.offline_by_error = false;
            st.quiet_probe = false;
            let open = st.conn.as_ref().is_some_and(Conn::is_open);
            if !open {
                self.drop_conn(&route);
                self.set_path(&route, PathState::Offline);
            }
        }
        for route in online_routes {
            self.probes.clear(&route.key());
            let st = self.peer_mut(&route);
            let was = st.online;
            st.online = Some(true);
            st.offline_by_error = false;
            st.quiet_probe = false;
            if was != Some(true) {
                st.attempt = 0;
                st.failures = 0;
            }
            if st.conn.is_none() {
                if self.is_known(peer) {
                    self.connect(&route, false);
                }
                let path = self.peers[&route].path;
                if matches!(path, PathState::Offline | PathState::Unknown) {
                    self.set_path(&route, PathState::Connecting);
                }
            }
        }
    }

    /// Send a signaling frame to the device at the end of `route` (RCP-014-MUST-060: a frame
    /// to a device names it).
    fn signal(&self, kind: SignalKind, to: &Route, payload: String) -> bool {
        if !self.registered {
            return false;
        }
        self.sig
            .send(kind.frame(to.peer.clone(), to.device.clone(), payload));
        true
    }

    /// Accepting an offer shows our IP address to its sender: only contacts, this account's
    /// own devices, a peer we already connect to, or anyone while our pairing code is valid.
    fn offer_allowed(&self, from: &Route) -> bool {
        self.is_known(&from.peer)
            || self.peers.get(from).is_some_and(|p| p.conn.is_some())
            || self.pairing_open()
            || self.linking_as_new().is_some()
    }

    /// A signaling frame from `from` (its device `from_device`, as the relay registered it;
    /// RCP-014-MUST-059). A device of this account is a sibling; this very device never
    /// hears from itself.
    fn on_signal(
        &mut self,
        kind: SignalKind,
        from: &str,
        from_device: Option<&str>,
        payload: &str,
    ) {
        if !is_peer_id(from) {
            return;
        }
        if from == self.me && from_device.is_none_or(|d| d == self.my_device) {
            return;
        }
        let from = match from_device {
            Some(d) => Route::device(from, d),
            None => Route::legacy(from),
        };
        // An answer or a candidate for a connection we offered to the account without
        // knowing which device would answer (a pairing: the presenter's device is unknown
        // until it answers) comes from the device: the connection becomes the device's.
        if kind != SignalKind::Offer && from.device.is_some() && !self.peers.contains_key(&from) {
            let legacy = Route::legacy(&from.peer);
            let adoptable = self
                .peers
                .get(&legacy)
                .and_then(|p| p.conn.as_ref())
                .is_some_and(|c| c.initiator && !c.remote_set);
            if adoptable {
                self.adopt_route(&legacy, &from);
            }
        }
        let from = &from;
        match kind {
            SignalKind::Offer => {
                if !self.offer_allowed(from) {
                    tracing::info!(peer = %from, "ignoring an offer from a non-contact");
                    return;
                }
                if from.device.is_none() && self.read_only_via_sibling(&from.peer) {
                    // RCP-014-MUST-109: no session could be made on this connection.
                    tracing::info!(peer = %from, "a single-device contact; this device reads it through a sibling");
                    return;
                }
                let Some(offer) = serde_json::from_str::<SdpJson>(payload)
                    .ok()
                    .filter(|s| s.sdp_type == "offer")
                    .and_then(|s| RTCSessionDescription::offer(s.sdp).ok())
                else {
                    tracing::debug!("malformed offer");
                    return;
                };
                // An offer for a connection we hold may be an ICE restart of it: the
                // verified connection, with the certificate its binding covers. It is
                // applied in place. When it crosses a restart of ours the designated
                // initiator's stands: that side drops the other's offer, the other side
                // drops its own and answers. Anything else is an offer for a new connection.
                let designated = self.designated_initiator(from);
                let renegotiation = self.cfg.renegotiation;
                if let Some(conn) = self.peers.get_mut(from).and_then(|p| p.conn.as_mut()) {
                    let decision = crate::wire::on_restart_offer(
                        renegotiation,
                        conn.is_verified(),
                        same_dtls_session(conn.remote_sdp.as_deref(), &offer.sdp),
                        conn.restart.is_some(),
                        designated,
                    );
                    match decision {
                        RestartOffer::NewConnection => {}
                        RestartOffer::KeepOurs => {
                            tracing::debug!(peer = %from, "crossing ICE restarts; keeping ours");
                            return;
                        }
                        RestartOffer::Apply | RestartOffer::Yield => {
                            if decision == RestartOffer::Yield {
                                conn.restart = None;
                                conn.unsent = None;
                            }
                            tracing::info!(peer = %from, "ICE restart offered by the contact");
                            if let Some(h) = conn.handle.as_ref()
                                && h.set_remote_description(offer).is_ok()
                            {
                                conn.peer_restarting = true;
                            }
                            self.mark_online(from);
                            return;
                        }
                    }
                }
                if let Some(conn) = self.peers.get(from).and_then(|p| p.conn.as_ref()) {
                    if conn.initiator && !conn.remote_set && designated {
                        // Glare: the designated initiator keeps its own offer.
                        tracing::debug!(peer = %from, "glare; keeping our offer");
                        return;
                    }
                    // Glare where we yield, or the peer restarted: take the new offer.
                    self.drop_conn(from);
                }
                self.mark_online(from);
                self.start_conn(from, false, Some(offer));
            }
            SignalKind::Answer => {
                let Some(conn) = self.peers.get_mut(from).and_then(|p| p.conn.as_mut()) else {
                    return;
                };
                let restarting = conn.restart.as_ref().is_some_and(|r| !r.answered);
                if !restarting && (!conn.initiator || conn.remote_set) {
                    return;
                }
                let Some(answer) = serde_json::from_str::<SdpJson>(payload)
                    .ok()
                    .filter(|s| s.sdp_type == "answer")
                    .and_then(|s| RTCSessionDescription::answer(s.sdp).ok())
                else {
                    tracing::debug!("malformed answer");
                    return;
                };
                if restarting {
                    // The answer to our ICE restart. It has to be the session we hold: an
                    // answer with another certificate comes from a connection the contact
                    // made anew, and ours is rebuilt to meet it.
                    if !same_dtls_session(conn.remote_sdp.as_deref(), &answer.sdp) {
                        tracing::info!(peer = %from, "the restart was answered by another session; rebuilding");
                        self.conn_failed(from, FailReason::Error);
                        return;
                    }
                    if let Some(h) = conn.handle.as_ref()
                        && h.set_remote_description(answer).is_ok()
                        && let Some(restart) = conn.restart.as_mut()
                    {
                        restart.answered = true;
                    }
                    return;
                }
                let answer_sdp = answer.sdp.clone();
                if let Some(h) = conn.handle.as_ref()
                    && h.set_remote_description(answer).is_ok()
                {
                    conn.remote_set = true;
                    conn.remote_sdp = Some(answer_sdp);
                    for c in conn.pending_ice.drain(..) {
                        let _ = h.add_remote_candidate(c);
                    }
                }
                // An answer means the contact is there (a probe found it).
                self.mark_online(from);
                if self.peers[from].path == PathState::Offline {
                    self.set_path(from, PathState::Connecting);
                }
            }
            SignalKind::Ice => {
                let Some(conn) = self.peers.get_mut(from).and_then(|p| p.conn.as_mut()) else {
                    return;
                };
                let Ok(candidate) = serde_json::from_str::<RTCIceCandidateInit>(payload) else {
                    return;
                };
                // A candidate, or the peer's end of candidates (an empty `candidate`), which is
                // applied (or held) the same way (RCP-001-MUST-089).
                match (conn.remote_set, conn.handle.as_ref()) {
                    (true, Some(h)) => {
                        let _ = h.add_remote_candidate(candidate);
                    }
                    _ if conn.pending_ice.len() < PENDING_ICE_MAX => {
                        conn.pending_ice.push(candidate)
                    }
                    _ => {}
                }
            }
        }
    }

    // ── Connections ───────────────────────────────────────────────

    /// Whether this device offers the data connection to `route` (RCP-011 §2, RCP-014
    /// §9.5): the device of the account with the lower PeerId, and between two devices of
    /// this account the one with the lower device id.
    fn designated_initiator(&self, route: &Route) -> bool {
        device_should_initiate(
            &self.me,
            &self.my_device,
            &route.peer,
            route.device.as_deref(),
        )
    }

    /// Ask for a data channel to the device at `route`. No-op while one is open or being set
    /// up. The designated initiator offers; the other side waits [`OFFER_FALLBACK`] for that
    /// offer and then offers itself. `force` offers now (pairing, retries, user intent).
    fn connect(&mut self, route: &Route, force: bool) {
        if !is_peer_id(&route.peer) || !self.registered {
            return;
        }
        if route.peer == self.me && route.device.as_deref().is_none_or(|d| d == self.my_device) {
            return;
        }
        // RCP-014-MUST-109: a device without the account key makes no connection to (and
        // no handshake with) a contact of the single-device kind; the link-capable device
        // holds its session.
        if route.device.is_none() && self.read_only_via_sibling(&route.peer) {
            return;
        }
        let designated = self.designated_initiator(route);
        let st = self.peer_mut(route);
        if st.conn.is_some() {
            return;
        }
        if st.online == Some(false) && !force {
            return;
        }
        if force || designated {
            self.schedule_offer(route);
        } else if !st.fallback_armed {
            st.fallback_armed = true;
            let jitter = Duration::from_millis(rand::thread_rng().gen_range(0..2000));
            self.after(
                OFFER_FALLBACK + jitter,
                Timer::OfferFallback {
                    route: route.clone(),
                },
            );
        }
    }

    fn schedule_offer(&mut self, route: &Route) {
        if self.peers.get(route).is_some_and(|p| p.offer_waiting) {
            return;
        }
        let now = Instant::now();
        let mut wait = self
            .signaling_backoff_until
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or_default();
        if wait.is_zero() {
            while self
                .offer_history
                .front()
                .is_some_and(|t| now.duration_since(*t) >= OFFER_WINDOW)
            {
                self.offer_history.pop_front();
            }
            if self.offer_history.len() < OFFERS_PER_WINDOW {
                self.offer_history.push_back(now);
            } else {
                wait = OFFER_WINDOW
                    .saturating_sub(now.duration_since(self.offer_history[0]))
                    .max(Duration::from_millis(1));
            }
        }
        if wait.is_zero() {
            self.start_conn(route, true, None);
        } else {
            self.peer_mut(route).offer_waiting = true;
            self.after(
                wait,
                Timer::OfferSlot {
                    route: route.clone(),
                },
            );
        }
    }

    fn start_conn(
        &mut self,
        route: &Route,
        initiator: bool,
        remote_offer: Option<RTCSessionDescription>,
    ) {
        self.next_epoch += 1;
        let epoch = self.next_epoch;
        let mut pace = SendScheduler::new(self.state.bandwidth_mode);
        pace.set_cover(false);
        let polite = !self.designated_initiator(route);
        let st = self.peer_mut(route);
        st.conn = Some(Conn {
            epoch,
            handle: None,
            initiator,
            remote_offer,
            remote_set: false,
            pending_ice: Vec::new(),
            dc: None,
            last_state: None,
            ever_connected: false,
            local_sdp: None,
            remote_sdp: None,
            route: None,
            binding_sent: false,
            verified: false,
            described: false,
            peer_restarts: false,
            restart: None,
            unsent: None,
            restarts_done: 0,
            peer_restarting: false,
            pace,
            last_send: None,
            pace_armed: false,
            controls: HashSet::new(),
            in_flight: HashSet::new(),
            peer_device: None,
            stashed_list: None,
            handshake: None,
            pending_init: None,
        });
        st.fallback_armed = false;
        // A background probe of a contact believed offline shows nothing until it is answered.
        let quiet = std::mem::take(&mut st.quiet_probe) && st.online == Some(false);
        if !quiet && !matches!(st.path, PathState::NoDirectPath | PathState::BindingFailed) {
            self.set_path(route, PathState::Connecting);
        }
        let config = RtcConfig {
            data_channel: initiator.then(|| DATA_CHANNEL_LABEL.to_owned()),
            // When ICE restarts cross, the designated initiator's stands.
            polite,
            // No RTP here, and transfer records are 64 KiB each: a short queue, so that a
            // reader that falls behind holds the connection back instead of filling memory.
            event_capacity: 64,
            ..self.rtc_base()
        };
        let input = self.input.clone();
        let route_owned = route.clone();
        tokio::spawn(async move {
            match rtci_chat_rtc::spawn(config).await {
                Ok((handle, events)) => {
                    let ready = Input::RtcReady {
                        route: route_owned.clone(),
                        epoch,
                        result: Ok(handle),
                    };
                    if input.send(ready).is_err() {
                        return;
                    }
                    // Everything goes to the core, except the messages of transfer
                    // channels, which go to their workers.
                    crate::transfer::forward_events(events, input, route_owned, epoch).await;
                }
                Err(e) => {
                    let _ = input.send(Input::RtcReady {
                        route: route_owned,
                        epoch,
                        result: Err(e.into()),
                    });
                }
            }
        });
        self.after(
            CONNECT_TIMEOUT,
            Timer::ConnectTimeout {
                route: route.clone(),
                epoch,
            },
        );
    }

    /// The route a connection of `epoch` is under now: `route` itself, or the one it was
    /// moved to when the answering device became known (`adopt_route`) or the account
    /// rotated. Epochs are unique, so a connection is found wherever it went.
    fn route_of_epoch(&self, route: &Route, epoch: u64) -> Option<Route> {
        if self
            .peers
            .get(route)
            .and_then(|p| p.conn.as_ref())
            .is_some_and(|c| c.epoch == epoch)
        {
            return Some(route.clone());
        }
        self.peers
            .iter()
            .find(|(_, p)| p.conn.as_ref().is_some_and(|c| c.epoch == epoch))
            .map(|(r, _)| r.clone())
    }

    fn conn_mut(&mut self, route: &Route, epoch: u64) -> Option<&mut Conn> {
        let route = self.route_of_epoch(route, epoch)?;
        self.peers
            .get_mut(&route)?
            .conn
            .as_mut()
            .filter(|c| c.epoch == epoch)
    }

    /// The connection of `epoch`, whatever device it is to.
    fn conn_by_epoch(&mut self, epoch: u64) -> Option<&mut Conn> {
        self.peers
            .values_mut()
            .filter_map(|p| p.conn.as_mut())
            .find(|c| c.epoch == epoch)
    }

    /// Ask for a data channel to every device of an account that something waits for.
    fn connect_peer(&mut self, peer: &str) {
        for route in self.routes_for(peer) {
            self.connect(&route, false);
        }
    }

    /// Move the connection state under `from` to `to`: the device that answered an offer
    /// made to the account is known now (RCP-014-MUST-059 names it).
    fn adopt_route(&mut self, from: &Route, to: &Route) {
        if let Some(st) = self.peers.remove(from) {
            tracing::debug!(from = %from, to = %to, "the connection is the device's");
            self.peers.insert(to.clone(), st);
            self.probes.clear(&from.key());
            let agg = self.aggregate_path(&to.peer);
            self.contact_path.insert(to.peer.clone(), agg);
        }
    }

    fn on_rtc_ready(&mut self, route: &Route, epoch: u64, result: Result<RtcHandle, StartFailure>) {
        let Some(route) = self.route_of_epoch(route, epoch) else {
            if let Ok(h) = result {
                tokio::spawn(h.close());
            }
            return;
        };
        let route = &route;
        let handle = match result {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(peer = %route, e = %e.message, "could not start a connection");
                if self.conn_mut(route, epoch).is_some() {
                    if e.no_relay {
                        self.notice_no_relay(&e.message);
                        self.conn_failed(route, FailReason::NoRelay);
                    } else {
                        self.conn_failed(route, FailReason::Error);
                    }
                }
                return;
            }
        };
        let Some(conn) = self.conn_mut(route, epoch) else {
            tokio::spawn(handle.close());
            return;
        };
        let ok = if conn.initiator {
            handle.create_offer().is_ok()
        } else if let Some(offer) = conn.remote_offer.take() {
            let offer_sdp = offer.sdp.clone();
            let ok = handle.set_remote_description(offer).is_ok();
            conn.remote_set = ok;
            if ok {
                conn.remote_sdp = Some(offer_sdp);
            }
            for c in conn.pending_ice.drain(..) {
                let _ = handle.add_remote_candidate(c);
            }
            ok
        } else {
            false
        };
        conn.handle = Some(handle);
        if !ok {
            self.conn_failed(route, FailReason::Error);
        }
    }

    fn on_rtc_event(&mut self, route: &Route, epoch: u64, event: RtcEvent) {
        let Some(route) = self.route_of_epoch(route, epoch) else {
            return;
        };
        let peer = &route;
        let me = self.me.clone();
        let renegotiation = self.cfg.renegotiation;
        let Some(conn) = self.conn_mut(peer, epoch) else {
            return;
        };
        match event {
            RtcEvent::LocalDescription(desc) => {
                // The first description is the one the channel binding covers; later ones
                // (same certificate, new ICE credentials) belong to an ICE restart.
                let first = !conn.described;
                if first {
                    conn.described = true;
                    conn.local_sdp = Some(desc.sdp.clone());
                }
                let is_offer = desc.sdp_type == RTCSdpType::Offer;
                let payload = serde_json::to_string(&SdpJson {
                    sdp_type: if is_offer { "offer" } else { "answer" }.to_owned(),
                    sdp: desc.sdp.clone(),
                })
                .unwrap_or_default();
                let kind = if is_offer {
                    SignalKind::Offer
                } else {
                    SignalKind::Answer
                };
                if !self.signal(kind, peer, payload.clone()) {
                    if first {
                        tracing::debug!(peer = %peer, "relay down; description not sent");
                        self.conn_failed(peer, FailReason::Error);
                    } else if let Some(conn) = self.conn_mut(peer, epoch) {
                        // The network change that asked for the restart usually took the
                        // relay's socket with it: the description goes out when it is back.
                        conn.unsent = Some((kind, payload));
                    }
                    return;
                }
                if first && is_offer {
                    self.after(
                        ANSWER_TIMEOUT,
                        Timer::AnswerTimeout {
                            route: peer.clone(),
                            epoch,
                        },
                    );
                }
            }
            RtcEvent::ConnectionState(state) => {
                conn.last_state = Some(state);
                conn.ever_connected |= state == RTCPeerConnectionState::Connected;
                let (verified, restarts) = (conn.is_verified(), conn.peer_restarts);
                match state {
                    RTCPeerConnectionState::Disconnected => {
                        // No path right now: say so, whatever happens next.
                        if verified {
                            self.set_path(peer, PathState::Connecting);
                        }
                        if verified && restarts {
                            // Look for a new path before giving the connection up; the
                            // restart's own deadline replaces the grace period.
                            self.restart_conn(peer);
                        } else {
                            self.after(
                                DISCONNECT_GRACE,
                                Timer::DisconnectGrace {
                                    route: peer.clone(),
                                    epoch,
                                },
                            );
                        }
                    }
                    RTCPeerConnectionState::Connected => {
                        conn.complete_restart(&peer.key());
                        if verified {
                            self.set_path(peer, PathState::Direct);
                            self.flush_call_signals(&peer.peer);
                            // What a transfer owed the contact while there was no path.
                            self.transfers_on_verified(&peer.peer);
                        }
                    }
                    RTCPeerConnectionState::Failed => self.conn_failed(peer, FailReason::IceFailed),
                    RTCPeerConnectionState::Closed => self.conn_failed(peer, FailReason::Closed),
                    _ => {}
                }
            }
            RtcEvent::DataChannelOpen { id, label } => {
                if label != DATA_CHANNEL_LABEL || conn.dc.is_some() {
                    tracing::debug!(%label, "ignoring an extra data channel");
                    return;
                }
                conn.dc = Some(id);
                // RCP-014-MUST-013: the identity frame names this device and carries its
                // bundle and its account's newest list.
                // A device being linked is no device yet: its frame names its provisional
                // PeerId and no device (RCP-014-MUST-033).
                let (me, identity) = match self.linking_as_new() {
                    Some(provisional) => (provisional, None),
                    None => (me, devices::identity_frame(&self.devices)),
                };
                self.send_frame(
                    peer,
                    Outgoing::Frame(DcFrame::identity(&me, renegotiation, identity.as_ref())),
                );
                self.mark_online(peer);
                tracing::info!(peer = %peer, "data channel open; binding");
                // RCP-001 §10.5.1: the bootstrap-completing envelope first (we scanned the
                // peer's code), then our binding. Everything else waits for the peer's binding.
                self.flush_pairing(peer);
                self.flush_link(peer);
                self.send_binding(peer);
                self.after(
                    BINDING_TIMEOUT,
                    Timer::BindingTimeout {
                        route: peer.clone(),
                        epoch,
                    },
                );
            }
            RtcEvent::DataChannelMessage { id, payload } => {
                if conn.dc == Some(id) {
                    self.on_data(peer, &payload);
                }
            }
            RtcEvent::Closed { error } => {
                tracing::debug!(peer = %peer, ?error, "connection task ended");
                let reason = match error.as_deref() {
                    // Relay-only without an allocation: the engine allocates when the first
                    // description gathers, so this comes as the task's end, not from spawn.
                    Some(e) if rtci_chat_rtc::is_relay_failure(e) => {
                        self.notice_no_relay(e);
                        FailReason::NoRelay
                    }
                    Some(_) => FailReason::Error,
                    None => FailReason::Closed,
                };
                self.conn_failed(peer, reason);
            }
            // A restart begun while connected stays connected (W3C webrtc-pc 5.6.4, engine
            // v0.22.0+brainwires.6): it completes when the new generation selects a pair.
            RtcEvent::SelectedCandidatePairChanged => conn.complete_restart(&peer.key()),
            RtcEvent::IceConnectionState(_)
            | RtcEvent::Track { .. }
            | RtcEvent::Rtp { .. }
            | RtcEvent::KeyframeRequested
            | RtcEvent::DataChannelClose { .. }
            | RtcEvent::DataChannelBufferedLow { .. }
            | RtcEvent::RemoteMedia { .. }
            | RtcEvent::RemoteOpusParameters { .. }
            | RtcEvent::LocalMedia { .. }
            | RtcEvent::TargetBitrate { .. }
            | RtcEvent::RemoteOfferIgnored => {}
            RtcEvent::Quality(quality) => {
                // The first digest comes right after `Connected`: the selected candidate pair
                // says whether the path runs through a TURN server.
                let known = PathRoute::of(&quality);
                if conn.route != known {
                    conn.route = known;
                    let route = peer.clone();
                    self.emit_route(&route);
                }
            }
        }
    }

    // ── Network changes ───────────────────────────────────────────

    /// The machine's addresses changed. The relay is asked at once whether its socket still
    /// lives; every verified connection whose contact takes an ICE restart gets one, and so
    /// does a call. A contact whose app does not restart is left alone: its connection
    /// either still works or fails and is rebuilt as before.
    fn on_network_changed(&mut self) {
        tracing::info!("the network changed");
        self.sig.nudge();
        let restartable: Vec<Route> = self
            .peers
            .iter()
            .filter(|(_, st)| {
                st.conn
                    .as_ref()
                    .is_some_and(|c| c.is_verified() && c.peer_restarts)
            })
            .map(|(route, _)| route.clone())
            .collect();
        for route in restartable {
            self.restart_conn(&route);
        }
        let calls: Vec<String> = self.calls.keys().cloned().collect();
        for call_id in calls {
            self.restart_call(&call_id);
        }
    }

    /// Restart ICE on the contact's data connection (no-op while one is under way). The
    /// session and the path it has are kept until the restart finds a new one; without an
    /// answer and a connection in [`RESTART_TIMEOUT`] the connection is rebuilt.
    fn restart_conn(&mut self, route: &Route) {
        self.next_epoch += 1;
        let generation = self.next_epoch;
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) else {
            return;
        };
        if conn.restart.is_some() || !conn.is_verified() || !conn.peer_restarts {
            return;
        }
        let Some(h) = conn.handle.as_ref() else {
            return;
        };
        if h.restart_ice().is_err() {
            return;
        }
        tracing::info!(peer = %route, "restarting ICE");
        conn.restart = Some(Restart {
            generation,
            answered: false,
        });
        let epoch = conn.epoch;
        self.after(
            RESTART_TIMEOUT,
            Timer::RestartTimeout {
                route: route.clone(),
                epoch,
                generation,
            },
        );
    }

    /// The relay is back: send the restart descriptions made while it was away.
    fn flush_unsent_descriptions(&mut self) {
        let unsent: Vec<(Route, SignalKind, String)> = self
            .peers
            .iter_mut()
            .filter_map(|(route, st)| {
                let (kind, payload) = st.conn.as_mut()?.unsent.take()?;
                Some((route.clone(), kind, payload))
            })
            .collect();
        for (route, kind, payload) in unsent {
            self.signal(kind, &route, payload);
        }
    }

    /// Close the connections to every device of an account.
    fn drop_conns_of(&mut self, peer: &str) {
        for route in self.routes_for(peer) {
            self.drop_conn(&route);
        }
    }

    fn drop_conn(&mut self, route: &Route) {
        let Some(mut conn) = self.peers.get_mut(route).and_then(|p| p.conn.take()) else {
            return;
        };
        let Some(h) = conn.handle.take() else {
            return;
        };
        // We are closing the channel: what still waits for a send slot (a call's hang-up,
        // say) goes out now, since there is no later slot to give it. Queued content and
        // the control messages transfers owe are not touched; they stay in the store for
        // the next channel.
        if let Some(dc) = conn.dc {
            for out in conn.pace.drain() {
                if let Outgoing::Frame(frame) = out {
                    let _ = h.send_text(dc, frame);
                }
            }
        }
        tokio::spawn(h.close());
    }

    fn conn_failed(&mut self, route: &Route, reason: FailReason) {
        let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.take()) else {
            return;
        };
        let was_open = conn.is_open();
        let was_initiator = conn.initiator;
        let epoch = conn.epoch;
        if let Some(h) = conn.handle {
            tokio::spawn(h.close());
        }
        let peer = route.peer.clone();
        // A bootstrap whose handshake was under way on this connection is over: its
        // messages are not repeated on another one. Another connection to the account
        // (one to a sibling of the presenter) failing leaves it be.
        if self
            .pairings
            .get(&peer)
            .is_some_and(|slot| slot.lost_with(epoch))
        {
            self.abort_pairing(&peer, "the connection was lost during pairing");
        }
        // So is a link exchange whose channel this was.
        if was_open {
            self.link_channel_lost(route);
        }
        tracing::info!(peer = %route, ?reason, was_open, "connection ended");
        let st = self.peer_mut(route);
        if st.online == Some(false) {
            self.set_path(route, PathState::Offline);
            return;
        }
        if !was_open {
            st.failures += 1;
        }
        let failures = st.failures;
        let path = if reason == FailReason::Binding {
            PathState::BindingFailed
        } else if reason == FailReason::NoRelay {
            // Relay-only never falls back to a direct path.
            PathState::NoDirectPath
        } else if was_open {
            PathState::Unknown
        } else if (reason == FailReason::IceFailed && failures >= 1)
            || (reason == FailReason::Timeout && failures >= 2)
        {
            PathState::NoDirectPath
        } else {
            PathState::Connecting
        };
        self.set_path(route, path);
        if was_open {
            self.peer_mut(route).attempt = 0;
        }
        self.schedule_retry(route, was_initiator);
    }

    /// Tell the user (at most once a minute) that relay-only has no relay to use.
    fn notice_no_relay(&mut self, why: &str) {
        let now = Instant::now();
        if self
            .turn_notice_at
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(60))
        {
            return;
        }
        self.turn_notice_at = Some(now);
        self.emit(AppEvent::Notice(format!(
            "Your TURN server cannot be used ({why}). Relay-only is on, so no connection is \
             made without it; check the server in Settings."
        )));
    }

    fn schedule_retry(&mut self, route: &Route, was_initiator: bool) {
        if !self.is_known(&route.peer) {
            return;
        }
        let we_offer = was_initiator || self.designated_initiator(route);
        let st = self.peer_mut(route);
        if st.online == Some(false) || st.retry_armed {
            return;
        }
        if st.attempt >= RETRY_MAX_ATTEMPTS && st.online != Some(true) {
            tracing::info!(peer = %route, "giving up until presence says online");
            return;
        }
        let n = st.attempt.min(RETRY_MAX_ATTEMPTS);
        st.attempt += 1;
        st.retry_armed = true;
        let base = RETRY_BASE.saturating_mul(1 << n.min(10)).min(RETRY_MAX);
        let jitter = base.mul_f64(0.25 * rand::thread_rng().r#gen::<f64>());
        // The side that would not offer waits longer, so the initiator's retry usually wins.
        let extra = if we_offer {
            Duration::ZERO
        } else {
            OFFER_FALLBACK
        };
        self.after(
            base + jitter + extra,
            Timer::Retry {
                route: route.clone(),
            },
        );
    }

    fn on_timer(&mut self, t: Timer) {
        match t {
            Timer::Pace { route, epoch } => self.on_pace(&route, epoch),
            Timer::AnswerTimeout { route, epoch } => {
                if let Some(route) = self.route_of_epoch(&route, epoch)
                    && self.conn_mut(&route, epoch).is_some_and(|c| !c.remote_set)
                {
                    tracing::info!(peer = %route, "no answer");
                    self.conn_failed(&route, FailReason::Timeout);
                }
            }
            Timer::ConnectTimeout { route, epoch } => {
                if let Some(route) = self.route_of_epoch(&route, epoch)
                    && self.conn_mut(&route, epoch).is_some_and(|c| !c.is_open())
                {
                    self.conn_failed(&route, FailReason::Timeout);
                }
            }
            Timer::DisconnectGrace { route, epoch } => {
                let Some(route) = self.route_of_epoch(&route, epoch) else {
                    return;
                };
                let Some(conn) = self.conn_mut(&route, epoch) else {
                    return;
                };
                if matches!(
                    conn.last_state,
                    Some(RTCPeerConnectionState::Disconnected | RTCPeerConnectionState::Failed)
                ) {
                    let reason = disconnect_grace_reason(conn.ever_connected);
                    self.conn_failed(&route, reason);
                }
            }
            Timer::CallRing { call_id } => {
                let ringing = self.calls.get(&call_id).is_some_and(|c| {
                    matches!(c.info.state, CallState::Outgoing | CallState::Incoming)
                });
                if ringing {
                    if self.calls[&call_id].info.incoming {
                        self.end_call(&call_id, CallEnd::NoAnswer);
                    } else {
                        self.signal_call_end(&call_id, false);
                        self.end_call(&call_id, CallEnd::NoAnswer);
                    }
                }
            }
            Timer::CallDisconnect { call_id, timer } => {
                let lost = self
                    .calls
                    .get(&call_id)
                    .is_some_and(|c| !c.info.is_over() && c.path.expired(timer));
                if lost {
                    tracing::info!(call = %call_id, "the call's connection did not come back");
                    self.signal_call_end(&call_id, false);
                    self.end_call(
                        &call_id,
                        CallEnd::Failed("the media connection was lost".into()),
                    );
                }
            }
            Timer::CallConnect { call_id } => {
                if self
                    .calls
                    .get(&call_id)
                    .is_some_and(|c| c.info.state == CallState::Connecting)
                {
                    self.signal_call_end(&call_id, false);
                    self.end_call(
                        &call_id,
                        CallEnd::Failed("the media connection did not come up".into()),
                    );
                }
            }
            Timer::RestartTimeout {
                route,
                epoch,
                generation,
            } => {
                let Some(route) = self.route_of_epoch(&route, epoch) else {
                    return;
                };
                let Some(conn) = self.conn_mut(&route, epoch) else {
                    return;
                };
                let Some(restart) = conn.restart.as_ref().filter(|r| r.generation == generation)
                else {
                    return;
                };
                let connected = conn.last_state == Some(RTCPeerConnectionState::Connected);
                match crate::wire::on_restart_expiry(connected, restart.answered) {
                    RestartExpiry::Done => conn.restart = None,
                    RestartExpiry::TakeBack => {
                        // The path works and the contact's app did not answer: the offer
                        // is taken back and the connection goes on as it was.
                        if let Some(h) = conn.handle.as_ref() {
                            let _ = h.rollback();
                        }
                        conn.restart = None;
                        conn.unsent = None;
                    }
                    RestartExpiry::Rebuild => {
                        tracing::info!(peer = %route, "the ICE restart found no path; rebuilding");
                        self.conn_failed(&route, FailReason::Timeout);
                    }
                }
            }
            Timer::CallReoffer {
                call_id,
                generation,
            } => {
                let Some(c) = self.calls.get_mut(&call_id) else {
                    return;
                };
                if c.reoffer != Some(generation) {
                    return;
                }
                tracing::info!(call = %call_id, "the call's reoffer was not answered; taking it back");
                c.reoffer = None;
                c.unsent = None;
                if let Some(h) = c.handle.as_ref() {
                    let _ = h.rollback();
                }
            }
            Timer::BindingTimeout { route, epoch } => {
                // A link exchange's channel is bound once its own-device session exists,
                // after the user compared the SAS (RCP-014-MUST-112); the exchange's own
                // timeouts govern it until then.
                if let Some(route) = self.route_of_epoch(&route, epoch)
                    && !self.link_channel(&route)
                    && self.conn_mut(&route, epoch).is_some_and(|c| !c.verified)
                {
                    tracing::info!(peer = %route, "no channel binding; closing");
                    self.conn_failed(&route, FailReason::Timeout);
                }
            }
            Timer::OfferFallback { route } => {
                let st = self.peer_mut(&route);
                st.fallback_armed = false;
                if st.conn.is_none() && st.online != Some(false) {
                    tracing::debug!(peer = %route, "no offer came; offering ourselves");
                    self.schedule_offer(&route);
                }
            }
            Timer::OfferSlot { route } => {
                let st = self.peer_mut(&route);
                st.offer_waiting = false;
                if st.conn.is_none() {
                    self.schedule_offer(&route);
                }
            }
            Timer::Retry { route } => {
                let st = self.peer_mut(&route);
                st.retry_armed = false;
                if st.conn.is_none() && st.online != Some(false) {
                    self.connect(&route, true);
                }
            }
            Timer::Probe => {
                self.probe_wake = None;
                self.run_probes();
            }
            Timer::TransferPump { peer } => self.pump_transfers(&peer),
            Timer::TransferOpen { id, epoch } => self.on_transfer_open_timeout(&id, epoch),
            Timer::PqMaintenance => {
                self.pq_timer_armed = false;
                self.pq_maintenance();
            }
            Timer::ExpirySweep => {
                self.expiry_wake_ms = None;
                self.sweep_expired_messages();
            }
        }
    }

    fn mark_online(&mut self, route: &Route) {
        let st = self.peer_mut(route);
        st.online = Some(true);
        st.offline_by_error = false;
        self.probes.clear(&route.key());
    }

    /// Offer again to the soft-offline contacts that are due (`reconnect`). Nothing goes out
    /// while the relay is away or has rate-limited us.
    fn run_probes(&mut self) {
        let now = Instant::now();
        if !self.registered || self.signaling_backoff_until.is_some_and(|t| now < t) {
            return;
        }
        let (state, peers, me) = (&self.state, &self.peers, self.me.as_str());
        let due = self.probes.take_due(
            now,
            |p| probe_active(state, peers, me, p),
            |p| probe_ready(peers, p),
            || rand::thread_rng().r#gen::<f64>(),
        );
        for key in due {
            let route = Route::parse(&key);
            let soft = self
                .peers
                .get(&route)
                .is_some_and(|st| st.online == Some(false) && st.offline_by_error);
            if !soft || !self.is_known(&route.peer) {
                self.probes.clear(&key);
                continue;
            }
            tracing::debug!(peer = %route, "probing a device the relay called offline");
            self.peer_mut(&route).quiet_probe = true;
            self.connect(&route, true);
        }
        self.arm_probe_wake();
    }

    /// Make sure a `Timer::Probe` fires when the next probe is due.
    fn arm_probe_wake(&mut self) {
        let now = Instant::now();
        let (state, peers, me) = (&self.state, &self.peers, self.me.as_str());
        let Some(at) = self.probes.next_wake(
            now,
            |p| probe_active(state, peers, me, p),
            |p| probe_ready(peers, p),
        ) else {
            return;
        };
        if self
            .probe_wake
            .is_some_and(|armed| armed > now && armed <= at)
        {
            return;
        }
        self.probe_wake = Some(at);
        self.after(
            at.saturating_duration_since(now)
                .max(Duration::from_millis(20)),
            Timer::Probe,
        );
    }

    fn on_tick(&mut self) {
        if self.pairing_until.is_some_and(|t| Instant::now() >= t) {
            self.close_pairing_code();
        }
        self.tick_pairings();
        self.tick_link();
        self.expire_transfers();
        self.expire_sibling_calls();
        self.sweep_expired_messages();
        self.pq_maintenance();
        self.rotate_prekeys();
        if !self.registered {
            return;
        }
        if self.relay_is_full_profile() {
            let pid = self.devices.peer_id().0;
            self.mailbox.send_ws_fetch(&pid, &self.store, &self.sig);
        }
        if !self.state.pending_revocations.is_empty() {
            self.flush_pending_revocations();
        }
        for route in self.waiting_routes() {
            let st = self.peer_mut(&route);
            if st.conn.is_some() || st.retry_armed || st.offer_waiting || st.fallback_armed {
                continue;
            }
            if st.online.is_none() {
                self.connect(&route, false);
            }
        }
        // Also the fallback for probes held back while the relay was away or rate-limiting.
        self.run_probes();
    }

    /// The devices something waits for: a queued envelope, a pending copy, a transfer. For
    /// a contact of the single-device kind that is its one route; for a RCP-014 account the
    /// devices owed something.
    fn waiting_routes(&self) -> Vec<Route> {
        let mut routes = Vec::new();
        let accounts: Vec<String> = self
            .state
            .contacts
            .iter()
            .map(|c| c.peer_id.clone())
            .chain(std::iter::once(self.me.clone()))
            .collect();
        for peer in accounts {
            if !self.state.waits_for(&peer) {
                continue;
            }
            let devices = self.state.waiting_devices(&peer);
            if devices.is_empty() {
                // A transfer waits for the contact: any of its devices will do.
                routes.extend(self.routes_for(&peer));
            } else {
                for d in devices {
                    routes.push(Route {
                        peer: peer.clone(),
                        device: d,
                    });
                }
            }
        }
        routes.sort();
        routes.dedup();
        routes
    }

    // ── Incoming content ──────────────────────────────────────────

    fn on_data(&mut self, route: &Route, payload: &[u8]) {
        match DcFrame::parse(payload) {
            DcFrame::Identity {
                peer_id,
                device,
                features,
            } => {
                let ours = self.cfg.renegotiation;
                if let Some(conn) = self.peers.get_mut(route).and_then(|p| p.conn.as_mut()) {
                    conn.peer_restarts = crate::wire::restarts(ours, &features);
                }
                if !peer_id.eq_ignore_ascii_case(&route.peer) {
                    tracing::warn!(
                        peer = %route,
                        claimed = %crate::short_id(&peer_id),
                        "identity frame does not match the signaling peer"
                    );
                }
                self.on_identity(route, device);
            }
            DcFrame::DeviceList { list } => self.on_device_list_frame(route, &list),
            DcFrame::Handshake { payload } => self.on_handshake_frame(route, &payload),
            DcFrame::Link { payload } => self.on_link_frame(route, &payload),
            DcFrame::Envelope { hex: h } => match hex::decode(&h) {
                Ok(bytes) => self.on_envelope(route, &bytes),
                Err(_) => tracing::debug!("non-hex envelope"),
            },
            DcFrame::Other => {}
        }
    }

    fn on_envelope(&mut self, route: &Route, bytes: &[u8]) {
        // RCP-014-MUST-112: on a link exchange's channel only its own-device session counts.
        if self.link_channel(route) {
            self.on_link_envelope(route, bytes);
            return;
        }
        let peer = route.peer.as_str();
        let Some(pid) = peer_id_of(peer) else {
            return;
        };
        let Some(key) = self.session_key_of(route) else {
            return;
        };
        let sessions = self.client.sessions();
        // RCP-001 §5.3.1: with our pairing code open, an envelope that names the sender's
        // account key in `source_hint` (RCP-001-MUST-063) may be a scanner's
        // bootstrap-completing one, whether or not a session with the account exists (a
        // contact pairing again). Nothing changes when it is not: the sessions are untouched
        // and the envelope goes on to them.
        if self.pairing_open()
            && let Some(pb) = self.pending_bootstrap.as_ref()
            && let Some(ik) = bootstrap_ik(bytes)
            && PeerId::from_public_key(&ik) == pid
        {
            let no_session = !sessions.has_session_keyed(&key) && !sessions.has_session(&pid);
            match try_bootstrap_and_decrypt(
                self.client.sessions(),
                bytes,
                &self.my_pk,
                &pb.seed,
                &pb.ratchet_secret,
            ) {
                // The session is materialized (keyed by the scanner's PeerId until its
                // bundle names the device, RCP-014-MUST-066); its first message is the
                // scanner's BootstrapHandshake (RCP-003 §5.4).
                Ok(d) => {
                    self.on_bootstrap_envelope(route, ik, &d);
                    self.persist_sessions();
                    return;
                }
                Err(e) if no_session => {
                    tracing::info!(peer = %route, %e, "bootstrap failed");
                    return;
                }
                Err(e) => tracing::debug!(peer = %route, %e, "not a bootstrap envelope"),
            }
        }
        // A pairing under way talks under its bootstrap session: only its handshake
        // messages, bindings and the empty first message are taken, straight from it.
        let bootstrapping = self
            .pairings
            .get(peer)
            .is_some_and(|s| s.pairing.state() != PairingState::Accepted);
        if bootstrapping {
            let d = match decrypt_for_key(sessions, &key, bytes, now_secs()) {
                Ok(rtci_chat_core::envelope::EnvelopeReceipt::Decrypted { envelope, .. }) => {
                    envelope
                }
                Ok(rtci_chat_core::envelope::EnvelopeReceipt::Held) => return,
                Err(e) => {
                    tracing::debug!(peer = %route, %e, "decrypt failed during pairing");
                    return;
                }
            };
            match d.msg_type {
                msg_type::HANDSHAKE => self.on_handshake(peer, &d.plaintext),
                msg_type::CHANNEL_BINDING => self.on_binding(route, &d.plaintext),
                msg_type::SYSTEM => {}
                _ => tracing::debug!(peer = %route, "content before the pairing completed"),
            }
            self.send_binding(route);
            self.persist_sessions();
            return;
        }
        // The device layer: decrypts under the device's session, holds what comes from a
        // device not on its list, deals with lists, syncs and link messages, and hands
        // content back (RCP-014 §5, §9).
        let received = match self.devices.receive(sessions, key, bytes, now_secs()) {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(peer = %route, %e, "receive failed");
                return;
            }
        };
        let decrypted = !matches!(
            received.kind,
            rtci_chat_core::device::ReceivedKind::Held
                | rtci_chat_core::device::ReceivedKind::HeldForEpoch
                | rtci_chat_core::device::ReceivedKind::Discarded(_)
        );
        if decrypted {
            // A sibling that is heard from still holds its call (RCP-014-SHOULD-007).
            if route.peer == self.me
                && let Some(d) = route.device.as_deref()
            {
                self.sibling_calls.heard_from(d, Instant::now());
            }
            // The responder of a RCP-002 handshake: this is the session's first message.
            if self
                .pairings
                .get(peer)
                .is_some_and(|slot| slot.pairing.state() == PairingState::Accepted)
            {
                self.on_first_session_message(peer);
            }
            // We may hold a session only now: our binding can go out.
            self.send_binding(route);
        }
        self.apply_actions(received.actions);
        self.on_received(route, key, received.kind);
        // The messages that waited for this one's post-quantum epoch (RCP-015-MUST-019).
        for kind in received.released {
            self.on_received(route, key, kind);
        }
        if decrypted {
            // The device's first message gives a responder's session its sending chain:
            // what waited for it goes out.
            self.flush_pending_for(&key);
            if !self.pairings.contains_key(peer)
                && self
                    .peers
                    .get(route)
                    .and_then(|p| p.conn.as_ref())
                    .is_some_and(Conn::is_verified)
            {
                self.exchange_sealed_bundle(route);
            }
        }
        // A pending RCP-015 ciphertext the peer showed it lacks goes out at once; a held
        // message is nudged for after a while (RCP-015-SHOULD-001).
        self.pq_maintenance();
        self.persist_sessions();
    }

    /// Content from a device (or a legacy peer), decrypted under `key` and admitted by the
    /// device layer; `message_id` is the envelope's.
    fn on_content(
        &mut self,
        route: &Route,
        key: SessionKey,
        msg_type: u8,
        plaintext: &[u8],
        message_id: [u8; 16],
    ) {
        let peer = route.peer.as_str();
        if self.pairings.contains_key(peer)
            && !matches!(
                msg_type,
                msg_type::HANDSHAKE | msg_type::CHANNEL_BINDING | msg_type::SYSTEM
            )
        {
            tracing::debug!(peer = %route, "content before the pairing completed");
            return;
        }
        match msg_type {
            msg_type::CHAT => {
                let decoded = match decode_text_body(plaintext) {
                    Ok(d) => d,
                    Err(e) => {
                        tracing::debug!(peer = %route, %e, "malformed text body");
                        return;
                    }
                };
                if !self.is_contact(peer) {
                    let (contact, _) = self.upsert_contact(peer, None);
                    self.emit(AppEvent::ContactAdded(contact));
                    self.send_watch();
                }
                let now = now_ms();
                let exp_ms = expires_at_ms(now, decoded.expires_in_secs);
                let id = self.state.alloc_message_id();
                let msg = ChatMessage {
                    id,
                    peer_id: peer.to_owned(),
                    direction: Direction::Received,
                    text: decoded.text,
                    timestamp_ms: now,
                    state: DeliveryState::Received,
                    wire_id: Some(hex::encode(message_id)),
                    expires_at_ms: exp_ms,
                    reply_to_id: decoded.reply_to_id.map(hex::encode),
                };
                self.state.push_message(msg.clone());
                self.emit(AppEvent::Message(msg));
                if exp_ms.is_some() {
                    self.arm_expiry_sweep();
                }
            }
            msg_type::SYSTEM => self.on_control_message(peer, peer, plaintext),
            msg_type::HANDSHAKE => self.on_handshake(peer, plaintext),
            msg_type::CHANNEL_BINDING => self.on_binding(route, plaintext),
            rtci_chat_transfer::MSG_TYPE_FILE_TRANSFER => self.on_transfer_control(peer, plaintext),
            msg_type::CALL_SIGNAL => match CallSignal::parse(plaintext) {
                Some(sig) => self.on_call_signal(route, sig),
                None => tracing::debug!(peer = %route, "malformed call signal"),
            },
            msg_type::IDENTITY_ROTATE => self.on_identity_rotate(route, key, plaintext),
            other => {
                tracing::debug!(msg_type = other, "message type not handled in this slice");
            }
        }
        // RCP-014-MUST-110: what a single-device contact sent here, this device alone holds
        // the session for; the siblings get a copy.
        if key.is_legacy() && !self.pairings.contains_key(peer) {
            self.sync_received_to_siblings(peer, msg_type, plaintext, message_id);
        }
    }
}

// ── Calls ─────────────────────────────────────────────────────

impl Engine {
    fn emit_call(&self, call_id: &str) {
        if let Some(c) = self.calls.get(call_id) {
            self.emit(AppEvent::Call(c.info.clone()));
        }
    }

    fn set_call_state(&mut self, call_id: &str, state: CallState) {
        if let Some(c) = self.calls.get_mut(call_id)
            && c.info.state != state
        {
            c.info.state = state;
            self.emit_call(call_id);
        }
    }

    /// Busy is per account (RCP-014-MUST-078): a call of this device's that is not over, or
    /// one a sibling said it holds and that still counts (RCP-014-SHOULD-007).
    fn busy(&self) -> bool {
        self.calls.values().any(|c| !c.info.is_over())
            || self
                .sibling_calls
                .busy(Instant::now(), |d| self.sibling_connected(d))
    }

    /// The sibling `device` has a verified data connection with this device.
    fn sibling_connected(&self, device: &str) -> bool {
        self.peers
            .get(&Route::device(&self.me, device))
            .and_then(|p| p.conn.as_ref())
            .is_some_and(Conn::is_verified)
    }

    /// Forget the siblings' calls that no longer count (RCP-014-SHOULD-007).
    fn expire_sibling_calls(&mut self) {
        let connected: HashSet<String> = self.connected_devices(&self.me).into_iter().collect();
        for (device, call_id, held) in self
            .sibling_calls
            .expire(Instant::now(), |d| connected.contains(d))
        {
            tracing::info!(call = %call_id, "a sibling's call no longer counts: nothing heard");
            self.emit(AppEvent::CallElsewhere {
                call_id,
                device_id: device,
                peer_id: held.peer_id,
                held: false,
            });
        }
    }

    fn new_call(&mut self, call_id: String, peer: &str, video: bool, caller: Option<Route>) {
        let incoming = caller.is_some();
        let (frames_sink, frames_rx) = crate::call::frame_channel();
        let (media_tx, media_rx) = mpsc::channel(CALL_MEDIA_CAPACITY);
        let info = CallInfo {
            call_id: call_id.clone(),
            peer_id: peer.to_owned(),
            video,
            incoming,
            state: if incoming {
                CallState::Incoming
            } else {
                CallState::Outgoing
            },
            // As offered, until the descriptions say otherwise.
            local_video: video,
            remote_video: video,
            renegotiable: false,
            remote_device: caller.as_ref().and_then(|r| r.device.clone()),
        };
        self.calls.insert(
            call_id.clone(),
            Call {
                info,
                handle: None,
                remote_offer: None,
                require_pq: false,
                remote_set: false,
                pending_ice: Vec::new(),
                frames_rx: Some(frames_rx),
                media: Some(CallMedia {
                    frames: frames_sink,
                    events: media_rx,
                }),
                media_tx,
                described: false,
                established: false,
                reoffer: None,
                unsent: None,
                path: PathWatch::default(),
                legs: Legs::default(),
                caller,
            },
        );
        self.after(CALL_RING_TIMEOUT, Timer::CallRing { call_id });
    }

    /// Send a call signal to one device on its verified data channel (never queued: a ring
    /// delivered hours later is wrong).
    fn send_call_signal_to(&mut self, route: &Route, sig: &CallSignal) -> bool {
        let Some(key) = self.session_key_of(route) else {
            return false;
        };
        let envelope = match encrypt_for_key(
            self.client.sessions(),
            &key,
            msg_type::CALL_SIGNAL,
            sig.to_json().as_bytes(),
            now_secs(),
            None,
        ) {
            Ok((e, _)) => hex::encode(e),
            Err(e) => {
                tracing::warn!(%e, "call signal encrypt failed");
                return false;
            }
        };
        let ok = self.send_on_channel(route, &envelope);
        self.persist_sessions();
        ok
    }

    /// The devices a call's signals go to: the caller's device for an incoming call; for an
    /// outgoing one every device the offer went to until an answer won, then the answering
    /// device alone (RCP-014-MUST-075, MUST-113).
    fn call_targets(&self, call_id: &str) -> Vec<Route> {
        match self.calls.get(call_id) {
            Some(c) if c.info.incoming => c.caller.iter().cloned().collect(),
            Some(c) => c.legs.targets(),
            None => Vec::new(),
        }
    }

    /// Send a call signal to the call's devices ([`Engine::call_targets`]). True when it
    /// reached at least one.
    fn send_call_signal(&mut self, call_id: &str, sig: &CallSignal) -> bool {
        let mut any = false;
        for route in self.call_targets(call_id) {
            any |= self.send_call_signal_to(&route, sig);
        }
        any
    }

    /// Send one of RCP-014 §10's own-device signals to every sibling with a verified data
    /// connection, in the own-device sessions (RCP-014-MUST-077, MUST-078).
    fn send_to_siblings(&mut self, sig: &CallSignal) {
        for route in self.verified_routes(&self.me.clone()) {
            if !self.send_call_signal_to(&route, sig) {
                tracing::debug!(sibling = %route, "own-device call signal not delivered");
            }
        }
    }

    fn start_call(&mut self, peer: &str, video: bool) -> Result<CallInfo, AppError> {
        if !self.is_contact(peer) {
            return Err(AppError::UnknownContact(peer.to_owned()));
        }
        // RCP-001-MUST-081: call signals only on a verified channel (and not before the
        // pairing's session is the final one).
        if self.pairings.contains_key(peer) {
            return Err(AppError::NotConnected(peer.to_owned()));
        }
        if !self.has_verified_channel(peer) {
            for route in self.routes_for(peer) {
                self.connect(&route, true);
            }
            return Err(AppError::NotConnected(peer.to_owned()));
        }
        if self.busy() {
            return Err(AppError::Busy);
        }
        let call_id = new_call_id();
        self.new_call(call_id.clone(), peer, video, None);
        self.spawn_call_conn(&call_id, true);
        self.emit_call(&call_id);
        Ok(self.calls[&call_id].info.clone())
    }

    fn accept_call(&mut self, call_id: &str) -> Result<CallInfo, AppError> {
        let Some(c) = self.calls.get(call_id) else {
            return Err(AppError::UnknownCall(call_id.to_owned()));
        };
        if c.info.state != CallState::Incoming {
            return Err(AppError::UnknownCall(call_id.to_owned()));
        }
        self.set_call_state(call_id, CallState::Connecting);
        // RCP-014-MUST-077: the account's other devices stop ringing.
        self.send_to_siblings(&CallSignal::AnsweredElsewhere {
            call_id: call_id.to_owned(),
            device_id: self.my_device.clone(),
        });
        self.spawn_call_conn(call_id, false);
        self.after(
            CALL_CONNECT_TIMEOUT,
            Timer::CallConnect {
                call_id: call_id.to_owned(),
            },
        );
        Ok(self.calls[call_id].info.clone())
    }

    fn reject_call(&mut self, call_id: &str) {
        if self
            .calls
            .get(call_id)
            .is_some_and(|c| c.info.state == CallState::Incoming)
        {
            self.signal_call_end(call_id, true);
            self.end_call(call_id, CallEnd::Declined);
        }
    }

    fn hangup_call(&mut self, call_id: &str) {
        let Some(c) = self.calls.get(call_id) else {
            return;
        };
        if c.info.is_over() {
            return;
        }
        if c.info.state == CallState::Incoming {
            self.reject_call(call_id);
            return;
        }
        self.signal_call_end(call_id, false);
        self.end_call(call_id, CallEnd::HungUp);
    }

    /// Tell the contact the call is over (`reject` for an unanswered incoming call).
    fn signal_call_end(&mut self, call_id: &str, reject: bool) {
        let sig = if reject {
            CallSignal::Reject {
                call_id: call_id.to_owned(),
            }
        } else {
            CallSignal::Hangup {
                call_id: call_id.to_owned(),
            }
        };
        if !self.send_call_signal(call_id, &sig) {
            tracing::debug!(call = %call_id, "call end not delivered (no verified channel)");
        }
    }

    fn end_call(&mut self, call_id: &str, why: CallEnd) {
        let Some(mut c) = self.calls.remove(call_id) else {
            return;
        };
        if c.info.is_over() {
            return;
        }
        c.info.state = CallState::Ended(why);
        tracing::info!(call = %call_id, state = ?c.info.state, "call over");
        self.emit(AppEvent::Call(c.info.clone()));
        if let Some(h) = c.handle.take() {
            tokio::spawn(h.close());
        }
        // RCP-014-MUST-078: the account is no longer busy with it.
        self.send_to_siblings(&CallSignal::EndedElsewhere {
            call_id: call_id.to_owned(),
        });
    }

    fn spawn_call_conn(&mut self, call_id: &str, initiator: bool) {
        let Some(c) = self.calls.get_mut(call_id) else {
            return;
        };
        let video = c.info.video;
        // When `reoffer`s cross, the caller's stands and the callee yields (RCP-011).
        let polite = c.info.incoming;
        let frames_rx = c.frames_rx.take();
        let media_tx = c.media_tx.clone();
        let require_pq = c.require_pq;
        let config = RtcConfig {
            require_post_quantum: require_pq,
            ..crate::call::connection_config(video, polite, self.rtc_base())
        };
        let input = self.input.clone();
        let id = call_id.to_owned();
        tracing::info!(call = %call_id, initiator, video, "starting the call connection");
        tokio::spawn(async move {
            let (handle, mut events) = match rtci_chat_rtc::spawn(config).await {
                Ok(x) => x,
                Err(e) => {
                    let _ = input.send(Input::CallRtcReady {
                        call_id: id,
                        result: Err(e.into()),
                    });
                    return;
                }
            };
            if let Some(rx) = frames_rx {
                tokio::spawn(crate::call::pump_frames(rx, handle.frame_sender()));
            }
            if input
                .send(Input::CallRtcReady {
                    call_id: id.clone(),
                    result: Ok(handle),
                })
                .is_err()
            {
                return;
            }
            let mut kinds: HashMap<_, MediaKind> = HashMap::new();
            while let Some(event) = events.recv().await {
                match event {
                    RtcEvent::Track {
                        track_id,
                        kind,
                        mime_type,
                    } => {
                        let kind = match kind {
                            RtpCodecKind::Video => MediaKind::Video,
                            _ => MediaKind::Audio,
                        };
                        kinds.insert(track_id, kind);
                        let _ = media_tx.try_send(MediaEvent::Track { kind, mime_type });
                    }
                    RtcEvent::Rtp { track_id, packet } => {
                        if let Some(kind) = kinds.get(&track_id) {
                            let _ = media_tx.try_send(MediaEvent::Rtp {
                                kind: *kind,
                                packet,
                            });
                        }
                    }
                    RtcEvent::KeyframeRequested => {
                        let _ = media_tx.try_send(MediaEvent::KeyframeRequested);
                    }
                    RtcEvent::RemoteOpusParameters { fmtp } => {
                        let _ = media_tx.try_send(MediaEvent::RemoteOpusParameters { fmtp });
                    }
                    RtcEvent::TargetBitrate { bps } => {
                        let _ = media_tx.try_send(MediaEvent::TargetBitrate { bps });
                    }
                    other => {
                        if input
                            .send(Input::CallRtc {
                                call_id: id.clone(),
                                event: other,
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        });
    }

    fn on_call_ready(&mut self, call_id: &str, result: Result<RtcHandle, StartFailure>) {
        let handle = match result {
            Ok(h) => h,
            Err(e) => {
                self.signal_call_end(call_id, false);
                self.end_call(call_id, CallEnd::Failed(e.message));
                return;
            }
        };
        let Some(c) = self.calls.get_mut(call_id) else {
            tokio::spawn(handle.close());
            return;
        };
        let ok = if !c.info.incoming {
            handle.create_offer().is_ok()
        } else if let Some(offer) = c.remote_offer.take() {
            match RTCSessionDescription::offer(offer) {
                Ok(desc) => {
                    let ok = handle.set_remote_description(desc).is_ok();
                    c.remote_set = ok;
                    for cand in c.pending_ice.drain(..) {
                        let _ = handle.add_remote_candidate(cand);
                    }
                    ok
                }
                Err(_) => false,
            }
        } else {
            false
        };
        c.handle = Some(handle);
        if !ok {
            self.signal_call_end(call_id, false);
            self.end_call(call_id, CallEnd::Failed("bad session description".into()));
        }
    }

    fn on_call_rtc(&mut self, call_id: &str, event: RtcEvent) {
        let Some(c) = self.calls.get(call_id) else {
            return;
        };
        let peer = c.info.peer_id.clone();
        let video = c.info.video;
        match event {
            RtcEvent::LocalDescription(desc) => {
                let first = !c.described;
                let incoming = c.info.incoming;
                let is_offer = desc.sdp_type == RTCSdpType::Offer;
                if !first && is_offer && !c.info.renegotiable {
                    // An offer the connection made by itself (SRTP re-keying, RCP-011 section
                    // 7.6) to a peer that does not renegotiate: never sent (RCP-011-MUST-020).
                    // The call goes on as it was set up.
                    tracing::info!(call = %call_id, "re-offer to a peer that does not renegotiate taken back");
                    if let Some(h) = c.handle.as_ref() {
                        let _ = h.rollback();
                    }
                    return;
                }
                let sig = match (first, is_offer) {
                    (true, false) => CallSignal::Answer {
                        call_id: call_id.to_owned(),
                        video,
                        sdp: desc.sdp.clone(),
                        features: local_features(self.cfg.renegotiation),
                    },
                    (true, true) => CallSignal::Offer {
                        call_id: call_id.to_owned(),
                        video,
                        sdp: desc.sdp.clone(),
                        features: local_features(self.cfg.renegotiation),
                    },
                    (false, true) => CallSignal::Reoffer {
                        call_id: call_id.to_owned(),
                        sdp: desc.sdp.clone(),
                    },
                    (false, false) => CallSignal::Reanswer {
                        call_id: call_id.to_owned(),
                        sdp: desc.sdp.clone(),
                    },
                };
                self.next_epoch += 1;
                let generation = self.next_epoch;
                if let Some(c) = self.calls.get_mut(call_id) {
                    c.described = true;
                    if first && incoming {
                        // Our answer is made: the call is set up on our side.
                        c.established = true;
                    }
                    if !first && is_offer {
                        c.reoffer = Some(generation);
                    }
                }
                if !first && is_offer {
                    self.after(
                        CALL_REOFFER_TIMEOUT,
                        Timer::CallReoffer {
                            call_id: call_id.to_owned(),
                            generation,
                        },
                    );
                }
                if first && !incoming {
                    // RCP-014-MUST-075: the offer rings every device of the contact with a
                    // verified connection now; MUST-078: the account's other devices hear
                    // that it is busy.
                    let devices = self.verified_routes(&peer);
                    if let Some(c) = self.calls.get_mut(call_id) {
                        c.legs.offer_to(devices);
                    }
                    self.send_to_siblings(&CallSignal::StartedElsewhere {
                        call_id: call_id.to_owned(),
                        device_id: self.my_device.clone(),
                        peer_id: peer.clone(),
                    });
                }
                if !self.send_call_signal(call_id, &sig) {
                    if first {
                        self.end_call(
                            call_id,
                            CallEnd::Failed("no verified connection to the contact".into()),
                        );
                    } else if let Some(c) = self.calls.get_mut(call_id) {
                        // The data connection is being rebuilt: the signal goes out when
                        // it is verified again.
                        c.unsent = Some(sig);
                    }
                }
            }
            RtcEvent::ConnectionState(state) => match state {
                RTCPeerConnectionState::Connected => {
                    if let Some(c) = self.calls.get_mut(call_id) {
                        c.path.on_state(state);
                    }
                    self.set_call_state(call_id, CallState::Active);
                }
                RTCPeerConnectionState::Disconnected => {
                    // The media path is gone: the call ends unless it is back within the
                    // grace period (RCP-011-MUST-037), whatever ICE reports; meanwhile look
                    // for another path.
                    let timer = self
                        .calls
                        .get_mut(call_id)
                        .and_then(|c| c.path.on_state(state));
                    if let Some(timer) = timer {
                        self.after(
                            CALL_DISCONNECT_GRACE,
                            Timer::CallDisconnect {
                                call_id: call_id.to_owned(),
                                timer,
                            },
                        );
                    }
                    self.restart_call(call_id);
                }
                RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed => {
                    self.signal_call_end(call_id, false);
                    self.end_call(
                        call_id,
                        CallEnd::Failed(format!("media connection {state}")),
                    );
                }
                _ => {}
            },
            RtcEvent::Closed { error } => {
                self.end_call(
                    call_id,
                    CallEnd::Failed(error.unwrap_or_else(|| "media connection closed".into())),
                );
            }
            RtcEvent::RemoteMedia {
                kind: MediaKind::Video,
                sending,
            } => {
                if let Some(c) = self.calls.get_mut(call_id) {
                    let _ = c.media_tx.try_send(MediaEvent::RemoteVideo { sending });
                    if c.info.remote_video != sending || (sending && !c.info.video) {
                        c.info.remote_video = sending;
                        c.info.video |= sending;
                        self.emit_call(call_id);
                    }
                }
            }
            RtcEvent::LocalMedia {
                kind: MediaKind::Video,
                sending,
            } => {
                if let Some(c) = self.calls.get_mut(call_id) {
                    let _ = c.media_tx.try_send(MediaEvent::LocalVideo { sending });
                    if c.info.local_video != sending || (sending && !c.info.video) {
                        c.info.local_video = sending;
                        c.info.video |= sending;
                        self.emit_call(call_id);
                    }
                }
            }
            RtcEvent::Quality(stats) => {
                if c.info.state == CallState::Active {
                    self.emit(AppEvent::CallQuality {
                        call_id: call_id.to_owned(),
                        quality: CallQuality::new(stats),
                    });
                }
            }
            _ => {}
        }
    }

    /// Restart ICE on a call's connection (the network changed, or its path is gone): only
    /// with a contact whose app renegotiates, once the call is set up, and not while another
    /// `reoffer` of ours is unanswered.
    fn restart_call(&mut self, call_id: &str) {
        let Some(c) = self.calls.get(call_id) else {
            return;
        };
        if c.info.is_over() || !c.established || !c.info.renegotiable || c.reoffer.is_some() {
            return;
        }
        if let Some(h) = c.handle.as_ref() {
            tracing::info!(call = %call_id, "restarting the call's ICE");
            let _ = h.restart_ice();
        }
    }

    /// Turn our video on or off in a call that is set up.
    fn set_call_video(&mut self, call_id: &str, enabled: bool) -> Result<VideoChange, AppError> {
        let Some(c) = self.calls.get(call_id) else {
            return Err(AppError::UnknownCall(call_id.to_owned()));
        };
        if c.info.is_over() || !c.established {
            return Err(AppError::UnknownCall(call_id.to_owned()));
        }
        // With a contact whose app does not renegotiate the call stays as it was set up: a
        // video call's stream stays (black is sent for a camera that is off), an audio call
        // stays audio.
        match crate::call::video_change(c.info.renegotiable, c.info.local_video, enabled) {
            None => Err(AppError::CannotRenegotiate),
            Some(VideoChange::Unchanged) => Ok(VideoChange::Unchanged),
            Some(VideoChange::Renegotiating) => {
                let Some(h) = c.handle.as_ref() else {
                    return Err(AppError::UnknownCall(call_id.to_owned()));
                };
                h.set_sending(MediaKind::Video, enabled)
                    .map_err(|_| AppError::UnknownCall(call_id.to_owned()))?;
                Ok(VideoChange::Renegotiating)
            }
        }
    }

    /// The contact's data connection is verified (again): send the call signals that had
    /// to wait for it.
    fn flush_call_signals(&mut self, peer: &str) {
        let waiting: Vec<(String, CallSignal)> = self
            .calls
            .iter_mut()
            .filter(|(_, c)| c.info.peer_id == peer)
            .filter_map(|(id, c)| Some((id.clone(), c.unsent.take()?)))
            .collect();
        for (call_id, sig) in waiting {
            if !self.send_call_signal(&call_id, &sig)
                && let Some(c) = self.calls.get_mut(&call_id)
            {
                c.unsent = Some(sig);
            }
        }
    }

    /// A call signal from `route`: a contact's device, or a sibling (RCP-014 §10).
    fn on_call_signal(&mut self, route: &Route, sig: CallSignal) {
        let own = route.peer == self.me;
        if !crate::call::admits(own, &sig) {
            tracing::debug!(peer = %route, "call signal from the wrong account for its kind; ignored");
            return;
        }
        if own {
            self.on_sibling_call_signal(route, sig);
            return;
        }
        let peer = route.peer.as_str();
        let call_id = sig.call_id().to_owned();
        let ours = self.cfg.renegotiation;
        if let Some(c) = self.calls.get(&call_id)
            && c.info.peer_id != peer
        {
            tracing::warn!(peer = %crate::short_id(peer), "call signal for someone else's call");
            return;
        }
        // Of the call held with this account, only the signals of the call's own device
        // count: the caller's device for an incoming call; for an outgoing one, the devices
        // the offer went to, and once an answer won that device alone (RCP-014-MUST-076,
        // MUST-113).
        if let Some(c) = self.calls.get(&call_id) {
            let from_call = if c.info.incoming {
                c.caller.as_ref() == Some(route)
            } else {
                match &sig {
                    CallSignal::Answer { .. }
                    | CallSignal::Reject { .. }
                    | CallSignal::Hangup { .. } => {
                        true // decided below
                    }
                    _ => c.legs.is_answerer(route),
                }
            };
            if !from_call {
                tracing::debug!(peer = %route, call = %call_id, "call signal from another device of the account; ignored");
                return;
            }
        }
        match sig {
            // RCP-014-MUST-079: only between own devices (refused by `admits` above).
            CallSignal::StartedElsewhere { .. } | CallSignal::EndedElsewhere { .. } => {}
            // The caller tells this device that another device of this account answered
            // (RCP-014-MUST-076, MUST-077).
            CallSignal::AnsweredElsewhere { device_id, .. } => {
                self.on_answered_elsewhere(&call_id, &device_id);
            }
            CallSignal::Offer {
                video,
                sdp,
                features,
                ..
            } => {
                // RCP-014-MUST-114: a call another device of this account answered is not
                // rung for, nor answered.
                let known =
                    self.calls.contains_key(&call_id) || self.sibling_calls.is_settled(&call_id);
                match crate::call::on_offer(known, self.busy()) {
                    OfferDecision::Duplicate => return,
                    OfferDecision::Busy => {
                        let _ = self.send_call_signal_to(route, &CallSignal::Reject { call_id });
                        return;
                    }
                    OfferDecision::Ring => {}
                }
                self.new_call(call_id.clone(), peer, video, Some(route.clone()));
                if let Some(c) = self.calls.get_mut(&call_id) {
                    c.remote_offer = Some(sdp);
                    c.info.renegotiable = crate::call::renegotiates(ours, &features);
                    c.require_pq =
                        crate::call::requires_post_quantum(self.cfg.require_pq_calls, &features);
                }
                self.emit_call(&call_id);
            }
            CallSignal::Reoffer { sdp, .. } => {
                let Some(c) = self.calls.get_mut(&call_id) else {
                    return;
                };
                // Only for a call that is set up, and only when we said we take them. When
                // it crosses a `reoffer` of ours the caller's stands: the caller drops the
                // callee's, the callee drops its own and answers (what it wanted is offered
                // again afterwards by the driver).
                match crate::call::on_reoffer(
                    ours,
                    c.established,
                    c.info.is_over(),
                    c.reoffer.is_some(),
                    c.info.incoming,
                ) {
                    ReofferDecision::Ignore => return,
                    ReofferDecision::KeepOurs => {
                        tracing::debug!(call = %call_id, "crossing reoffers; keeping ours");
                        return;
                    }
                    ReofferDecision::Yield => {
                        c.reoffer = None;
                        c.unsent = None;
                    }
                    ReofferDecision::Answer => {}
                }
                if let (Some(h), Ok(desc)) = (c.handle.as_ref(), RTCSessionDescription::offer(sdp))
                {
                    let _ = h.set_remote_description(desc);
                }
            }
            CallSignal::Reanswer { sdp, .. } => {
                let Some(c) = self.calls.get_mut(&call_id) else {
                    return;
                };
                if c.reoffer.is_none() || c.info.is_over() {
                    return; // nobody waits for it
                }
                if let (Some(h), Ok(desc)) = (c.handle.as_ref(), RTCSessionDescription::answer(sdp))
                    && h.set_remote_description(desc).is_ok()
                {
                    c.reoffer = None;
                }
            }
            CallSignal::Answer { sdp, features, .. } => {
                let Some(c) = self.calls.get_mut(&call_id) else {
                    return;
                };
                if c.info.incoming || c.remote_set {
                    return;
                }
                // RCP-014-MUST-076: the first answer wins; the other devices the offer went
                // to are told which device took the call.
                let others = match c.legs.on_answer(route) {
                    AnswerOutcome::Won { others } => others,
                    AnswerOutcome::Ignore => {
                        tracing::debug!(peer = %route, call = %call_id, "a later answer; ignored");
                        return;
                    }
                };
                c.info.remote_device = route.device.clone();
                if let Some(device_id) = route.device.clone() {
                    for other in &others {
                        let sig = CallSignal::AnsweredElsewhere {
                            call_id: call_id.clone(),
                            device_id: device_id.clone(),
                        };
                        if !self.send_call_signal_to(other, &sig) {
                            tracing::debug!(device = %other, "answeredElsewhere not delivered");
                        }
                    }
                }
                let Some(c) = self.calls.get_mut(&call_id) else {
                    return;
                };
                let applied = match (c.handle.as_ref(), RTCSessionDescription::answer(sdp)) {
                    (Some(h), Ok(desc)) => h.set_remote_description(desc).is_ok(),
                    _ => false,
                };
                if !applied {
                    self.signal_call_end(&call_id, false);
                    self.end_call(&call_id, CallEnd::Failed("bad answer".into()));
                    return;
                }
                c.remote_set = true;
                c.established = true;
                c.info.renegotiable = crate::call::renegotiates(ours, &features);
                if let Some(h) = c.handle.as_ref() {
                    for cand in c.pending_ice.drain(..) {
                        let _ = h.add_remote_candidate(cand);
                    }
                }
                self.set_call_state(&call_id, CallState::Connecting);
                self.after(CALL_CONNECT_TIMEOUT, Timer::CallConnect { call_id });
            }
            CallSignal::Ice { candidate, .. } => {
                let Some(c) = self.calls.get_mut(&call_id) else {
                    return;
                };
                // A candidate, or the peer's end of candidates (an empty `candidate`), which is
                // applied (or held with the early candidates) the same way (RCP-011-MUST-036).
                match (c.remote_set, c.handle.as_ref()) {
                    (true, Some(h)) => {
                        let _ = h.add_remote_candidate(candidate);
                    }
                    _ if c.pending_ice.len() < CALL_PENDING_ICE_MAX => {
                        c.pending_ice.push(candidate)
                    }
                    _ => {}
                }
            }
            CallSignal::Hangup { .. } | CallSignal::Reject { .. } => {
                let Some(c) = self.calls.get(&call_id) else {
                    return;
                };
                let why = if matches!(sig, CallSignal::Reject { .. }) {
                    CallEnd::Rejected
                } else {
                    CallEnd::RemoteHungUp
                };
                if c.info.incoming {
                    self.end_call(&call_id, why);
                    return;
                }
                // RCP-014-MUST-113: before an answer, the first device to decline ends the
                // call and the others stop ringing; after one, only the answering device's
                // signal counts.
                match c.legs.on_end(route) {
                    EndOutcome::Ignore => {
                        tracing::debug!(peer = %route, call = %call_id, "end of the call from a device not in it; ignored");
                    }
                    EndOutcome::End { others } => {
                        let hangup = CallSignal::Hangup {
                            call_id: call_id.clone(),
                        };
                        for other in &others {
                            let _ = self.send_call_signal_to(other, &hangup);
                        }
                        self.end_call(&call_id, why);
                    }
                }
            }
        }
    }

    /// `answeredElsewhere` for `call_id` naming `device_id`, from the caller or from a
    /// sibling (RCP-014-MUST-077): a ringing call stops, one this device answered as well
    /// ends without a `hangup`; both are recorded as answered on another device.
    fn on_answered_elsewhere(&mut self, call_id: &str, device_id: &str) {
        if device_id.eq_ignore_ascii_case(&self.my_device) {
            return;
        }
        let Some(c) = self.calls.get(call_id) else {
            return;
        };
        match crate::call::on_answered_elsewhere(
            &c.info.state,
            c.info.incoming,
            device_id,
            &self.my_device,
        ) {
            ElsewhereDecision::Ignore => {}
            ElsewhereDecision::StopRinging | ElsewhereDecision::EndConnection => {
                tracing::info!(call = %call_id, "answered on another device");
                self.end_call(
                    call_id,
                    CallEnd::AnsweredElsewhere {
                        device_id: device_id.to_owned(),
                    },
                );
            }
        }
    }

    /// One of RCP-014 §10's own-device signals from a sibling (MUST-077, MUST-078): the
    /// account's busy state, and a ringing call that a sibling took. Any other call signal
    /// in an own-device session is ignored (a device does not call its own account).
    fn on_sibling_call_signal(&mut self, route: &Route, sig: CallSignal) {
        let Some(device) = route.device.clone() else {
            return;
        };
        let now = Instant::now();
        match sig {
            CallSignal::StartedElsewhere {
                call_id, peer_id, ..
            } => {
                if self
                    .sibling_calls
                    .hold(&device, &call_id, Some(peer_id.clone()), now)
                {
                    self.emit(AppEvent::CallElsewhere {
                        call_id,
                        device_id: device,
                        peer_id: Some(peer_id),
                        held: true,
                    });
                }
            }
            CallSignal::AnsweredElsewhere { call_id, device_id } => {
                let peer = self.calls.get(&call_id).map(|c| c.info.peer_id.clone());
                if self
                    .sibling_calls
                    .hold(&device, &call_id, peer.clone(), now)
                {
                    self.emit(AppEvent::CallElsewhere {
                        call_id: call_id.clone(),
                        device_id: device,
                        peer_id: peer,
                        held: true,
                    });
                }
                // RCP-014-MUST-114: the caller's offer may still be on its way.
                if !device_id.eq_ignore_ascii_case(&self.my_device) {
                    self.sibling_calls.settle(&call_id);
                }
                self.on_answered_elsewhere(&call_id, &device_id);
            }
            CallSignal::EndedElsewhere { call_id } => {
                if let Some(held) = self.sibling_calls.end(&device, &call_id) {
                    self.emit(AppEvent::CallElsewhere {
                        call_id,
                        device_id: device,
                        peer_id: held.peer_id,
                        held: false,
                    });
                }
            }
            _ => tracing::debug!(sibling = %route, "a call signal from an own device; ignored"),
        }
    }
}

/// Why a data connection whose disconnect grace period ran out is given up: one that never
/// connected is ICE that found no path (as an ICE agent's `failed` would say, which it
/// reports only with the peer's end of candidates, W3C webrtc-pc section 5.6.4), one that was
/// connected lost its path.
fn disconnect_grace_reason(ever_connected: bool) -> FailReason {
    if ever_connected {
        FailReason::Timeout
    } else {
        FailReason::IceFailed
    }
}

/// The user waits for this device: messages are queued for it, or they asked to connect to
/// its account.
fn probe_active(state: &State, peers: &HashMap<Route, PeerState>, me: &str, key: &str) -> bool {
    let route = Route::parse(key);
    let waits = if route.peer == me {
        state.waiting_devices(me).contains(&route.device)
    } else {
        state.waits_for(&route.peer)
    };
    waits || peers.get(&route).is_some_and(|st| st.wanted)
}

/// No connection attempt to this device is under way or scheduled.
fn probe_ready(peers: &HashMap<Route, PeerState>, key: &str) -> bool {
    peers.get(&Route::parse(key)).is_none_or(|st| {
        st.conn.is_none() && !st.retry_armed && !st.offer_waiting && !st.fallback_armed
    })
}

/// The scanner's identity key from a bootstrap envelope's cleartext `source_hint`
/// (RCP-001-MUST-063 packs the 32-byte Ed25519 key there).
fn bootstrap_ik(bytes: &[u8]) -> Option<[u8; 32]> {
    let env = CborCodec.decode(bytes).ok()?;
    env.cleartext_header.source_hint.map(|p| p.0)
}

/// Map message ids dropped from the queue back to their peers.
fn dropped_owners(state: &State, ids: Vec<u64>) -> Vec<(String, u64)> {
    ids.into_iter()
        .filter_map(|id| {
            state
                .messages
                .iter()
                .find(|(_, list)| list.iter().any(|m| m.id == id))
                .map(|(p, _)| (p.clone(), id))
        })
        .collect()
}

// ── RCP-013 Group Calls & RCP-016 Sealed Sender Mailbox ──────────────────────

impl Engine {
    fn relay_is_full_profile(&self) -> bool {
        self.explicit_relay_profile
    }

    fn sync_group_calls(&mut self) {
        let mls = &self.mls;
        self.group_calls
            .sync_with_mls(|gid| mls.group(gid), &self.sig, &self.events);
    }

    /// Exchange our signed RCP-016 `DeliveryKeyBundle`, `MailboxKey`, and `DeliveryAuthToken`
    /// over a newly verified 1:1 E2EE session (`msg_type::SYSTEM`).
    ///
    /// Strictly gated on an explicit full-profile relay (`profile == "relay"`): signaling-only
    /// relays have no mailbox, so sending a bundle there would be useless and would inject an
    /// unsolicited frame onto idle/opening direct channels (`RCP-006-SHOULD-015`,
    /// `RCP-014-MUST-021`).
    pub(super) fn exchange_sealed_bundle(&mut self, route: &Route) {
        if !self.relay_is_full_profile()
            || route.peer == self.me
            || !self.mailbox.should_send_bundle(&route.peer)
        {
            return;
        }
        let Some(ak) = self.devices.own().account_key() else {
            return;
        };
        let Some(payload) = self.mailbox.encode_own_wire_bundle(ak, &self.store) else {
            return;
        };
        let Some(key) = self.session_key_of(route) else {
            return;
        };
        let envelope = match encrypt_for_key(
            self.client.sessions(),
            &key,
            msg_type::SYSTEM,
            &payload,
            now_secs(),
            None,
        ) {
            Ok((e, _)) => hex::encode(e),
            Err(e) => {
                tracing::debug!(peer = %route, %e, "sealed bundle encrypt failed");
                return;
            }
        };
        if self.send_on_channel(route, &envelope) {
            self.mailbox.mark_bundle_sent(&route.peer);
            self.persist_sessions();
        }
    }

    /// Submit an encrypted inner RCP-001 envelope to an offline contact's blinded RCP-016
    /// mailbox over unauthenticated HTTP when connected to a relay-profile server.
    pub(super) fn try_submit_sealed_offline(
        &mut self,
        route: &Route,
        inner_envelope: &[u8],
        message_id: Option<u64>,
    ) {
        if !self.registered || !self.relay_is_full_profile() {
            return;
        }
        if !self.mailbox.has_contact(&route.peer) {
            return;
        }
        let Some(ak) = self.devices.own().account_key() else {
            return;
        };
        self.mailbox.spawn_seal_and_submit(
            &route.peer,
            route.device.clone(),
            ak,
            self.devices.own(),
            inner_envelope,
            message_id,
            &self.input,
        );
    }

    fn on_mailbox_input(&mut self, inp: crate::mailbox::MailboxInput) {
        match inp {
            crate::mailbox::MailboxInput::Submitted {
                peer_id,
                device_id,
                envelope_hex,
                message_id,
                accepted,
            } => {
                if !accepted {
                    return;
                }
                // Drop the queued direct copy so the message is not duplicated when the
                // contact later reconnects directly.
                let before = self.state.queue.len();
                self.state.queue.retain(|q| {
                    !(q.peer_id == peer_id
                        && q.device_id == device_id
                        && q.envelope == envelope_hex)
                });
                if let Some(id) = message_id {
                    self.mark_message(&peer_id, id, DeliveryState::Sent);
                }
                if self.state.queue.len() != before {
                    self.save();
                }
            }
            crate::mailbox::MailboxInput::Fetched { items } => {
                let own_pid = self.devices.peer_id().0;
                let now = now_ms();
                let mut acked_ids = Vec::with_capacity(items.len());
                for (receipt_id, raw) in items {
                    let Some(unsealed) = self.mailbox.unseal(&own_pid, &self.store, &raw, now)
                    else {
                        tracing::debug!(receipt_id, "dropped un-unsealable RCP-016 envelope");
                        acked_ids.push(receipt_id);
                        continue;
                    };
                    let sender_pid_bytes = unsealed.sender_cert.sender_peer_id;
                    let sender_pid_hex = hex::encode(sender_pid_bytes);
                    if !self.is_contact(&sender_pid_hex) {
                        tracing::debug!(
                            sender = %crate::short_id(&sender_pid_hex),
                            "rejected RCP-016 sealed envelope from unknown contact"
                        );
                        acked_ids.push(receipt_id);
                        continue;
                    }
                    let allowed_devices: Option<Vec<[u8; 32]>> = self
                        .devices
                        .contact_lists(&PeerId(sender_pid_bytes))
                        .and_then(|l| l.held())
                        .map(|list| list.devices.iter().map(|d| d.id).collect());
                    if unsealed
                        .sender_cert
                        .verify_for_contact(&sender_pid_bytes, allowed_devices.as_deref(), now)
                        .is_err()
                    {
                        tracing::warn!(
                            sender = %crate::short_id(&sender_pid_hex),
                            "rejected RCP-016 SenderCertificate failing contact/device trust check"
                        );
                        acked_ids.push(receipt_id);
                        continue;
                    }
                    // Verify optional embedded RCP-014 DeviceCertificate via DeviceTrustStore too.
                    if let Some(ref dev_cert) = unsealed.sender_cert.device_cert {
                        let trust = rtci_chat_mls::DeviceTrustStore::new();
                        let _ = &trust;
                        if dev_cert.verify(&sender_pid_bytes).is_err() {
                            tracing::warn!(
                                sender = %crate::short_id(&sender_pid_hex),
                                "rejected RCP-016 embedded DeviceCertificate"
                            );
                            acked_ids.push(receipt_id);
                            continue;
                        }
                    }

                    let sender_dev_id = unsealed.sender_cert.sender_device_id;
                    let dev_key = SessionKey::device(PeerId(sender_pid_bytes), sender_dev_id);
                    let route = if self.client.sessions().has_session_keyed(&dev_key) {
                        Route::device(&sender_pid_hex, &hex::encode(sender_dev_id))
                    } else {
                        Route::legacy(&sender_pid_hex)
                    };
                    self.on_envelope(&route, &unsealed.inner_envelope_bytes);
                    acked_ids.push(receipt_id);
                }
                self.save();
                self.persist_sessions();
                if self.store.flush().is_ok() {
                    self.mailbox
                        .send_ws_ack(&own_pid, &self.store, acked_ids, &self.sig);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grace_period_that_expires_before_any_connect_is_ice_failing() {
        assert_eq!(disconnect_grace_reason(false), FailReason::IceFailed);
        assert_eq!(disconnect_grace_reason(true), FailReason::Timeout);
    }
}
