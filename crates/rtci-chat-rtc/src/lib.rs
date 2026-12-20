//! Async façade over the sans-I/O [`rtci`] peer connection (`Brainwires/rtci`), driven by
//! `rtci-stream-driver`'s [`PeerDriver`].
//!
//! The engine does no I/O of its own; [`PeerDriver`] owns the sockets and timers of one
//! connection on an async runtime ([`RtcConfig::runtime`]: tokio's by default, a virtual-time
//! one in `rtci-chat-simnet`). Each connection runs as one task on that runtime that owns the
//! driver; the application talks to it through a command channel ([`RtcHandle`]) and an event
//! channel ([`RtcEvent`]).
//!
//! What the driver does:
//!
//! - **Candidates.** [`PeerDriver`] binds one UDP socket per local address when a gathering
//!   begins: the one address of [`RtcConfig::bind`], or with [`Gather::Interfaces`] every
//!   usable address of every interface, IPv4 and IPv6 ([`interface_selection`]: RFC 8445
//!   section 5.1.1.1's rules, RFC 8828 Mode 1). Each socket is a host candidate. The engine
//!   gathers the rest from those sockets: server-reflexive candidates from the STUN servers
//!   ([`RtcConfig::stun_servers`]) and a relayed one from the user's TURN server
//!   ([`RtcConfig::turn`], over UDP), the only one with [`IcePolicy::Relay`]. Remote mDNS host
//!   candidates (`<uuid>.local`, what Chromium and Safari announce instead of a private
//!   address) are resolved with an mDNS query: the engine asks, and the driver binds the mDNS
//!   sockets at the first query, so a connection that never sees one never touches multicast.
//! - **Negotiation.** A non-trickle offer or answer first (sent once its gathering is complete,
//!   or at [`RtcConfig::stun_timeout`] / [`RtcConfig::turn_timeout`]); afterwards
//!   renegotiation in either direction: an ICE restart ([`RtcHandle::restart_ice`], which
//!   gathers again on the addresses the machine has now) and turning a local track on or off
//!   ([`RtcHandle::set_sending`], which adds the sender when there is none). Offers that cross
//!   are settled by [`RtcConfig::polite`] (the polite side rolls its own back). A new DTLS
//!   association (SRTP re-keying) runs on new sockets, which the driver binds itself (RFC 8842
//!   section 5.1).
//! - **Media.** It sends VP8 and Opus tracks (encoded frames in, packetized here), delivers
//!   RTP packets and data-channel messages (binary and text), requests keyframes, and with
//!   [`RtcConfig::congestion`] runs the engine's congestion controller and reports its target
//!   bitrate ([`RtcEvent::TargetBitrate`]) for the encoder to follow. Video is repaired over
//!   RTX (RFC 4588); received audio can be de-jittered ([`RtcConfig::jitter_buffer`]).
//! - **Stats.** The engine's report on request ([`RtcHandle::stats`]) and a digest of it at
//!   an interval ([`RtcEvent::Quality`]).
//!
//! Every instant given to the engine is the runtime's clock: on `rtci-stream-driver`'s
//! `MockRuntime` (`rtci-chat-simnet`) the same loop runs in virtual time. Still to come: TURN
//! over TCP and TLS.

#![warn(missing_docs)]

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rtci::ice::NominationAcceptance;
use rtci::ice::mdns::MulticastDnsMode;
use rtci::interceptor::{
    CongestionControlHandle, DelayEstimator, LossBasedEstimator, PacerBuilder, PacerQueueOverflow,
    PerRtpSession, Registry, Slot,
};
use rtci::media_stream::{MediaStreamTrack, MediaStreamTrackId};
use rtci::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, DefaultInterceptorOptions, register_default_interceptors_with_options,
    register_default_interceptors_without_congestion_control,
};
use rtci::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_RTX, MIME_TYPE_VP8, MIME_TYPE_VP9, MediaEngine, RTCPacketTime,
};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceTransportPolicy};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::sdp::{RTCSdpType, RTCSessionDescription};
use rtci::peer_connection::srflx::ReflexiveGathering;
use rtci::peer_connection::state::{
    RTCIceConnectionState, RTCIceGatheringState, RTCPeerConnectionState,
};
use rtci::peer_connection::transport::{
    RTCDtlsRole, RTCIceCandidateInit, RTCIceCandidateType, RTCIceServer,
};
use rtci::peer_connection::turn_streams::RelayGathering;
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtp::codec::dependency_descriptor::DEPENDENCY_DESCRIPTOR_URI;
use rtci::rtp::codec::sframe::{SFramePayloadOrigin, SFramePayloader, SFrameReassembler};
use rtci::rtp::packetizer::Packetizer;
use rtci::rtp_transceiver::rtp_sender::RTCRtpHeaderExtensionEncryption;
use rtci::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability, RTCRtpRtxParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{
    RTCRtpReceiverId, RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId,
    RTCRtpTransceiverInit,
};
use rtci::sansio::Protocol as _;
use rtci::sdp::extmap::AUDIO_LEVEL_URI;
use rtci::statistics::StatsSelector;
use rtci::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use rtci_chat_sframe::{AUDIO_CONTEXT_ID, GroupMediaCipher, VIDEO_CONTEXT_ID};
use rtci_stream_driver::peer::{PeerDriver, PeerDriverConfig, PeerDriverEvent};
use rtci_stream_driver::runtime::{Runtime, TokioRuntime};
use rtci_stream_driver::sockets::{AddressFilter, AddressSelection, PortRange};
use tokio::sync::{mpsc, oneshot};

pub use rtci;
pub use rtci_stream_driver;

pub mod audio_neteq;
pub use rtci_audio::jitter;
pub use rtci_audio::neteq;
pub mod monitor;
#[cfg(feature = "test-turn")]
pub mod test_turn;
mod turn_server;

pub use audio_neteq::{NetEqAudioPlayout, NetEqJitterBuffer};
pub use monitor::NetworkMonitor;
pub use turn_server::{TurnServer, parse_turn_uri};

/// The clock of the default runtime ([`TokioRuntime`]): the system's monotonic clock. A
/// connection on another runtime reads that runtime's ([`Runtime::now`]); `rtci-chat-simnet`'s
/// receive paths read its virtual clock.
pub fn now() -> Instant {
    Instant::now()
}

/// Waits until `deadline` on tokio's clock (the default runtime's); never completes for
/// `None`. For a `select!` arm that wakes a receive path at an instant the engine names
/// without a packet arriving first, such as a sample builder's `poll_timeout()` (a gap that
/// reaches its time bound while nothing arrives).
pub async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

/// The addresses a connection with [`Gather::Interfaces`] gathers on, chosen from the host's
/// interfaces at every gathering (`rtci-stream-driver`'s `AddressSelection`): RFC 8445
/// section 5.1.1.1's rules (no loopback, no deprecated IPv6 forms, a temporary IPv6 address
/// hides the trackable ones of its prefix), one IPv6 address per interface and prefix, the
/// default route's first, IPv6 before IPv4; every interface (RFC 8828 Mode 1: the user placed
/// or accepted the call, or added the contact, which is the consent section 5.1 names). One
/// departure from the driver's defaults, RTCI Chat's behaviour before the driver: at most
/// eight addresses (each one adds a candidate to every description, and the signalling
/// envelope is bounded). Loopback is never gathered here (RFC 8445 section 5.1.1.1:
/// "Addresses from a loopback interface MUST NOT be included"); a test between two processes
/// on one machine binds `127.0.0.1:0` with [`Gather::Bound`].
pub fn interface_selection() -> AddressSelection {
    AddressSelection::new()
        .with_user_consent(true)
        .with_max_addresses(MAX_ADDRESSES)
}

/// At most this many local addresses get a socket ([`interface_selection`]).
const MAX_ADDRESSES: usize = 8;

/// Errors from the driver.
#[derive(Debug, thiserror::Error)]
pub enum RtcError {
    #[error("socket: {0}")]
    /// A socket could not be opened or used.
    Io(#[from] std::io::Error),
    #[error("engine: {0}")]
    /// The engine refused an operation.
    Engine(#[from] rtci::Error),
    #[error("the bind address must name an interface, not {0}")]
    /// A bind address such as `0.0.0.0` that names no interface.
    UnspecifiedBind(SocketAddr),
    #[error("the connection task has stopped")]
    /// The connection's task is gone; nothing more can be sent to it.
    Stopped,
    #[error("TURN server address: {0}")]
    /// A TURN URI that does not parse or resolve.
    TurnUri(String),
    /// No relay candidate could be gathered although [`IcePolicy::Relay`] needs one.
    #[error("TURN: {0}")]
    Turn(String),
    /// A send on a data channel that is not open (any more), or a message it cannot carry.
    #[error("data channel: {0}")]
    Channel(String),
    /// No local address could be bound.
    #[error("no usable network interface")]
    NoInterface,
    /// SFrame end-to-end media transform failed (RCP-013).
    #[error("sframe: {0}")]
    SFrame(#[from] rtci_chat_sframe::SFrameError),
}

/// Whether the `error` of [`RtcEvent::Closed`] is [`RtcError::Turn`]: a relay-only connection
/// whose TURN server gave it no relayed candidate (the engine allocates when the first
/// description gathers, so this ends the connection's task rather than [`spawn`]).
pub fn is_relay_failure(error: &str) -> bool {
    error.starts_with(TURN_ERROR_PREFIX)
}

/// How [`RtcError::Turn`] displays: [`is_relay_failure`] reads it.
const TURN_ERROR_PREFIX: &str = "TURN: ";

/// Which local candidates a connection uses (W3C `iceTransportPolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IcePolicy {
    /// Host, server-reflexive and (with [`RtcConfig::turn`]) relay candidates.
    #[default]
    All,
    /// Relay candidates only: every datagram goes through the configured TURN server, so the
    /// peer sees that server's address, never ours. Needs [`RtcConfig::turn`]; a connection
    /// whose allocation fails does not start.
    Relay,
}

/// Which local addresses a connection binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Gather {
    /// The one address of [`RtcConfig::bind`].
    #[default]
    Bound,
    /// Every usable address of every interface, IPv4 and IPv6, as [`interface_selection`]
    /// picks and orders them, on any free port. Every gathering (an ICE restart's) looks
    /// again, so it follows the machine from one network to another.
    Interfaces,
}

/// Media this connection sends and receives.
#[derive(Debug, Clone, Default)]
pub struct MediaConfig {
    /// Receive VP8 video (a receive-only transceiver unless `send_vp8` is set too).
    pub recv_vp8: bool,
    /// Receive VP9 video (a receive-only transceiver unless `send_vp9` is set too).
    pub recv_vp9: bool,
    /// Receive Opus audio (a receive-only transceiver unless `send_opus` is set too).
    pub recv_opus: bool,
    /// Send a VP8 video track: encoded frames through [`RtcHandle::send_frame`].
    pub send_vp8: bool,
    /// Send a VP9 video track (e.g. L3T3 SVC for SFU group calls): encoded frames through
    /// [`RtcHandle::send_frame`].
    pub send_vp9: bool,
    /// Send an Opus audio track: encoded packets through [`RtcHandle::send_frame`].
    pub send_opus: bool,
}

/// The kind of a local track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MediaKind {
    /// An audio track.
    Audio,
    /// A video track.
    Video,
}

impl MediaKind {
    fn codec_kind(self) -> RtpCodecKind {
        match self {
            MediaKind::Audio => RtpCodecKind::Audio,
            MediaKind::Video => RtpCodecKind::Video,
        }
    }

    /// The kind of an engine track (`None` for a kind that is neither).
    pub fn of(kind: RtpCodecKind) -> Option<MediaKind> {
        match kind {
            RtpCodecKind::Audio => Some(MediaKind::Audio),
            RtpCodecKind::Video => Some(MediaKind::Video),
            _ => None,
        }
    }
}

/// Send-side congestion control for a connection that carries media: the engine's
/// TWCC-driven GCC (a trendline filter on the delay the peer's transport-wide feedback
/// reports, and AIMD: about 8% a second up, to 85% on overuse, down on loss above 10%). The
/// estimate is reported as [`RtcEvent::TargetBitrate`], and nothing here enforces it: the
/// encoder has to follow it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionConfig {
    /// The estimate never goes under this, in bits per second. It has to cover the audio and
    /// a picture that is still one: at the floor the encoder sends that much whatever the
    /// path does.
    pub min_bps: u32,
    /// The estimate never goes over this, in bits per second.
    pub max_bps: u32,
}

impl CongestionConfig {
    /// Where the estimate starts (the controller's own start, 300 kbit/s, within the
    /// bounds), and stays with a peer that sends no transport-wide feedback.
    pub fn initial_bps(&self) -> u32 {
        300_000.clamp(self.min_bps, self.max_bps.max(self.min_bps))
    }
}

impl Default for CongestionConfig {
    /// Never under 100 kbit/s (Opus plus a small picture), at most 2.5 Mbit/s.
    fn default() -> Self {
        CongestionConfig {
            min_bps: 100_000,
            max_bps: 2_500_000,
        }
    }
}

/// Payload size of an outgoing RTP packet (headers and SRTP stay under a 1280-byte path MTU).
const RTP_OUTBOUND_MTU: usize = 1200;
/// The longest Opus packet, in milliseconds (RFC 6716 section 3.2.5: 120 ms), stated as our
/// `a=maxptime`.
const OPUS_MAX_PTIME_MS: u32 = 120;
/// How often the congestion controller's estimate is read.
const ESTIMATE_INTERVAL: Duration = Duration::from_millis(100);
/// Maximum time a media packet may wait in the pacer queue before being dropped
/// (`PacerQueueOverflow::Drop`), preventing multi-second latency build-up.
const PACER_MAX_QUEUE_TIME: Duration = Duration::from_millis(400);
/// Maximum queued outbound video frames waiting for the connection driver (drop-oldest).
const OUTBOUND_VIDEO_QUEUE_CAPACITY: usize = 4;
/// Maximum queued outbound audio frames waiting for the connection driver (drop-oldest).
const OUTBOUND_AUDIO_QUEUE_CAPACITY: usize = 16;
/// The peer's keyframe requests (PLI, FIR) reach the encoder at most this often: a keyframe
/// is several times the size of other frames, and a sender reacting to them has to consider
/// congestion control (RFC 4585 section 6.3.1.1, RFC 5104 sections 4.3.1.2 and 5). A
/// request within this time of the last one delivered is dropped; a receiver still without
/// a picture asks again. libwebrtc's interval (`video/encoder_rtcp_feedback.cc`,
/// `min_keyframe_send_interval`, 300 ms).
pub const KEYFRAME_REQUEST_INTERVAL: Duration = Duration::from_millis(300);
/// A receiver whose decoder has no picture to build on (a gap given up, a keyframe request
/// or the keyframe lost) asks for a keyframe again this long after its last request, for as
/// long as it has none. The same as [`KEYFRAME_REQUEST_INTERVAL`], so a repeated request is
/// never one the sender drops. A second was too long: one lost PLI froze the picture for 1.5 s
/// at 2% loss (`rtci-chat-simnet`, seed 27).
pub const KEYFRAME_REQUEST_RETRY: Duration = KEYFRAME_REQUEST_INTERVAL;

/// One connection's configuration.
#[derive(Debug, Clone)]
pub struct RtcConfig {
    /// The address to bind: the one host candidate with [`Gather::Bound`], so it must name an
    /// interface then (`127.0.0.1:0` for loopback tests); a port other than 0 is the only one
    /// the first gathering binds (a new DTLS association takes any other). With
    /// [`Gather::Interfaces`] it is not used.
    pub bind: SocketAddr,
    /// Which addresses get a socket and a host candidate.
    pub gather: Gather,
    /// The runtime the connection's task, sockets and clock are on ([`TokioRuntime`] unless a
    /// test supplies its own, such as `rtci-chat-simnet`'s virtual-time network).
    pub runtime: Arc<dyn Runtime>,
    /// More ICE servers for the engine's configuration, gathered from like
    /// [`RtcConfig::stun_servers`] and [`RtcConfig::turn`].
    pub ice_servers: Vec<RTCIceServer>,
    /// STUN servers (`host:port`, or `stun:host:port` URIs) the engine learns server-reflexive
    /// candidates from, from each host socket (RFC 8445 section 5.1.1.2), at every gathering.
    pub stun_servers: Vec<String>,
    /// How long a description waits for the STUN answers before it is sent without what has
    /// not come (the engine's own Binding transactions to an unreachable server take 39.5 s to
    /// give up, RFC 8489 section 6.2.1).
    pub stun_timeout: Duration,
    /// The user's own TURN server: the engine allocates a relay candidate on it at every
    /// gathering and releases it when the connection closes. With [`IcePolicy::All`] an
    /// unreachable server only costs that candidate.
    pub turn: Option<TurnServer>,
    /// How long a description waits for the TURN allocation (with [`RtcConfig::turn`]).
    pub turn_timeout: Duration,
    /// The allocation is refreshed at least this often (and at half its lifetime). Short
    /// enough to keep a NAT mapping towards the server alive while the relay carries no
    /// traffic because a direct pair is selected
    /// (`TurnSettings::with_allocation_refresh_interval_cap`).
    pub turn_keepalive: Duration,
    /// Which candidates are gathered and used.
    pub ice_policy: IcePolicy,
    /// Receive transceivers.
    pub media: MediaConfig,
    /// Run congestion control on what this connection sends (see [`CongestionConfig`]).
    pub congestion: Option<CongestionConfig>,
    /// De-jitter received audio: its RTP packets are delivered in sequence order at an even
    /// pace, driven by NetEQ's adaptive arrival-delay histogram ([`NetEqJitterBuffer`],
    /// `rtci_audio::neteq`). For connections whose audio is played. Video is never held: its
    /// receiver reassembles frames and has to see late retransmissions.
    pub jitter_buffer: bool,
    /// When making an offer, open a data channel with this label first.
    pub data_channel: Option<String>,
    /// DTLS role taken when answering (the engine's default when `None`).
    pub answering_dtls_role: Option<RTCDtlsRole>,
    /// When our offer and the peer's cross after the connection is established: the polite
    /// side drops its own and answers the peer's, the other side ignores the peer's. The two
    /// ends must be configured differently.
    pub polite: bool,
    /// Capacity of the event channel. RTP events are dropped (and counted) when it is full;
    /// control events wait for room.
    pub event_capacity: usize,
    /// Resolve the peer's mDNS (`*.local`) host candidates with an mDNS query on the local
    /// network. Off: such candidates are dropped (the connection can still succeed through a
    /// server-reflexive or peer-reflexive candidate).
    pub mdns: bool,
    /// Also gather on loopback addresses with [`Gather::Interfaces`]: for tests that connect
    /// two clients on one machine over its loopback interface only. Off by default and never
    /// on in an application: RFC 8445 section 5.1.1.1 says "Addresses from a loopback interface
    /// MUST NOT be included in the candidate addresses" (RCP-011-MUST-018).
    pub loopback_for_tests: bool,
    /// Report [`RtcEvent::Quality`] this often once connected (`None`: never).
    pub quality_interval: Option<Duration>,
    /// How many packets an SRTP master key protects before the connection re-keys (`None`:
    /// the profile's, 2^31 packets and more, which a call never reaches). The side whose
    /// outbound key nears its end re-offers with an ICE restart and a new DTLS association
    /// (RFC 5764 section 4.4, RFC 8842; RCP-011 section 7.6). Tests set a short one to run
    /// re-keying in a call.
    pub srtp_key_lifetime: Option<rtci::srtp::keying::KeyLifetime>,
    /// Require a hybrid post-quantum key exchange of the connection's DTLS (RFC 10024:
    /// `SecP384r1MLKEM1024` or `X25519MLKEM768`): DTLS 1.3 only with the two hybrids alone, so
    /// a handshake that would key with a classical curve, or fall back to DTLS 1.2, fails and
    /// the connection with it (`DtlsSettings::with_require_post_quantum_key_exchange`).
    /// Off by default: every browser is DTLS 1.2 today and such a peer could not connect. For
    /// a peer known to have the hybrids: a call's callee whose caller listed `pq-dtls`
    /// (RCP-011 section 5.2).
    pub require_post_quantum: bool,
    /// Optional RCP-013 RFC 9605 SFrame end-to-end media cipher shared with [`RtcHandle`] so
    /// MLS epoch rotations update keys in place without restarting `PeerDriver`.
    pub sframe: Option<Arc<Mutex<GroupMediaCipher>>>,
}

impl Default for RtcConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            gather: Gather::Bound,
            runtime: Arc::new(TokioRuntime::new()),
            ice_servers: Vec::new(),
            stun_servers: Vec::new(),
            stun_timeout: Duration::from_millis(1500),
            turn: None,
            turn_timeout: Duration::from_secs(5),
            turn_keepalive: Duration::from_secs(25),
            ice_policy: IcePolicy::All,
            media: MediaConfig::default(),
            congestion: None,
            jitter_buffer: false,
            data_channel: None,
            answering_dtls_role: None,
            polite: false,
            event_capacity: 4096,
            mdns: true,
            loopback_for_tests: false,
            quality_interval: None,
            srtp_key_lifetime: None,
            require_post_quantum: false,
            sframe: None,
        }
    }
}

/// Snapshot of SFrame end-to-end media transform counters on a connection (RCP-013).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SFrameMediaStats {
    /// Outbound frames encrypted by [`GroupMediaCipher::encrypt_frame`].
    pub encrypted: u64,
    /// Inbound frames decrypted and authenticated by [`GroupMediaCipher::decrypt_frame`].
    pub decrypted: u64,
    /// Inbound frames silently rejected due to authentication failure, replay, or stale epoch.
    pub rejected: u64,
}

/// The type of one end of the selected candidate pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateKind {
    /// An address of an interface: the two ends are on one network (or one is reachable
    /// directly).
    Host,
    /// The address a NAT gave, learned from a STUN server.
    ServerReflexive,
    /// The address a NAT gave, learned from the peer's connectivity checks.
    PeerReflexive,
    /// An address on a TURN server: the path goes through it.
    Relay,
}

impl CandidateKind {
    fn of(kind: RTCIceCandidateType) -> Option<CandidateKind> {
        match kind {
            RTCIceCandidateType::Host => Some(CandidateKind::Host),
            RTCIceCandidateType::Srflx => Some(CandidateKind::ServerReflexive),
            RTCIceCandidateType::Prflx => Some(CandidateKind::PeerReflexive),
            RTCIceCandidateType::Relay => Some(CandidateKind::Relay),
            _ => None,
        }
    }
}

/// A digest of the engine's statistics, for a connection-quality indicator. Rates and loss
/// cover the time since the previous digest.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ConnectionQuality {
    /// Round trip time of the selected pair (from the last consent or connectivity check),
    /// or of the media (from RTCP), in milliseconds.
    pub rtt_ms: Option<u32>,
    /// The share of what we sent that the peer reported lost (0.0 to 1.0), from its RTCP
    /// receiver reports. `None` before the first report.
    pub loss_sent: Option<f32>,
    /// The share of what the peer sent that did not arrive (0.0 to 1.0) in this interval.
    /// `None` when nothing was expected.
    pub loss_received: Option<f32>,
    /// What we sent as RTP, in bits per second.
    pub send_bps: u32,
    /// What we received as RTP, in bits per second.
    pub recv_bps: u32,
    /// The congestion controller's estimate of what the path carries, when it runs.
    pub available_bps: Option<u32>,
    /// Our end of the selected pair.
    pub local_candidate: Option<CandidateKind>,
    /// The peer's end of the selected pair.
    pub remote_candidate: Option<CandidateKind>,
    /// How often the transport moved to another candidate pair (1 once connected; an ICE
    /// restart that selects a pair adds one).
    pub path_changes: u32,
}

impl ConnectionQuality {
    /// The path goes through a TURN server.
    pub fn relayed(&self) -> bool {
        self.local_candidate == Some(CandidateKind::Relay)
            || self.remote_candidate == Some(CandidateKind::Relay)
    }
}

/// What the connection reports.
#[derive(Debug)]
pub enum RtcEvent {
    /// A local description to send to the peer through signaling: the first offer or answer
    /// with every gathered candidate in it (non-trickle), and later every offer or answer of
    /// a renegotiation or ICE restart (its `sdp_type` says which).
    LocalDescription(Box<RTCSessionDescription>),
    /// The peer connection's state changed.
    ConnectionState(RTCPeerConnectionState),
    /// The ICE connection state changed.
    IceConnectionState(RTCIceConnectionState),
    /// ICE selected another candidate pair (W3C `selectedcandidatepairchange`). This is how
    /// an ICE restart begun while connected completes: the connection state stays connected
    /// through it (W3C webrtc-pc 5.6.4), and the new generation's pair is selected.
    SelectedCandidatePairChanged,
    /// The first RTP packet of a track arrived; names its kind and negotiated codec.
    Track {
        /// The track's id.
        track_id: MediaStreamTrackId,
        /// Audio or video.
        kind: RtpCodecKind,
        /// The negotiated codec, such as `audio/opus` or `video/VP8`.
        mime_type: String,
    },
    /// An RTP packet of a track (after SRTP and the interceptors).
    Rtp {
        /// The track it belongs to.
        track_id: MediaStreamTrackId,
        /// The packet.
        packet: rtci::rtp::Packet,
    },
    /// A data channel opened.
    DataChannelOpen {
        /// The channel's id on this connection.
        id: usize,
        /// The channel's label.
        label: String,
    },
    /// A data-channel message.
    DataChannelMessage {
        /// The channel it arrived on.
        id: usize,
        /// The message.
        payload: BytesMut,
    },
    /// A data channel closed (either side closed it, or the connection is going down).
    DataChannelClose {
        /// The channel.
        id: usize,
    },
    /// A data channel's buffered amount fell to its low threshold
    /// ([`DataSender::set_buffered_low`]): the sender may continue.
    DataChannelBufferedLow {
        /// The channel.
        id: usize,
    },
    /// The peer asked for a keyframe of our video track (RTCP PLI or FIR): at most once per
    /// [`KEYFRAME_REQUEST_INTERVAL`], however often it asks.
    KeyframeRequested,
    /// The peer's description changed whether it sends media of `kind` (a video section was
    /// added, or its direction changed): reported after each remote description that changes
    /// it, and for every kind the first one offers.
    RemoteMedia {
        /// Audio or video.
        kind: MediaKind,
        /// The peer sends media of this kind.
        sending: bool,
    },
    /// The Opus parameters of the peer's description ([`opus_fmtp`]: its `a=fmtp` for Opus,
    /// such as `minptime=10;useinbandfec=1`), which the audio encoder has to keep within (RFC
    /// 7587 section 7.1: `maxaveragebitrate`, `maxplaybackrate`, `stereo`): reported after the
    /// first remote description with an Opus format and whenever a later one changes them.
    RemoteOpusParameters {
        /// The `a=fmtp` parameters of the peer's Opus format.
        fmtp: String,
    },
    /// The negotiated state of a local track changed: whether the peer accepts our media of
    /// `kind` (false after it was turned off, or when the peer answered without receiving).
    LocalMedia {
        /// Audio or video.
        kind: MediaKind,
        /// The peer accepts our media of this kind.
        sending: bool,
    },
    /// The congestion controller's estimate of what may be sent in total, in bits per second
    /// ([`RtcConfig::congestion`]): once when the connection is up and on every change.
    TargetBitrate {
        /// The estimate, in bits per second.
        bps: u32,
    },
    /// A digest of the statistics: once right after the connection first reaches
    /// `Connected` (so that a consumer learns the selected candidate pair, and with it whether
    /// the path runs through a TURN server, without asking), then every
    /// [`RtcConfig::quality_interval`] when one is set.
    Quality(ConnectionQuality),
    /// The peer's offer crossed ours and was dropped (we are not [`RtcConfig::polite`]):
    /// the peer answers ours instead.
    RemoteOfferIgnored,
    /// The task stopped; `error` is set when it stopped on an error.
    Closed {
        /// Why it stopped, when an error stopped it.
        error: Option<String>,
    },
}

enum Command {
    CreateOffer,
    SetRemoteDescription(Box<RTCSessionDescription>),
    AddRemoteCandidate(RTCIceCandidateInit),
    RestartIce,
    SetSending {
        kind: MediaKind,
        enabled: bool,
    },
    Rollback,
    SendData {
        id: usize,
        data: BytesMut,
    },
    SendText {
        id: usize,
        text: String,
    },
    /// Like `SendText`; `acked` is answered once the peer has acknowledged the message.
    SendTextAcked {
        id: usize,
        text: String,
        acked: oneshot::Sender<()>,
    },
    RequestKeyframe {
        track_id: MediaStreamTrackId,
    },
    RequestKeyframes,
    SetNackHorizon {
        ssrc: u32,
        oldest_useful: Option<u16>,
    },
    Stats(oneshot::Sender<(RTCStatsReport, u64)>),
    OpenDataChannel {
        label: String,
    },
    CloseDataChannel {
        id: usize,
    },
    /// Like `SendData`, answered with the bytes the channel then holds unsent.
    SendDataFlow {
        id: usize,
        data: BytesMut,
        reply: oneshot::Sender<Result<usize, RtcError>>,
    },
    SetBufferedLow {
        id: usize,
        bytes: u32,
    },
    BufferedAmount {
        id: usize,
        reply: oneshot::Sender<usize>,
    },
    Quality(oneshot::Sender<ConnectionQuality>),
    LocalAddrs(oneshot::Sender<Vec<SocketAddr>>),
    RelayedAddrs(oneshot::Sender<Vec<SocketAddr>>),
    RemoteDescription(oneshot::Sender<Option<RTCSessionDescription>>),
    Close,
}

/// A cloneable handle for one connection's data channels beyond the first: sending with
/// backpressure, and closing. For tasks that stream on a channel of their own (file
/// transfer, RCP-010) while the connection's owner keeps the [`RtcHandle`].
#[derive(Clone)]
pub struct DataSender {
    commands: mpsc::UnboundedSender<Command>,
}

impl DataSender {
    /// Send a binary message on an open channel. Returns the bytes the channel holds unsent
    /// afterwards (W3C `bufferedAmount`, counted until the peer acknowledged them): above
    /// the caller's high mark, wait for [`RtcEvent::DataChannelBufferedLow`] or poll
    /// [`DataSender::buffered_amount`]. An error means the message was not queued.
    pub async fn send(&self, id: usize, data: Vec<u8>) -> Result<usize, RtcError> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::SendDataFlow {
                id,
                // No copy: the vector's buffer becomes the message.
                data: BytesMut::from(bytes::Bytes::from(data)),
                reply,
            })
            .map_err(|_| RtcError::Stopped)?;
        rx.await.map_err(|_| RtcError::Stopped)?
    }

    /// The bytes the channel holds unsent; 0 for a channel that is gone.
    pub async fn buffered_amount(&self, id: usize) -> Result<usize, RtcError> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::BufferedAmount { id, reply })
            .map_err(|_| RtcError::Stopped)?;
        rx.await.map_err(|_| RtcError::Stopped)
    }

    /// Ask for [`RtcEvent::DataChannelBufferedLow`] whenever the buffered amount falls from
    /// above `bytes` to `bytes` or below.
    pub fn set_buffered_low(&self, id: usize, bytes: u32) -> Result<(), RtcError> {
        self.commands
            .send(Command::SetBufferedLow { id, bytes })
            .map_err(|_| RtcError::Stopped)
    }

    /// Close a data channel; [`RtcEvent::DataChannelClose`] follows on both sides.
    pub fn close_channel(&self, id: usize) -> Result<(), RtcError> {
        self.commands
            .send(Command::CloseDataChannel { id })
            .map_err(|_| RtcError::Stopped)
    }
}

struct QueuedFrame {
    kind: MediaKind,
    data: bytes::Bytes,
    samples: u32,
}

#[derive(Default)]
struct MediaQueueInner {
    audio: VecDeque<QueuedFrame>,
    video: VecDeque<QueuedFrame>,
    closed: bool,
}

/// Bounded per-kind outbound media queue with drop-oldest (latest-frame) semantics so capture
/// and encoder threads never grow multi-second queues when the driver or network slows down.
#[derive(Clone, Default)]
struct MediaQueue {
    inner: Arc<Mutex<MediaQueueInner>>,
    notify: Arc<tokio::sync::Notify>,
    dropped_video: Arc<AtomicU64>,
    dropped_audio: Arc<AtomicU64>,
}

impl MediaQueue {
    fn push(&self, kind: MediaKind, data: bytes::Bytes, samples: u32) -> Result<(), RtcError> {
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed {
                return Err(RtcError::Stopped);
            }
            let (queue, cap, counter) = match kind {
                MediaKind::Audio => (
                    &mut inner.audio,
                    OUTBOUND_AUDIO_QUEUE_CAPACITY,
                    &self.dropped_audio,
                ),
                MediaKind::Video => (
                    &mut inner.video,
                    OUTBOUND_VIDEO_QUEUE_CAPACITY,
                    &self.dropped_video,
                ),
            };
            while queue.len() >= cap {
                queue.pop_front();
                counter.fetch_add(1, Ordering::Relaxed);
            }
            queue.push_back(QueuedFrame {
                kind,
                data,
                samples,
            });
        }
        self.notify.notify_one();
        Ok(())
    }

    fn pop(&self) -> Option<QueuedFrame> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.audio.pop_front().or_else(|| inner.video.pop_front())
    }

    fn has_pending(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !inner.audio.is_empty() || !inner.video.is_empty()
    }

    fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.closed = true;
        inner.audio.clear();
        inner.video.clear();
    }

    async fn notified(&self) {
        let notified = self.notify.notified();
        if self.has_pending() {
            return;
        }
        notified.await;
    }
}

/// A cloneable handle that only sends media frames (for capture / encode threads).
#[derive(Clone)]
pub struct FrameSender {
    commands: mpsc::UnboundedSender<Command>,
    media: MediaQueue,
}

impl FrameSender {
    /// See [`RtcHandle::send_frame`].
    pub fn send_frame(
        &self,
        kind: MediaKind,
        data: impl Into<bytes::Bytes>,
        samples: u32,
    ) -> Result<(), RtcError> {
        self.media.push(kind, data.into(), samples)
    }

    /// Ask the sender of every remote video track for a keyframe (RTCP PLI), e.g. when the
    /// decoder lost its reference.
    pub fn request_keyframes(&self) -> Result<(), RtcError> {
        self.commands
            .send(Command::RequestKeyframes)
            .map_err(|_| RtcError::Stopped)
    }

    /// See [`RtcHandle::set_nack_horizon`].
    pub fn set_nack_horizon(&self, ssrc: u32, oldest_useful: Option<u16>) -> Result<(), RtcError> {
        self.commands
            .send(Command::SetNackHorizon {
                ssrc,
                oldest_useful,
            })
            .map_err(|_| RtcError::Stopped)
    }
}

/// The application's end of a connection.
pub struct RtcHandle {
    commands: mpsc::UnboundedSender<Command>,
    media: MediaQueue,
    /// In a mutex only so that the handle is `Sync` (shared in an `Arc` across tasks).
    task: std::sync::Mutex<Box<dyn rtci_stream_driver::runtime::JoinHandle>>,
    /// Shared RCP-013 SFrame cipher handle so MLS epoch rotations update keys in place.
    sframe: Option<Arc<Mutex<GroupMediaCipher>>>,
    /// Shared count of inbound SFrame frames rejected (tampered, replayed, or wrong epoch).
    sframe_rejected: Arc<AtomicU64>,
}

impl RtcHandle {
    /// Access the shared RCP-013 SFrame cipher handle (if enabled on this connection) to
    /// advance MLS epochs or retire prior epochs in place without restarting `PeerDriver`.
    #[must_use]
    pub fn sframe(&self) -> Option<Arc<Mutex<GroupMediaCipher>>> {
        self.sframe.clone()
    }

    /// Snapshot of SFrame transform counters on this connection (`None` when SFrame is off).
    #[must_use]
    pub fn sframe_stats(&self) -> Option<SFrameMediaStats> {
        let cipher = self.sframe.as_ref()?;
        let stats = cipher.lock().unwrap_or_else(|e| e.into_inner()).stats();
        Some(SFrameMediaStats {
            encrypted: stats.encrypted,
            decrypted: stats.decrypted,
            rejected: self.sframe_rejected.load(Ordering::Relaxed),
        })
    }

    /// Number of inbound SFrame frames silently rejected (tampered, replayed, or stale epoch).
    #[must_use]
    pub fn sframe_rejected_frames(&self) -> u64 {
        self.sframe_rejected.load(Ordering::Relaxed)
    }
    /// The addresses of the connection's UDP sockets right now, in the order they were bound
    /// (none before its first description begins gathering: sockets are bound then).
    pub async fn local_addrs(&self) -> Result<Vec<SocketAddr>, RtcError> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::LocalAddrs(tx))?;
        rx.await.map_err(|_| RtcError::Stopped)
    }

    /// The peer's description as the connection holds it now: the one applied, with the
    /// candidates and end-of-candidates indications added to it since
    /// ([`RtcHandle::add_remote_candidate`]). `None` before one is applied.
    pub async fn remote_description(&self) -> Result<Option<RTCSessionDescription>, RtcError> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::RemoteDescription(tx))?;
        rx.await.map_err(|_| RtcError::Stopped)
    }

    /// The addresses allocated on the TURN server (the relayed candidates of the current
    /// gathering), once the engine has them.
    pub async fn relayed_addrs(&self) -> Result<Vec<SocketAddr>, RtcError> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::RelayedAddrs(tx))?;
        rx.await.map_err(|_| RtcError::Stopped)
    }

    fn send(&self, command: Command) -> Result<(), RtcError> {
        self.commands.send(command).map_err(|_| RtcError::Stopped)
    }

    /// Make an offer; it arrives as [`RtcEvent::LocalDescription`].
    pub fn create_offer(&self) -> Result<(), RtcError> {
        self.send(Command::CreateOffer)
    }

    /// Apply the peer's description. An offer is answered at once: the answer arrives as
    /// [`RtcEvent::LocalDescription`]. An offer that crosses ours is settled by
    /// [`RtcConfig::polite`]; an answer nobody waits for is dropped.
    pub fn set_remote_description(&self, desc: RTCSessionDescription) -> Result<(), RtcError> {
        self.send(Command::SetRemoteDescription(Box::new(desc)))
    }

    /// Add a trickled remote candidate. One whose `candidate` is the empty string is the
    /// peer's end-of-candidates indication (RFC 8838 section 13; RCP-011-MUST-036,
    /// RCP-001-MUST-089): for the ICE generation its `username_fragment` names (the latest
    /// without one), and for the media section its `sdp_mid` / `sdp_mline_index` names (every
    /// section without either). An indication the connection cannot apply (a generation it
    /// does not have) is ignored and does not end the connection.
    pub fn add_remote_candidate(&self, candidate: RTCIceCandidateInit) -> Result<(), RtcError> {
        self.send(Command::AddRemoteCandidate(candidate))
    }

    /// Restart ICE (the network changed, or the path stopped working): bind the addresses
    /// the machine has now, gather again, and offer with new ICE credentials. The offer
    /// arrives as [`RtcEvent::LocalDescription`] once the connection's first negotiation is
    /// done and no other exchange is in flight. The session (DTLS, SRTP, SCTP) is kept, and
    /// so is the path it had until the restart selects a new one.
    pub fn restart_ice(&self) -> Result<(), RtcError> {
        self.send(Command::RestartIce)
    }

    /// Start or stop sending our track of `kind` and renegotiate. Starting adds the sender
    /// when the connection has none of that kind (an audio call that gains video); stopping
    /// keeps receiving. The offer arrives as [`RtcEvent::LocalDescription`]; frames of a
    /// stopped kind are dropped.
    pub fn set_sending(&self, kind: MediaKind, enabled: bool) -> Result<(), RtcError> {
        self.send(Command::SetSending { kind, enabled })
    }

    /// Take back our unanswered renegotiation offer (the peer did not answer in time). What
    /// it asked for is forgotten: restart or change the track again to retry.
    pub fn rollback(&self) -> Result<(), RtcError> {
        self.send(Command::Rollback)
    }

    /// Send a binary message on an open data channel.
    pub fn send_data(&self, id: usize, data: impl Into<BytesMut>) -> Result<(), RtcError> {
        self.send(Command::SendData {
            id,
            data: data.into(),
        })
    }

    /// Send a text (UTF-8, WebRTC string PPID) message on an open data channel. Browsers
    /// deliver it to `onmessage` as a string.
    pub fn send_text(&self, id: usize, text: impl Into<String>) -> Result<(), RtcError> {
        self.send(Command::SendText {
            id,
            text: text.into(),
        })
    }

    /// Send a text message on an open data channel and learn when it has arrived: the
    /// returned receiver resolves once the peer's SCTP has acknowledged every byte of the
    /// message (on a reliable channel, which is what [`RtcHandle::open_data_channel`] and
    /// browsers open by default; a channel with limited retransmissions also releases what
    /// it gave up on). It resolves with an error, the sender dropped, when the channel or
    /// the connection ended first: the message may then not have arrived.
    pub fn send_text_acked(
        &self,
        id: usize,
        text: impl Into<String>,
    ) -> Result<oneshot::Receiver<()>, RtcError> {
        let (acked, rx) = oneshot::channel();
        self.send(Command::SendTextAcked {
            id,
            text: text.into(),
            acked,
        })?;
        Ok(rx)
    }

    /// Send one encoded frame on the local track of `kind`: a VP8 frame (`samples` in the
    /// 90 kHz clock, 3000 for 30 fps) or an Opus packet (`samples` at 48 kHz, 960 for 20 ms).
    /// It is packetized and sent once the track is negotiated and the connection is up;
    /// before that it is dropped.
    pub fn send_frame(
        &self,
        kind: MediaKind,
        data: impl Into<bytes::Bytes>,
        samples: u32,
    ) -> Result<(), RtcError> {
        self.media.push(kind, data.into(), samples)
    }

    /// Open one more data channel (reliable, ordered) on a connection whose first channel
    /// is up: it is set up in-band, without a new offer. [`RtcEvent::DataChannelOpen`] names
    /// its id on both sides once it is usable.
    pub fn open_data_channel(&self, label: impl Into<String>) -> Result<(), RtcError> {
        self.send(Command::OpenDataChannel {
            label: label.into(),
        })
    }

    /// Close a data channel; [`RtcEvent::DataChannelClose`] follows.
    pub fn close_data_channel(&self, id: usize) -> Result<(), RtcError> {
        self.send(Command::CloseDataChannel { id })
    }

    /// A handle for streaming on this connection's data channels from another task.
    pub fn data_sender(&self) -> DataSender {
        DataSender {
            commands: self.commands.clone(),
        }
    }

    /// A sender of media frames that can move to another task or thread.
    pub fn frame_sender(&self) -> FrameSender {
        FrameSender {
            commands: self.commands.clone(),
            media: self.media.clone(),
        }
    }

    /// Ask the sender of a video track for a keyframe (RTCP PLI).
    pub fn request_keyframe(&self, track_id: MediaStreamTrackId) -> Result<(), RtcError> {
        self.send(Command::RequestKeyframe { track_id })
    }

    /// Tell the NACK generator the oldest sequence number of the received stream `ssrc` that
    /// the application can still use (`None` removes the horizon): no retransmission is asked
    /// for a packet before it (RFC 4588 section 6.3: a retransmission is asked for only while
    /// it can still be of use). A video receive path gives its sample builder's
    /// `nack_horizon()` here after popping: what the builder built or gave up, a repair can no
    /// longer help. An SSRC no remote track receives is ignored.
    pub fn set_nack_horizon(&self, ssrc: u32, oldest_useful: Option<u16>) -> Result<(), RtcError> {
        self.send(Command::SetNackHorizon {
            ssrc,
            oldest_useful,
        })
    }

    /// The engine's stats report, plus the number of RTP events dropped because the event
    /// channel was full.
    pub async fn stats(&self) -> Result<(RTCStatsReport, u64), RtcError> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::Stats(tx))?;
        rx.await.map_err(|_| RtcError::Stopped)
    }

    /// A digest of the stats now (see [`RtcEvent::Quality`] for the periodic one; both share
    /// the interval their rates cover).
    pub async fn quality(&self) -> Result<ConnectionQuality, RtcError> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::Quality(tx))?;
        rx.await.map_err(|_| RtcError::Stopped)
    }

    /// Close the connection and wait for its task to finish.
    pub async fn close(self) {
        let _ = self.commands.send(Command::Close);
        let mut task = self.task.into_inner().unwrap_or_else(|e| e.into_inner());
        task.join().await;
    }
}

/// The driver's configuration for `config`: where its sockets go.
fn driver_config(config: &RtcConfig) -> Result<PeerDriverConfig, RtcError> {
    let driver = match config.gather {
        Gather::Bound => {
            if config.bind.ip().is_unspecified() {
                return Err(RtcError::UnspecifiedBind(config.bind));
            }
            let mut driver = PeerDriverConfig::on(vec![config.bind.ip()]);
            if config.bind.port() != 0 {
                driver = driver
                    .with_udp_port_range(PortRange::new(config.bind.port(), config.bind.port())?);
            }
            driver
        }
        Gather::Interfaces => {
            let mut selection = interface_selection();
            if config.loopback_for_tests {
                selection = selection.with_filter(AddressFilter::new().with_include_loopback(true));
            }
            if selection
                .select(config.runtime.as_ref(), &[])
                .unwrap_or_default()
                .is_empty()
            {
                return Err(RtcError::NoInterface);
            }
            PeerDriverConfig::on_interfaces(selection)
        }
    };
    // When to restart ICE for a network change is the application's call
    // ([`NetworkMonitor`]): the driver's own monitor would restart behind the negotiation.
    Ok(driver.with_interface_check_interval(None))
}

/// Build the peer connection and its driver and start the connection's task on
/// [`RtcConfig::runtime`]. No socket is bound yet: the first description's gathering binds
/// them.
pub async fn spawn(config: RtcConfig) -> Result<(RtcHandle, mpsc::Receiver<RtcEvent>), RtcError> {
    let relay_only = config.ice_policy == IcePolicy::Relay;
    if relay_only && config.turn.is_none() {
        return Err(RtcError::Turn(
            "relay-only connections need a TURN server".into(),
        ));
    }
    let driver_config = driver_config(&config)?;
    let built = build_peer_connection(&config)?;
    let runtime = config.runtime.clone();
    let driver = PeerDriver::with_runtime(runtime.clone(), built.pc, driver_config);
    let gather_timeout = if config.turn.is_some() {
        config.stun_timeout.max(config.turn_timeout)
    } else {
        config.stun_timeout
    };

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let media = MediaQueue::default();
    let (ev_tx, ev_rx) = mpsc::channel(config.event_capacity.max(16));
    let sframe_handle = config.sframe.clone();
    let sframe_rejected = Arc::new(AtomicU64::new(0));
    let driver = Driver {
        driver,
        runtime: runtime.clone(),
        media: media.clone(),
        gather_timeout,
        describing: None,
        events: ev_tx,
        data_channel: config.data_channel,
        tracks: BTreeMap::new(),
        audio_jitter: config.jitter_buffer.then(BTreeMap::new),
        dropped_rtp: 0,
        ack_waits: Vec::new(),
        senders: built
            .senders
            .into_iter()
            .map(|(kind, id)| {
                (
                    kind,
                    LocalSender {
                        id,
                        packetizer: None,
                        enabled: true,
                    },
                )
            })
            .collect(),
        codecs: built.codecs,
        ever_connected: false,
        relay_only,
        polite: config.polite,
        negotiation: Negotiation::default(),
        remote_sending: BTreeMap::new(),
        remote_opus: None,
        local_sending: BTreeMap::new(),
        congestion: config.congestion,
        estimate: built.estimate,
        last_target: None,
        next_estimate: None,
        quality_interval: config.quality_interval,
        next_quality: None,
        quality_base: QualityBase::default(),
        rekey_warned: false,
        mdns_received: 0,
        last_keyframe_request: None,
        sframe: sframe_handle.clone(),
        sframe_reassemblers: BTreeMap::new(),
        sframe_rejected: sframe_rejected.clone(),
    };
    let task = runtime.spawn(Box::pin(driver.run(cmd_rx)));
    Ok((
        RtcHandle {
            commands: cmd_tx,
            media,
            task: std::sync::Mutex::new(task),
            sframe: sframe_handle,
            sframe_rejected,
        },
        ev_rx,
    ))
}

fn video_feedback() -> Vec<RTCPFeedback> {
    [
        ("goog-remb", ""),
        ("ccm", "fir"),
        ("nack", ""),
        ("nack", "pli"),
    ]
    .into_iter()
    .map(|(typ, parameter)| RTCPFeedback {
        typ: typ.to_owned(),
        parameter: parameter.to_owned(),
    })
    .collect()
}

type Senders = Vec<(MediaKind, RTCRtpSenderId)>;

/// The codecs a connection speaks (Opus audio, VP8 and VP9 video).
struct Codecs {
    video: RTCRtpCodec,
    opus: RTCRtpCodec,
}

impl Codecs {
    fn of(&self, kind: MediaKind) -> &RTCRtpCodec {
        match kind {
            MediaKind::Audio => &self.opus,
            MediaKind::Video => &self.video,
        }
    }
}

struct Built {
    pc: RTCPeerConnection,
    senders: Senders,
    codecs: Codecs,
    /// The congestion controller's estimate, when it runs.
    estimate: Option<CongestionControlHandle>,
}

/// Build Chrome-aligned GCC + pacer interceptor options while preserving Safari-compatible SDP
/// (no forced RED/ULPFEC or FlexFEC) and cleartext RFC 6464 audio levels for zero-plaintext SFU.
fn chrome_gcc_interceptor_options(cc: CongestionConfig) -> DefaultInterceptorOptions {
    let min_bps = f64::from(cc.min_bps);
    let max_bps = f64::from(cc.max_bps.max(cc.min_bps));
    let start_bps = f64::from(cc.initial_bps());
    let mut options = DefaultInterceptorOptions::default();
    options.congestion_feedback = CongestionFeedback::Twcc;
    options.gcc_delay_estimator = DelayEstimator::Trendline;
    options.gcc_loss_based_estimator = LossBasedEstimator::LossBasedBweV2;
    options.gcc_one_decrease_per_round_trip = true;
    options.recovery_probing = true;
    options.pacer_queue_overflow = PacerQueueOverflow::Drop;
    options.pacer_audio_in_share = false;
    options.video_red_ulpfec = false;
    options.video_flexfec = false;
    options.audio_level_encryption = RTCRtpHeaderExtensionEncryption::Clear;
    options.key_frame_request_min_interval = Some(KEYFRAME_REQUEST_INTERVAL);
    options.congestion_min_bitrate = min_bps;
    options.congestion_max_bitrate = max_bps;
    options.congestion_start_bitrate = start_bps;
    options
}

fn local_track(kind: MediaKind, codec: &RTCRtpCodec) -> MediaStreamTrack {
    let name = match kind {
        MediaKind::Audio => "audio",
        MediaKind::Video => "video",
    };
    MediaStreamTrack::new(
        "rtci-chat".to_owned(),
        format!("rtci-chat-{name}"),
        format!("rtci-chat-{name}"),
        kind.codec_kind(),
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(rand_ssrc()),
                // Video is repaired on a retransmission stream of its own (RFC 4588), when
                // the peer negotiates it.
                rtx: (kind == MediaKind::Video).then(|| RTCRtpRtxParameters { ssrc: rand_ssrc() }),
                ..Default::default()
            },
            codec: codec.clone(),
            ..Default::default()
        }],
    )
}

/// A random non-zero SSRC (RFC 3550 section 8.1), from the engine's random source
/// (`shared::random`): the operating system's CSPRNG, or the seed of a deterministic mock
/// runtime in `rtci-chat-simnet` (rtci-stream-driver's `MockRuntime::deterministic`).
pub(crate) fn rand_ssrc() -> u32 {
    rtci::shared::random::random::<u32>().max(1)
}

/// The engine's ICE servers: [`RtcConfig::ice_servers`], the STUN servers (none when
/// relay-only: such a connection talks to nobody but the TURN server) and the TURN server.
fn ice_servers(config: &RtcConfig) -> Result<Vec<RTCIceServer>, RtcError> {
    let mut servers = config.ice_servers.clone();
    let stun: Vec<String> = config
        .stun_servers
        .iter()
        .filter_map(|server| stun_host_port(server))
        .map(|host_port| format!("stun:{host_port}"))
        .collect();
    if !stun.is_empty() && config.ice_policy != IcePolicy::Relay {
        servers.push(RTCIceServer {
            urls: stun,
            ..Default::default()
        });
    }
    if let Some(turn) = &config.turn {
        servers.push(turn.ice_server()?);
    }
    Ok(servers)
}

fn build_peer_connection(config: &RtcConfig) -> Result<Built, RtcError> {
    let vp8 = RTCRtpCodec {
        mime_type: MIME_TYPE_VP8.to_owned(),
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: video_feedback(),
    };
    let vp9 = RTCRtpCodec {
        mime_type: MIME_TYPE_VP9.to_owned(),
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: "profile-id=0".to_owned(),
        rtcp_feedback: video_feedback(),
    };
    let opus = RTCRtpCodec {
        mime_type: MIME_TYPE_OPUS.to_owned(),
        clock_rate: 48_000,
        channels: 2,
        sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
        rtcp_feedback: vec![],
    };
    let mut media_engine = MediaEngine::default();
    let prefer_vp9 = config.media.send_vp9 || (config.media.recv_vp9 && !config.media.recv_vp8);
    if prefer_vp9 {
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: vp9.clone(),
                payload_type: 98,
            },
            RtpCodecKind::Video,
        )?;
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: MIME_TYPE_RTX.to_owned(),
                    clock_rate: 90_000,
                    channels: 0,
                    sdp_fmtp_line: "apt=98".to_owned(),
                    rtcp_feedback: vec![],
                },
                payload_type: 99,
            },
            RtpCodecKind::Video,
        )?;
    }
    media_engine.register_codec(
        RTCRtpCodecParameters {
            rtp_codec: vp8.clone(),
            payload_type: 96,
        },
        RtpCodecKind::Video,
    )?;
    // RTX for VP8 (RFC 4588), as browsers offer it. A retransmission then travels as a new
    // packet of its own stream. Without it a lost packet is sent again under its old sequence
    // number, which the engine's SRTP refuses once the packet's bytes differ from the first
    // transmission, and with transport-wide sequence numbers they always do.
    media_engine.register_codec(
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_RTX.to_owned(),
                clock_rate: 90_000,
                channels: 0,
                sdp_fmtp_line: "apt=96".to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type: 97,
        },
        RtpCodecKind::Video,
    )?;
    if !prefer_vp9 {
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: vp9.clone(),
                payload_type: 98,
            },
            RtpCodecKind::Video,
        )?;
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: MIME_TYPE_RTX.to_owned(),
                    clock_rate: 90_000,
                    channels: 0,
                    sdp_fmtp_line: "apt=98".to_owned(),
                    rtcp_feedback: vec![],
                },
                payload_type: 99,
            },
            RtpCodecKind::Video,
        )?;
    }
    media_engine.register_codec(
        RTCRtpCodecParameters {
            rtp_codec: opus.clone(),
            payload_type: 111,
        },
        RtpCodecKind::Audio,
    )?;
    // RCP-013 §7: cleartext RTP header extensions for SFU active-speaker detection
    // (RFC 6464 AudioLevelExtension) and SVC/L3T3 layer routing (AOM DependencyDescriptor).
    media_engine.register_header_extension(
        RTCRtpHeaderExtensionCapability {
            uri: AUDIO_LEVEL_URI.to_owned(),
        },
        RtpCodecKind::Audio,
        None,
    )?;
    media_engine.register_header_extension(
        RTCRtpHeaderExtensionCapability {
            uri: DEPENDENCY_DESCRIPTOR_URI.to_owned(),
        },
        RtpCodecKind::Video,
        None,
    )?;
    // Each audio section states the longest packet we take, `a=maxptime` (RFC 9429 sections
    // 5.2.1 and 5.3.1: an offer's and an answer's audio sections carry one; the engine
    // states none unless told). The Opus decoder takes every frame length up to Opus's
    // longest packet, 120 ms (RFC 7587 section 7.1 maps Opus's `maxptime` to it). No
    // `a=ptime`: what we send is 20 ms, and any length is welcome.
    media_engine.set_audio_packet_time(RTCPacketTime {
        ptime: None,
        maxptime: Some(OPUS_MAX_PTIME_MS),
    });
    // Standard interceptor pipeline with Chrome-aligned GCC (Trendline + LossBasedBweV2 +
    // one-decrease-per-RTT + recovery probing) and a bounded 400 ms Drop pacer, without
    // forcing RED/ULPFEC so SDP stays Safari-compatible.
    let (registry, estimate) = match config.congestion {
        Some(cc) => {
            let options = chrome_gcc_interceptor_options(cc);
            let (registry, handles) = register_default_interceptors_with_options(
                Registry::new(),
                &mut media_engine,
                &options,
            )?;
            let initial_target = options.congestion_start_bitrate;
            let pacer_immediate_release = options.pacer_immediate_release;
            let pacer_queue_overflow = options.pacer_queue_overflow;
            let pacer_backlog = options.pacer_backlog;
            let pacer_audio_in_share = options.pacer_audio_in_share;
            let registry = registry.with_per_rtp_session_lazy(Slot::Pacer, true, move || {
                PerRtpSession::lazy(move || {
                    PacerBuilder::new()
                        .with_target_bitrate(initial_target)
                        .with_queue_time_limit(Some(PACER_MAX_QUEUE_TIME))
                        .with_queue_overflow(pacer_queue_overflow)
                        .with_backlog(pacer_backlog)
                        .with_immediate_release(pacer_immediate_release)
                        .with_audio_in_share(pacer_audio_in_share)
                        .build()
                })
                .with_idle_until_called(true)
            });
            (registry, Some(handles.congestion_control))
        }
        None => {
            let registry = register_default_interceptors_without_congestion_control(
                Registry::new(),
                &mut media_engine,
            )?;
            media_engine.set_header_extension_encryption(
                AUDIO_LEVEL_URI,
                RTCRtpHeaderExtensionEncryption::Clear,
            )?;
            (registry, None)
        }
    };

    let relay_only = config.ice_policy == IcePolicy::Relay;
    // A relay cannot reach a `.local` host on the peer's network: no mDNS when relay-only.
    let settings = SettingEngineBuilder::new()
        .mdns(|m| {
            m.with_mode(if config.mdns && !relay_only {
                MulticastDnsMode::QueryOnly
            } else {
                MulticastDnsMode::Disabled
            })
        })
        // The driver binds the host sockets; the engine gathers the rest from them
        // (`ReflexiveGathering::Engine` / `RelayGathering::Engine`, the defaults): Binding
        // requests to the STUN servers and the allocation on the user's TURN server, over UDP.
        // No TCP candidates or ICE-TCP listeners (`with_tcp_candidate_gathering`), no TURN
        // over TCP / TLS (`with_over_streams`, `with_tcp_relay`): RtciChat accepts
        // only `turn:` over UDP. A restart keeps its candidates until the driver re-gathers
        // (the engine's default; the driver then gathers on the addresses the host has now).
        //
        // As controlled agent, follow the latest nomination (libwebrtc's rule) as the engine
        // did since v0.22.0+brainwires.5: Chromium moves to another pair a moment after
        // connecting and stops answering on the one it left, which under the RFC 8445
        // section 8.1.1 default (the highest-priority nominated pair) stopped the PWA's calls
        // (`with_nomination_acceptance`).
        //
        // No SOFTWARE attribute in any STUN message the engine sends: ICE connectivity
        // checks (nominations and consent checks included) and their success responses
        // (RFC 8489 section 14.14; engine default `rtci-ice <version>`). An implementation
        // fingerprint on the path is what THREAT_MODEL.md does not want. The same setting
        // keeps it out of the engine's Binding requests to STUN servers and its TURN requests.
        .ice(|ice| {
            ice.with_tcp_candidate_gathering(false)
                .with_server_reflexive_gathering(ReflexiveGathering::Engine)
                .with_nomination_acceptance(NominationAcceptance::Latest)
                .with_software(None)
        })
        // A refresh at least `turn_keepalive` often keeps the NAT mapping towards the TURN
        // server alive while a direct pair carries the session.
        .turn(|turn| {
            turn.with_over_streams(false)
                .with_tcp_relay(false)
                .with_relay_gathering(RelayGathering::Engine)
                .with_allocation_refresh_interval_cap(config.turn_keepalive)
        })
        // Data-channel messages keep their size: RCP-010 records are up to 64 KiB and a chat
        // frame carries a hex envelope of up to 16 KiB (about 32 KiB of text), so the RFC
        // 8831 section 6.6 limit of 16 KB without interleaving, on by default since
        // v0.22.0+brainwires.6, would refuse them towards every browser
        // (`with_message_size_limit_without_interleaving(false)`: what browsers do).
        // Interleaving (RFC 8260) is not announced, so two RTCI Chat peers keep sending DATA
        // chunks as before (`with_message_interleaving(false)`).
        .sctp(|sctp| {
            sctp.with_message_size_limit_without_interleaving(false)
                .with_message_interleaving(false)
        })
        // Re-keying stays on (the engine's default, `with_automatic_rekeying`): when a
        // master key has a sixteenth of its lifetime left the engine raises negotiation-needed
        // and its next offer carries a new `a=tls-id` and new ICE credentials. The re-offer is
        // made here, on `OnSrtpKeyLifetimeExpiring` (`Driver::drain_events`).
        .srtp(|srtp| srtp.with_key_lifetime(config.srtp_key_lifetime))
        // DTLS 1.3 keys with SecP384r1MLKEM1024 (RFC 10024, 0x11ED) first: as DTLS client the
        // engine sends its key share and keeps X25519MLKEM768's second, so two RTCI Chat peers
        // use SecP384r1MLKEM1024 and a browser server (X25519MLKEM768 only) selects the
        // second share with no HelloRetryRequest. As DTLS server the engine takes the first
        // of the client's groups it has a share for, so a browser client still gets
        // X25519MLKEM768. The ClientHello grows to three datagrams at the default MTU.
        // RCP-011 section 5.2.
        // Only when the peer is known to have the hybrids (a callee whose caller listed
        // `pq-dtls`): the two hybrids alone, DTLS 1.3 only, no classical fallback.
        .dtls(|dtls| {
            let dtls = dtls
                .with_prefer_post_quantum_1024(true)
                .with_require_post_quantum_key_exchange(config.require_post_quantum);
            if let Some(role) = config.answering_dtls_role {
                dtls.with_answering_role(role)
            } else {
                dtls
            }
        });
    let rtc_config = RTCConfigurationBuilder::new()
        .with_ice_servers(ice_servers(config)?)
        .with_ice_transport_policy(if relay_only {
            RTCIceTransportPolicy::Relay
        } else {
            RTCIceTransportPolicy::All
        })
        .build();

    let mut pc = RTCPeerConnectionBuilder::new()
        .with_configuration(rtc_config)
        .with_setting_engine(settings.build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(config.runtime.now())?;

    let recvonly = || Some(RTCRtpTransceiverInit::recvonly());
    // Audio before video, as browsers order getUserMedia's tracks.
    let mut senders = Vec::new();
    if config.media.send_opus {
        let id = pc.add_track(local_track(MediaKind::Audio, &opus))?;
        senders.push((MediaKind::Audio, id));
    } else if config.media.recv_opus {
        pc.add_transceiver_from_kind(RtpCodecKind::Audio, recvonly())?;
    }
    if config.media.send_vp9 {
        let id = pc.add_track(local_track(MediaKind::Video, &vp9))?;
        senders.push((MediaKind::Video, id));
    } else if config.media.send_vp8 {
        let id = pc.add_track(local_track(MediaKind::Video, &vp8))?;
        senders.push((MediaKind::Video, id));
    } else if config.media.recv_vp8 || config.media.recv_vp9 {
        pc.add_transceiver_from_kind(RtpCodecKind::Video, recvonly())?;
    }
    let video = if prefer_vp9 { vp9 } else { vp8 };
    Ok(Built {
        pc,
        senders,
        codecs: Codecs { video, opus },
        estimate,
    })
}

/// A local track's sender.
struct LocalSender {
    id: RTCRtpSenderId,
    /// Made once the track is negotiated.
    packetizer: Option<Box<dyn Packetizer>>,
    /// The application wants this track sent.
    enabled: bool,
}

/// What an offer of ours carries beyond the session as it is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Wanted {
    /// New ICE credentials and candidates.
    restart: bool,
    /// A track or direction changed.
    media: bool,
    /// A new DTLS association for new SRTP keys (re-keying), which the engine puts in the
    /// next offer with an ICE restart. Done as well by a peer's offer that starts one.
    rekey: bool,
}

impl Wanted {
    fn any(self) -> bool {
        self.restart || self.media || self.rekey
    }

    /// The offer restarts ICE: new credentials, and candidates gathered for them.
    fn restarts(self) -> bool {
        self.restart || self.rekey
    }
}

/// Where the offer / answer exchange is.
#[derive(Default)]
struct Negotiation {
    /// The first exchange finished: both descriptions are applied.
    established: bool,
    /// Our offer is out and unanswered: what it asked for.
    in_flight: Option<Wanted>,
    /// The peer's offer is applied and our answer is not made yet (gathering).
    answering: bool,
    /// What the next offer has to carry.
    wanted: Wanted,
}

/// A local description made and not sent yet: it goes out once its gathering is complete
/// (its candidates and `a=end-of-candidates` in it), or at the deadline with what there is.
struct Describing {
    deadline: Instant,
    /// What follows once it is sent: an answer goes on with what we wanted meanwhile.
    answer: bool,
}

/// Counters the quality digest takes differences of.
#[derive(Default)]
struct QualityBase {
    at: Option<Instant>,
    bytes_sent: u64,
    bytes_received: u64,
    packets_received: u64,
    packets_lost: i64,
    last: ConnectionQuality,
}

/// A message whose acknowledgement someone waits for.
struct AckWait {
    /// The data channel it was sent on.
    id: usize,
    /// Bytes given to that channel after this message. The channel's outstanding bytes
    /// (sent and not yet acknowledged) are released in the order they were sent, so the
    /// message is acknowledged once no more than these are outstanding.
    after: usize,
    acked: oneshot::Sender<()>,
}

struct Driver {
    /// The peer connection and its sockets.
    driver: PeerDriver,
    runtime: Arc<dyn Runtime>,
    media: MediaQueue,
    /// How long a description waits for the engine's STUN and TURN gathering.
    gather_timeout: Duration,
    /// Our description, waiting for its gathering.
    describing: Option<Describing>,
    events: mpsc::Sender<RtcEvent>,
    data_channel: Option<String>,
    /// track id → (receiver, whether its first packet was reported)
    tracks: BTreeMap<MediaStreamTrackId, (RTCRtpReceiverId, bool)>,
    /// Audio tracks whose packets are de-jittered via NetEQ before they are delivered.
    audio_jitter: Option<BTreeMap<MediaStreamTrackId, NetEqJitterBuffer>>,
    dropped_rtp: u64,
    /// Messages sent with [`RtcHandle::send_text_acked`] that the peer has not acknowledged
    /// yet, oldest first.
    ack_waits: Vec<AckWait>,
    /// Local tracks.
    senders: BTreeMap<MediaKind, LocalSender>,
    codecs: Codecs,
    /// The peer connection reached `connected` once (SRTP keys exist). An ICE restart takes
    /// the state back to `connecting` while the session, and the path it had, stay usable.
    ever_connected: bool,
    /// [`IcePolicy::Relay`]: the engine gathers and uses relayed candidates only.
    relay_only: bool,
    polite: bool,
    negotiation: Negotiation,
    /// Whether the peer's description sends each kind, as last reported.
    remote_sending: BTreeMap<MediaKind, bool>,
    /// The peer's Opus parameters, as last reported.
    remote_opus: Option<String>,
    /// Whether our tracks are negotiated to send, as last reported.
    local_sending: BTreeMap<MediaKind, bool>,
    congestion: Option<CongestionConfig>,
    estimate: Option<CongestionControlHandle>,
    /// The last estimate reported.
    last_target: Option<u32>,
    next_estimate: Option<Instant>,
    quality_interval: Option<Duration>,
    next_quality: Option<Instant>,
    quality_base: QualityBase,
    /// An SRTP key of the current association neared its lifetime: the next negotiation-needed
    /// is the engine asking for a new association.
    rekey_warned: bool,
    /// mDNS datagrams the driver had handed to the engine when last looked at.
    mdns_received: u64,
    /// When the peer's last keyframe request was delivered ([`KEYFRAME_REQUEST_INTERVAL`]).
    last_keyframe_request: Option<Instant>,
    /// Optional RCP-013 SFrame end-to-end media cipher (shared with [`RtcHandle`]).
    sframe: Option<Arc<Mutex<GroupMediaCipher>>>,
    /// Per-track `draft-ietf-avtcore-rtp-sframe-03` reassemblers used when SFrame is active.
    sframe_reassemblers: BTreeMap<MediaStreamTrackId, SFrameReassembler>,
    /// Count of inbound SFrame frames rejected (shared with [`RtcHandle`]).
    sframe_rejected: Arc<AtomicU64>,
}

/// The longest the loop sleeps when nothing names a deadline.
const IDLE_WAKE: Duration = Duration::from_secs(1);

/// How long a closed connection is served for its last work ([`PeerDriver::shutdown`]): the
/// goodbye (RTCP BYE, SCTP ABORT, DTLS `close_notify`) and the deletion of the engine's TURN
/// allocations, a Refresh of lifetime 0 with its first two retransmissions (RFC 8489 section
/// 6.2.1, RTO 500 ms: sent at 0, 0.5 s and 1.5 s; RFC 8656 section 8).
const CLOSE_SERVE_LIMIT: Duration = Duration::from_secs(2);

/// Why the loop woke.
enum Wake {
    Command(Option<Command>),
    Media,
    Stepped(Result<(), rtci::Error>),
}

impl Driver {
    fn now(&self) -> Instant {
        self.runtime.now()
    }

    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        let error = self
            .event_loop(&mut commands)
            .await
            .err()
            .map(|e| e.to_string());
        self.media.close();
        // Closes the connection, sends its goodbye and lets the engine's TURN allocations go
        // before the sockets close.
        if let Err(err) = self.driver.shutdown(CLOSE_SERVE_LIMIT).await {
            tracing::debug!(%err, "closing");
        }
        while let Some(event) = self.driver.poll_event() {
            if let RTCPeerConnectionEvent::OnTurnAllocationReleased { url, .. } = event {
                tracing::debug!(%url, "TURN allocation released");
            }
        }
        let _ = self.events.send(RtcEvent::Closed { error }).await;
    }

    async fn event_loop(
        &mut self,
        commands: &mut mpsc::UnboundedReceiver<Command>,
    ) -> Result<(), RtcError> {
        loop {
            self.driver.flush()?;
            if self.drain_events().await? {
                return Ok(());
            }
            self.drain_reads().await;
            self.release_acks();

            let now = self.now();
            // The engine's timers, also while commands keep coming (the select below takes
            // a command first, and `step` runs them only when it gets to wait).
            if self
                .driver
                .pc_mut()
                .poll_timeout()
                .is_some_and(|t| t <= now)
            {
                self.driver.pc_mut().handle_timeout(now)?;
                continue;
            }
            if self.describing.as_ref().is_some_and(|d| d.deadline <= now) {
                self.describe().await?;
                continue;
            }
            self.release_audio(now);
            if self.next_estimate.is_some_and(|t| t <= now) {
                self.report_estimate(now).await;
                continue;
            }
            if self.next_quality.is_some_and(|t| t <= now) {
                let quality = self.digest(now);
                self.next_quality = self.quality_interval.map(|every| now + every);
                self.emit(RtcEvent::Quality(quality)).await;
                continue;
            }
            self.drain_outbound_media();
            // The driver wakes for the engine's own timers; the loop's are these.
            let deadline = [
                self.describing.as_ref().map(|d| d.deadline),
                self.next_estimate,
                self.next_quality,
                self.next_audio_release(),
            ]
            .into_iter()
            .flatten()
            .fold(now + IDLE_WAKE, Instant::min);
            let wait = deadline.saturating_duration_since(now);

            // `step` waits for a datagram, a stream input or a timer and hands it to the
            // engine; its only suspension point is that wait, so a command that comes first
            // drops it without losing anything.
            let wake = tokio::select! {
                biased;
                command = commands.recv() => Wake::Command(command),
                _ = self.media.notified() => Wake::Media,
                stepped = self.driver.step(wait) => Wake::Stepped(stepped),
            };
            match wake {
                Wake::Command(None | Some(Command::Close)) => return Ok(()),
                Wake::Command(Some(command)) => self.handle_command(command).await?,
                Wake::Media => self.drain_outbound_media(),
                Wake::Stepped(stepped) => stepped?,
            }
        }
    }

    fn drain_outbound_media(&mut self) {
        let now = self.now();
        while let Some(frame) = self.media.pop() {
            if self.ever_connected
                && let Err(err) = self.send_frame(now, frame.kind, &frame.data, frame.samples)
            {
                tracing::debug!(kind = ?frame.kind, %err, "frame not sent");
            }
        }
    }

    /// `len` more bytes were given to data channel `id`: they are behind every message of
    /// that channel whose acknowledgement is still awaited.
    fn note_sent(&mut self, id: usize, len: usize) {
        for wait in self.ack_waits.iter_mut().filter(|w| w.id == id) {
            wait.after = wait.after.saturating_add(len);
        }
    }

    /// Answer the [`RtcHandle::send_text_acked`] messages the peer has acknowledged since
    /// the last pass, and forget those whose channel is gone (their senders are dropped:
    /// not acknowledged).
    fn release_acks(&mut self) {
        if self.ack_waits.is_empty() {
            return;
        }
        for wait in std::mem::take(&mut self.ack_waits) {
            match self
                .driver
                .pc_mut()
                .data_channel(wait.id)
                .map(|c| c.outstanding_bytes())
            {
                Some(outstanding) if outstanding <= wait.after => {
                    let _ = wait.acked.send(());
                }
                Some(_) => self.ack_waits.push(wait),
                None => {}
            }
        }
    }

    async fn emit(&mut self, event: RtcEvent) {
        let _ = self.events.send(event).await;
    }

    /// Returns true when the connection failed or closed.
    async fn drain_events(&mut self) -> Result<bool, RtcError> {
        self.note_mdns();
        while let Some(event) = self.driver.poll_driver_event() {
            match event {
                PeerDriverEvent::MdnsUnavailable(failure) => {
                    tracing::warn!(
                        ?failure,
                        "mDNS unavailable; .local candidates stay unresolved"
                    );
                }
                other => tracing::debug!(?other, "driver event"),
            }
        }
        while let Some(event) = self.driver.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    let first_connect =
                        state == RTCPeerConnectionState::Connected && !self.ever_connected;
                    if first_connect {
                        self.ever_connected = true;
                        let now = self.now();
                        if let Some(cc) = self.congestion {
                            let bps = cc.initial_bps();
                            self.last_target = Some(bps);
                            self.next_estimate = Some(now + ESTIMATE_INTERVAL);
                            self.emit(RtcEvent::TargetBitrate { bps }).await;
                        }
                        self.next_quality = self.quality_interval.map(|every| now + every);
                    }
                    self.emit(RtcEvent::ConnectionState(state)).await;
                    if first_connect {
                        // The selected candidate pair is known now: one digest for the route.
                        let now = self.now();
                        let quality = self.digest(now);
                        self.emit(RtcEvent::Quality(quality)).await;
                    }
                    if matches!(
                        state,
                        RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                    ) {
                        return Ok(true);
                    }
                }
                RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(state) => {
                    self.emit(RtcEvent::IceConnectionState(state)).await;
                }
                RTCPeerConnectionEvent::OnSelectedCandidatePairChange(_) => {
                    // RTP now comes from another address, over a path of another delay: the
                    // jitter buffers measure "on time" afresh (RFC 8445 section 12.2).
                    if let Some(buffers) = self.audio_jitter.as_mut() {
                        buffers.values_mut().for_each(NetEqJitterBuffer::rebase);
                    }
                    self.emit(RtcEvent::SelectedCandidatePairChanged).await;
                }
                // RFC 8842 section 5.1: a new DTLS association on a new 3-tuple. The driver
                // has bound new sockets for it and added their candidates already (it
                // reacts to the event in `flush`); the previous ones close once a pair on
                // the new ones is selected.
                RTCPeerConnectionEvent::OnLocalCandidatesNeeded(needed) => {
                    tracing::debug!(reason = ?needed.reason, "new local candidates gathered");
                }
                // Our description goes out once its gathering is complete.
                RTCPeerConnectionEvent::OnIceGatheringStateChangeEvent(
                    RTCIceGatheringState::Complete,
                ) => {
                    if self.describing.is_some() {
                        self.describe().await?;
                    }
                }
                // SRTP re-keying (RFC 3711 section 9.2, RFC 5764 section 4.4). A key has a
                // sixteenth of its lifetime left and the engine asked for a new DTLS
                // association, which the next offer carries with an ICE restart. The side
                // whose outbound key it is makes that offer (as an ICE restart: new sockets'
                // candidates are gathered as for one); the peer sees the same key as inbound
                // and answers. Both directions get new keys from the new association.
                RTCPeerConnectionEvent::OnSrtpKeyLifetimeExpiring {
                    outbound,
                    rtcp,
                    remaining,
                } => {
                    tracing::info!(outbound, rtcp, remaining, "SRTP key near its lifetime");
                    // Which side asks, and when, is the engine's (its tie-break: the DTLS
                    // client at a sixteenth of the lifetime left, the server at a
                    // thirty-second, one renewal at a time): the re-offer follows the
                    // negotiation-needed it then raises.
                    self.rekey_warned = true;
                }
                RTCPeerConnectionEvent::OnNegotiationNeededEvent => {
                    let n = &self.negotiation;
                    if self.rekey_warned
                        && n.established
                        && n.in_flight.is_none()
                        && !n.answering
                        && self.describing.is_none()
                    {
                        tracing::debug!("the engine asks for a new DTLS association");
                        self.negotiation.wanted.rekey = true;
                        self.negotiate_if_ready().await?;
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    self.tracks.insert(init.track_id, (init.receiver_id, false));
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnClose(track_id)) => {
                    self.tracks.remove(&track_id);
                    self.sframe_reassemblers.remove(&track_id);
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    let label = self
                        .driver
                        .pc_mut()
                        .data_channel(id)
                        .map(|dc| dc.label().to_owned())
                        .unwrap_or_default();
                    tracing::debug!(id, %label, "data channel open");
                    self.emit(RtcEvent::DataChannelOpen { id, label }).await;
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)) => {
                    tracing::debug!(id, "data channel closed");
                    self.emit(RtcEvent::DataChannelClose { id }).await;
                }
                RTCPeerConnectionEvent::OnDataChannel(
                    RTCDataChannelEvent::OnBufferedAmountLow(id),
                ) => {
                    self.emit(RtcEvent::DataChannelBufferedLow { id }).await;
                }
                RTCPeerConnectionEvent::OnPacerDiscard {
                    sender,
                    rid,
                    frames,
                    packets,
                    octets,
                    target_bitrate,
                } => {
                    tracing::debug!(
                        ?sender,
                        ?rid,
                        frames,
                        packets,
                        octets,
                        target_bitrate,
                        "pacer discarded media; scheduling recovery keyframe"
                    );
                    let now = self.now();
                    if self.senders.contains_key(&MediaKind::Video)
                        && keyframe_request_due(self.last_keyframe_request, now)
                    {
                        self.last_keyframe_request = Some(now);
                        self.emit(RtcEvent::KeyframeRequested).await;
                    }
                }
                // The engine's TURN client (`RelayGathering::Engine`).
                RTCPeerConnectionEvent::OnTurnAllocationReleased { url, .. } => {
                    tracing::debug!(%url, "TURN allocation released");
                }
                RTCPeerConnectionEvent::OnTurnRequestRejected {
                    url,
                    method,
                    error_code,
                    ..
                } => {
                    tracing::debug!(%url, method, error_code, "engine TURN request refused");
                }
                _ => {}
            }
        }
        Ok(false)
    }

    async fn drain_reads(&mut self) {
        while let Some(TaggedRTCMessage { message, .. }) = self.driver.pc_mut().poll_read() {
            match message {
                RTCMessage::RtpPacket(track_id, mut packet) => {
                    let kind = self.report_track(&track_id).await;
                    if let Some(ref cipher) = self.sframe {
                        let reassembler = self
                            .sframe_reassemblers
                            .entry(track_id.clone())
                            .or_default();
                        let Some(frame) = reassembler.push(&packet) else {
                            continue;
                        };
                        let decrypted = {
                            let mut guard = cipher.lock().unwrap_or_else(|e| e.into_inner());
                            guard.decrypt_frame(&[], &frame.payload)
                        };
                        match decrypted {
                            Ok(dec) => {
                                packet.payload = Bytes::copy_from_slice(&dec.plaintext);
                                packet.header.marker = frame.marker;
                            }
                            Err(err) => {
                                self.sframe_rejected.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(
                                    %err,
                                    "silently rejected tampered/replayed/wrong-epoch SFrame RTP frame"
                                );
                                continue;
                            }
                        }
                    }
                    if kind == Some(RtpCodecKind::Audio)
                        && let Some(buffers) = self.audio_jitter.as_mut()
                    {
                        let clock_rate = self.codecs.opus.clock_rate;
                        buffers
                            .entry(track_id)
                            .or_insert_with(|| NetEqJitterBuffer::new(clock_rate))
                            .push(self.runtime.now(), packet);
                        continue;
                    }
                    let event = RtcEvent::Rtp { track_id, packet };
                    if self.events.try_send(event).is_err() {
                        self.dropped_rtp += 1;
                    }
                }
                RTCMessage::RtcpPacket(_track_id, packets) => {
                    let wants_keyframe = packets.iter().any(|p| {
                        p.as_any().is::<PictureLossIndication>()
                            || p.as_any().is::<FullIntraRequest>()
                    });
                    let now = self.runtime.now();
                    if wants_keyframe
                        && self.senders.contains_key(&MediaKind::Video)
                        && keyframe_request_due(self.last_keyframe_request, now)
                    {
                        self.last_keyframe_request = Some(now);
                        self.emit(RtcEvent::KeyframeRequested).await;
                    }
                }
                RTCMessage::DataChannelMessage(id, message) => {
                    tracing::trace!(id, len = message.data.len(), "data channel message");
                    self.emit(RtcEvent::DataChannelMessage {
                        id,
                        payload: message.data,
                    })
                    .await;
                }
                _ => {}
            }
        }
    }

    /// Deliver the de-jittered audio packets whose time has come.
    fn release_audio(&mut self, now: Instant) {
        let Some(buffers) = self.audio_jitter.as_mut() else {
            return;
        };
        for (track_id, buffer) in buffers.iter_mut() {
            while let Some(packet) = buffer.pop(now) {
                let event = RtcEvent::Rtp {
                    track_id: track_id.clone(),
                    packet,
                };
                if self.events.try_send(event).is_err() {
                    self.dropped_rtp += 1;
                }
            }
        }
    }

    fn next_audio_release(&self) -> Option<Instant> {
        self.audio_jitter
            .as_ref()?
            .values()
            .filter_map(NetEqJitterBuffer::next_release)
            .min()
    }

    /// Reports a track's kind and codec on its first packet (they are known only once the
    /// stream's SSRC is bound). Returns the track's kind.
    async fn report_track(&mut self, track_id: &MediaStreamTrackId) -> Option<RtpCodecKind> {
        let (receiver_id, reported) = self.tracks.get(track_id).copied()?;
        let receiver = self.driver.pc_mut().rtp_receiver(receiver_id)?;
        let track = receiver.track();
        let kind = track.kind();
        if reported {
            return Some(kind);
        }
        let mime_type = track
            .ssrcs()
            .next()
            .and_then(|ssrc| track.codec(ssrc))
            .map(|codec| codec.mime_type.clone())
            .unwrap_or_default();
        self.tracks.insert(track_id.clone(), (receiver_id, true));
        self.emit(RtcEvent::Track {
            track_id: track_id.clone(),
            kind,
            mime_type,
        })
        .await;
        Some(kind)
    }

    async fn handle_command(&mut self, command: Command) -> Result<(), RtcError> {
        let now = self.now();
        match command {
            Command::CreateOffer => {
                if self.negotiation.established || self.negotiation.in_flight.is_some() {
                    return Ok(());
                }
                if let Some(label) = self.data_channel.take() {
                    self.driver.pc_mut().create_data_channel(&label, None)?;
                }
                let offer = self.driver.pc_mut().create_offer(None)?;
                self.driver.pc_mut().set_local_description(now, offer)?;
                self.negotiation.in_flight = Some(Wanted::default());
                self.await_gathering(false);
            }
            Command::SetRemoteDescription(desc) => self.on_remote_description(*desc).await?,
            Command::AddRemoteCandidate(candidate) if candidate.candidate.is_empty() => {
                // The peer's end of candidates. A stale one (another ICE generation, a media
                // section the description does not have) changes nothing and is no reason to
                // give the connection up (RCP-011-MUST-036, RCP-001-MUST-089).
                if let Err(err) = self.driver.pc_mut().add_remote_candidate(candidate) {
                    tracing::debug!(%err, "end-of-candidates indication ignored");
                }
            }
            Command::AddRemoteCandidate(candidate) => {
                self.driver.pc_mut().add_remote_candidate(candidate)?;
            }
            Command::RestartIce => {
                self.negotiation.wanted.restart = true;
                self.negotiate_if_ready().await?;
            }
            Command::SetSending { kind, enabled } => {
                if self.set_sending(kind, enabled)? {
                    self.negotiation.wanted.media = true;
                    self.negotiate_if_ready().await?;
                }
            }
            Command::Rollback => {
                if self.negotiation.established && self.negotiation.in_flight.take().is_some() {
                    // An offer still gathering is not sent at all.
                    self.describing.take_if(|d| !d.answer);
                    self.driver
                        .pc_mut()
                        .set_local_description(now, RTCSessionDescription::rollback(None)?)?;
                    self.forget_unnegotiated_tracks();
                    self.report_local_media().await;
                }
            }
            Command::SendData { id, data } => {
                if let Some(mut channel) = self.driver.pc_mut().data_channel(id) {
                    let len = data.len();
                    channel.send(now, data)?;
                    self.note_sent(id, len);
                }
            }
            Command::SendText { id, text } => {
                if let Some(mut channel) = self.driver.pc_mut().data_channel(id) {
                    let len = text.len();
                    channel.send_text(now, text)?;
                    self.note_sent(id, len);
                }
            }
            Command::SendTextAcked { id, text, acked } => {
                // Without the channel `acked` is dropped here: not sent, not acknowledged.
                if let Some(mut channel) = self.driver.pc_mut().data_channel(id) {
                    let len = text.len();
                    channel.send_text(now, text)?;
                    self.note_sent(id, len);
                    self.ack_waits.push(AckWait {
                        id,
                        after: 0,
                        acked,
                    });
                }
            }
            Command::RequestKeyframe { track_id } => {
                if let Some((receiver_id, _)) = self.tracks.get(&track_id).copied()
                    && let Some(mut receiver) = self.driver.pc_mut().rtp_receiver(receiver_id)
                    && let Some(media_ssrc) = { receiver.track().ssrcs().next() }
                {
                    receiver.write_rtcp(
                        now,
                        vec![Box::new(PictureLossIndication {
                            sender_ssrc: 0,
                            media_ssrc,
                        })],
                    )?;
                }
            }
            Command::RequestKeyframes => {
                let tracks: Vec<MediaStreamTrackId> = self.tracks.keys().cloned().collect();
                for track_id in tracks {
                    if let Some((receiver_id, _)) = self.tracks.get(&track_id).copied()
                        && let Some(mut receiver) = self.driver.pc_mut().rtp_receiver(receiver_id)
                        && receiver.track().kind() == RtpCodecKind::Video
                        && let Some(media_ssrc) = { receiver.track().ssrcs().next() }
                    {
                        receiver.write_rtcp(
                            now,
                            vec![Box::new(PictureLossIndication {
                                sender_ssrc: 0,
                                media_ssrc,
                            })],
                        )?;
                    }
                }
            }
            Command::SetNackHorizon {
                ssrc,
                oldest_useful,
            } => {
                // The engine ignores an SSRC the receiver does not receive.
                let receivers: Vec<RTCRtpReceiverId> =
                    self.tracks.values().map(|(id, _)| *id).collect();
                for receiver_id in receivers {
                    if let Some(mut receiver) = self.driver.pc_mut().rtp_receiver(receiver_id) {
                        receiver.set_nack_horizon(now, ssrc, oldest_useful)?;
                    }
                }
            }
            Command::Stats(reply) => {
                let report = self.driver.pc_mut().get_stats(now, StatsSelector::None);
                let _ = reply.send((report, self.dropped_rtp));
            }
            // The commands below never end the connection: a channel that is gone, or a
            // message it cannot carry, is that channel's problem.
            Command::OpenDataChannel { label } => {
                if let Err(err) = self.driver.pc_mut().create_data_channel(&label, None) {
                    tracing::debug!(%err, "data channel not opened");
                }
            }
            Command::CloseDataChannel { id } => {
                if let Some(mut channel) = self.driver.pc_mut().data_channel(id)
                    && let Err(err) = channel.close()
                {
                    tracing::debug!(id, %err, "data channel not closed");
                }
            }
            Command::SendDataFlow { id, data, reply } => {
                let len = data.len();
                let result = match self.driver.pc_mut().data_channel(id) {
                    Some(mut channel) => channel
                        .send(now, data)
                        .map(|()| channel.outstanding_bytes())
                        .map_err(|e| RtcError::Channel(e.to_string())),
                    None => Err(RtcError::Channel("closed".into())),
                };
                if result.is_ok() {
                    self.note_sent(id, len);
                }
                let _ = reply.send(result);
            }
            Command::SetBufferedLow { id, bytes } => {
                if let Some(mut channel) = self.driver.pc_mut().data_channel(id) {
                    channel.set_buffered_amount_low_threshold(bytes);
                }
            }
            Command::BufferedAmount { id, reply } => {
                let amount = self
                    .driver
                    .pc_mut()
                    .data_channel(id)
                    .map_or(0, |channel| channel.outstanding_bytes());
                let _ = reply.send(amount);
            }
            Command::Quality(reply) => {
                let quality = self.digest(now);
                let _ = reply.send(quality);
            }
            Command::LocalAddrs(reply) => {
                let _ = reply.send(self.driver.local_addresses());
            }
            Command::RelayedAddrs(reply) => {
                let _ = reply.send(self.relayed_addrs());
            }
            Command::RemoteDescription(reply) => {
                let _ = reply.send(self.driver.pc_mut().remote_description().cloned());
            }
            Command::Close => {}
        }
        Ok(())
    }

    // ── Negotiation ───────────────────────────────────────────────

    /// The peer's description: its answer to our offer, or an offer (the first one, a
    /// renegotiation or an ICE restart) that we answer.
    async fn on_remote_description(&mut self, desc: RTCSessionDescription) -> Result<(), RtcError> {
        let now = self.now();
        match desc.sdp_type {
            RTCSdpType::Answer | RTCSdpType::Pranswer => {
                if self.negotiation.in_flight.is_none() {
                    tracing::debug!("an answer nobody waits for; dropped");
                    return Ok(());
                }
                let sdp = desc.sdp.clone();
                self.driver.pc_mut().set_remote_description(now, desc)?;
                self.negotiation.in_flight = None;
                self.negotiation.established = true;
                self.report_remote_media(&sdp).await;
                self.report_local_media().await;
                self.negotiate_if_ready().await
            }
            RTCSdpType::Offer => {
                if let Some(ours) = self.negotiation.in_flight {
                    // The offers crossed.
                    if !self.polite || !self.negotiation.established {
                        tracing::debug!("the peer's offer crossed ours; keeping ours");
                        self.emit(RtcEvent::RemoteOfferIgnored).await;
                        return Ok(());
                    }
                    tracing::debug!("the peer's offer crossed ours; taking theirs");
                    self.driver
                        .pc_mut()
                        .set_local_description(now, RTCSessionDescription::rollback(None)?)?;
                    self.negotiation.in_flight = None;
                    self.negotiation.wanted.restart |= ours.restart;
                    self.negotiation.wanted.media |= ours.media;
                    self.negotiation.wanted.rekey |= ours.rekey;
                }
                // Our own offer was still gathering: the peer's offer takes its place (what
                // it wanted is in `wanted` again, or done by the peer's restart).
                if let Some(describing) = self.describing.take()
                    && !describing.answer
                {
                    tracing::debug!("our offer, still gathering, gives way to the peer's");
                }
                let first = !self.negotiation.established;
                // The peer's offer starts a new DTLS association: new SRTP keys both ways, so
                // a re-keying of ours is not needed any more. The driver binds the new
                // association's sockets itself (`OnLocalCandidatesNeeded`).
                let new_association = !first
                    && self
                        .driver
                        .pc_mut()
                        .remote_description()
                        .is_some_and(|current| tls_id(&current.sdp) != tls_id(&desc.sdp));
                let restart = !first
                    && self
                        .driver
                        .pc_mut()
                        .remote_description()
                        .is_some_and(|current| ice_ufrag(&current.sdp) != ice_ufrag(&desc.sdp));
                let sdp = desc.sdp.clone();
                self.driver.pc_mut().set_remote_description(now, desc)?;
                self.negotiation.answering = true;
                self.report_remote_media(&sdp).await;
                if new_association {
                    self.negotiation.wanted.rekey = false;
                    self.rekey_warned = false;
                }
                if restart {
                    self.negotiation.wanted.restart = false;
                }
                let answer = self.driver.pc_mut().create_answer(None)?;
                self.driver.pc_mut().set_local_description(now, answer)?;
                self.negotiation.established = true;
                self.report_local_media().await;
                // The first answer and a restart's gather (non-trickle: the answer goes out
                // with its candidates); any other answer goes out at once.
                self.await_gathering(true);
                if !(first || restart) {
                    self.describe().await?;
                }
                Ok(())
            }
            other => {
                tracing::debug!(?other, "remote description type not handled");
                Ok(())
            }
        }
    }

    /// Our description was set and starts a gathering: send it once the gathering is
    /// complete (`OnIceGatheringStateChangeEvent`), at the latest after
    /// [`Driver::gather_timeout`]. The state still reads "complete" from the previous
    /// generation until the driver has seen the new one begin, so the event decides, not the
    /// state now. A description that gathers nothing is sent at once ([`Driver::describe`]).
    fn await_gathering(&mut self, answer: bool) {
        let deadline = self.now() + self.gather_timeout;
        self.describing = Some(Describing { deadline, answer });
    }

    fn gathering_complete(&mut self) -> bool {
        self.driver.pc_mut().ice_gathering_state() == RTCIceGatheringState::Complete
    }

    /// Send our description waiting for its gathering, as the connection has it now: its
    /// candidates, and `a=end-of-candidates` once gathering is complete (RCP-011-MUST-035,
    /// RCP-001-MUST-088: the driver ends every gathering, and the engine finishes it once its
    /// STUN and TURN transactions are settled). A description sent at the deadline, before
    /// then, lacks the candidates still to come and the end-of-candidates indication.
    async fn describe(&mut self) -> Result<(), RtcError> {
        let Some(describing) = self.describing.take() else {
            return Ok(());
        };
        if !self.gathering_complete() {
            tracing::warn!(
                "gathering not complete in {:?}; the description goes without what has not come",
                self.gather_timeout
            );
        }
        if self.relay_only && self.relayed_addrs().is_empty() {
            return Err(RtcError::Turn(
                "no relay candidate: the TURN server did not allocate".into(),
            ));
        }
        if let Some(desc) = self.driver.pc_mut().local_description() {
            self.emit(RtcEvent::LocalDescription(Box::new(desc))).await;
        }
        if describing.answer {
            self.negotiation.answering = false;
            // What we wanted while the peer's offer was in the way.
            if self.negotiation.wanted.any() {
                self.make_offer()?;
            }
        }
        Ok(())
    }

    /// Logs the first mDNS datagram the driver received on its mDNS sockets (bound at the
    /// connection's first query for a peer's `.local` name, RFC 6762 section 5.1; the engine
    /// resolves the name from the answers, draft-ietf-mmusic-mdns-ice-candidates section
    /// 3.2), and how many came since, at debug. The desktop interop check reads the first line.
    fn note_mdns(&mut self) {
        let received = self.driver.mdns_datagrams_received();
        if received == self.mdns_received {
            return;
        }
        if self.mdns_received == 0 {
            tracing::info!(
                received,
                sent = self.driver.mdns_datagrams_sent(),
                "mDNS traffic received"
            );
        } else {
            tracing::debug!(received, "mDNS datagrams received");
        }
        self.mdns_received = received;
    }

    /// The relayed candidates' addresses of the current gathering.
    fn relayed_addrs(&mut self) -> Vec<SocketAddr> {
        let Some(local) = self.driver.pc_mut().local_description() else {
            return Vec::new();
        };
        candidate_addresses(&local.sdp, "relay")
    }

    /// Offer what is wanted (an ICE restart, a track change) once nothing else is in the
    /// way: the first exchange is done, no offer of ours is unanswered, no answer is being
    /// made, no description of ours is waiting for its gathering.
    async fn negotiate_if_ready(&mut self) -> Result<(), RtcError> {
        let n = &self.negotiation;
        if !n.established
            || n.in_flight.is_some()
            || n.answering
            || self.describing.is_some()
            || !n.wanted.any()
        {
            return Ok(());
        }
        self.make_offer()
    }

    /// An offer of what is wanted. A restart (or a re-keying, which the engine makes an ICE
    /// restart with a new DTLS association) gathers again: the driver binds the addresses the
    /// machine has now, new ports for a new association, and the offer goes out with them.
    fn make_offer(&mut self) -> Result<(), RtcError> {
        let now = self.now();
        let wanted = std::mem::take(&mut self.negotiation.wanted);
        if wanted.rekey {
            self.rekey_warned = false;
        }
        if wanted.restarts() {
            self.driver.pc_mut().restart_ice();
        }
        let offer = self.driver.pc_mut().create_offer(None)?;
        self.driver.pc_mut().set_local_description(now, offer)?;
        self.negotiation.in_flight = Some(wanted);
        self.await_gathering(false);
        if !wanted.restarts()
            && let Some(describing) = self.describing.as_mut()
        {
            // Nothing to gather: the loop's next pass sends it.
            describing.deadline = now;
        }
        Ok(())
    }

    /// Turn our track of `kind` on or off. Returns whether anything changed (and so has to
    /// be negotiated).
    fn set_sending(&mut self, kind: MediaKind, enabled: bool) -> Result<bool, RtcError> {
        if let Some(sender) = self.senders.get_mut(&kind) {
            if sender.enabled == enabled {
                return Ok(false);
            }
            sender.enabled = enabled;
            let id: RTCRtpTransceiverId = sender.id.into();
            if let Some(mut transceiver) = self.driver.pc_mut().rtp_transceiver(id) {
                let receive = transceiver.direction().has_recv();
                transceiver
                    .set_direction(RTCRtpTransceiverDirection::from_send_recv(enabled, receive))?;
            }
            return Ok(true);
        }
        if !enabled {
            return Ok(false);
        }
        // No sender of this kind yet. A transceiver the peer's offer created (it sends this
        // kind, we only receive it) gets our track; otherwise a new section is added.
        let track = local_track(kind, self.codecs.of(kind));
        let ids: Vec<RTCRtpTransceiverId> = self.driver.pc_mut().get_transceivers().collect();
        let mut reusable = None;
        for id in ids {
            let Some((stopped, sender_id, receiver_id)) = self
                .driver
                .pc_mut()
                .rtp_transceiver(id)
                .map(|t| (t.stopped(), t.sender(), t.receiver()))
            else {
                continue;
            };
            // Every transceiver has a sender now (W3C webrtc-pc 5.4): the one we can give our
            // track to is a transceiver whose sender has no track.
            let has_track = sender_id
                .and_then(|sender| self.driver.pc_mut().rtp_sender(sender))
                .is_some_and(|sender| sender.track().is_some());
            if stopped || has_track {
                continue;
            }
            let Some(receiver_id) = receiver_id else {
                continue;
            };
            if self
                .driver
                .pc_mut()
                .rtp_receiver(receiver_id)
                .is_some_and(|r| r.track().kind() == kind.codec_kind())
            {
                reusable = Some(id);
                break;
            }
        }
        let id = match reusable {
            Some(id) => self.driver.pc_mut().add_track_to_transceiver(id, track)?,
            None => self.driver.pc_mut().add_track(track)?,
        };
        self.senders.insert(
            kind,
            LocalSender {
                id,
                packetizer: None,
                enabled: true,
            },
        );
        Ok(true)
    }

    /// After our offer was taken back: every local track is wanted as it is negotiated, so
    /// that asking for the change again offers it again.
    fn forget_unnegotiated_tracks(&mut self) {
        let ids: Vec<(MediaKind, RTCRtpTransceiverId)> = self
            .senders
            .iter()
            .map(|(kind, sender)| (*kind, sender.id.into()))
            .collect();
        for (kind, id) in ids {
            let Some(mut transceiver) = self.driver.pc_mut().rtp_transceiver(id) else {
                continue;
            };
            // `None` before any exchange negotiated the transceiver: not negotiated to send.
            let negotiated = transceiver
                .current_direction()
                .is_some_and(|d| d.has_send());
            let receive = transceiver.direction().has_recv();
            // Refused only for a stopping transceiver (or a closed connection), whose
            // direction no longer matters.
            if let Err(err) = transceiver.set_direction(RTCRtpTransceiverDirection::from_send_recv(
                negotiated, receive,
            )) {
                tracing::debug!(%err, "transceiver direction left as it is");
            }
            if let Some(sender) = self.senders.get_mut(&kind) {
                sender.enabled = negotiated;
            }
        }
    }

    /// Report which kinds the peer's description sends, and its Opus parameters, when that
    /// changed.
    async fn report_remote_media(&mut self, sdp: &str) {
        for (kind, sending) in media_directions(sdp) {
            if self.remote_sending.insert(kind, sending) != Some(sending) {
                self.emit(RtcEvent::RemoteMedia { kind, sending }).await;
            }
        }
        if let Some(fmtp) = opus_fmtp(sdp)
            && self.remote_opus.as_deref() != Some(fmtp)
        {
            self.remote_opus = Some(fmtp.to_owned());
            self.emit(RtcEvent::RemoteOpusParameters {
                fmtp: fmtp.to_owned(),
            })
            .await;
        }
    }

    /// Report which of our tracks are negotiated to send, when that changed.
    async fn report_local_media(&mut self) {
        let kinds: Vec<(MediaKind, RTCRtpTransceiverId, bool)> = self
            .senders
            .iter()
            .map(|(kind, sender)| (*kind, sender.id.into(), sender.enabled))
            .collect();
        for (kind, id, enabled) in kinds {
            let negotiated = self
                .driver
                .pc_mut()
                .rtp_transceiver(id)
                .is_some_and(|t| t.current_direction().is_some_and(|d| d.has_send()));
            let sending = enabled && negotiated;
            if self.local_sending.insert(kind, sending) != Some(sending) {
                self.emit(RtcEvent::LocalMedia { kind, sending }).await;
            }
        }
    }

    /// Packetize one encoded frame and hand the packets to the engine (SRTP, interceptors).
    fn send_frame(
        &mut self,
        now: Instant,
        kind: MediaKind,
        data: &bytes::Bytes,
        samples: u32,
    ) -> Result<(), RtcError> {
        let Some(local) = self.senders.get_mut(&kind) else {
            return Ok(());
        };
        if !local.enabled {
            return Ok(());
        }
        let id: RTCRtpTransceiverId = local.id.into();
        // Only once the peer has agreed to receive it (a track added mid-call is not sent
        // before its answer; one turned off is not sent after it).
        if !self
            .driver
            .pc_mut()
            .rtp_transceiver(id)
            .is_some_and(|t| t.current_direction().is_some_and(|d| d.has_send()))
        {
            return Ok(());
        }
        let Some(mut sender) = self.driver.pc_mut().rtp_sender(local.id) else {
            return Ok(());
        };
        if local.packetizer.is_none() {
            // Negotiated once the remote description is applied: the payload type is the
            // answer's (or the offer's, when we answer).
            let Some(ssrc) = sender.ssrcs().last() else {
                return Ok(());
            };
            // The media codec, not its retransmission format.
            let Some(codec) = sender
                .get_parameters()
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| !c.rtp_codec.mime_type.eq_ignore_ascii_case(MIME_TYPE_RTX))
                .cloned()
            else {
                return Ok(());
            };
            let payloader: Box<dyn rtci::rtp::packetizer::Payloader> = if self.sframe.is_some() {
                Box::new(SFramePayloader::new(SFramePayloadOrigin::Raw))
            } else {
                codec.rtp_codec.payloader()?
            };
            local.packetizer = Some(Box::new(rtci::rtp::packetizer::new_packetizer(
                now,
                RTP_OUTBOUND_MTU,
                codec.payload_type,
                ssrc,
                payloader,
                Box::new(rtci::rtp::sequence::new_random_sequencer()),
                codec.rtp_codec.clock_rate,
            )));
        }
        let encrypted_buf;
        let payload_to_packetize = if let Some(ref cipher) = self.sframe {
            let context_id = match kind {
                MediaKind::Audio => AUDIO_CONTEXT_ID,
                MediaKind::Video => VIDEO_CONTEXT_ID,
            };
            let ct = {
                let mut guard = cipher.lock().unwrap_or_else(|e| e.into_inner());
                guard.encrypt_frame(context_id, &[], data)?
            };
            encrypted_buf = Bytes::from(ct);
            &encrypted_buf
        } else {
            data
        };
        let Some(packetizer) = local.packetizer.as_mut() else {
            return Ok(());
        };
        for packet in packetize_media_frame(
            packetizer.as_mut(),
            kind,
            now,
            payload_to_packetize,
            samples,
        )? {
            sender.write_rtp(now, packet)?;
        }
        Ok(())
    }

    // ── Estimate and statistics ───────────────────────────────────

    /// Read the congestion controller's estimate and report it when it moved.
    async fn report_estimate(&mut self, now: Instant) {
        self.next_estimate = Some(now + ESTIMATE_INTERVAL);
        let Some(raw_bps) = self
            .estimate
            .as_ref()
            .map(CongestionControlHandle::target_bitrate)
        else {
            return;
        };
        if !raw_bps.is_finite() || raw_bps <= 0.0 {
            return;
        }
        let bps = raw_bps.round().clamp(0.0, f64::from(u32::MAX)) as u32;
        if self.last_target != Some(bps) {
            self.last_target = Some(bps);
            self.emit(RtcEvent::TargetBitrate { bps }).await;
        }
    }

    /// The statistics digest; rates and inbound loss cover the time since the last one.
    fn digest(&mut self, now: Instant) -> ConnectionQuality {
        let report = self.driver.pc_mut().get_stats(now, StatsSelector::None);
        let base = &mut self.quality_base;
        let elapsed = base.at.map(|at| now.saturating_duration_since(at));
        if elapsed.is_some_and(|d| d < Duration::from_millis(200)) {
            // Asked again right away: the last digest still stands.
            return base.last.clone();
        }

        let mut quality = ConnectionQuality {
            path_changes: report
                .transport()
                .map_or(0, |t| t.selected_candidate_pair_changes),
            ..Default::default()
        };
        let pair = selected_pair(&report);
        if let Some(pair) = pair {
            quality.rtt_ms = pair
                .current_round_trip_time
                .map(|s| (s * 1000.0).round().max(0.0) as u32);

            let kind_of = |id: &str| match report.get(id) {
                Some(
                    RTCStatsReportEntry::LocalCandidate(c)
                    | RTCStatsReportEntry::RemoteCandidate(c),
                ) => CandidateKind::of(c.candidate_type),
                _ => None,
            };
            quality.local_candidate = kind_of(&pair.local_candidate_id);
            quality.remote_candidate = kind_of(&pair.remote_candidate_id);
        }

        let (mut sent, mut received, mut packets, mut lost) = (0u64, 0u64, 0u64, 0i64);
        let mut worst_reported: Option<f64> = None;
        let mut media_rtt: Option<f64> = None;
        for entry in report.iter() {
            match entry {
                RTCStatsReportEntry::OutboundRtp(out) => {
                    sent += out.sent_rtp_stream_stats.bytes_sent;
                }
                RTCStatsReportEntry::InboundRtp(inbound) => {
                    received += inbound.bytes_received;
                    packets += inbound.received_rtp_stream_stats.packets_received;
                    lost += inbound.received_rtp_stream_stats.packets_lost;
                }
                RTCStatsReportEntry::RemoteInboundRtp(remote) => {
                    if remote.round_trip_time_measurements > 0 || remote.fraction_lost > 0.0 {
                        worst_reported =
                            Some(worst_reported.map_or(remote.fraction_lost, |w: f64| {
                                w.max(remote.fraction_lost)
                            }));
                    }
                    if let Some(rtt) = remote.round_trip_time {
                        media_rtt = Some(media_rtt.map_or(rtt, |m: f64| m.max(rtt)));
                    }
                }
                _ => {}
            }
        }
        quality.available_bps = self.last_target;
        quality.loss_sent = worst_reported.map(|f| f.clamp(0.0, 1.0) as f32);
        if quality.rtt_ms.is_none() {
            quality.rtt_ms = media_rtt.map(|s| (s * 1000.0).round().max(0.0) as u32);
        }
        if let Some(elapsed) = elapsed {
            let secs = elapsed.as_secs_f64().max(0.001);
            let rate =
                |now: u64, before: u64| (now.saturating_sub(before) as f64 * 8.0 / secs) as u32;
            quality.send_bps = rate(sent, base.bytes_sent);
            quality.recv_bps = rate(received, base.bytes_received);
            let got = packets.saturating_sub(base.packets_received) as f64;
            let missed = (lost - base.packets_lost).max(0) as f64;
            if got + missed > 0.0 {
                quality.loss_received = Some((missed / (got + missed)) as f32);
            }
        }
        base.at = Some(now);
        base.bytes_sent = sent;
        base.bytes_received = received;
        base.packets_received = packets;
        base.packets_lost = lost;
        base.last = quality.clone();
        quality
    }
}

/// The candidate pair the transport runs on.
fn selected_pair(
    report: &RTCStatsReport,
) -> Option<&rtci::statistics::stats::ice_candidate_pair::RTCIceCandidatePairStats> {
    let id = &report.transport()?.selected_candidate_pair_id;
    match report.get(id) {
        Some(RTCStatsReportEntry::IceCandidatePair(pair)) => Some(pair),
        _ => None,
    }
}

/// Whether a keyframe request of the peer that arrives at `now` reaches the encoder, the last
/// one having been delivered at `last` ([`KEYFRAME_REQUEST_INTERVAL`]).
fn keyframe_request_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|at| now.saturating_duration_since(at) >= KEYFRAME_REQUEST_INTERVAL)
}

/// The `a=ice-ufrag` of a description (the first one: every section carries the same under
/// BUNDLE).
pub fn ice_ufrag(sdp: &str) -> Option<&str> {
    sdp.lines()
        .find_map(|line| line.trim().strip_prefix("a=ice-ufrag:"))
        .map(str::trim)
}

/// The first `a=tls-id` of a description (RFC 8842 section 5.5): it changes when the
/// description starts a new DTLS association.
pub fn tls_id(sdp: &str) -> Option<&str> {
    sdp.lines()
        .find_map(|line| line.trim().strip_prefix("a=tls-id:"))
        .map(str::trim)
}

/// For each media kind a description has a section for: whether its sender sends it (the
/// section is not rejected and its direction is `sendrecv` or `sendonly`).
pub fn media_directions(sdp: &str) -> Vec<(MediaKind, bool)> {
    let mut out: Vec<(MediaKind, bool)> = Vec::new();
    // (kind, rejected, direction seen)
    let mut section: Option<(Option<MediaKind>, bool, Option<bool>)> = None;
    let close = |section: Option<(Option<MediaKind>, bool, Option<bool>)>,
                 out: &mut Vec<(MediaKind, bool)>| {
        if let Some((Some(kind), rejected, direction)) = section {
            // No direction attribute means sendrecv (RFC 8866 section 6.7).
            let sending = !rejected && direction.unwrap_or(true);
            match out.iter_mut().find(|(k, _)| *k == kind) {
                Some(entry) => entry.1 |= sending,
                None => out.push((kind, sending)),
            }
        }
    };
    for line in sdp.lines() {
        let line = line.trim();
        if let Some(media) = line.strip_prefix("m=") {
            close(section.take(), &mut out);
            let mut parts = media.split_ascii_whitespace();
            let kind = match parts.next() {
                Some("audio") => Some(MediaKind::Audio),
                Some("video") => Some(MediaKind::Video),
                _ => None,
            };
            let rejected = parts.next() == Some("0");
            section = Some((kind, rejected, None));
        } else if let Some((_, _, direction)) = section.as_mut() {
            match line {
                "a=sendrecv" | "a=sendonly" => *direction = Some(true),
                "a=recvonly" | "a=inactive" => *direction = Some(false),
                _ => {}
            }
        }
    }
    close(section.take(), &mut out);
    out
}

/// The parameters (`a=fmtp:<pt> <parameters>`) of the Opus format of a description's audio
/// section: of the first payload type of its `m=audio` line whose `a=rtpmap` is Opus. `""`
/// for an Opus format without an `a=fmtp` line, `None` when there is no Opus format.
pub fn opus_fmtp(sdp: &str) -> Option<&str> {
    let mut formats: Vec<&str> = Vec::new();
    let mut rtpmaps: Vec<(&str, &str)> = Vec::new();
    let mut fmtps: Vec<(&str, &str)> = Vec::new();
    let mut in_audio = false;
    for line in sdp.lines() {
        let line = line.trim();
        if let Some(media) = line.strip_prefix("m=") {
            if in_audio {
                break; // the first audio section is the one we send on
            }
            let mut parts = media.split_ascii_whitespace();
            in_audio = parts.next() == Some("audio");
            if in_audio {
                formats = parts.skip(2).collect();
            }
        } else if in_audio {
            if let Some((pt, encoding)) = line
                .strip_prefix("a=rtpmap:")
                .and_then(|rest| rest.split_once(' '))
            {
                rtpmaps.push((pt, encoding.trim()));
            } else if let Some((pt, parameters)) = line
                .strip_prefix("a=fmtp:")
                .and_then(|rest| rest.split_once(' '))
            {
                fmtps.push((pt, parameters.trim()));
            }
        }
    }
    let opus = formats.into_iter().find(|pt| {
        rtpmaps.iter().any(|(p, encoding)| {
            p == pt
                && encoding
                    .split('/')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("opus"))
        })
    })?;
    Some(
        fmtps
            .iter()
            .find(|(pt, _)| *pt == opus)
            .map_or("", |(_, parameters)| parameters),
    )
}

/// True when an SDP blob or a single candidate line names an mDNS (`*.local`) host
/// candidate: `candidate:<foundation> <component> <transport> <priority> <address> ...`.
pub fn has_mdns_candidate(sdp_or_candidate: &str) -> bool {
    sdp_or_candidate.lines().any(|line| {
        let line = line.trim();
        let line = line.strip_prefix("a=").unwrap_or(line);
        let Some(rest) = line.strip_prefix("candidate:") else {
            return false;
        };
        rest.split_ascii_whitespace()
            .nth(4)
            .is_some_and(|addr| addr.to_ascii_lowercase().ends_with(".local"))
    })
}

/// The address of the interface the default route leaves through, or `None` without a
/// route. Nothing is sent: connecting a UDP socket only selects the source address. Use it
/// as [`RtcConfig::bind`] (with port 0) so the host candidate names a reachable interface.
pub fn default_local_ip(v6: bool) -> Option<IpAddr> {
    let (bind, probe): (SocketAddr, SocketAddr) = if v6 {
        (
            "[::]:0".parse().ok()?,
            "[2001:4860:4860::8888]:53".parse().ok()?,
        )
    } else {
        ("0.0.0.0:0".parse().ok()?, "8.8.8.8:53".parse().ok()?)
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    socket.connect(probe).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

/// `host:port` from a STUN server given as `stun:host[:port]` (RFC 7064; port 3478 when
/// absent) or a bare `host:port`. `stuns:` and `turn(s):` URIs give `None`: only plain STUN
/// over UDP is gathered here.
pub fn stun_host_port(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let rest = match uri.split_once(':') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("stun") => rest,
        Some((scheme, _))
            if scheme.eq_ignore_ascii_case("stuns")
                || scheme.eq_ignore_ascii_case("turn")
                || scheme.eq_ignore_ascii_case("turns") =>
        {
            return None;
        }
        _ => uri,
    };
    let rest = rest.split('?').next().unwrap_or(rest);
    if rest.is_empty() {
        return None;
    }
    // [v6]:port, [v6], host:port, host
    if let Some(stripped) = rest.strip_prefix('[') {
        let (host, after) = stripped.split_once(']')?;
        let port = after.strip_prefix(':').unwrap_or("3478");
        return Some(format!("[{host}]:{port}"));
    }
    match rest.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => {
            Some(format!("{host}:{port}"))
        }
        Some(_) => None,
        None => Some(format!("{rest}:3478")),
    }
}

/// The addresses of the candidates of type `typ` (`host`, `srflx`, `relay`) in a description.
pub fn candidate_addresses(sdp: &str, typ: &str) -> Vec<SocketAddr> {
    sdp.lines()
        .filter_map(|line| line.trim().strip_prefix("a=candidate:"))
        .filter_map(|rest| {
            let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
            // foundation component transport priority address port typ <type> ...
            if fields.len() < 8 || fields[6] != "typ" || fields[7] != typ {
                return None;
            }
            let ip: IpAddr = fields[4].parse().ok()?;
            let port: u16 = fields[5].parse().ok()?;
            Some(SocketAddr::new(ip, port))
        })
        .collect()
}

/// Packetize one media frame without off-by-one RTP timestamp shift.
///
/// For video, `samples` carries the elapsed 90 kHz ticks *before* this frame (e.g. variable
/// camera frame intervals or 1 s black frames), so advancing via `skip_samples(samples)` before
/// `packetize(now, payload, 0)` stamps this frame at its exact capture time instead of delaying
/// the delta by one frame. For audio, `samples` is the fixed frame duration (e.g. 960 for 20 ms
/// Opus) and we call `packetize(now, payload, samples)` directly so RFC 7587's
/// `MarkerRule::FirstPacketOfTalkspurt` is not re-triggered on every packet.
fn packetize_media_frame(
    packetizer: &mut dyn Packetizer,
    kind: MediaKind,
    now: Instant,
    payload: &bytes::Bytes,
    samples: u32,
) -> Result<Vec<rtci::rtp::Packet>, rtci::Error> {
    match kind {
        MediaKind::Video => {
            if samples > 0 {
                packetizer.skip_samples(samples);
            }
            packetizer
                .packetize(now, payload, 0)
                .map_err(rtci::Error::from)
        }
        MediaKind::Audio => packetizer
            .packetize(now, payload, samples)
            .map_err(rtci::Error::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_failure_is_told_from_other_errors() {
        assert!(is_relay_failure(
            &RtcError::Turn("no relay candidate".into()).to_string()
        ));
        assert!(!is_relay_failure(&RtcError::NoInterface.to_string()));
        assert!(!is_relay_failure(
            &RtcError::TurnUri("x".into()).to_string()
        ));
    }

    #[test]
    fn candidates_are_read_by_type() {
        let sdp = "v=0\r\n\
                   a=candidate:1 1 udp 2130706431 10.0.0.1 5000 typ host\r\n\
                   a=candidate:2 1 udp 1694498815 203.0.113.7 6000 typ srflx raddr 10.0.0.1 rport 5000\r\n\
                   a=candidate:3 1 udp 16777215 198.51.100.9 7000 typ relay raddr 0.0.0.0 rport 0\r\n\
                   a=candidate:4 1 udp 16777215 [::1] 7001 typ relay\r\n";
        assert_eq!(
            candidate_addresses(sdp, "relay"),
            vec!["198.51.100.9:7000".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            candidate_addresses(sdp, "host"),
            vec!["10.0.0.1:5000".parse::<SocketAddr>().unwrap()]
        );
    }

    /// The STUN servers and the TURN server become the engine's ICE servers; a relay-only
    /// connection asks no STUN server.
    #[test]
    fn stun_and_turn_servers_become_ice_servers() {
        let mut config = RtcConfig {
            stun_servers: vec!["stun:stun.example.org".into(), "turn:nope".into()],
            turn: Some(TurnServer {
                uri: "turn:turn.example.org:3479".into(),
                username: "pat".into(),
                password: "secret".into(),
            }),
            ..Default::default()
        };
        let servers = ice_servers(&config).unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(
            servers[0].urls,
            vec!["stun:stun.example.org:3478".to_owned()]
        );
        assert_eq!(
            servers[1].urls,
            vec!["turn:turn.example.org:3479?transport=udp".to_owned()]
        );
        assert_eq!(
            (servers[1].username.as_str(), servers[1].credential.as_str()),
            ("pat", "secret")
        );
        config.ice_policy = IcePolicy::Relay;
        let servers = ice_servers(&config).unwrap();
        assert_eq!(servers.len(), 1);
        assert!(servers[0].urls[0].starts_with("turn:"));
    }

    /// A burst of keyframe requests reaches the encoder once per interval (RFC 4585 section
    /// 6.3.1.1, RFC 5104 section 4.3.1.2: the reaction considers congestion control).
    #[test]
    fn keyframe_requests_reach_the_encoder_at_most_once_per_interval() {
        let start = Instant::now();
        assert!(keyframe_request_due(None, start));
        let mut last = None;
        let mut delivered = Vec::new();
        // One request every 20 ms for a second (a receiver asking on every packet).
        for i in 0..50u64 {
            let now = start + Duration::from_millis(20 * i);
            if keyframe_request_due(last, now) {
                last = Some(now);
                delivered.push(now - start);
            }
        }
        let interval = KEYFRAME_REQUEST_INTERVAL;
        assert_eq!(
            delivered,
            vec![Duration::ZERO, interval, 2 * interval, 3 * interval],
            "{delivered:?}"
        );
        // A request once the interval has passed is delivered at once.
        assert!(keyframe_request_due(Some(start), start + interval));
        assert!(!keyframe_request_due(
            Some(start),
            start + interval - Duration::from_millis(1)
        ));
    }

    /// The peer's Opus parameters are those of the first Opus format of its audio section,
    /// not of another format (RED, which carries Opus) or another section.
    #[test]
    fn the_opus_parameters_are_read_from_the_audio_section() {
        let browser = "v=0\r\n\
                       m=audio 9 UDP/TLS/RTP/SAVPF 63 111 0\r\n\
                       a=rtpmap:63 red/48000/2\r\n\
                       a=fmtp:63 111/111\r\n\
                       a=rtpmap:111 opus/48000/2\r\n\
                       a=fmtp:111 minptime=10;useinbandfec=1;maxaveragebitrate=20000\r\n\
                       a=rtpmap:0 PCMU/8000\r\n\
                       m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
                       a=rtpmap:96 VP8/90000\r\n\
                       a=fmtp:111 maxplaybackrate=8000\r\n";
        assert_eq!(
            opus_fmtp(browser),
            Some("minptime=10;useinbandfec=1;maxaveragebitrate=20000")
        );
        // An Opus format without parameters, and a description without Opus.
        assert_eq!(
            opus_fmtp("m=audio 9 UDP/TLS/RTP/SAVPF 109\r\na=rtpmap:109 OPUS/48000/2\r\n"),
            Some("")
        );
        assert_eq!(
            opus_fmtp("m=audio 9 UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n"),
            None
        );
        assert_eq!(opus_fmtp("m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"), None);
    }

    #[test]
    fn mdns_candidates_are_recognized() {
        let chrome = "candidate:1840965416 1 udp 2122260223 \
                      2a4d4a5e-2cf8-4b2b-9a9f-3c1c3e52a7a1.local 54400 typ host generation 0";
        assert!(has_mdns_candidate(chrome));
        let sdp =
            format!("v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na={chrome}\r\n");
        assert!(has_mdns_candidate(&sdp));
        assert!(!has_mdns_candidate(
            "a=candidate:1 1 udp 2122260223 192.168.1.4 54400 typ host"
        ));
        assert!(!has_mdns_candidate("a=ice-ufrag:abc.local"));
        assert!(!has_mdns_candidate(""));
    }

    #[test]
    fn stun_uris_become_host_port() {
        assert_eq!(
            stun_host_port("stun:example.org").as_deref(),
            Some("example.org:3478")
        );
        assert_eq!(
            stun_host_port("stun:example.org:19302").as_deref(),
            Some("example.org:19302")
        );
        assert_eq!(
            stun_host_port("STUN:1.2.3.4:5").as_deref(),
            Some("1.2.3.4:5")
        );
        assert_eq!(
            stun_host_port("stun:[::1]:3478").as_deref(),
            Some("[::1]:3478")
        );
        assert_eq!(stun_host_port("stun:[::1]").as_deref(), Some("[::1]:3478"));
        assert_eq!(
            stun_host_port("127.0.0.1:3478").as_deref(),
            Some("127.0.0.1:3478")
        );
        assert_eq!(
            stun_host_port("stun:host:3478?transport=udp").as_deref(),
            Some("host:3478")
        );
        assert_eq!(stun_host_port("turn:example.org:3478"), None);
        assert_eq!(stun_host_port("stuns:example.org:5349"), None);
        assert_eq!(stun_host_port("stun:"), None);
    }

    #[test]
    fn video_packetize_applies_elapsed_samples_before_current_frame_without_shift() {
        let now = Instant::now();
        let mut packetizer = rtci::rtp::packetizer::new_packetizer(
            now,
            RTP_OUTBOUND_MTU,
            96,
            0x1122_3344,
            Box::new(rtci::rtp::codec::vp8::Vp8Payloader::default()),
            Box::new(rtci::rtp::sequence::new_fixed_sequencer(1)),
            90_000,
        );
        let frame = Bytes::from_static(&[0x10; 64]);

        // Frame 0 (start, 0 elapsed ticks).
        let p0 = packetize_media_frame(&mut packetizer, MediaKind::Video, now, &frame, 0)
            .expect("frame 0");
        // Frame 1 arrives 1 second later (90_000 ticks) — must carry +90_000 immediately, not shifted!
        let p1 = packetize_media_frame(&mut packetizer, MediaKind::Video, now, &frame, 90_000)
            .expect("frame 1");
        // Frame 2 arrives 33.3 ms later (3_000 ticks) — must carry +3_000 immediately, not +90_000!
        let p2 = packetize_media_frame(&mut packetizer, MediaKind::Video, now, &frame, 3_000)
            .expect("frame 2");
        // Frame 3 arrives 500 ms later (45_000 ticks).
        let p3 = packetize_media_frame(&mut packetizer, MediaKind::Video, now, &frame, 45_000)
            .expect("frame 3");

        let ts0 = p0[0].header.timestamp;
        let ts1 = p1[0].header.timestamp;
        let ts2 = p2[0].header.timestamp;
        let ts3 = p3[0].header.timestamp;

        assert_eq!(ts1.wrapping_sub(ts0), 90_000);
        assert_eq!(ts2.wrapping_sub(ts1), 3_000);
        assert_eq!(ts3.wrapping_sub(ts2), 45_000);
        assert_eq!(ts3.wrapping_sub(ts0), 90_000 + 3_000 + 45_000);
        assert!(p0.last().unwrap().header.marker);
        assert!(p1.last().unwrap().header.marker);
    }

    #[test]
    fn audio_packetize_advances_timestamps_and_preserves_talkspurt_marker() {
        let now = Instant::now();
        let mut packetizer = rtci::rtp::packetizer::new_packetizer(
            now,
            RTP_OUTBOUND_MTU,
            111,
            0x5566_7788,
            Box::new(rtci::rtp::codec::opus::OpusPayloader),
            Box::new(rtci::rtp::sequence::new_fixed_sequencer(1)),
            48_000,
        );
        let pkt = Bytes::from_static(&[0xf8; 32]);
        let p0 = packetize_media_frame(&mut packetizer, MediaKind::Audio, now, &pkt, 960).unwrap();
        let p1 = packetize_media_frame(&mut packetizer, MediaKind::Audio, now, &pkt, 960).unwrap();
        let p2 = packetize_media_frame(&mut packetizer, MediaKind::Audio, now, &pkt, 960).unwrap();

        assert_eq!(
            p1[0].header.timestamp.wrapping_sub(p0[0].header.timestamp),
            960
        );
        assert_eq!(
            p2[0].header.timestamp.wrapping_sub(p1[0].header.timestamp),
            960
        );
        // Continuous Opus packets must not set the RFC 7587 talkspurt marker bit on every frame.
        assert!(!p0[0].header.marker);
        assert!(!p1[0].header.marker);
        assert!(!p2[0].header.marker);
    }

    #[test]
    fn chrome_gcc_options_configure_trendline_bwev2_drop_pacer_and_safari_sdp() {
        let cc = CongestionConfig {
            min_bps: 120_000,
            max_bps: 3_000_000,
        };
        let opts = chrome_gcc_interceptor_options(cc);
        assert_eq!(opts.gcc_delay_estimator, DelayEstimator::Trendline);
        assert_eq!(
            opts.gcc_loss_based_estimator,
            LossBasedEstimator::LossBasedBweV2
        );
        assert!(opts.gcc_one_decrease_per_round_trip);
        assert!(opts.recovery_probing);
        assert_eq!(opts.pacer_queue_overflow, PacerQueueOverflow::Drop);
        assert!(!opts.pacer_audio_in_share);
        assert!(!opts.video_red_ulpfec);
        assert!(!opts.video_flexfec);
        assert_eq!(
            opts.audio_level_encryption,
            RTCRtpHeaderExtensionEncryption::Clear
        );
        assert_eq!(opts.congestion_min_bitrate, 120_000.0);
        assert_eq!(opts.congestion_max_bitrate, 3_000_000.0);
        assert_eq!(opts.congestion_start_bitrate, 300_000.0);
    }

    #[test]
    fn media_queue_drops_oldest_video_frames_to_keep_latency_bounded() {
        let q = MediaQueue::default();
        for i in 0u8..10 {
            q.push(MediaKind::Video, Bytes::from(vec![i]), 3000)
                .unwrap();
        }
        assert_eq!(
            q.dropped_video.load(Ordering::Relaxed),
            (10 - OUTBOUND_VIDEO_QUEUE_CAPACITY) as u64
        );
        let mut popped = Vec::new();
        while let Some(f) = q.pop() {
            popped.push(f.data[0]);
        }
        assert_eq!(popped, vec![6, 7, 8, 9]);
    }
}
