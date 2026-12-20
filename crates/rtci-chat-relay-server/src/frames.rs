//! Outer-frame JSON schemas shared between the WS handler and the
//! federation/directory code paths.

use serde::{Deserialize, Serialize};

use crate::mailbox::MailboxEnvelopeJson;
use crate::sfu::{AuthorizedMemberJson, SfuLayerSpec, SfuTrackSpec};
use rtci_chat_sfu::ParticipantRole;

#[derive(Deserialize)]
pub struct IncomingMessage {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub peer_id: Option<String>,
    pub to: Option<String>,
    pub payload: Option<String>,
    /// Peer IDs to exclude from gossip forwarding.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// The algorithm identifier of `pubkey` (RCP-002 §12; RCP-001 §10.7 `alg`): 1 =
    /// Ed25519, the only value; part of the signed register message.
    pub alg: Option<u8>,
    /// Ed25519 public key (hex) for registration challenge-response.
    pub pubkey: Option<String>,
    /// Hex-encoded Ed25519 signature over the register message (RCP-001
    /// §10.7): label, challenge nonce, relay key pin and relay name.
    pub signature: Option<String>,
    /// Hex-encoded challenge nonce being responded to.
    pub nonce: Option<String>,
    /// Canonical name (`host:port`) of the relay the client dialed; part of
    /// the signed register message.
    pub relay: Option<String>,
    /// Relay identity key (hex) the client pins, if it pins one; part of the
    /// signed register message.
    pub relay_key: Option<String>,
    /// H9 Privacy Pass token (hex CBOR). REQUIRED on "message" frames —
    /// replaces the outer `from` field (see RCP-001 §"Outer Relay Frame",
    /// clause RCP-001-MUST-048).
    pub token: Option<String>,
    /// Client-local Unix milliseconds. Carried on `ping` frames (RCP-001
    /// §10.3 MUST-065) so the relay can echo it back in the `pong` and the
    /// client can match request↔response for RTT.
    pub ts: Option<u64>,
    /// PeerIds to watch for presence (`watch` frames). Replaces the
    /// previous set; presence is pushed only between mutual watchers.
    #[serde(default)]
    pub peer_ids: Vec<String>,
    /// The device a `register` is for, or a `device_revoke` revokes (RCP-014 §8.1, §8.4).
    /// A `register` without it is the single, unnamed device of its PeerId.
    pub device_id: Option<String>,
    /// The device certificate of a per-device `register` (RCP-014 §8.1).
    pub cert: Option<CertJson>,
    /// The one device of `to` a frame is for (RCP-014 §8.2); without it a frame goes to
    /// every registered device of `to`.
    pub to_device: Option<String>,
    /// 32-byte MLS `group_id` (lowercase hex) for `mls_subscribe`, `mls_commit`, `mls_app`,
    /// `mls_proposal` frames (RCP-012 §6.3).
    pub group_id: Option<String>,
    /// Batch of 32-byte MLS `group_id`s (lowercase hex) for `mls_subscribe`.
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// MLS group epoch on `mls_commit`, `mls_app`, `mls_proposal`.
    pub epoch: Option<u64>,
    /// Optional base64-encoded opaque RFC 9420 `MLSMessage(Welcome)` attached to an `mls_commit`.
    pub welcome: Option<String>,
    /// Target recipients for `welcome` (opaque delivery without inspecting Welcome contents).
    #[serde(default)]
    pub welcome_targets: Vec<MlsWelcomeTarget>,
    /// Batch of base64-encoded opaque RFC 9420 `KeyPackage`s for `mls_upload_key_packages`.
    #[serde(default)]
    pub key_packages: Vec<String>,
    /// 32-byte blinded mailbox ID (64 hex chars) for `mailbox_fetch`, `mailbox_ack`,
    /// `mailbox_set_verifiers` (RCP-016).
    pub mailbox_id: Option<String>,
    /// Optional atomic drain flag on `mailbox_fetch`.
    pub drain: Option<bool>,
    /// Receipt IDs to delete and zeroize on `mailbox_ack`.
    #[serde(default)]
    pub receipt_ids: Vec<u64>,
    /// Up to 4 hex-encoded 32-byte `DeliveryAuthVerifier` digests on `mailbox_set_verifiers`.
    #[serde(default)]
    pub verifiers: Vec<String>,
    /// 32-byte derived SFU room ID (64 hex chars) for `sfu_*` frames (RCP-013).
    pub room_id: Option<String>,
    /// Authorized MLS roster members on `sfu_roster` (public keys only; zero media secrets).
    #[serde(default)]
    pub members: Vec<AuthorizedMemberJson>,
    /// Tracks to publish on `sfu_join`.
    #[serde(default)]
    pub tracks: Vec<SfuTrackSpec>,
    /// Optional participant role on `sfu_join` (`"presenter"` default or `"viewer"`).
    pub role: Option<ParticipantRole>,
    /// Opt in to binary WebSocket RTP frames on `sfu_join` (default `false` -> JSON fallback).
    pub binary_rtp: Option<bool>,
    /// SFU participant ID (`hex(device_id)`) on `sfu_leave` / `sfu_layers` / `sfu_pause` / `sfu_resume`.
    pub participant_id: Option<String>,
    /// Track ID on `sfu_rtp` / `sfu_layers` / `sfu_pause` / `sfu_resume` / `sfu_pli`.
    pub track_id: Option<String>,
    /// Simulcast RID on `sfu_rtp` / `sfu_pli`.
    pub rid: Option<String>,
    /// Keyframe start flag on `sfu_rtp`.
    pub keyframe_start: Option<bool>,
    /// Simulcast/SVC layer rates on `sfu_layers`.
    #[serde(default)]
    pub layers: Vec<SfuLayerSpec>,
    /// Subscriber BWE estimate in bps on `sfu_layers`.
    pub bwe_bps: Option<f64>,
    /// Pause state on `sfu_subscription`.
    pub paused: Option<bool>,
}

/// Target account/device to receive an opaque `mls_welcome` frame.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MlsWelcomeTarget {
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

/// A device certificate in a `register` frame (RCP-014 §8.1): `alg`, `ak` (hex), `dk_alg`,
/// `created` (Unix seconds) and `sig` (hex). The device key is the frame's `pubkey`.
#[derive(Deserialize)]
pub struct CertJson {
    pub alg: Option<u8>,
    pub ak: String,
    pub dk_alg: Option<u8>,
    pub created: u64,
    pub sig: String,
}

#[derive(Default, Serialize)]
pub struct OutgoingMessage {
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online_peers: Option<usize>,
    /// Echoed client ts on `pong` responses (RCP-001 §10.3 MUST-065).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts: Option<u64>,
    /// Machine-readable error code on `error` frames (`signaling_only`,
    /// `not_registered`, `peer_offline`, `rate_limited`, `payload_too_large`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Relay profile on `registered` frames: `signaling-only` or `relay`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Presence state on `presence` frames.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    /// The device a `challenge`, `registered`, `revoked` or `peer_offline` frame is about
    /// (RCP-014 §8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// The sender's registered device on forwarded signaling, set by the relay and never
    /// taken from the client (RCP-014-MUST-059).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_device: Option<String>,
    /// The registered devices of `peer_id` on an `online:true` `presence` frame
    /// (RCP-014-MUST-061).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<String>>,
    /// Machine-readable reason on an `error` frame whose `code` alone does not say why
    /// (`revoke_failed` with `revocations_full`, RCP-014-MUST-063).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// 32-byte MLS `group_id` (lowercase hex) on `mls_*` frames (RCP-012).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// MLS epoch on `mls_commit_ack`, `mls_commit`, `mls_welcome`, `mls_app`, `mls_proposal`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Current canonical epoch on `mls_commit_conflict`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_epoch: Option<u64>,
    /// `SHA-256(commit_bytes)` (lowercase hex) on `mls_commit_ack` and `mls_commit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_digest: Option<String>,
    /// Uploaded KeyPackage pool count (`mls_key_packages_ack`) or verifier count
    /// (`mailbox_verifiers_set`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    /// 32-byte blinded mailbox ID (hex) on `mailbox_*` responses (RCP-016).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailbox_id: Option<String>,
    /// Queued sealed envelopes returned by `mailbox_envelopes`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelopes: Option<Vec<MailboxEnvelopeJson>>,
    /// Number of receipts acknowledged on `mailbox_acked`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acked: Option<usize>,
    /// 32-byte SFU room ID (hex) on `sfu_*` responses/events (RCP-013).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    /// Admitted or active SFU participant ID (`hex(device_id)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub participant_id: Option<String>,
    /// Active SFU room participants on `sfu_joined`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub participants: Option<Vec<String>>,
    /// Evicted participant IDs on `sfu_roster_updated`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evicted: Option<Vec<String>>,
    /// Track ID on `sfu_rtp` / `sfu_pli`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub track_id: Option<String>,
    /// Simulcast RID on `sfu_pli`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,
    /// Dominant active speaker participant ID on `sfu_speaker`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speaker: Option<String>,
}

impl OutgoingMessage {
    /// An `error` frame with a machine-readable `code`.
    pub fn error(code: &str, message: &str) -> Self {
        Self {
            msg_type: "error".into(),
            code: Some(code.into()),
            message: Some(message.into()),
            ..Default::default()
        }
    }

    /// Serialize to a JSON string (infallible for this shape).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}
