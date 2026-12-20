//! Opt-in zero-plaintext Selective Forwarding Unit (SFU) HTTP + WebSocket service (RCP-013).
//!
//! Mounted ONLY when the operator explicitly opts in via `--sfu` or `RELAY_SFU=1`
//! (`RelayPolicy::sfu_enabled == true`). Never holds MLS or SFrame media keys; enforces
//! cryptographic [`RoomAdmissionToken`] verification with anti-replay nonce caching,
//! immediate eviction on MLS roster removal (`RCP-013-MUST-020`), and strict zero-plaintext
//! SFrame ciphertext immutability (`CodecRewriter::None` or
//! `CodecRewriter::DependencyDescriptor` only).
//!
//! Concurrency & scaling:
//! - Locks are sharded **per room** (`RwLock<HashMap<RoomId, Arc<Mutex<SfuRoomState>>>>`), so
//!   RTP packet forwarding in Room A never contends with Room B.
//! - Explicit [`ParticipantRole::Presenter`] vs [`ParticipantRole::Viewer`] avoids $O(N^2)$
//!   full-mesh subscription fanout when receive-only viewers join.
//! - PLIs (`KeyframeRequest`) are coalesced per `(track_id, rid)` across the room and propagated
//!   to the track's publisher.
//! - Slow-viewer backpressure down-switches subscriber simulcast/SVC layers via
//!   `update_subscriber_bwe` instead of kicking the viewer with WS close `1008`.
//! - Binary WebSocket RTP framing (`SFU\x01`) eliminates Base64-in-JSON overhead while keeping
//!   backwards-compatible JSON fallback for legacy clients.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use bytes::Bytes;
use rtci::rtp;
use rtci::shared::marshal::{Marshal, Unmarshal};
use rtci_chat_sfu::{
    AuthorizedMember, AuthorizedRoster, Layer, ParticipantRole, RoomAdmissionToken, RoomConfig,
    RoomEvent, RtciChatSfuManager, SfuError, TrackAllocation, TrackPriority, sframe_audio_track,
    sframe_video_track,
};
use serde::{Deserialize, Serialize};

/// Maximum serialized `RoomAdmissionToken` CBOR bytes accepted by `/v1/sfu/rooms/{id}/join`.
pub const MAX_ADMISSION_TOKEN_BYTES: usize = 4_096;

/// Maximum RTP packet size accepted over SFU WS media forwarding.
pub const MAX_SFU_RTP_PACKET_BYTES: usize = 65_535;

/// Binary WebSocket SFU RTP frame magic header (`"SFU\x01"`).
///
/// Layout:
/// - `[0..4]`   magic `b"SFU\x01"`
/// - `[4..36]`  32-byte `room_id`
/// - `[36]`     flags (`bit 0`: `keyframe_start`)
/// - `[37]`     `track_id_len` (`u8`, `1..=128`)
/// - `[38]`     `rid_len` (`u8`, `0..=32`)
/// - `[39..39+track_id_len]` UTF-8 `track_id`
/// - `[..+rid_len]`          UTF-8 `rid`
/// - `[..]`                  raw marshaled RTP packet bytes (zero Base64)
pub const SFU_BINARY_RTP_MAGIC: &[u8; 4] = b"SFU\x01";
const SFU_BINARY_RTP_FIXED_LEN: usize = 4 + 32 + 1 + 1 + 1;
const SFU_BINARY_FLAG_KEYFRAME: u8 = 0x01;

/// Default initial per-subscriber BWE estimate (2.5 Mbit/s) used when stepping down on WS
/// backpressure before the subscriber explicitly reports a BWE estimate.
const DEFAULT_SUBSCRIBER_BWE_BPS: f64 = 2_500_000.0;
/// Minimum BWE floor during slow-viewer backpressure step-down (50 kbit/s).
const MIN_BACKPRESSURE_BWE_BPS: f64 = 50_000.0;

/// Decoded zero-copy view of a binary WebSocket SFU RTP frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinarySfuRtp<'a> {
    pub room_id: [u8; 32],
    pub track_id: &'a str,
    pub rid: &'a str,
    pub keyframe_start: bool,
    pub rtp_bytes: &'a [u8],
}

/// Encode a binary WebSocket SFU RTP frame (zero Base64, zero JSON).
pub fn encode_binary_sfu_rtp(
    room_id: &[u8; 32],
    track_id: &str,
    rid: &str,
    keyframe_start: bool,
    rtp_bytes: &[u8],
) -> Result<Vec<u8>, SfuServiceError> {
    if track_id.is_empty() || track_id.len() > 128 {
        return Err(SfuServiceError::BadRequest("invalid track_id"));
    }
    if rid.len() > 32 {
        return Err(SfuServiceError::BadRequest("invalid rid"));
    }
    if rtp_bytes.len() > MAX_SFU_RTP_PACKET_BYTES {
        return Err(SfuServiceError::PayloadTooLarge("RTP packet too large"));
    }
    let mut out =
        Vec::with_capacity(SFU_BINARY_RTP_FIXED_LEN + track_id.len() + rid.len() + rtp_bytes.len());
    out.extend_from_slice(SFU_BINARY_RTP_MAGIC);
    out.extend_from_slice(room_id);
    out.push(if keyframe_start {
        SFU_BINARY_FLAG_KEYFRAME
    } else {
        0
    });
    out.push(track_id.len() as u8);
    out.push(rid.len() as u8);
    out.extend_from_slice(track_id.as_bytes());
    out.extend_from_slice(rid.as_bytes());
    out.extend_from_slice(rtp_bytes);
    Ok(out)
}

/// Decode a binary WebSocket SFU RTP frame.
pub fn decode_binary_sfu_rtp(frame: &[u8]) -> Result<BinarySfuRtp<'_>, SfuServiceError> {
    if frame.len() < SFU_BINARY_RTP_FIXED_LEN || &frame[..4] != SFU_BINARY_RTP_MAGIC {
        return Err(SfuServiceError::BadRequest(
            "malformed binary SFU RTP header",
        ));
    }
    let mut room_id = [0u8; 32];
    room_id.copy_from_slice(&frame[4..36]);
    let flags = frame[36];
    let keyframe_start = (flags & SFU_BINARY_FLAG_KEYFRAME) != 0;
    let track_len = usize::from(frame[37]);
    let rid_len = usize::from(frame[38]);
    if track_len == 0 || track_len > 128 || rid_len > 32 {
        return Err(SfuServiceError::BadRequest(
            "invalid binary SFU RTP metadata lengths",
        ));
    }
    let header_end = SFU_BINARY_RTP_FIXED_LEN + track_len + rid_len;
    if frame.len() <= header_end {
        return Err(SfuServiceError::BadRequest(
            "truncated binary SFU RTP frame",
        ));
    }
    let track_id =
        std::str::from_utf8(&frame[SFU_BINARY_RTP_FIXED_LEN..SFU_BINARY_RTP_FIXED_LEN + track_len])
            .map_err(|_| SfuServiceError::BadRequest("non-UTF8 track_id in binary SFU RTP"))?;
    let rid = std::str::from_utf8(&frame[SFU_BINARY_RTP_FIXED_LEN + track_len..header_end])
        .map_err(|_| SfuServiceError::BadRequest("non-UTF8 rid in binary SFU RTP"))?;
    let rtp_bytes = &frame[header_end..];
    if rtp_bytes.len() > MAX_SFU_RTP_PACKET_BYTES {
        return Err(SfuServiceError::PayloadTooLarge("RTP packet too large"));
    }
    Ok(BinarySfuRtp {
        room_id,
        track_id,
        rid,
        keyframe_start,
        rtp_bytes,
    })
}

/// Public identity of one authorized MLS group member leaf (zero media keys).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizedMemberJson {
    /// MLS ratchet-tree leaf index (`< 256`).
    pub leaf_index: u32,
    /// Account `PeerId` (64 lowercase hex chars).
    pub peer_id: String,
    /// Device `DeviceId` (64 lowercase hex chars).
    pub device_id: String,
    /// Certified Ed25519 device public key (64 lowercase hex chars).
    pub device_key: String,
}

impl AuthorizedMemberJson {
    /// Convert from an `rtci-chat-sfu` [`AuthorizedMember`].
    #[must_use]
    pub fn from_member(m: &AuthorizedMember) -> Self {
        Self {
            leaf_index: m.leaf_index,
            peer_id: hex::encode(m.peer_id),
            device_id: hex::encode(m.device_id),
            device_key: hex::encode(m.device_key),
        }
    }

    /// Parse and validate fixed 32-byte hex fields into an [`AuthorizedMember`].
    pub fn to_member(&self) -> Result<AuthorizedMember, SfuServiceError> {
        Ok(AuthorizedMember {
            leaf_index: self.leaf_index,
            peer_id: parse_hex32(&self.peer_id)
                .ok_or(SfuServiceError::BadRequest("invalid member peer_id"))?,
            device_id: parse_hex32(&self.device_id)
                .ok_or(SfuServiceError::BadRequest("invalid member device_id"))?,
            device_key: parse_hex32(&self.device_key)
                .ok_or(SfuServiceError::BadRequest("invalid member device_key"))?,
        })
    }
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/roster`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuRosterRequest {
    /// 32-byte MLS `group_id` (64 hex chars).
    pub group_id: String,
    /// Authoritative MLS epoch for this roster snapshot.
    pub epoch: u64,
    /// Authorized device leaves in this epoch (public keys only; zero media secrets).
    pub members: Vec<AuthorizedMemberJson>,
}

impl SfuRosterRequest {
    /// Construct a wire request from a zero-secret [`AuthorizedRoster`].
    #[must_use]
    pub fn from_roster(roster: &AuthorizedRoster) -> Self {
        Self {
            group_id: hex::encode(roster.group_id),
            epoch: roster.epoch,
            members: roster
                .members
                .iter()
                .map(AuthorizedMemberJson::from_member)
                .collect(),
        }
    }

    /// Validate and decode into an [`AuthorizedRoster`].
    pub fn to_roster(&self) -> Result<AuthorizedRoster, SfuServiceError> {
        let group_id =
            parse_hex32(&self.group_id).ok_or(SfuServiceError::BadRequest("invalid group_id"))?;
        let mut members = Vec::with_capacity(self.members.len());
        for m in &self.members {
            members.push(m.to_member()?);
        }
        Ok(AuthorizedRoster {
            group_id,
            epoch: self.epoch,
            members,
        })
    }
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/roster`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuRosterResponse {
    pub room_id: String,
    pub epoch: u64,
    pub evicted: Vec<String>,
}

/// Track publication descriptor supplied during room join.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuTrackSpec {
    pub track_id: String,
    /// `"audio"` or `"video"`.
    pub kind: String,
    /// Optional 1-byte RTP header extension ID for AOM `DependencyDescriptor` routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dd_ext_id: Option<u8>,
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuJoinRequest {
    /// Base64-encoded deterministic CBOR [`RoomAdmissionToken`].
    pub token_cbor_b64: String,
    /// Optional tracks to publish immediately upon admission (presenters only).
    #[serde(default)]
    pub tracks: Vec<SfuTrackSpec>,
    /// Participant role (`presenter` by default, or receive-only `viewer`).
    #[serde(default)]
    pub role: ParticipantRole,
    /// Opt in to binary WebSocket RTP framing (`SFU\x01`) instead of Base64-in-JSON.
    #[serde(default)]
    pub binary_rtp: bool,
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuJoinResponse {
    pub room_id: String,
    pub participant_id: String,
    pub leaf_index: u32,
    pub epoch: u64,
    pub role: ParticipantRole,
    pub participants: Vec<String>,
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/leave`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLeaveRequest {
    pub participant_id: String,
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/leave`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLeaveResponse {
    pub left: bool,
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/subscriptions` (pause/resume offscreen tiles).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuSubscriptionRequest {
    pub participant_id: String,
    pub track_id: String,
    pub paused: bool,
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/subscriptions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuSubscriptionResponse {
    pub updated: bool,
    pub paused: bool,
}

/// Simulcast/SVC layer description for `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLayerSpec {
    pub rid: String,
    pub bitrate_bps: f64,
}

/// Request body for `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLayersRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_id: Option<String>,
    #[serde(default)]
    pub layers: Vec<SfuLayerSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscriber_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bwe_bps: Option<f64>,
}

/// Computed layer allocation entry returned by `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuAllocationJson {
    pub track_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,
    pub allocated_bps: f64,
}

/// Response body for `POST /v1/sfu/rooms/{room_id}/layers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SfuLayersResponse {
    pub updated: bool,
    pub allocations: Vec<SfuAllocationJson>,
}

/// One forwarded RTP packet destined for a subscriber.
#[derive(Debug, Clone)]
pub struct SfuForwardedTarget {
    pub subscriber_id: String,
    pub conn_id: Option<u64>,
    pub binary_rtp: bool,
    pub rtp_bytes: Vec<u8>,
}

/// A room-coalesced PLI keyframe request destined for a publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfuPliTarget {
    pub publisher_id: String,
    pub conn_id: Option<u64>,
    pub track_id: String,
    pub rid: String,
}

/// Outcome of forwarding one SFrame-encrypted RTP packet through the SFU.
#[derive(Debug, Clone)]
pub struct SfuForwardResult {
    /// Marshaled RTP packets for each eligible subscriber.
    pub forwarded: Vec<SfuForwardedTarget>,
    /// Room-coalesced PLI keyframe requests to deliver to the track's publisher.
    pub keyframe_requests: Vec<SfuPliTarget>,
    /// Dominant active speaker participant ID if RFC 6464 `AudioLevelExtension` caused a change.
    pub dominant_speaker: Option<String>,
    /// All WS participants in the room (for active-speaker broadcast without re-locking).
    pub room_conns: Vec<(String, u64)>,
}

/// Errors produced by [`SfuService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfuServiceError {
    BadRequest(&'static str),
    Unauthorized(String),
    Forbidden(&'static str),
    NotFound(&'static str),
    Conflict(String),
    PayloadTooLarge(&'static str),
    TooManyRequests(&'static str),
}

impl From<SfuError> for SfuServiceError {
    fn from(err: SfuError) -> Self {
        match err {
            SfuError::RoomMismatch => Self::NotFound("unknown SFU room"),
            SfuError::PublishNotAllowed(_) => Self::Forbidden("viewer role cannot publish tracks"),
            SfuError::StaleEpoch { got, min_epoch } => {
                Self::Conflict(format!("stale epoch {got} < {min_epoch}"))
            }
            SfuError::ResourceLimitExceeded { what, .. } => Self::TooManyRequests(what),
            SfuError::ForbiddenPayloadRewriter(codec) => Self::BadRequest(match codec {
                "Vp8" => "forbidden payload-mutating rewriter Vp8",
                "Vp9" => "forbidden payload-mutating rewriter Vp9",
                _ => "forbidden payload-mutating rewriter",
            }),
            other => Self::Unauthorized(other.to_string()),
        }
    }
}

/// Per-room isolated SFU state (protected by its own mutex so rooms never contend on each other).
struct SfuRoomState {
    manager: RtciChatSfuManager,
    /// `participant_id -> ws_conn_id` for WS-connected participants in this room.
    ws_participants: HashMap<String, u64>,
    /// Participants that prefer binary WS RTP framing (`SFU\x01`).
    binary_rtp_participants: HashSet<String>,
    /// `track_id -> publisher_participant_id` (presenters' published tracks only).
    room_tracks: HashMap<String, String>,
    /// `participant_id -> published track_ids` for cleanup on leave/evict.
    participant_tracks: HashMap<String, HashSet<String>>,
    /// Tracked effective BWE per subscriber for slow-viewer backpressure layer down-switch.
    subscriber_bwe: HashMap<String, f64>,
}

impl SfuRoomState {
    fn new(room_id: [u8; 32], roster: AuthorizedRoster) -> Self {
        let mut manager = RtciChatSfuManager::new(RoomConfig::default());
        manager.create_room(room_id, roster);
        Self {
            manager,
            ws_participants: HashMap::new(),
            binary_rtp_participants: HashSet::new(),
            room_tracks: HashMap::new(),
            participant_tracks: HashMap::new(),
            subscriber_bwe: HashMap::new(),
        }
    }

    fn cleanup_participant_tracks(&mut self, participant_id: &str) {
        if let Some(tracks) = self.participant_tracks.remove(participant_id) {
            for tid in tracks {
                self.room_tracks.remove(&tid);
            }
        }
        self.binary_rtp_participants.remove(participant_id);
        self.subscriber_bwe.remove(participant_id);
    }
}

type ConnRoomsIndex = RwLock<HashMap<u64, Vec<([u8; 32], String)>>>;

/// Stateful zero-plaintext SFU service managing rooms with per-room lock sharding,
/// role separation (`Presenter` vs `Viewer`), room-coalesced PLI propagation,
/// binary WS RTP framing, and graceful slow-viewer layer down-switching.
pub struct SfuService {
    /// Per-room sharded state: read-locked on hot path, write-locked only on room create/remove.
    rooms: RwLock<HashMap<[u8; 32], Arc<StdMutex<SfuRoomState>>>>,
    /// Reverse index `ws_conn_id -> [(room_id, participant_id)]` for O(rooms_joined) disconnect cleanup.
    conn_rooms: ConnRoomsIndex,
}

impl Default for SfuService {
    fn default() -> Self {
        Self::new()
    }
}

impl SfuService {
    /// Create a new sharded SFU service.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rooms: RwLock::new(HashMap::new()),
            conn_rooms: RwLock::new(HashMap::new()),
        }
    }

    fn get_room(&self, room_id: &[u8; 32]) -> Option<Arc<StdMutex<SfuRoomState>>> {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(room_id)
            .cloned()
    }

    fn register_conn_membership(&self, conn_id: u64, room_id: [u8; 32], participant_id: String) {
        let mut map = self.conn_rooms.write().unwrap_or_else(|e| e.into_inner());
        let entries = map.entry(conn_id).or_default();
        if !entries
            .iter()
            .any(|(r, p)| r == &room_id && p == &participant_id)
        {
            entries.push((room_id, participant_id));
        }
    }

    fn unregister_conn_membership(&self, conn_id: u64, room_id: &[u8; 32], participant_id: &str) {
        let mut map = self.conn_rooms.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entries) = map.get_mut(&conn_id) {
            entries.retain(|(r, p)| r != room_id || p != participant_id);
            if entries.is_empty() {
                map.remove(&conn_id);
            }
        }
    }

    /// Create an SFU room or advance its authorized MLS roster to a newer epoch, immediately
    /// evicting any removed participants (`RCP-013-MUST-020`).
    ///
    /// Returns `(response, evicted_ws_conn_ids)` so the caller can notify evicted WS sockets.
    pub fn upsert_roster(
        &self,
        room_id: [u8; 32],
        req: SfuRosterRequest,
    ) -> Result<(SfuRosterResponse, Vec<(String, u64)>), SfuServiceError> {
        let roster = req.to_roster()?;
        let epoch = roster.epoch;

        let existing = self.get_room(&room_id);
        let Some(room_lock) = existing else {
            let new_room = Arc::new(StdMutex::new(SfuRoomState::new(room_id, roster)));
            self.rooms
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(room_id, new_room);
            return Ok((
                SfuRosterResponse {
                    room_id: hex::encode(room_id),
                    epoch,
                    evicted: Vec::new(),
                },
                Vec::new(),
            ));
        };

        let (evicted, evicted_conns) = {
            let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
            let policy = room
                .manager
                .policy(&room_id)
                .ok_or(SfuServiceError::NotFound("unknown SFU room"))?;
            if policy.group_id() != roster.group_id {
                return Err(SfuServiceError::Unauthorized("group_id mismatch".into()));
            }
            let evicted = if roster.epoch == policy.epoch() {
                Vec::new()
            } else {
                room.manager
                    .update_roster(&room_id, roster, Instant::now())?
            };

            let mut evicted_conns = Vec::new();
            for pid in &evicted {
                if let Some(cid) = room.ws_participants.remove(pid) {
                    evicted_conns.push((pid.clone(), cid));
                }
                room.cleanup_participant_tracks(pid);
            }
            (evicted, evicted_conns)
        };

        for (pid, cid) in &evicted_conns {
            self.unregister_conn_membership(*cid, &room_id, pid);
        }

        Ok((
            SfuRosterResponse {
                room_id: hex::encode(room_id),
                epoch,
                evicted,
            },
            evicted_conns,
        ))
    }

    /// Verify a CBOR-encoded [`RoomAdmissionToken`], admit the participant with their explicit
    /// [`ParticipantRole`] (`Presenter` or receive-only `Viewer`), publish any presenter tracks,
    /// and wire subscriptions without $O(N^2)$ viewer-to-viewer fanout.
    pub fn join(
        &self,
        room_id: [u8; 32],
        req: SfuJoinRequest,
        now_secs: u64,
        conn_id: Option<u64>,
    ) -> Result<SfuJoinResponse, SfuServiceError> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(req.token_cbor_b64.as_bytes())
            .map_err(|_| SfuServiceError::BadRequest("invalid base64 token"))?;
        if raw.len() > MAX_ADMISSION_TOKEN_BYTES {
            return Err(SfuServiceError::PayloadTooLarge(
                "admission token exceeds size limit",
            ));
        }
        if req.role == ParticipantRole::Viewer && !req.tracks.is_empty() {
            return Err(SfuServiceError::Forbidden(
                "viewer role cannot publish tracks",
            ));
        }
        let token = RoomAdmissionToken::from_cbor(&raw)?;
        let room_lock = self
            .get_room(&room_id)
            .ok_or(SfuServiceError::NotFound("unknown SFU room"))?;

        let resp = {
            let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
            let verified = room
                .manager
                .admit_participant_with_role(&room_id, &token, now_secs, req.role)?;

            if let Some(cid) = conn_id {
                room.ws_participants
                    .insert(verified.participant_id.clone(), cid);
            }
            if req.binary_rtp {
                room.binary_rtp_participants
                    .insert(verified.participant_id.clone());
            }

            // Publish requested tracks (presenters only; strictly SFrame-safe rewriters).
            let mut new_track_ids = Vec::new();
            for spec in &req.tracks {
                if spec.track_id.is_empty() || spec.track_id.len() > 128 {
                    return Err(SfuServiceError::BadRequest("invalid track_id"));
                }
                let published = match spec.kind.as_str() {
                    "audio" => sframe_audio_track(&spec.track_id, &verified.participant_id),
                    "video" => {
                        sframe_video_track(&spec.track_id, &verified.participant_id, spec.dd_ext_id)
                    }
                    _ => {
                        return Err(SfuServiceError::BadRequest(
                            "track kind must be audio|video",
                        ));
                    }
                };
                room.manager.publish_track(&room_id, published)?;
                room.room_tracks
                    .insert(spec.track_id.clone(), verified.participant_id.clone());
                room.participant_tracks
                    .entry(verified.participant_id.clone())
                    .or_default()
                    .insert(spec.track_id.clone());
                new_track_ids.push(spec.track_id.clone());
            }

            // Subscribe the joining participant ONLY to currently published presenter tracks: O(P).
            let existing_tracks: Vec<(String, String)> = room
                .room_tracks
                .iter()
                .map(|(t, p)| (t.clone(), p.clone()))
                .collect();
            for (tid, owner) in &existing_tracks {
                if owner != &verified.participant_id {
                    let _ = room.manager.subscribe(
                        &room_id,
                        &verified.participant_id,
                        tid,
                        TrackPriority::Normal,
                    );
                }
            }

            let all_participants: Vec<String> = room
                .manager
                .policy(&room_id)
                .map(|p| p.admitted_participants().keys().cloned().collect())
                .unwrap_or_default();

            // Subscribe existing participants ONLY when this presenter published new tracks.
            // Joining a Viewer publishes 0 tracks -> zero fanout to existing viewers!
            if !new_track_ids.is_empty() {
                for other in &all_participants {
                    if other != &verified.participant_id {
                        for tid in &new_track_ids {
                            let _ =
                                room.manager
                                    .subscribe(&room_id, other, tid, TrackPriority::Normal);
                        }
                    }
                }
            }

            SfuJoinResponse {
                room_id: hex::encode(room_id),
                participant_id: verified.participant_id,
                leaf_index: verified.leaf_index,
                epoch: verified.epoch,
                role: req.role,
                participants: all_participants,
            }
        };

        if let Some(cid) = conn_id {
            self.register_conn_membership(cid, room_id, resp.participant_id.clone());
        }

        Ok(resp)
    }

    /// Gracefully remove a participant from an SFU room.
    pub fn leave(&self, room_id: [u8; 32], participant_id: &str) -> bool {
        let Some(room_lock) = self.get_room(&room_id) else {
            return false;
        };
        let (left, removed_conn) = {
            let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
            let removed_conn = room.ws_participants.remove(participant_id);
            room.cleanup_participant_tracks(participant_id);
            let left = room
                .manager
                .leave_participant(&room_id, participant_id, Instant::now());
            (left, removed_conn)
        };
        if let Some(cid) = removed_conn {
            self.unregister_conn_membership(cid, &room_id, participant_id);
        }
        left
    }

    /// Pause a subscriber's track subscription (e.g. offscreen or hidden video tile).
    pub fn pause_subscription(
        &self,
        room_id: [u8; 32],
        subscriber_id: &str,
        track_id: &str,
    ) -> Result<bool, SfuServiceError> {
        let room_lock = self
            .get_room(&room_id)
            .ok_or(SfuServiceError::NotFound("unknown SFU room"))?;
        let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(room
            .manager
            .pause_subscription(&room_id, subscriber_id, track_id)?)
    }

    /// Resume a previously paused track subscription.
    pub fn resume_subscription(
        &self,
        room_id: [u8; 32],
        subscriber_id: &str,
        track_id: &str,
    ) -> Result<bool, SfuServiceError> {
        let room_lock = self
            .get_room(&room_id)
            .ok_or(SfuServiceError::NotFound("unknown SFU room"))?;
        let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(room
            .manager
            .resume_subscription(&room_id, subscriber_id, track_id)?)
    }

    /// Room-level coalesced PLI keyframe request for `(track_id, rid)`.
    pub fn request_keyframe(
        &self,
        room_id: [u8; 32],
        track_id: &str,
        rid: &str,
    ) -> Result<Option<SfuPliTarget>, SfuServiceError> {
        let room_lock = self
            .get_room(&room_id)
            .ok_or(SfuServiceError::NotFound("unknown SFU room"))?;
        let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(req) = room
            .manager
            .request_keyframe(&room_id, track_id, rid, Instant::now())
        else {
            return Ok(None);
        };
        let conn_id = room.ws_participants.get(&req.publisher_id).copied();
        Ok(Some(SfuPliTarget {
            publisher_id: req.publisher_id,
            conn_id,
            track_id: req.track_id,
            rid: req.rid,
        }))
    }

    /// Update published track simulcast/SVC layer rates or subscriber BWE allocations.
    pub fn update_layers(
        &self,
        room_id: [u8; 32],
        req: SfuLayersRequest,
    ) -> Result<SfuLayersResponse, SfuServiceError> {
        let room_lock = self
            .get_room(&room_id)
            .ok_or(SfuServiceError::NotFound("unknown SFU room"))?;
        let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut updated = false;
        if let Some(ref tid) = req.track_id {
            let layers = req
                .layers
                .into_iter()
                .map(|l| Layer {
                    rid: l.rid,
                    bitrate_bps: l.bitrate_bps,
                })
                .collect();
            updated = room.manager.set_track_layers(&room_id, tid, layers);
        }
        let mut allocations = Vec::new();
        if let (Some(sub_id), Some(bwe_bps)) = (req.subscriber_id.as_deref(), req.bwe_bps) {
            room.subscriber_bwe.insert(sub_id.to_owned(), bwe_bps);
            let allocs =
                room.manager
                    .update_subscriber_bwe(&room_id, sub_id, Instant::now(), bwe_bps);
            for a in allocs {
                allocations.push(SfuAllocationJson {
                    track_id: a.track_id,
                    rid: a.selected_rid,
                    allocated_bps: a.allocated_bps,
                });
            }
            updated = true;
        }
        Ok(SfuLayersResponse {
            updated,
            allocations,
        })
    }

    /// React to slow-viewer outbound backpressure by halving that subscriber's effective BWE
    /// estimate and triggering simulcast/SVC layer down-switch instead of kicking them (WS 1008).
    pub fn on_subscriber_backpressure(
        &self,
        room_id: [u8; 32],
        subscriber_id: &str,
    ) -> Vec<TrackAllocation> {
        let Some(room_lock) = self.get_room(&room_id) else {
            return Vec::new();
        };
        let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = room
            .subscriber_bwe
            .get(subscriber_id)
            .copied()
            .unwrap_or(DEFAULT_SUBSCRIBER_BWE_BPS);
        let next = (current * 0.5).max(MIN_BACKPRESSURE_BWE_BPS);
        room.subscriber_bwe.insert(subscriber_id.to_owned(), next);
        room.manager
            .update_subscriber_bwe(&room_id, subscriber_id, Instant::now(), next)
    }

    /// Mark a WS connection as binary-RTP capable for all rooms it belongs to.
    pub fn mark_conn_binary_rtp(&self, room_id: [u8; 32], conn_id: u64) {
        let Some(room_lock) = self.get_room(&room_id) else {
            return;
        };
        let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        let pids: Vec<String> = room
            .ws_participants
            .iter()
            .filter(|&(_, &cid)| cid == conn_id)
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in pids {
            room.binary_rtp_participants.insert(pid);
        }
    }

    /// Forward an inbound SFrame-encrypted RTP packet through the SFU room without touching
    /// ciphertext bytes, returning:
    /// - marshaled packets for each eligible subscriber (with binary/JSON preference),
    /// - room-coalesced PLI keyframe requests to deliver to the track's publisher,
    /// - any active-speaker change inferred from cleartext RFC 6464 `AudioLevelExtension`.
    pub fn ingest_rtp_bytes(
        &self,
        room_id: [u8; 32],
        track_id: &str,
        rid: &str,
        keyframe_start: bool,
        raw_rtp: &[u8],
    ) -> Result<SfuForwardResult, SfuServiceError> {
        if raw_rtp.len() > MAX_SFU_RTP_PACKET_BYTES {
            return Err(SfuServiceError::PayloadTooLarge("RTP packet too large"));
        }
        let room_lock = self
            .get_room(&room_id)
            .ok_or(SfuServiceError::NotFound("unknown SFU room"))?;
        let mut slice = raw_rtp;
        let pkt = rtp::Packet::unmarshal(&mut slice)
            .map_err(|_| SfuServiceError::BadRequest("malformed RTP packet"))?;
        let orig_payload = pkt.payload.clone();

        let now = Instant::now();
        let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (fwd, plis) =
            room.manager
                .ingest_rtp(&room_id, now, track_id, rid, keyframe_start, &pkt);
        let events = room.manager.drain_events(&room_id);
        let dominant_speaker = events.into_iter().rev().find_map(|ev| match ev {
            RoomEvent::ActiveSpeakerChanged { change, .. } => change.dominant,
            _ => None,
        });

        let mut out = Vec::with_capacity(fwd.len());
        for f in fwd {
            // Hard runtime invariant: SFU never mutates SFrame ciphertext payload bytes!
            debug_assert_eq!(f.packet.payload, orig_payload);
            let Ok(bytes) = f.packet.marshal() else {
                continue;
            };
            let conn_id = room.ws_participants.get(&f.subscriber_id).copied();
            let binary_rtp = room.binary_rtp_participants.contains(&f.subscriber_id);
            out.push(SfuForwardedTarget {
                subscriber_id: f.subscriber_id,
                conn_id,
                binary_rtp,
                rtp_bytes: Bytes::from(bytes).to_vec(),
            });
        }

        let keyframe_requests = plis
            .into_iter()
            .map(|req| {
                let conn_id = room.ws_participants.get(&req.publisher_id).copied();
                SfuPliTarget {
                    publisher_id: req.publisher_id,
                    conn_id,
                    track_id: req.track_id,
                    rid: req.rid,
                }
            })
            .collect();

        let room_conns = if dominant_speaker.is_some() {
            room.ws_participants
                .iter()
                .map(|(p, &c)| (p.clone(), c))
                .collect()
        } else {
            Vec::new()
        };

        Ok(SfuForwardResult {
            forwarded: out,
            keyframe_requests,
            dominant_speaker,
            room_conns,
        })
    }

    /// Return `(participant_id, conn_id)` pairs for all WS participants in `room_id`.
    #[must_use]
    pub fn ws_connections_in_room(&self, room_id: &[u8; 32]) -> Vec<(String, u64)> {
        let Some(room_lock) = self.get_room(room_id) else {
            return Vec::new();
        };
        let room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
        room.ws_participants
            .iter()
            .map(|(p, &c)| (p.clone(), c))
            .collect()
    }

    /// Clean up only the SFU rooms a disconnected WebSocket connection was participating in.
    pub fn disconnect_ws(&self, conn_id: u64) {
        let memberships = self
            .conn_rooms
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn_id)
            .unwrap_or_default();
        if memberships.is_empty() {
            return;
        }
        let now = Instant::now();
        for (room_id, pid) in memberships {
            if let Some(room_lock) = self.get_room(&room_id) {
                let mut room = room_lock.lock().unwrap_or_else(|e| e.into_inner());
                if room.ws_participants.get(&pid).copied() == Some(conn_id) {
                    room.ws_participants.remove(&pid);
                    room.cleanup_participant_tracks(&pid);
                    room.manager.leave_participant(&room_id, &pid, now);
                }
            }
        }
    }
}

/// Build the opt-in SFU HTTP router (`/v1/sfu/rooms/{room_id}/*`).
///
/// MUST only be merged when `RelayPolicy::sfu_enabled` is true.
pub fn sfu_router(sfu: Arc<SfuService>) -> Router {
    Router::new()
        .route(
            "/v1/sfu/rooms/{room_id}/roster",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuRosterRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_roster(sfu, room_id, body) }
                }
            }),
        )
        .route(
            "/v1/sfu/rooms/{room_id}/join",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuJoinRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_join(sfu, room_id, body) }
                }
            }),
        )
        .route(
            "/v1/sfu/rooms/{room_id}/leave",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuLeaveRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_leave(sfu, room_id, body) }
                }
            }),
        )
        .route(
            "/v1/sfu/rooms/{room_id}/layers",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuLayersRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_layers(sfu, room_id, body) }
                }
            }),
        )
        .route(
            "/v1/sfu/rooms/{room_id}/subscriptions",
            post({
                let sfu = sfu.clone();
                move |Path(room_id): Path<String>, Json(body): Json<SfuSubscriptionRequest>| {
                    let sfu = sfu.clone();
                    async move { handle_sfu_subscription(sfu, room_id, body) }
                }
            }),
        )
}

fn handle_sfu_roster(
    sfu: Arc<SfuService>,
    room_id_hex: String,
    body: SfuRosterRequest,
) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    match sfu.upsert_roster(room_id, body) {
        Ok((resp, _)) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => sfu_error_response(e),
    }
}

fn handle_sfu_join(sfu: Arc<SfuService>, room_id_hex: String, body: SfuJoinRequest) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    let now_secs = unix_now_secs();
    match sfu.join(room_id, body, now_secs, None) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => sfu_error_response(e),
    }
}

fn handle_sfu_leave(sfu: Arc<SfuService>, room_id_hex: String, body: SfuLeaveRequest) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    let left = sfu.leave(room_id, &body.participant_id);
    (StatusCode::OK, Json(SfuLeaveResponse { left })).into_response()
}

fn handle_sfu_layers(
    sfu: Arc<SfuService>,
    room_id_hex: String,
    body: SfuLayersRequest,
) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    match sfu.update_layers(room_id, body) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => sfu_error_response(e),
    }
}

fn handle_sfu_subscription(
    sfu: Arc<SfuService>,
    room_id_hex: String,
    body: SfuSubscriptionRequest,
) -> Response {
    let Some(room_id) = parse_hex32(&room_id_hex) else {
        return sfu_error_response(SfuServiceError::BadRequest("invalid room_id"));
    };
    let res = if body.paused {
        sfu.pause_subscription(room_id, &body.participant_id, &body.track_id)
    } else {
        sfu.resume_subscription(room_id, &body.participant_id, &body.track_id)
    };
    match res {
        Ok(updated) => (
            StatusCode::OK,
            Json(SfuSubscriptionResponse {
                updated,
                paused: body.paused,
            }),
        )
            .into_response(),
        Err(e) => sfu_error_response(e),
    }
}

fn sfu_error_response(err: SfuServiceError) -> Response {
    let (status, code, message) = match err {
        SfuServiceError::BadRequest(msg) => {
            (StatusCode::BAD_REQUEST, "bad_request", msg.to_owned())
        }
        SfuServiceError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "unauthorized", msg),
        SfuServiceError::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg.to_owned()),
        SfuServiceError::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg.to_owned()),
        SfuServiceError::Conflict(msg) => (StatusCode::CONFLICT, "epoch_conflict", msg),
        SfuServiceError::PayloadTooLarge(msg) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            msg.to_owned(),
        ),
        SfuServiceError::TooManyRequests(msg) => (
            StatusCode::TOO_MANY_REQUESTS,
            "resource_limit",
            msg.to_owned(),
        ),
    };
    (
        status,
        Json(serde_json::json!({ "code": code, "message": message })),
    )
        .into_response()
}

pub(crate) fn parse_hex32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_chat_crypto::IdentityKeyPair;
    use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
    use rtci_chat_sfu::{DEFAULT_ADMISSION_TOKEN_TTL_SECS, derive_room_id};

    const NOW: u64 = 1_796_342_400;

    fn mk_member(seed: u8) -> (DeviceKeyPair, DeviceCertificate, AuthorizedMember) {
        let ak = IdentityKeyPair::from_secret_bytes(&[seed; 32]);
        let dk = DeviceKeyPair::from_secret_bytes(&[seed.wrapping_add(70); 32]);
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), NOW);
        let member = AuthorizedMember {
            leaf_index: u32::from(seed),
            peer_id: ak.peer_id(),
            device_id: cert.device_id(),
            device_key: dk.public_key_bytes(),
        };
        (dk, cert, member)
    }

    fn mk_token_b64(
        room_id: [u8; 32],
        group_id: [u8; 32],
        leaf: u32,
        dk: &DeviceKeyPair,
        cert: &DeviceCertificate,
        nonce_byte: u8,
    ) -> String {
        let tok = RoomAdmissionToken::sign_with_nonce(
            room_id,
            group_id,
            1,
            leaf,
            dk,
            cert,
            NOW,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            [nonce_byte; 16],
        )
        .unwrap();
        base64::engine::general_purpose::STANDARD.encode(tok.to_cbor().unwrap())
    }

    fn mk_rtp_bytes(ssrc: u32, seq: u16, ts: u32, payload: &'static [u8]) -> Vec<u8> {
        let pkt = rtp::Packet {
            header: rtp::header::Header {
                version: 2,
                payload_type: 96,
                ssrc,
                sequence_number: seq,
                timestamp: ts,
                ..Default::default()
            },
            payload: Bytes::from_static(payload),
        };
        pkt.marshal().unwrap().to_vec()
    }

    #[test]
    fn binary_sfu_rtp_roundtrip_avoids_base64_and_preserves_fields() {
        let room_id = [0xAB; 32];
        let raw_rtp = mk_rtp_bytes(0x1111_2222, 42, 90_000, b"opaque-sframe-ciphertext");
        let encoded = encode_binary_sfu_rtp(&room_id, "alice-vid", "h", true, &raw_rtp).unwrap();
        let decoded = decode_binary_sfu_rtp(&encoded).unwrap();
        assert_eq!(decoded.room_id, room_id);
        assert_eq!(decoded.track_id, "alice-vid");
        assert_eq!(decoded.rid, "h");
        assert!(decoded.keyframe_start);
        assert_eq!(decoded.rtp_bytes, raw_rtp.as_slice());
    }

    #[test]
    fn sfu_propagates_coalesced_pli_to_publisher_and_downswitches_slow_viewer() {
        let group_id = [0x77; 32];
        let room_id = derive_room_id(&group_id, &[0x88; 16]);
        let (dk_p, cert_p, m_p) = mk_member(1);
        let (dk_v1, cert_v1, m_v1) = mk_member(2);
        let (dk_v2, cert_v2, m_v2) = mk_member(3);

        let sfu = SfuService::new();
        let roster = AuthorizedRoster {
            group_id,
            epoch: 1,
            members: vec![m_p, m_v1, m_v2],
        };
        sfu.upsert_roster(room_id, SfuRosterRequest::from_roster(&roster))
            .unwrap();

        // Presenter joins with a video track.
        let p_resp = sfu
            .join(
                room_id,
                SfuJoinRequest {
                    token_cbor_b64: mk_token_b64(room_id, group_id, 1, &dk_p, &cert_p, 1),
                    tracks: vec![SfuTrackSpec {
                        track_id: "p-vid".into(),
                        kind: "video".into(),
                        dd_ext_id: None,
                    }],
                    role: ParticipantRole::Presenter,
                    binary_rtp: true,
                },
                NOW + 1,
                Some(100),
            )
            .unwrap();
        assert_eq!(p_resp.role, ParticipantRole::Presenter);

        // Viewer attempting to publish is rejected (Forbidden).
        let viewer_pub_err = sfu
            .join(
                room_id,
                SfuJoinRequest {
                    token_cbor_b64: mk_token_b64(room_id, group_id, 2, &dk_v1, &cert_v1, 99),
                    tracks: vec![SfuTrackSpec {
                        track_id: "illegal-vid".into(),
                        kind: "video".into(),
                        dd_ext_id: None,
                    }],
                    role: ParticipantRole::Viewer,
                    binary_rtp: true,
                },
                NOW + 1,
                Some(200),
            )
            .unwrap_err();
        assert_eq!(
            viewer_pub_err,
            SfuServiceError::Forbidden("viewer role cannot publish tracks")
        );

        // Two viewers join cleanly (receive-only, no tracks published).
        let v1 = sfu
            .join(
                room_id,
                SfuJoinRequest {
                    token_cbor_b64: mk_token_b64(room_id, group_id, 2, &dk_v1, &cert_v1, 2),
                    tracks: vec![],
                    role: ParticipantRole::Viewer,
                    binary_rtp: true,
                },
                NOW + 1,
                Some(201),
            )
            .unwrap();
        let v2 = sfu
            .join(
                room_id,
                SfuJoinRequest {
                    token_cbor_b64: mk_token_b64(room_id, group_id, 3, &dk_v2, &cert_v2, 3),
                    tracks: vec![],
                    role: ParticipantRole::Viewer,
                    binary_rtp: false,
                },
                NOW + 1,
                Some(202),
            )
            .unwrap();
        assert_eq!(v1.role, ParticipantRole::Viewer);
        assert_eq!(v2.role, ParticipantRole::Viewer);

        // Announce simulcast layers (low 200 kbps, high 1500 kbps) and start both viewers with
        // high BWE so they select layer "h".
        sfu.update_layers(
            room_id,
            SfuLayersRequest {
                track_id: Some("p-vid".into()),
                layers: vec![
                    SfuLayerSpec {
                        rid: "l".into(),
                        bitrate_bps: 200_000.0,
                    },
                    SfuLayerSpec {
                        rid: "h".into(),
                        bitrate_bps: 1_500_000.0,
                    },
                ],
                subscriber_id: Some(v1.participant_id.clone()),
                bwe_bps: Some(2_500_000.0),
            },
        )
        .unwrap();
        sfu.update_layers(
            room_id,
            SfuLayersRequest {
                track_id: None,
                layers: vec![],
                subscriber_id: Some(v2.participant_id.clone()),
                bwe_bps: Some(2_500_000.0),
            },
        )
        .unwrap();

        // Delta packet before keyframe: SFU propagates ONE coalesced PLI back to publisher conn 100!
        let delta = mk_rtp_bytes(0x5555, 1, 3000, b"delta");
        let res1 = sfu
            .ingest_rtp_bytes(room_id, "p-vid", "h", false, &delta)
            .unwrap();
        assert!(res1.forwarded.is_empty());
        assert_eq!(res1.keyframe_requests.len(), 1);
        assert_eq!(
            res1.keyframe_requests[0].publisher_id,
            p_resp.participant_id
        );
        assert_eq!(res1.keyframe_requests[0].conn_id, Some(100));
        assert_eq!(res1.keyframe_requests[0].track_id, "p-vid");
        assert_eq!(res1.keyframe_requests[0].rid, "h");

        // Second immediate delta is within room PLI cooldown -> 0 duplicate PLIs.
        let delta2 = mk_rtp_bytes(0x5555, 2, 6000, b"delta2");
        let res2 = sfu
            .ingest_rtp_bytes(room_id, "p-vid", "h", false, &delta2)
            .unwrap();
        assert!(res2.keyframe_requests.is_empty());

        // Keyframe arrives -> forwarded to v1 (binary_rtp=true) and v2 (binary_rtp=false).
        let kf = mk_rtp_bytes(0x5555, 3, 9000, b"keyframe");
        let res_kf = sfu
            .ingest_rtp_bytes(room_id, "p-vid", "h", true, &kf)
            .unwrap();
        assert_eq!(res_kf.forwarded.len(), 2);
        let f_v1 = res_kf
            .forwarded
            .iter()
            .find(|t| t.subscriber_id == v1.participant_id)
            .unwrap();
        let f_v2 = res_kf
            .forwarded
            .iter()
            .find(|t| t.subscriber_id == v2.participant_id)
            .unwrap();
        assert!(f_v1.binary_rtp);
        assert!(!f_v2.binary_rtp);

        // Slow-viewer backpressure on v1 halves BWE (2.5 Mbps -> 1.25 Mbps -> 625 kbps),
        // cleanly down-switching from high layer "h" (1.5 Mbps) to low layer "l" (200 kbps)
        // without disconnecting the viewer.
        let mut selected_rid = None;
        for _ in 0..2 {
            let allocs = sfu.on_subscriber_backpressure(room_id, &v1.participant_id);
            selected_rid = allocs.first().and_then(|a| a.selected_rid.clone());
        }
        assert_eq!(selected_rid.as_deref(), Some("l"));

        // Pausing v2's subscription stops forwarding to v2 while v1 keeps receiving.
        assert!(
            sfu.pause_subscription(room_id, &v2.participant_id, "p-vid")
                .unwrap()
        );
        let kf_low = mk_rtp_bytes(0x6666, 1, 9000, b"low-kf");
        let res_low = sfu
            .ingest_rtp_bytes(room_id, "p-vid", "l", true, &kf_low)
            .unwrap();
        assert_eq!(res_low.forwarded.len(), 1);
        assert_eq!(res_low.forwarded[0].subscriber_id, v1.participant_id);
    }
}
