//! Zero-plaintext SFU room and room-manager wrappers over `rtci-sfu` (RCP-013 §7–§8).
//!
//! Enforces:
//! - Cryptographic `RoomAdmissionToken` verification with anti-replay nonce caching (MUST-019);
//! - Epoch-bound roster updates with immediate eviction of removed devices (MUST-020);
//! - Strict zero-plaintext payload forwarding: payload-mutating codec rewriters (`Vp8`/`Vp9`)
//!   are forbidden; only `CodecRewriter::None` and `CodecRewriter::DependencyDescriptor` are
//!   permitted so SFrame ciphertexts traverse the SFU byte-for-byte untouched (MUST-014,
//!   MUST-015, MUST-016);
//! - Hard resource bounds (`MAX_ROOM_PARTICIPANTS = 64`, `MAX_TRACKS_PER_PARTICIPANT = 8`,
//!   `MAX_ADMISSION_NONCE_CACHE = 4096`, MUST-021).

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use rtci::rtp;
use rtci::rtp::extension::audio_level_extension::AudioLevelExtension;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::shared::marshal::Unmarshal;
use rtci_sfu::bwe::{TrackAllocation, TrackPriority};
use rtci_sfu::layers::Layer;
use rtci_sfu::rewrite::CodecRewriter;
use rtci_sfu::room::{
    ForwardedPacket, KeyframeRequest, PublishedTrack, Room, RoomConfig, RoomEvent, RoomManager,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::admission::{
    AuthorizedRoster, MAX_ADMISSION_NONCE_CACHE, MAX_ROOM_PARTICIPANTS, MAX_TRACKS_PER_PARTICIPANT,
    RoomAdmissionToken, VerifiedParticipant,
};
use crate::error::SfuError;

/// Default room-wide PLI coalescing cooldown per `(track_id, rid)`.
///
/// Multiple subscribers requesting a keyframe for the same `(track_id, rid)` within this window
/// coalesce into a single upstream PLI to the publisher, preventing PLI storms on join/switch.
pub const DEFAULT_PLI_COOLDOWN: Duration = Duration::from_millis(500);

/// SFU participant role separating publishers from receive-only viewers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParticipantRole {
    /// Can publish tracks and subscribe to tracks.
    #[default]
    Presenter,
    /// Receive-only: cannot publish tracks and does not trigger O(N^2) viewer-to-viewer
    /// subscription fanout.
    Viewer,
}

/// Policy-enforced SFU room wrapping `rtci_sfu::room::Room` (RCP-013).
pub struct RtciChatSfuRoom {
    room_id: [u8; 32],
    group_id: [u8; 32],
    roster: AuthorizedRoster,
    admitted: HashMap<String, VerifiedParticipant>,
    roles: HashMap<String, ParticipantRole>,
    tracks_per_participant: HashMap<String, HashSet<String>>,
    track_publishers: HashMap<String, String>,
    consumed_nonce_order: VecDeque<[u8; 16]>,
    consumed_nonces: HashSet<[u8; 16]>,
    audio_level_ext_id: Option<u8>,
    pli_cooldown: Duration,
    last_pli: HashMap<(String, String), Instant>,
}

impl RtciChatSfuRoom {
    /// Create policy state for a room bound to `(room_id, roster)`.
    pub fn new(room_id: [u8; 32], roster: AuthorizedRoster) -> Self {
        let group_id = roster.group_id;
        Self {
            room_id,
            group_id,
            roster,
            admitted: HashMap::new(),
            roles: HashMap::new(),
            tracks_per_participant: HashMap::new(),
            track_publishers: HashMap::new(),
            consumed_nonce_order: VecDeque::new(),
            consumed_nonces: HashSet::new(),
            audio_level_ext_id: Some(1),
            pli_cooldown: DEFAULT_PLI_COOLDOWN,
            last_pli: HashMap::new(),
        }
    }

    /// 32-byte derived room identifier (`SHA-256("RCP-013-sfu-room-id-v1" || group_id || call_id)`).
    #[must_use]
    pub const fn room_id(&self) -> [u8; 32] {
        self.room_id
    }

    /// Canonical hex string key used inside `rtci_sfu::room::RoomManager`.
    #[must_use]
    pub fn room_id_hex(&self) -> String {
        hex::encode(self.room_id)
    }

    /// 32-byte MLS `group_id` bound to this room.
    #[must_use]
    pub const fn group_id(&self) -> [u8; 32] {
        self.group_id
    }

    /// Current minimum authorized MLS epoch for this room.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.roster.epoch
    }

    /// Current public authorized roster.
    #[must_use]
    pub const fn roster(&self) -> &AuthorizedRoster {
        &self.roster
    }

    /// Configure the negotiated 1-byte RTP header extension ID for RFC 6464
    /// `AudioLevelExtension` auto-extraction during `ingest_rtp` (default: `Some(1)`).
    pub fn set_audio_level_ext_id(&mut self, ext_id: Option<u8>) {
        self.audio_level_ext_id = ext_id;
    }

    /// Currently admitted participants by `participant_id`.
    #[must_use]
    pub fn admitted_participants(&self) -> &HashMap<String, VerifiedParticipant> {
        &self.admitted
    }

    /// Whether `participant_id` is currently admitted.
    #[must_use]
    pub fn is_admitted(&self, participant_id: &str) -> bool {
        self.admitted.contains_key(participant_id)
    }

    /// Role of an admitted participant (`Presenter` or `Viewer`).
    #[must_use]
    pub fn participant_role(&self, participant_id: &str) -> Option<ParticipantRole> {
        self.roles.get(participant_id).copied()
    }

    /// Current room-level PLI coalescing cooldown per `(track_id, rid)`.
    #[must_use]
    pub const fn pli_cooldown(&self) -> Duration {
        self.pli_cooldown
    }

    /// Configure the room-level PLI coalescing cooldown per `(track_id, rid)`.
    pub fn set_pli_cooldown(&mut self, cooldown: Duration) {
        self.pli_cooldown = cooldown;
    }

    /// Room-level PLI coalescing check per `(track_id, rid)`. Returns `true` and records `now`
    /// only if no PLI for `(track_id, rid)` was emitted within `self.pli_cooldown`.
    fn allow_pli(&mut self, track_id: &str, rid: &str, now: Instant) -> bool {
        let key = (track_id.to_owned(), rid.to_owned());
        if let Some(&last) = self.last_pli.get(&key)
            && now.saturating_duration_since(last) < self.pli_cooldown
        {
            return false;
        }
        self.last_pli.insert(key, now);
        true
    }

    fn clear_pli_for_track(&mut self, track_id: &str) {
        self.last_pli.retain(|(tid, _), _| tid != track_id);
    }

    fn record_nonce(&mut self, nonce: [u8; 16]) -> Result<(), SfuError> {
        if self.consumed_nonces.contains(&nonce) {
            return Err(SfuError::ReplayedNonce);
        }
        while self.consumed_nonce_order.len() >= MAX_ADMISSION_NONCE_CACHE {
            if let Some(oldest) = self.consumed_nonce_order.pop_front() {
                self.consumed_nonces.remove(&oldest);
            }
        }
        self.consumed_nonce_order.push_back(nonce);
        self.consumed_nonces.insert(nonce);
        Ok(())
    }
}

/// Multi-room RTCI Chat SFU built directly on `rtci_sfu::room::RoomManager` (RCP-013 §7–§8).
///
/// Wraps `rtci-sfu`'s sans-I/O room routing, simulcast/SVC layer selection, RFC 6464 active
/// speaker detector, and priority-weighted GCC bandwidth allocator with RTCI Chat's cryptographic
/// admission tokens, epoch-bound roster eviction, and zero-plaintext payload forwarding guard.
pub struct RtciChatSfuManager {
    inner: RoomManager,
    policies: HashMap<[u8; 32], RtciChatSfuRoom>,
}

impl RtciChatSfuManager {
    /// Create a new SFU manager with `default_config` passed to `rtci_sfu::room::RoomManager`.
    #[must_use]
    pub fn new(default_config: RoomConfig) -> Self {
        Self {
            inner: RoomManager::new(default_config),
            policies: HashMap::new(),
        }
    }

    /// Create a new SFU room bound to `room_id` and its initial zero-secret MLS
    /// [`AuthorizedRoster`].
    pub fn create_room(
        &mut self,
        room_id: [u8; 32],
        roster: AuthorizedRoster,
    ) -> &mut RtciChatSfuRoom {
        let hex_id = hex::encode(room_id);
        let _ = self.inner.room_mut(hex_id);
        self.policies
            .entry(room_id)
            .or_insert_with(|| RtciChatSfuRoom::new(room_id, roster))
    }

    /// Borrow policy state for `room_id`.
    #[must_use]
    pub fn policy(&self, room_id: &[u8; 32]) -> Option<&RtciChatSfuRoom> {
        self.policies.get(room_id)
    }

    /// Mutably borrow policy state for `room_id`.
    pub fn policy_mut(&mut self, room_id: &[u8; 32]) -> Option<&mut RtciChatSfuRoom> {
        self.policies.get_mut(room_id)
    }

    /// Borrow the underlying `rtci_sfu::room::Room` for `room_id` (read-only).
    #[must_use]
    pub fn raw_room(&self, room_id: &[u8; 32]) -> Option<&Room> {
        self.inner.room(&hex::encode(room_id))
    }

    /// Remove a finished room.
    pub fn remove_room(&mut self, room_id: &[u8; 32]) -> bool {
        let removed_policy = self.policies.remove(room_id).is_some();
        let removed_room = self.inner.remove_room(&hex::encode(room_id)).is_some();
        removed_policy || removed_room
    }

    /// List all active room IDs.
    #[must_use]
    pub fn room_ids(&self) -> Vec<[u8; 32]> {
        self.policies.keys().copied().collect()
    }

    /// Verify `token` and admit the participant into `room_id` as a [`ParticipantRole::Presenter`]
    /// (RCP-013-MUST-019, MUST-021).
    ///
    /// On any verification, replay, or resource-limit failure, room state is left untouched.
    pub fn admit_participant(
        &mut self,
        room_id: &[u8; 32],
        token: &RoomAdmissionToken,
        now_secs: u64,
    ) -> Result<VerifiedParticipant, SfuError> {
        self.admit_participant_with_role(room_id, token, now_secs, ParticipantRole::Presenter)
    }

    /// Verify `token` and admit the participant into `room_id` with an explicit
    /// [`ParticipantRole`] (`Presenter` or receive-only `Viewer`).
    pub fn admit_participant_with_role(
        &mut self,
        room_id: &[u8; 32],
        token: &RoomAdmissionToken,
        now_secs: u64,
        role: ParticipantRole,
    ) -> Result<VerifiedParticipant, SfuError> {
        let policy = self
            .policies
            .get_mut(room_id)
            .ok_or(SfuError::RoomMismatch)?;

        let verified = token.verify(
            &policy.room_id,
            &policy.group_id,
            Some(&policy.roster),
            now_secs,
        )?;

        let is_new = !policy.admitted.contains_key(&verified.participant_id);
        if is_new && policy.admitted.len() >= MAX_ROOM_PARTICIPANTS {
            return Err(SfuError::ResourceLimitExceeded {
                what: "room_participants",
                actual: policy.admitted.len() + 1,
                max: MAX_ROOM_PARTICIPANTS,
            });
        }

        policy.record_nonce(token.nonce)?;
        policy
            .admitted
            .insert(verified.participant_id.clone(), verified.clone());
        policy.roles.insert(verified.participant_id.clone(), role);

        let hex_id = hex::encode(room_id);
        self.inner
            .room_mut(hex_id)
            .join(verified.participant_id.clone());

        Ok(verified)
    }

    /// Update an admitted participant's role. Demoting a participant to [`ParticipantRole::Viewer`]
    /// immediately unpublishes any tracks they owned.
    pub fn set_participant_role(
        &mut self,
        room_id: &[u8; 32],
        participant_id: &str,
        role: ParticipantRole,
    ) -> Result<(), SfuError> {
        let policy = self
            .policies
            .get_mut(room_id)
            .ok_or(SfuError::RoomMismatch)?;
        if !policy.admitted.contains_key(participant_id) {
            return Err(SfuError::ParticipantNotAdmitted(participant_id.to_owned()));
        }
        policy.roles.insert(participant_id.to_owned(), role);
        if role == ParticipantRole::Viewer
            && let Some(tracks) = policy.tracks_per_participant.remove(participant_id)
        {
            let room = self.inner.room_mut(hex::encode(room_id));
            for tid in tracks {
                policy.track_publishers.remove(&tid);
                policy.clear_pli_for_track(&tid);
                room.unpublish_track(&tid);
            }
        }
        Ok(())
    }

    /// Advance a room's authorized roster to a strictly newer MLS epoch, immediately evicting any
    /// admitted participants no longer present in `new_roster` (unpublishing their tracks and
    /// cancelling their subscriptions, RCP-013-MUST-020).
    ///
    /// Returns the list of evicted `participant_id`s.
    pub fn update_roster(
        &mut self,
        room_id: &[u8; 32],
        new_roster: AuthorizedRoster,
        now: Instant,
    ) -> Result<Vec<String>, SfuError> {
        let policy = self
            .policies
            .get_mut(room_id)
            .ok_or(SfuError::RoomMismatch)?;

        if !bool::from(new_roster.group_id.ct_eq(&policy.group_id)) {
            return Err(SfuError::GroupMismatch);
        }
        if new_roster.epoch <= policy.roster.epoch {
            return Err(SfuError::StaleEpoch {
                got: new_roster.epoch,
                min_epoch: policy.roster.epoch + 1,
            });
        }

        let evicted: Vec<String> = policy
            .admitted
            .iter()
            .filter(|(_, p)| !new_roster.contains_device(&p.peer_id, &p.device_id))
            .map(|(pid, _)| pid.clone())
            .collect();

        policy.roster = new_roster;
        let hex_id = hex::encode(room_id);
        let room = self.inner.room_mut(hex_id);
        for pid in &evicted {
            policy.admitted.remove(pid);
            policy.roles.remove(pid);
            if let Some(tracks) = policy.tracks_per_participant.remove(pid) {
                for tid in tracks {
                    policy.track_publishers.remove(&tid);
                    policy.clear_pli_for_track(&tid);
                }
            }
            room.leave(pid, now);
        }
        Ok(evicted)
    }

    /// Remove a participant gracefully from `room_id`.
    pub fn leave_participant(
        &mut self,
        room_id: &[u8; 32],
        participant_id: &str,
        now: Instant,
    ) -> bool {
        let Some(policy) = self.policies.get_mut(room_id) else {
            return false;
        };
        policy.admitted.remove(participant_id);
        policy.roles.remove(participant_id);
        if let Some(tracks) = policy.tracks_per_participant.remove(participant_id) {
            for tid in tracks {
                policy.track_publishers.remove(&tid);
                policy.clear_pli_for_track(&tid);
            }
        }
        self.inner
            .room_mut(hex::encode(room_id))
            .leave(participant_id, now)
    }

    /// Publish an SFrame-encrypted media track in `room_id` (RCP-013-MUST-014, MUST-015,
    /// MUST-021).
    ///
    /// Rejects:
    /// - any payload-mutating codec rewriter (`CodecRewriter::Vp8` or `CodecRewriter::Vp9`),
    /// - any publisher that has not been admitted via [`admit_participant`](Self::admit_participant),
    /// - any participant exceeding `MAX_TRACKS_PER_PARTICIPANT = 8`.
    pub fn publish_track(
        &mut self,
        room_id: &[u8; 32],
        track: PublishedTrack,
    ) -> Result<(), SfuError> {
        match track.codec_rewriter {
            CodecRewriter::Vp8 => return Err(SfuError::ForbiddenPayloadRewriter("Vp8")),
            CodecRewriter::Vp9 => return Err(SfuError::ForbiddenPayloadRewriter("Vp9")),
            CodecRewriter::None | CodecRewriter::DependencyDescriptor { .. } => {}
            _ => return Err(SfuError::ForbiddenPayloadRewriter("unknown")),
        }

        let policy = self
            .policies
            .get_mut(room_id)
            .ok_or(SfuError::RoomMismatch)?;
        if !policy.admitted.contains_key(&track.publisher_id) {
            return Err(SfuError::ParticipantNotAdmitted(track.publisher_id));
        }
        if policy.roles.get(&track.publisher_id).copied() == Some(ParticipantRole::Viewer) {
            return Err(SfuError::PublishNotAllowed(track.publisher_id));
        }

        let tracks = policy
            .tracks_per_participant
            .entry(track.publisher_id.clone())
            .or_default();
        if !tracks.contains(&track.track_id) && tracks.len() >= MAX_TRACKS_PER_PARTICIPANT {
            return Err(SfuError::ResourceLimitExceeded {
                what: "tracks_per_participant",
                actual: tracks.len() + 1,
                max: MAX_TRACKS_PER_PARTICIPANT,
            });
        }
        tracks.insert(track.track_id.clone());
        policy
            .track_publishers
            .insert(track.track_id.clone(), track.publisher_id.clone());

        self.inner
            .room_mut(hex::encode(room_id))
            .publish_track(track);
        Ok(())
    }

    /// Unpublish a track from `room_id`.
    pub fn unpublish_track(&mut self, room_id: &[u8; 32], track_id: &str) -> bool {
        if let Some(policy) = self.policies.get_mut(room_id) {
            for set in policy.tracks_per_participant.values_mut() {
                set.remove(track_id);
            }
            policy.track_publishers.remove(track_id);
            policy.clear_pli_for_track(track_id);
        }
        self.inner
            .room_mut(hex::encode(room_id))
            .unpublish_track(track_id)
    }

    /// Announce simulcast layer bitrates for a published track.
    pub fn set_track_layers(
        &mut self,
        room_id: &[u8; 32],
        track_id: &str,
        layers: Vec<Layer>,
    ) -> bool {
        self.inner
            .room_mut(hex::encode(room_id))
            .set_track_layers(track_id, layers)
    }

    /// Subscribe an admitted participant to a published track.
    pub fn subscribe(
        &mut self,
        room_id: &[u8; 32],
        subscriber_id: &str,
        track_id: &str,
        priority: TrackPriority,
    ) -> Result<bool, SfuError> {
        let policy = self.policies.get(room_id).ok_or(SfuError::RoomMismatch)?;
        if !policy.admitted.contains_key(subscriber_id) {
            return Err(SfuError::ParticipantNotAdmitted(subscriber_id.to_owned()));
        }
        Ok(self
            .inner
            .room_mut(hex::encode(room_id))
            .subscribe(subscriber_id, track_id, priority))
    }

    /// Unsubscribe `subscriber_id` from `track_id`.
    pub fn unsubscribe(&mut self, room_id: &[u8; 32], subscriber_id: &str, track_id: &str) -> bool {
        self.inner
            .room_mut(hex::encode(room_id))
            .unsubscribe(subscriber_id, track_id)
    }

    /// Pause a subscriber's subscription to `track_id` (e.g. for an offscreen or hidden video tile).
    pub fn pause_subscription(
        &mut self,
        room_id: &[u8; 32],
        subscriber_id: &str,
        track_id: &str,
    ) -> Result<bool, SfuError> {
        let policy = self.policies.get(room_id).ok_or(SfuError::RoomMismatch)?;
        if !policy.admitted.contains_key(subscriber_id) {
            return Err(SfuError::ParticipantNotAdmitted(subscriber_id.to_owned()));
        }
        Ok(self
            .inner
            .room_mut(hex::encode(room_id))
            .set_subscription_paused(subscriber_id, track_id, true))
    }

    /// Resume a previously paused subscription to `track_id`.
    pub fn resume_subscription(
        &mut self,
        room_id: &[u8; 32],
        subscriber_id: &str,
        track_id: &str,
    ) -> Result<bool, SfuError> {
        let policy = self.policies.get(room_id).ok_or(SfuError::RoomMismatch)?;
        if !policy.admitted.contains_key(subscriber_id) {
            return Err(SfuError::ParticipantNotAdmitted(subscriber_id.to_owned()));
        }
        Ok(self
            .inner
            .room_mut(hex::encode(room_id))
            .set_subscription_paused(subscriber_id, track_id, false))
    }

    /// Pin or unpin a manual simulcast RID for a subscriber's subscription.
    pub fn set_subscription_layer(
        &mut self,
        room_id: &[u8; 32],
        subscriber_id: &str,
        track_id: &str,
        rid: Option<String>,
    ) -> Result<bool, SfuError> {
        let policy = self.policies.get(room_id).ok_or(SfuError::RoomMismatch)?;
        if !policy.admitted.contains_key(subscriber_id) {
            return Err(SfuError::ParticipantNotAdmitted(subscriber_id.to_owned()));
        }
        Ok(self
            .inner
            .room_mut(hex::encode(room_id))
            .set_subscription_layer(subscriber_id, track_id, rid))
    }

    /// Request a keyframe (PLI) for `(track_id, rid)` using room-level coalescing across all
    /// subscribers. Returns `Some(KeyframeRequest)` if the cooldown elapsed and the track exists.
    pub fn request_keyframe(
        &mut self,
        room_id: &[u8; 32],
        track_id: &str,
        rid: &str,
        now: Instant,
    ) -> Option<KeyframeRequest> {
        let policy = self.policies.get_mut(room_id)?;
        let publisher_id = policy.track_publishers.get(track_id)?.clone();
        if !policy.allow_pli(track_id, rid, now) {
            return None;
        }
        Some(KeyframeRequest {
            publisher_id,
            track_id: track_id.to_owned(),
            rid: rid.to_owned(),
        })
    }

    /// Update a subscriber's bandwidth estimate and compute priority-weighted multi-track layer
    /// allocations (`Pinned > ActiveSpeaker > Normal > Background`, RCP-013-SHOULD-002).
    pub fn update_subscriber_bwe(
        &mut self,
        room_id: &[u8; 32],
        subscriber_id: &str,
        now: Instant,
        estimate_bps: f64,
    ) -> Vec<TrackAllocation> {
        self.inner
            .room_mut(hex::encode(room_id))
            .update_subscriber_bwe(subscriber_id, now, estimate_bps)
    }

    /// Feed an explicit RFC 6464 `AudioLevelExtension` sample for active-speaker detection
    /// (RCP-013-MUST-015, SHOULD-002).
    pub fn observe_audio_level(
        &mut self,
        room_id: &[u8; 32],
        participant_id: &str,
        ext: AudioLevelExtension,
        now: Instant,
    ) {
        self.inner
            .room_mut(hex::encode(room_id))
            .observe_audio_level(participant_id, ext, now);
    }

    /// Ingest an inbound SFrame-encrypted RTP packet on `track_id`, optionally extracting its
    /// cleartext RFC 6464 `AudioLevelExtension` for active-speaker tracking, and forward to all
    /// eligible subscribers with continuous RTP header rewriting and byte-for-byte untouched
    /// SFrame payloads (RCP-013-MUST-014, MUST-015, MUST-016).
    pub fn ingest_rtp(
        &mut self,
        room_id: &[u8; 32],
        now: Instant,
        track_id: &str,
        rid: &str,
        keyframe_start: bool,
        packet: &rtp::Packet,
    ) -> (Vec<ForwardedPacket>, Vec<KeyframeRequest>) {
        let Some(policy) = self.policies.get(room_id) else {
            return (Vec::new(), Vec::new());
        };
        let audio_ext_id = policy.audio_level_ext_id;
        let publisher_id = policy.track_publishers.get(track_id).cloned();

        let hex_id = hex::encode(room_id);
        let room = self.inner.room_mut(hex_id);

        // Extract cleartext RFC 6464 audio level from RTP header extension if present.
        if let (Some(ext_id), Some(pid)) = (audio_ext_id, publisher_id.as_deref())
            && let Some(mut raw_ext) = packet.header.get_extension(ext_id)
            && let Ok(level_ext) = AudioLevelExtension::unmarshal(&mut raw_ext)
        {
            room.observe_audio_level(pid, level_ext, now);
        }

        let (forwarded, raw_plis) = room.ingest_rtp(now, track_id, rid, keyframe_start, packet);

        // Coalesce PLI cooldown per (track_id, rid) across the entire room so many subscribers
        // joining or switching layers never trigger a PLI storm against the publisher.
        let coalesced_plis = if raw_plis.is_empty() {
            raw_plis
        } else if let Some(policy) = self.policies.get_mut(room_id) {
            raw_plis
                .into_iter()
                .filter(|req| policy.allow_pli(&req.track_id, &req.rid, now))
                .collect()
        } else {
            Vec::new()
        };

        // Debug-assert the zero-plaintext payload immutability invariant (RCP-013-MUST-014).
        debug_assert!(
            forwarded
                .iter()
                .all(|f| f.packet.payload.as_ref() == packet.payload.as_ref()),
            "SFU must never mutate SFrame-encrypted RTP payload bytes"
        );

        (forwarded, coalesced_plis)
    }

    /// Advance room timers (e.g., silent active-speaker expiration).
    pub fn tick(&mut self, room_id: &[u8; 32], now: Instant) {
        self.inner.room_mut(hex::encode(room_id)).tick(now);
    }

    /// Drain pending [`RoomEvent`]s for `room_id`.
    pub fn drain_events(&mut self, room_id: &[u8; 32]) -> Vec<RoomEvent> {
        self.inner.room_mut(hex::encode(room_id)).drain_events()
    }
}

/// Convenience helper to construct an SFrame-safe audio [`PublishedTrack`].
#[must_use]
pub fn sframe_audio_track(
    track_id: impl Into<String>,
    publisher_id: impl Into<String>,
) -> PublishedTrack {
    PublishedTrack {
        track_id: track_id.into(),
        publisher_id: publisher_id.into(),
        kind: RtpCodecKind::Audio,
        clock_rate: 48_000,
        codec_rewriter: CodecRewriter::None,
        muted: false,
    }
}

/// Convenience helper to construct an SFrame-safe video [`PublishedTrack`] using either plain RTP
/// header rewriting or cleartext AOM `DependencyDescriptor` extension rewriting (never mutating
/// SFrame-encrypted payload bytes).
#[must_use]
pub fn sframe_video_track(
    track_id: impl Into<String>,
    publisher_id: impl Into<String>,
    dependency_descriptor_ext_id: Option<u8>,
) -> PublishedTrack {
    PublishedTrack {
        track_id: track_id.into(),
        publisher_id: publisher_id.into(),
        kind: RtpCodecKind::Video,
        clock_rate: 90_000,
        codec_rewriter: match dependency_descriptor_ext_id {
            Some(ext_id) => CodecRewriter::DependencyDescriptor { ext_id },
            None => CodecRewriter::None,
        },
        muted: false,
    }
}
