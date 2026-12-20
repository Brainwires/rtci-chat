//! RCP-013 SFrame + SFU group call coordinator for `rtci-chat-app`.
//!
//! Binds every group call to an active RCP-012 [`MlsGroup`]:
//! - Derives a zero-identifying 32-byte SFU `room_id = derive_room_id(&group_id, &call_nonce)`.
//! - Instantiates a shared `Arc<Mutex<GroupMediaCipher>>` (`AES_256_GCM_SHA512_128`) keyed from
//!   `MLS-Exporter("SFrame 1.0 Base Key", "", 32)` so media keys never leave the device.
//! - Mints Ed25519-signed [`RoomAdmissionToken`]s and zero-secret [`AuthorizedRoster`]s for
//!   the opt-in `--sfu` relay server.
//! - Automatically advances the SFrame cipher epoch on every MLS commit (retiring prior epochs
//!   immediately on member removal per `RCP-013-SHOULD-001`) and pushes the updated roster to
//!   the SFU for immediate eviction (`RCP-013-MUST-020`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore as _;
use rtci_chat_core::device::OwnDevice;
use rtci_chat_mls::MlsGroup;
use rtci_chat_sframe::{AUDIO_CONTEXT_ID, GroupMediaCipher, SFrameSuite, VIDEO_CONTEXT_ID};
use rtci_chat_sfu::{
    AuthorizedRoster, DEFAULT_ADMISSION_TOKEN_TTL_SECS, RoomAdmissionToken, derive_room_id,
};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};

use crate::engine::Input;
use crate::ice::http_base;
use crate::signaling::SigHandle;
use crate::wire::{ClientFrame, ServerFrame, SfuMemberJson, SfuTrackJson};
use crate::{AppError, AppEvent, GroupCallInfo, GroupCallState, now_ms};

const SFU_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

fn now_secs() -> u64 {
    now_ms() / 1000
}

#[derive(Serialize)]
struct HttpRosterBody {
    group_id: String,
    epoch: u64,
    members: Vec<SfuMemberJson>,
}

/// Async result posted back to the `Engine` loop after an SFU HTTP roster push completes.
pub(crate) enum GroupCallInput {
    RosterPushed {
        call_id: String,
        token_b64: String,
        tracks: Vec<SfuTrackJson>,
        outcome: Result<(), String>,
        reply: oneshot::Sender<Result<GroupCallInfo, AppError>>,
    },
}

/// Audio Opus RTP payload type (RFC 7587).
const AUDIO_PAYLOAD_TYPE: u8 = 111;
/// Video VP8/VP9 RTP payload type.
const VIDEO_PAYLOAD_TYPE: u8 = 96;
/// Nominal Opus 20 ms frame duration at 48 kHz.
const AUDIO_FRAME_SAMPLES: u32 = 960;
/// Nominal 30 fps video frame duration at 90 kHz.
const VIDEO_FRAME_TICKS: u32 = 3_000;
/// RFC 6464 voice-activity threshold in -dBov (values < 60 indicate active speech).
const VOICE_ACTIVITY_THRESHOLD_DBOV: u8 = 60;

/// Per-track RTP header generator tracking SSRC, incrementing sequence number, and RTP timestamp
/// progression (replacing the hardcoded static header stub).
#[derive(Debug, Clone)]
pub(crate) struct RtpStreamState {
    ssrc: u32,
    payload_type: u8,
    clock_rate: u32,
    default_step: u32,
    seq: u16,
    timestamp: u32,
    sent_frames: u64,
    last_sent: Option<Instant>,
}

impl RtpStreamState {
    pub(crate) fn random(payload_type: u8, clock_rate: u32, default_step: u32) -> Self {
        let mut ssrc = rand::rngs::OsRng.next_u32();
        if ssrc == 0 {
            ssrc = 1;
        }
        let seq = (rand::rngs::OsRng.next_u32() & 0xFFFF) as u16;
        let timestamp = rand::rngs::OsRng.next_u32();
        Self {
            ssrc,
            payload_type,
            clock_rate,
            default_step,
            seq,
            timestamp,
            sent_frames: 0,
            last_sent: None,
        }
    }

    /// Generate the next RTP header at `now`, advancing sequence number by 1 and advancing the RTP
    /// timestamp by elapsed clock ticks (or at least `default_step` so consecutive frames always
    /// advance monotonically even when called in a tight loop).
    pub(crate) fn next_header(
        &mut self,
        now: Instant,
        marker: bool,
    ) -> rtci_chat_rtc::rtci::rtp::header::Header {
        if self.sent_frames > 0 {
            let step = match self.last_sent {
                Some(prev) => {
                    let elapsed = now.saturating_duration_since(prev);
                    let ticks = (elapsed.as_nanos() * u128::from(self.clock_rate)) / 1_000_000_000;
                    if ticks == 0 {
                        self.default_step
                    } else {
                        ticks.min(u128::from(self.clock_rate * 2)) as u32
                    }
                }
                None => self.default_step,
            };
            self.seq = self.seq.wrapping_add(1);
            self.timestamp = self.timestamp.wrapping_add(step);
        }
        self.sent_frames += 1;
        self.last_sent = Some(now);
        rtci_chat_rtc::rtci::rtp::header::Header {
            version: 2,
            marker,
            payload_type: self.payload_type,
            sequence_number: self.seq,
            timestamp: self.timestamp,
            ssrc: self.ssrc,
            ..Default::default()
        }
    }

    pub(crate) fn frames_sent(&self) -> u64 {
        self.sent_frames
    }
}

/// Compute RFC 6464 client-to-mixer audio level (`0..=127` in `-dBov`, `127` = digital silence)
/// and voice activity (`voice: bool`) from an audio payload buffer.
///
/// Interprets 16-bit little-endian PCM when length is even and >= 32 bytes, or computes RMS over
/// unsigned byte energy otherwise. All-zero or empty buffers report silence `(127, false)`.
pub(crate) fn compute_audio_level_rfc6464(payload: &[u8]) -> (u8, bool) {
    if payload.is_empty() {
        return (127, false);
    }
    let rms = if payload.len() >= 32 && payload.len().is_multiple_of(2) {
        let mut sum_sq = 0.0f64;
        let count = payload.len() / 2;
        for chunk in payload.chunks_exact(2) {
            let sample = f64::from(i16::from_le_bytes([chunk[0], chunk[1]])) / 32_768.0;
            sum_sq += sample * sample;
        }
        (sum_sq / count as f64).sqrt()
    } else {
        let mut sum_sq = 0.0f64;
        for &b in payload {
            let norm = f64::from(b) / 255.0;
            sum_sq += norm * norm;
        }
        (sum_sq / payload.len() as f64).sqrt()
    };
    if rms <= 1e-6 {
        return (127, false);
    }
    let dbov = (-20.0 * rms.log10()).round().clamp(0.0, 127.0) as u8;
    let voice = dbov < VOICE_ACTIVITY_THRESHOLD_DBOV;
    (dbov, voice)
}

struct ActiveGroupCall {
    info: GroupCallInfo,
    room_id: [u8; 32],
    own_participant_id: String,
    cipher: Arc<Mutex<GroupMediaCipher>>,
    /// Device IDs present in the MLS group at the last synchronized epoch.
    member_devices: HashSet<[u8; 32]>,
    /// Mapping `hex(device_id) -> hex(peer_id)` for active-speaker event attribution.
    device_to_peer: HashMap<String, String>,
    /// Per-track RTP sequence/timestamp/SSRC state for audio packets.
    audio_rtp: RtpStreamState,
    /// Per-track RTP sequence/timestamp/SSRC state for video packets.
    video_rtp: RtpStreamState,
    /// Count of SFrame frames decrypted over `sfu_rtp` (useful for verification & stats).
    decrypted_frames: u64,
    /// Count of tampered/replayed/wrong-epoch SFrame frames rejected.
    rejected_frames: u64,
}

/// Manages active RCP-013 SFrame + SFU group calls inside `Engine`.
pub(crate) struct GroupCallManager {
    relay_url: String,
    http: Option<reqwest::Client>,
    calls: HashMap<String, ActiveGroupCall>,
    room_to_call: HashMap<String, String>,
}

impl GroupCallManager {
    pub(crate) fn new(relay_url: String) -> Self {
        Self {
            relay_url,
            http: None,
            calls: HashMap::new(),
            room_to_call: HashMap::new(),
        }
    }

    fn http_client(&mut self) -> reqwest::Client {
        self.http
            .get_or_insert_with(|| {
                reqwest::Client::builder()
                    .timeout(SFU_HTTP_TIMEOUT)
                    .build()
                    .unwrap_or_default()
            })
            .clone()
    }

    pub(crate) fn wipe(&mut self) {
        self.calls.clear();
        self.room_to_call.clear();
    }

    /// Access the shared [`GroupMediaCipher`] of an active group call (e.g. for `RtcConfig::sframe`).
    #[allow(dead_code)]
    pub(crate) fn cipher(&self, call_id: &str) -> Option<Arc<Mutex<GroupMediaCipher>>> {
        self.calls.get(call_id).map(|c| c.cipher.clone())
    }

    /// Snapshot of all active group calls.
    #[allow(dead_code)]
    pub(crate) fn active_calls(&self) -> Vec<GroupCallInfo> {
        self.calls.values().map(|c| c.info.clone()).collect()
    }

    /// Start a new SFrame + SFU group call for `group` (pushing the zero-secret roster to the
    /// opt-in SFU first so a disabled SFU fails cleanly before joining).
    pub(crate) fn start_group_call(
        &mut self,
        group: &MlsGroup,
        own_device: &OwnDevice,
        video: bool,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupCallInfo, AppError>>,
    ) {
        let mut call_nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut call_nonce);
        let call_id = hex::encode(call_nonce);
        self.init_and_push_call(group, own_device, call_nonce, call_id, video, input, reply);
    }

    /// Join an existing SFrame + SFU group call identified by 16-byte hex `call_id`.
    pub(crate) fn join_group_call(
        &mut self,
        group: &MlsGroup,
        own_device: &OwnDevice,
        call_id: &str,
        video: bool,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupCallInfo, AppError>>,
    ) {
        let Ok(raw) = hex::decode(call_id) else {
            let _ = reply.send(Err(AppError::Group("invalid group call_id hex".into())));
            return;
        };
        let Ok(call_nonce) = <[u8; 16]>::try_from(raw.as_slice()) else {
            let _ = reply.send(Err(AppError::Group(
                "group call_id must be 16 bytes (32 hex chars)".into(),
            )));
            return;
        };
        self.init_and_push_call(
            group,
            own_device,
            call_nonce,
            call_id.to_owned(),
            video,
            input,
            reply,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn init_and_push_call(
        &mut self,
        group: &MlsGroup,
        own_device: &OwnDevice,
        call_nonce: [u8; 16],
        call_id: String,
        video: bool,
        input: &mpsc::UnboundedSender<Input>,
        reply: oneshot::Sender<Result<GroupCallInfo, AppError>>,
    ) {
        let Some(base) = http_base(&self.relay_url) else {
            let _ = reply.send(Err(AppError::Group(
                "relay URL cannot derive HTTP base for SFU".into(),
            )));
            return;
        };
        let room_id = derive_room_id(&group.group_id(), &call_nonce);
        let room_hex = hex::encode(room_id);
        let group_hex = hex::encode(group.group_id());

        let cipher = match GroupMediaCipher::from_mls_group(group, SFrameSuite::Aes256GcmSha512_128)
        {
            Ok(c) => Arc::new(Mutex::new(c)),
            Err(e) => {
                let _ = reply.send(Err(AppError::Group(format!("SFrame init failed: {e}"))));
                return;
            }
        };

        let roster = match AuthorizedRoster::from_mls_group(group) {
            Ok(r) => r,
            Err(e) => {
                let _ = reply.send(Err(AppError::Group(format!("SFU roster failed: {e}"))));
                return;
            }
        };

        let token = match RoomAdmissionToken::sign_for_mls_group(
            group,
            own_device.device_key(),
            own_device.certificate(),
            room_id,
            now_secs(),
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = reply.send(Err(AppError::Group(format!(
                    "SFU admission token signing failed: {e}"
                ))));
                return;
            }
        };
        let token_cbor = match token.to_cbor() {
            Ok(b) => b,
            Err(e) => {
                let _ = reply.send(Err(AppError::Group(format!(
                    "SFU admission token encode failed: {e}"
                ))));
                return;
            }
        };
        let token_b64 = BASE64.encode(&token_cbor);
        let own_participant_id = hex::encode(own_device.device_id());

        let mut tracks = vec![SfuTrackJson {
            track_id: format!("{own_participant_id}-audio"),
            kind: "audio".into(),
            dd_ext_id: None,
        }];
        if video {
            tracks.push(SfuTrackJson {
                track_id: format!("{own_participant_id}-video"),
                kind: "video".into(),
                dd_ext_id: Some(3),
            });
        }

        let member_devices: HashSet<[u8; 32]> =
            roster.members.iter().map(|m| m.device_id).collect();
        let device_to_peer: HashMap<String, String> = roster
            .members
            .iter()
            .map(|m| (hex::encode(m.device_id), hex::encode(m.peer_id)))
            .collect();
        let roster_members = roster_to_json(&roster);

        let info = GroupCallInfo {
            call_id: call_id.clone(),
            group_id: group_hex.clone(),
            room_id: room_hex.clone(),
            epoch: group.epoch(),
            video,
            state: GroupCallState::Joining,
            participants: vec![own_participant_id.clone()],
        };

        self.calls.insert(
            call_id.clone(),
            ActiveGroupCall {
                info,
                room_id,
                own_participant_id,
                cipher,
                member_devices,
                device_to_peer,
                audio_rtp: RtpStreamState::random(AUDIO_PAYLOAD_TYPE, 48_000, AUDIO_FRAME_SAMPLES),
                video_rtp: RtpStreamState::random(VIDEO_PAYLOAD_TYPE, 90_000, VIDEO_FRAME_TICKS),
                decrypted_frames: 0,
                rejected_frames: 0,
            },
        );
        self.room_to_call.insert(room_hex.clone(), call_id.clone());

        let http = self.http_client();
        let url = format!("{base}/v1/sfu/rooms/{room_hex}/roster");
        let body = HttpRosterBody {
            group_id: group_hex,
            epoch: roster.epoch,
            members: roster_members,
        };
        let tx = input.clone();
        tokio::spawn(async move {
            let outcome = match http
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_string(&body).unwrap_or_default())
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => Ok(()),
                Ok(resp) if resp.status().as_u16() == 404 => {
                    Err("SFU is disabled on this relay (enable with --sfu / RELAY_SFU=1)".into())
                }
                Ok(resp) => Err(format!("SFU roster HTTP {}", resp.status().as_u16())),
                Err(e) => Err(format!("SFU roster request failed: {e}")),
            };
            let _ = tx.send(Input::GroupCall(GroupCallInput::RosterPushed {
                call_id,
                token_b64,
                tracks,
                outcome,
                reply,
            }));
        });
    }

    pub(crate) fn on_input(
        &mut self,
        inp: GroupCallInput,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) {
        match inp {
            GroupCallInput::RosterPushed {
                call_id,
                token_b64,
                tracks,
                outcome,
                reply,
            } => match outcome {
                Ok(()) => {
                    let Some(call) = self.calls.get(&call_id) else {
                        let _ = reply.send(Err(AppError::Group("group call ended".into())));
                        return;
                    };
                    sig.send(ClientFrame::SfuJoin {
                        room_id: call.info.room_id.clone(),
                        token: token_b64,
                        tracks,
                    });
                    let info = call.info.clone();
                    let _ = events.send(AppEvent::GroupCall(info.clone()));
                    let _ = reply.send(Ok(info));
                }
                Err(msg) => {
                    if let Some(removed) = self.calls.remove(&call_id) {
                        self.room_to_call.remove(&removed.info.room_id);
                    }
                    let _ = reply.send(Err(AppError::Group(msg)));
                }
            },
        }
    }

    /// Leave an active group call gracefully, dropping and zeroizing its SFrame cipher.
    pub(crate) fn leave_group_call(
        &mut self,
        call_id: &str,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) -> Result<(), AppError> {
        let Some(mut call) = self.calls.remove(call_id) else {
            return Err(AppError::Group(format!("unknown group call {call_id}")));
        };
        self.room_to_call.remove(&call.info.room_id);
        sig.send(ClientFrame::SfuLeave {
            room_id: call.info.room_id.clone(),
            participant_id: call.own_participant_id.clone(),
        });
        call.info.state = GroupCallState::Ended;
        let _ = events.send(AppEvent::GroupCall(call.info));
        Ok(())
    }

    /// Synchronize every active group call against the current MLS group states:
    /// - Ends calls for groups this device left or was removed from;
    /// - Advances SFrame cipher epochs in place on every MLS commit;
    /// - Immediately retires prior SFrame epochs on member removal (`RCP-013-SHOULD-001`);
    /// - Pushes zero-secret updated [`AuthorizedRoster`] to the SFU (`RCP-013-MUST-020`).
    pub(crate) fn sync_with_mls<'a, F>(
        &mut self,
        lookup_group: F,
        sig: &SigHandle,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) where
        F: Fn(&str) -> Option<&'a MlsGroup>,
    {
        let call_ids: Vec<String> = self.calls.keys().cloned().collect();
        let mut to_end = Vec::new();

        for call_id in call_ids {
            let Some(call) = self.calls.get_mut(&call_id) else {
                continue;
            };
            let Some(group) = lookup_group(&call.info.group_id) else {
                to_end.push(call_id);
                continue;
            };
            if group.epoch() <= call.info.epoch {
                continue;
            }

            let Ok(roster) = AuthorizedRoster::from_mls_group(group) else {
                continue;
            };
            let new_devices: HashSet<[u8; 32]> =
                roster.members.iter().map(|m| m.device_id).collect();
            let member_removed = call
                .member_devices
                .iter()
                .any(|old| !new_devices.contains(old));

            {
                let mut cipher = call.cipher.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = cipher.advance_epoch_from_mls(group) {
                    tracing::warn!(%e, "SFrame epoch advance failed");
                    continue;
                }
                if member_removed {
                    cipher.retire_prior_epochs();
                }
            }

            call.member_devices = new_devices;
            call.device_to_peer = roster
                .members
                .iter()
                .map(|m| (hex::encode(m.device_id), hex::encode(m.peer_id)))
                .collect();
            call.info.epoch = group.epoch();
            call.info
                .participants
                .retain(|pid| call.device_to_peer.contains_key(pid));

            // Push updated zero-secret roster to SFU -> immediate eviction of removed members.
            sig.send(ClientFrame::SfuRoster {
                room_id: call.info.room_id.clone(),
                group_id: call.info.group_id.clone(),
                epoch: roster.epoch,
                members: roster_to_json(&roster),
            });

            let _ = events.send(AppEvent::GroupCall(call.info.clone()));
        }

        for call_id in to_end {
            if let Some(mut call) = self.calls.remove(&call_id) {
                self.room_to_call.remove(&call.info.room_id);
                call.info.state = GroupCallState::Ended;
                let _ = events.send(AppEvent::GroupCall(call.info));
            }
        }
    }

    /// Encrypt a frame with the active call's SFrame cipher and send it as an RTP packet over
    /// the SFU WS tunnel (used for SFrame/SFU E2E verification and headless clients).
    pub(crate) fn send_sframe_media(
        &mut self,
        call_id: &str,
        video: bool,
        plaintext: &[u8],
        sig: &SigHandle,
    ) -> Result<(), AppError> {
        let Some(call) = self.calls.get_mut(call_id) else {
            return Err(AppError::Group(format!("unknown group call {call_id}")));
        };
        let ctx_id = if video {
            VIDEO_CONTEXT_ID
        } else {
            AUDIO_CONTEXT_ID
        };
        let ct = {
            let mut cipher = call.cipher.lock().unwrap_or_else(|e| e.into_inner());
            cipher
                .encrypt_frame(ctx_id, &[], plaintext)
                .map_err(|e| AppError::Group(format!("SFrame encrypt: {e}")))?
        };
        let now = Instant::now();
        let (mut hdr, keyframe_start) = if video {
            let is_kf =
                call.video_rtp.frames_sent() == 0 || plaintext.first().is_some_and(|b| b & 1 == 0);
            (call.video_rtp.next_header(now, true), is_kf)
        } else {
            let (level, voice) = compute_audio_level_rfc6464(plaintext);
            let mut hdr = call.audio_rtp.next_header(now, false);
            use rtci_chat_rtc::rtci::rtp::extension::audio_level_extension::AudioLevelExtension;
            use rtci_chat_rtc::rtci::shared::marshal::Marshal as _;
            if let Ok(ext) = (AudioLevelExtension { level, voice }).marshal() {
                let _ = hdr.set_extension(1, ext.freeze());
            }
            (hdr, true)
        };
        let _ = &mut hdr;
        let pkt = rtci_chat_rtc::rtci::rtp::Packet {
            header: hdr,
            payload: bytes::Bytes::from(ct),
        };
        use rtci_chat_rtc::rtci::shared::marshal::Marshal as _;
        let raw_rtp = pkt
            .marshal()
            .map_err(|e| AppError::Group(format!("RTP marshal: {e}")))?;
        let track_id = if video {
            format!("{}-video", call.own_participant_id)
        } else {
            format!("{}-audio", call.own_participant_id)
        };
        sig.send(ClientFrame::SfuRtp {
            room_id: call.info.room_id.clone(),
            track_id,
            rid: None,
            keyframe_start: Some(keyframe_start),
            payload: BASE64.encode(&raw_rtp),
        });
        Ok(())
    }

    /// Handle an SFU server frame arriving on the relay WebSocket.
    pub(crate) fn on_server_frame(
        &mut self,
        frame: &ServerFrame,
        events: &mpsc::UnboundedSender<AppEvent>,
    ) -> bool {
        match frame {
            ServerFrame::SfuJoined {
                room_id,
                participants,
                epoch,
                ..
            } => {
                if let Some(call_id) = self.room_to_call.get(room_id).cloned()
                    && let Some(call) = self.calls.get_mut(&call_id)
                {
                    call.info.state = GroupCallState::Active;
                    call.info.epoch = (*epoch).max(call.info.epoch);
                    call.info.participants = participants.clone();
                    let _ = events.send(AppEvent::GroupCall(call.info.clone()));
                }
                true
            }
            ServerFrame::SfuRosterUpdated {
                room_id,
                epoch,
                evicted,
            } => {
                if let Some(call_id) = self.room_to_call.get(room_id).cloned()
                    && let Some(call) = self.calls.get_mut(&call_id)
                {
                    call.info.epoch = (*epoch).max(call.info.epoch);
                    call.info.participants.retain(|p| !evicted.contains(p));
                    let _ = events.send(AppEvent::GroupCall(call.info.clone()));
                }
                true
            }
            ServerFrame::SfuEvicted { room_id, .. } => {
                if let Some(call_id) = self.room_to_call.remove(room_id)
                    && let Some(mut call) = self.calls.remove(&call_id)
                {
                    call.info.state = GroupCallState::Ended;
                    let _ = events.send(AppEvent::GroupCall(call.info));
                }
                true
            }
            ServerFrame::SfuLeft {
                room_id,
                participant_id,
            } => {
                if let Some(call_id) = self.room_to_call.get(room_id).cloned()
                    && let Some(call) = self.calls.get_mut(&call_id)
                {
                    call.info.participants.retain(|p| p != participant_id);
                    let _ = events.send(AppEvent::GroupCall(call.info.clone()));
                }
                true
            }
            ServerFrame::SfuSpeaker { room_id, speaker } => {
                if let Some(call_id) = self.room_to_call.get(room_id).cloned()
                    && let Some(call) = self.calls.get(&call_id)
                {
                    let peer_id = call
                        .device_to_peer
                        .get(speaker)
                        .cloned()
                        .unwrap_or_else(|| speaker.clone());
                    let _ = events.send(AppEvent::GroupCallSpeaker { call_id, peer_id });
                }
                true
            }
            ServerFrame::SfuRtp {
                room_id, payload, ..
            } => {
                if let Some(call_id) = self.room_to_call.get(room_id).cloned()
                    && let Some(call) = self.calls.get_mut(&call_id)
                    && let Ok(raw) = BASE64.decode(payload.as_bytes())
                {
                    use rtci_chat_rtc::rtci::shared::marshal::Unmarshal as _;
                    let mut slice = raw.as_slice();
                    if let Ok(pkt) = rtci_chat_rtc::rtci::rtp::Packet::unmarshal(&mut slice) {
                        let res = {
                            let mut cipher = call.cipher.lock().unwrap_or_else(|e| e.into_inner());
                            cipher.decrypt_frame(&[], &pkt.payload)
                        };
                        match res {
                            Ok(_) => {
                                call.decrypted_frames += 1;
                            }
                            Err(_) => {
                                call.rejected_frames += 1;
                            }
                        }
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Return `(sframe_epoch, decrypted_frames, rejected_frames)` for an active call (diagnostics).
    #[allow(dead_code)]
    pub(crate) fn stats(&self, call_id: &str) -> Option<(u64, u64, u64)> {
        let call = self.calls.get(call_id)?;
        let ep = call
            .cipher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_epoch()
            .unwrap_or(0);
        Some((ep, call.decrypted_frames, call.rejected_frames))
    }

    #[allow(dead_code)]
    pub(crate) fn room_id_of(&self, call_id: &str) -> Option<[u8; 32]> {
        self.calls.get(call_id).map(|c| c.room_id)
    }
}

fn roster_to_json(roster: &AuthorizedRoster) -> Vec<SfuMemberJson> {
    roster
        .members
        .iter()
        .map(|m| SfuMemberJson {
            leaf_index: m.leaf_index,
            peer_id: hex::encode(m.peer_id),
            device_id: hex::encode(m.device_id),
            device_key: hex::encode(m.device_key),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtp_stream_state_increments_sequence_and_advances_timestamps() {
        let t0 = Instant::now();
        let mut audio = RtpStreamState::random(AUDIO_PAYLOAD_TYPE, 48_000, AUDIO_FRAME_SAMPLES);
        let h0 = audio.next_header(t0, false);
        let h1 = audio.next_header(t0 + Duration::from_millis(20), false);
        let h2 = audio.next_header(t0 + Duration::from_millis(40), false);

        assert_eq!(h0.version, 2);
        assert_eq!(h0.payload_type, AUDIO_PAYLOAD_TYPE);
        assert_eq!(h1.sequence_number, h0.sequence_number.wrapping_add(1));
        assert_eq!(h2.sequence_number, h1.sequence_number.wrapping_add(1));
        assert_eq!(h1.timestamp.wrapping_sub(h0.timestamp), 960);
        assert_eq!(h2.timestamp.wrapping_sub(h1.timestamp), 960);
        assert_eq!(h0.ssrc, h1.ssrc);
        assert_ne!(h0.ssrc, 0);

        let mut video = RtpStreamState::random(VIDEO_PAYLOAD_TYPE, 90_000, VIDEO_FRAME_TICKS);
        let v0 = video.next_header(t0, true);
        let v1 = video.next_header(t0 + Duration::from_millis(100), true);
        assert_eq!(v1.sequence_number, v0.sequence_number.wrapping_add(1));
        assert_eq!(v1.timestamp.wrapping_sub(v0.timestamp), 9_000);
        assert!(v0.marker);
        assert!(v1.marker);
    }

    #[test]
    fn compute_audio_level_distinguishes_silence_and_speech() {
        let silence = vec![0u8; 64];
        assert_eq!(compute_audio_level_rfc6464(&silence), (127, false));
        assert_eq!(compute_audio_level_rfc6464(&[]), (127, false));

        // Loud 16-bit PCM signal (~ -6 dBov) -> voice = true, level < 20.
        let mut loud_pcm = Vec::with_capacity(64);
        for _ in 0..32 {
            loud_pcm.extend_from_slice(&16_384i16.to_le_bytes());
        }
        let (lvl, voice) = compute_audio_level_rfc6464(&loud_pcm);
        assert!(voice, "loud PCM should set voice=true (got level={lvl})");
        assert!(lvl <= 10, "expected ~6 dBov, got {lvl}");

        // Non-zero text/Opus payload also yields active speech level.
        let (lvl_text, voice_text) = compute_audio_level_rfc6464(b"hello-active-speaker");
        assert!(voice_text);
        assert!(lvl_text < VOICE_ACTIVITY_THRESHOLD_DBOV);
    }
}
