//! `rtci-chat-sfu`: Zero-plaintext Selective Forwarding Unit (SFU) wrapper over `rtci-sfu`
//! for RTCI Chat group voice and video calls (RCP-013).
//!
//! Wraps `rtci-sfu` (`RoomManager`, `SvcLayerRouter`, `ActiveSpeakerDetector`,
//! `BandwidthAllocator`, `CodecRewriter::DependencyDescriptor`, `cascade`) with RTCI Chat's
//! security policy:
//!
//! - Domain-separated 32-byte zero-identifying SFU room IDs (`RCP-013-MUST-017`);
//! - Deterministic CBOR Ed25519-signed [`RoomAdmissionToken`]s bound to RCP-014
//!   `DeviceCertificate`s and RCP-012 MLS `(group_id, epoch, leaf_index)` with anti-replay nonce
//!   caching and zero media keys ever sent to the SFU (`RCP-013-MUST-018`, `MUST-019`);
//! - Epoch-bound roster updates with immediate eviction of removed members (`RCP-013-MUST-020`);
//! - Strict zero-plaintext payload immutability: payload-mutating codec rewriters (`Vp8`/`Vp9`)
//!   are rejected, and SFrame-encrypted RTP payloads are forwarded byte-for-byte untouched using
//!   only cleartext RTP headers and extensions (`RCP-013-MUST-014`, `MUST-015`, `MUST-016`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod admission;
pub mod error;
pub mod room;

pub use admission::{
    ADMISSION_TOKEN_LABEL, ADMISSION_TOKEN_VERSION, AuthorizedMember, AuthorizedRoster,
    DEFAULT_ADMISSION_TOKEN_TTL_SECS, MAX_ADMISSION_NONCE_CACHE, MAX_ADMISSION_TOKEN_TTL_SECS,
    MAX_LEAF_INDEX, MAX_ROOM_PARTICIPANTS, MAX_TRACKS_PER_PARTICIPANT, ROOM_ID_LABEL,
    RoomAdmissionToken, VerifiedParticipant, derive_room_id,
};
pub use error::SfuError;
pub use room::{
    DEFAULT_PLI_COOLDOWN, ParticipantRole, RtciChatSfuManager, RtciChatSfuRoom, sframe_audio_track,
    sframe_video_track,
};

// Re-export core sans-I/O `rtci-sfu` building blocks so callers don't version-match `rtci-sfu`.
pub use rtci_sfu::bwe::{
    BandwidthAllocator, BweAllocatorConfig, TrackAllocation, TrackOffer, TrackPriority,
};
pub use rtci_sfu::cascade;
pub use rtci_sfu::dd;
pub use rtci_sfu::layers::{
    Decision, Layer, LayerPolicy, LayerRates, SubscriberLayers, SvcLayer, SvcLayerRouter, SvcTarget,
};
pub use rtci_sfu::rewrite::{CodecRewriter, StreamRewriter};
pub use rtci_sfu::room::{
    ForwardedPacket, KeyframeRequest, PublishedTrack, RoomConfig, RoomEvent, RoomManager,
};
pub use rtci_sfu::speaker::{ActiveSpeakerDetector, SpeakerChange, SpeakerConfig};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rtci::rtp;
    use rtci::rtp::extension::audio_level_extension::AudioLevelExtension;
    use rtci::shared::marshal::Marshal;
    use rtci_chat_crypto::IdentityKeyPair;
    use rtci_chat_crypto::device::{DeviceCertificate, DeviceKeyPair};
    use rtci_chat_mls::{DeviceTrustStore, MlsDevice};
    use rtci_chat_sframe::{
        AUDIO_CONTEXT_ID, GroupMediaCipher, SFrameError, SFrameSuite, VIDEO_CONTEXT_ID,
    };
    use std::time::Instant;

    const NOW: u64 = 1_796_342_400;

    /// Adversarial "logging SFU" test (`THREAT_MODEL.md §7`, `RCP-013-MUST-022`):
    /// captures every byte the SFU ever sees (admission tokens + every inbound/outbound RTP
    /// payload) across a 3-party MLS+SFrame group call and verifies:
    /// 1. Zero plaintext audio/video marker bytes appear anywhere in SFU logs;
    /// 2. Every forwarded RTP payload is bit-for-bit identical to the publisher's SFrame
    ///    ciphertext;
    /// 3. Tampered, replayed, and wrong-epoch frames are rejected at subscribers.
    #[test]
    fn adversarial_logging_sfu_observes_zero_plaintext_and_rejects_forged_replayed_wrong_epoch() {
        // 1. Provision 3 devices (Alice, Bob, Carol) and form an RCP-012 MLS group.
        let ak_a = IdentityKeyPair::from_secret_bytes(&[11; 32]);
        let dk_a = DeviceKeyPair::from_secret_bytes(&[12; 32]);
        let cert_a = DeviceCertificate::sign(&ak_a, &dk_a.public_key_bytes(), NOW);
        let dev_a = MlsDevice::new(&dk_a, &cert_a, DeviceTrustStore::new()).unwrap();

        let ak_b = IdentityKeyPair::from_secret_bytes(&[21; 32]);
        let dk_b = DeviceKeyPair::from_secret_bytes(&[22; 32]);
        let cert_b = DeviceCertificate::sign(&ak_b, &dk_b.public_key_bytes(), NOW);
        let dev_b = MlsDevice::new(&dk_b, &cert_b, DeviceTrustStore::new()).unwrap();

        let ak_c = IdentityKeyPair::from_secret_bytes(&[31; 32]);
        let dk_c = DeviceKeyPair::from_secret_bytes(&[32; 32]);
        let cert_c = DeviceCertificate::sign(&ak_c, &dk_c.public_key_bytes(), NOW);
        let dev_c = MlsDevice::new(&dk_c, &cert_c, DeviceTrustStore::new()).unwrap();

        let mut group_a = dev_a.create_group(NOW).unwrap();
        let kp_b = dev_b.generate_key_package(NOW, 86_400).unwrap();
        let kp_c = dev_c.generate_key_package(NOW, 86_400).unwrap();
        let commit1 = group_a.add_members(&[&kp_b, &kp_c], NOW + 1).unwrap();
        let welcome = commit1.welcome_bytes.as_ref().unwrap();
        let mut group_b = dev_b.join_from_welcome(welcome, NOW + 2).unwrap();
        let group_c = dev_c.join_from_welcome(welcome, NOW + 2).unwrap();

        // 2. Bind SFrame media ciphers to MLS epoch 1 (AES-256-GCM-SHA512-128).
        let mut sframe_a =
            GroupMediaCipher::from_mls_group(&group_a, SFrameSuite::Aes256GcmSha512_128).unwrap();
        let mut sframe_b =
            GroupMediaCipher::from_mls_group(&group_b, SFrameSuite::Aes256GcmSha512_128).unwrap();
        let mut sframe_c =
            GroupMediaCipher::from_mls_group(&group_c, SFrameSuite::Aes256GcmSha512_128).unwrap();

        // 3. Create SFU room with zero-secret AuthorizedRoster and admit all 3 participants.
        let room_id = derive_room_id(&group_a.group_id(), &[0xCA; 16]);
        let roster = AuthorizedRoster::from_mls_group(&group_a).unwrap();
        let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
        sfu.create_room(room_id, roster);

        let tok_a = RoomAdmissionToken::sign_for_mls_group(
            &group_a,
            &dk_a,
            &cert_a,
            room_id,
            NOW + 5,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
        )
        .unwrap();
        let tok_b = RoomAdmissionToken::sign_for_mls_group(
            &group_b,
            &dk_b,
            &cert_b,
            room_id,
            NOW + 5,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
        )
        .unwrap();
        let tok_c = RoomAdmissionToken::sign_for_mls_group(
            &group_c,
            &dk_c,
            &cert_c,
            room_id,
            NOW + 5,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
        )
        .unwrap();

        let mut sfu_captured_bytes: Vec<u8> = Vec::new();
        sfu_captured_bytes.extend_from_slice(&tok_a.to_cbor().unwrap());
        sfu_captured_bytes.extend_from_slice(&tok_b.to_cbor().unwrap());
        sfu_captured_bytes.extend_from_slice(&tok_c.to_cbor().unwrap());

        let va = sfu.admit_participant(&room_id, &tok_a, NOW + 6).unwrap();
        let vb = sfu.admit_participant(&room_id, &tok_b, NOW + 6).unwrap();
        let vc = sfu.admit_participant(&room_id, &tok_c, NOW + 6).unwrap();

        // Publish Alice's audio + video tracks; Bob and Carol subscribe.
        sfu.publish_track(
            &room_id,
            sframe_audio_track("alice-aud", &va.participant_id),
        )
        .unwrap();
        sfu.publish_track(
            &room_id,
            sframe_video_track("alice-vid", &va.participant_id, Some(3)),
        )
        .unwrap();
        sfu.subscribe(
            &room_id,
            &vb.participant_id,
            "alice-aud",
            TrackPriority::Normal,
        )
        .unwrap();
        sfu.subscribe(
            &room_id,
            &vc.participant_id,
            "alice-aud",
            TrackPriority::Normal,
        )
        .unwrap();
        sfu.subscribe(
            &room_id,
            &vb.participant_id,
            "alice-vid",
            TrackPriority::Pinned,
        )
        .unwrap();

        // 4. Alice encrypts identifiable plaintext audio & video markers with SFrame.
        let audio_marker = b"TOP_SECRET_AUDIO_PLAINTEXT_MARKER_48KHZ_OPUS";
        let video_marker = b"TOP_SECRET_VIDEO_KEYFRAME_PLAINTEXT_MARKER_AV1";
        let aud_aad = b"track=alice-aud";
        let vid_aad = b"track=alice-vid";

        let aud_ct = sframe_a
            .encrypt_frame(AUDIO_CONTEXT_ID, aud_aad, audio_marker)
            .unwrap();
        let vid_ct = sframe_a
            .encrypt_frame(VIDEO_CONTEXT_ID, vid_aad, video_marker)
            .unwrap();

        // Attach cleartext RFC 6464 AudioLevelExtension on audio RTP packet.
        let mut aud_hdr = rtp::header::Header {
            ssrc: 0x1111_2222,
            sequence_number: 1,
            timestamp: 960,
            ..Default::default()
        };
        let ext_bytes = AudioLevelExtension {
            level: 12,
            voice: true,
        }
        .marshal()
        .unwrap();
        aud_hdr.set_extension(1, ext_bytes.freeze()).unwrap();
        let aud_pkt = rtp::Packet {
            header: aud_hdr,
            payload: Bytes::from(aud_ct.clone()),
        };

        let vid_pkt = rtp::Packet {
            header: rtp::header::Header {
                ssrc: 0x3333_4444,
                sequence_number: 1,
                timestamp: 3000,
                ..Default::default()
            },
            payload: Bytes::from(vid_ct.clone()),
        };

        let t0 = Instant::now();
        let (aud_fwd, _) = sfu.ingest_rtp(&room_id, t0, "alice-aud", "", true, &aud_pkt);
        let (vid_fwd, _) = sfu.ingest_rtp(&room_id, t0, "alice-vid", "", true, &vid_pkt);
        assert_eq!(aud_fwd.len(), 2);
        assert_eq!(vid_fwd.len(), 1);

        // Active speaker detected purely from cleartext RFC 6464 header extension!
        let events = sfu.drain_events(&room_id);
        assert!(events.iter().any(|e| matches!(
            e,
            RoomEvent::ActiveSpeakerChanged { change, .. }
                if change.dominant.as_deref() == Some(va.participant_id.as_str())
        )));

        // Logging SFU records every forwarded payload and asserts bit-for-bit SFrame opacity.
        for f in aud_fwd.iter().chain(vid_fwd.iter()) {
            sfu_captured_bytes.extend_from_slice(&f.packet.payload);
        }
        for f in &aud_fwd {
            assert_eq!(f.packet.payload.as_ref(), aud_ct.as_slice());
        }
        assert_eq!(vid_fwd[0].packet.payload.as_ref(), vid_ct.as_slice());

        // ZERO plaintext marker bytes anywhere in SFU's entire capture!
        assert!(
            !sfu_captured_bytes
                .windows(audio_marker.len())
                .any(|w| w == audio_marker),
            "SFU log leaked plaintext audio!"
        );
        assert!(
            !sfu_captured_bytes
                .windows(video_marker.len())
                .any(|w| w == video_marker),
            "SFU log leaked plaintext video!"
        );
        // Also ensure no exported SFrame base key leaked into admission tokens or SFU capture.
        let base_key = group_a.export_sframe_base_key(32).unwrap();
        assert!(
            !sfu_captured_bytes
                .windows(base_key.len())
                .any(|w| w == base_key.as_slice()),
            "SFU log leaked SFrame base key!"
        );

        // Bob & Carol decrypt the SFU-forwarded payloads cleanly.
        let bob_pkt = aud_fwd
            .iter()
            .find(|f| f.subscriber_id == vb.participant_id)
            .unwrap();
        let carol_pkt = aud_fwd
            .iter()
            .find(|f| f.subscriber_id == vc.participant_id)
            .unwrap();
        assert_eq!(
            &*sframe_b
                .decrypt_frame(aud_aad, &bob_pkt.packet.payload)
                .unwrap()
                .plaintext,
            audio_marker
        );
        assert_eq!(
            &*sframe_c
                .decrypt_frame(aud_aad, &carol_pkt.packet.payload)
                .unwrap()
                .plaintext,
            audio_marker
        );
        assert_eq!(
            &*sframe_b
                .decrypt_frame(vid_aad, &vid_fwd[0].packet.payload)
                .unwrap()
                .plaintext,
            video_marker
        );

        // 5. Logging SFU replays Bob's captured audio packet -> rejected as Replayed!
        assert!(matches!(
            sframe_b.decrypt_frame(aud_aad, &bob_pkt.packet.payload),
            Err(SFrameError::Replayed { .. })
        ));

        // 6. Logging SFU flips 1 bit in a fresh encrypted frame -> AuthenticationFailed!
        let mut tampered = sframe_a
            .encrypt_frame(AUDIO_CONTEXT_ID, aud_aad, b"fresh-frame")
            .unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            sframe_b.decrypt_frame(aud_aad, &tampered),
            Err(SFrameError::AuthenticationFailed)
        ));

        // 7. Alice removes Carol (epoch 1 -> 2): SFU evicts Carol AND Carol cannot decrypt
        //    epoch-2 SFrame frames even if a compromised SFU still hands them to her!
        let rm = group_a.remove_peer(&ak_c.peer_id()).unwrap();
        group_b.process_commit(&rm.commit_bytes, NOW + 20).unwrap();
        sframe_a.advance_epoch_from_mls(&group_a).unwrap();
        sframe_b.advance_epoch_from_mls(&group_b).unwrap();
        sframe_a.retire_prior_epochs();
        sframe_b.retire_prior_epochs();

        let new_roster = AuthorizedRoster::from_mls_group(&group_a).unwrap();
        let evicted = sfu
            .update_roster(&room_id, new_roster, Instant::now())
            .unwrap();
        assert_eq!(evicted, vec![vc.participant_id.clone()]);

        // Epoch-2 frame from Alice decrypts at Bob, fails at removed Carol!
        let ep2_ct = sframe_a
            .encrypt_frame(AUDIO_CONTEXT_ID, aud_aad, b"post-removal-secret")
            .unwrap();
        assert_eq!(
            &*sframe_b.decrypt_frame(aud_aad, &ep2_ct).unwrap().plaintext,
            b"post-removal-secret"
        );
        assert!(sframe_c.decrypt_frame(aud_aad, &ep2_ct).is_err());

        // Stale epoch-1 frame from Carol is rejected by Bob after prior-epoch retirement!
        let stale_carol_ct = sframe_c
            .encrypt_frame(AUDIO_CONTEXT_ID, aud_aad, b"carol-zombie-frame")
            .unwrap();
        assert!(sframe_b.decrypt_frame(aud_aad, &stale_carol_ct).is_err());
    }

    fn make_member(
        seed: u8,
    ) -> (
        IdentityKeyPair,
        DeviceKeyPair,
        DeviceCertificate,
        AuthorizedMember,
    ) {
        let ak = IdentityKeyPair::from_secret_bytes(&[seed; 32]);
        let dk = DeviceKeyPair::from_secret_bytes(&[seed.wrapping_add(100); 32]);
        let cert = DeviceCertificate::sign(&ak, &dk.public_key_bytes(), NOW);
        let member = AuthorizedMember {
            leaf_index: u32::from(seed),
            peer_id: ak.peer_id(),
            device_id: cert.device_id(),
            device_key: dk.public_key_bytes(),
        };
        (ak, dk, cert, member)
    }

    #[test]
    fn room_level_pli_coalescing_deduplicates_across_subscribers_and_respects_cooldown() {
        let group_id = [0x42; 32];
        let room_id = derive_room_id(&group_id, &[0x11; 16]);
        let (_, dk_a, cert_a, m_a) = make_member(1);
        let (_, dk_b, cert_b, m_b) = make_member(2);
        let (_, dk_c, cert_c, m_c) = make_member(3);
        let roster = AuthorizedRoster {
            group_id,
            epoch: 1,
            members: vec![m_a, m_b, m_c],
        };

        let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
        sfu.create_room(room_id, roster);
        sfu.policy_mut(&room_id)
            .unwrap()
            .set_pli_cooldown(std::time::Duration::from_millis(500));

        let tok_a = RoomAdmissionToken::sign_with_nonce(
            room_id,
            group_id,
            1,
            1,
            &dk_a,
            &cert_a,
            NOW + 1,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            [1; 16],
        )
        .unwrap();
        let tok_b = RoomAdmissionToken::sign_with_nonce(
            room_id,
            group_id,
            1,
            2,
            &dk_b,
            &cert_b,
            NOW + 1,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            [2; 16],
        )
        .unwrap();
        let tok_c = RoomAdmissionToken::sign_with_nonce(
            room_id,
            group_id,
            1,
            3,
            &dk_c,
            &cert_c,
            NOW + 1,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            [3; 16],
        )
        .unwrap();

        let va = sfu
            .admit_participant_with_role(&room_id, &tok_a, NOW + 2, ParticipantRole::Presenter)
            .unwrap();
        let vb = sfu
            .admit_participant_with_role(&room_id, &tok_b, NOW + 2, ParticipantRole::Viewer)
            .unwrap();
        let vc = sfu
            .admit_participant_with_role(&room_id, &tok_c, NOW + 2, ParticipantRole::Viewer)
            .unwrap();

        sfu.publish_track(
            &room_id,
            sframe_video_track("vid-1", &va.participant_id, None),
        )
        .unwrap();
        sfu.subscribe(&room_id, &vb.participant_id, "vid-1", TrackPriority::Normal)
            .unwrap();
        sfu.subscribe(&room_id, &vc.participant_id, "vid-1", TrackPriority::Normal)
            .unwrap();

        let t0 = Instant::now();
        let delta_pkt = rtp::Packet {
            header: rtp::header::Header {
                ssrc: 0x3333_4444,
                sequence_number: 10,
                timestamp: 90_000,
                ..Default::default()
            },
            payload: Bytes::from_static(b"delta-frame-1"),
        };

        // First non-keyframe packet triggers a single room-coalesced PLI across both subscribers.
        let (fwd0, plis0) = sfu.ingest_rtp(&room_id, t0, "vid-1", "h", false, &delta_pkt);
        assert!(fwd0.is_empty(), "waiting for keyframe");
        assert_eq!(plis0.len(), 1);
        assert_eq!(plis0[0].publisher_id, va.participant_id);
        assert_eq!(plis0[0].track_id, "vid-1");
        assert_eq!(plis0[0].rid, "h");

        // Second delta 100 ms later (within 500 ms room cooldown) -> suppressed (0 PLIs).
        let mut delta2 = delta_pkt.clone();
        delta2.header.sequence_number = 11;
        let (_, plis1) = sfu.ingest_rtp(
            &room_id,
            t0 + std::time::Duration::from_millis(100),
            "vid-1",
            "h",
            false,
            &delta2,
        );
        assert!(
            plis1.is_empty(),
            "PLI within room cooldown must be coalesced"
        );

        // Different RID ("l") has an independent cooldown.
        assert!(
            sfu.request_keyframe(
                &room_id,
                "vid-1",
                "l",
                t0 + std::time::Duration::from_millis(100)
            )
            .is_some()
        );

        // Once 500 ms cooldown passes, PLI for ("vid-1", "h") is emitted again.
        let mut delta3 = delta_pkt.clone();
        delta3.header.sequence_number = 12;
        let (_, plis2) = sfu.ingest_rtp(
            &room_id,
            t0 + std::time::Duration::from_millis(550),
            "vid-1",
            "h",
            false,
            &delta3,
        );
        assert_eq!(plis2.len(), 1);
    }

    #[test]
    fn viewer_role_cannot_publish_and_subscription_pause_resume_controls_forwarding() {
        let group_id = [0x55; 32];
        let room_id = derive_room_id(&group_id, &[0x22; 16]);
        let (_, dk_p, cert_p, m_p) = make_member(1);
        let (_, dk_v, cert_v, m_v) = make_member(2);
        let roster = AuthorizedRoster {
            group_id,
            epoch: 1,
            members: vec![m_p, m_v],
        };

        let mut sfu = RtciChatSfuManager::new(RoomConfig::default());
        sfu.create_room(room_id, roster);

        let tok_p = RoomAdmissionToken::sign_with_nonce(
            room_id,
            group_id,
            1,
            1,
            &dk_p,
            &cert_p,
            NOW + 1,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            [4; 16],
        )
        .unwrap();
        let tok_v = RoomAdmissionToken::sign_with_nonce(
            room_id,
            group_id,
            1,
            2,
            &dk_v,
            &cert_v,
            NOW + 1,
            DEFAULT_ADMISSION_TOKEN_TTL_SECS,
            [5; 16],
        )
        .unwrap();

        let vp = sfu
            .admit_participant_with_role(&room_id, &tok_p, NOW + 2, ParticipantRole::Presenter)
            .unwrap();
        let vv = sfu
            .admit_participant_with_role(&room_id, &tok_v, NOW + 2, ParticipantRole::Viewer)
            .unwrap();

        assert_eq!(
            sfu.policy(&room_id)
                .unwrap()
                .participant_role(&vp.participant_id),
            Some(ParticipantRole::Presenter)
        );
        assert_eq!(
            sfu.policy(&room_id)
                .unwrap()
                .participant_role(&vv.participant_id),
            Some(ParticipantRole::Viewer)
        );

        // Viewer cannot publish tracks.
        let err = sfu
            .publish_track(
                &room_id,
                sframe_video_track("viewer-vid", &vv.participant_id, None),
            )
            .unwrap_err();
        assert!(matches!(err, SfuError::PublishNotAllowed(_)));

        // Presenter publishes and Viewer subscribes.
        sfu.publish_track(
            &room_id,
            sframe_video_track("presenter-vid", &vp.participant_id, None),
        )
        .unwrap();
        assert!(
            sfu.subscribe(
                &room_id,
                &vv.participant_id,
                "presenter-vid",
                TrackPriority::Normal
            )
            .unwrap()
        );

        let t0 = Instant::now();
        let kf = rtp::Packet {
            header: rtp::header::Header {
                ssrc: 0x7777_8888,
                sequence_number: 1,
                timestamp: 3000,
                ..Default::default()
            },
            payload: Bytes::from_static(b"keyframe-1"),
        };
        let (fwd, _) = sfu.ingest_rtp(&room_id, t0, "presenter-vid", "", true, &kf);
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].subscriber_id, vv.participant_id);

        // Pause offscreen tile -> no packets forwarded to viewer.
        assert!(
            sfu.pause_subscription(&room_id, &vv.participant_id, "presenter-vid")
                .unwrap()
        );
        let mut p2 = kf.clone();
        p2.header.sequence_number = 2;
        let (fwd_paused, _) = sfu.ingest_rtp(&room_id, t0, "presenter-vid", "", false, &p2);
        assert!(fwd_paused.is_empty());

        // Resume tile -> packets flow again.
        assert!(
            sfu.resume_subscription(&room_id, &vv.participant_id, "presenter-vid")
                .unwrap()
        );
        let mut p3 = kf.clone();
        p3.header.sequence_number = 3;
        let (fwd_resumed, _) = sfu.ingest_rtp(&room_id, t0, "presenter-vid", "", true, &p3);
        assert_eq!(fwd_resumed.len(), 1);
    }
}
