//! Error types for `rtci-chat-sfu` (RCP-013).

use rtci_chat_mls::MlsError;
use rtci_chat_protocol::ProtocolError;
use thiserror::Error;

/// Errors returned by RTCI Chat SFU admission and room-routing operations (RCP-013).
#[derive(Debug, Error)]
pub enum SfuError {
    /// Room ID or Group ID was not exactly 32 bytes (RCP-013-MUST-017, MUST-019).
    #[error("invalid 32-byte identifier length: {0}")]
    InvalidIdLength(usize),

    /// Wire token failed structural CBOR or field validation (RCP-013-MUST-018, MUST-019).
    #[error("invalid RoomAdmissionToken: {0}")]
    InvalidToken(String),

    /// Unknown or unsupported signature algorithm identifier (RCP-013-MUST-019, RCP-002-MUST-064).
    #[error("unsupported RoomAdmissionToken signature algorithm 0x{0:02x}")]
    UnsupportedAlgorithm(u8),

    /// Embedded RCP-014 `DeviceCertificate` failed verification (RCP-013-MUST-019).
    #[error("invalid DeviceCertificate: {0}")]
    InvalidDeviceCertificate(String),

    /// Ed25519 signature verification failed on `RoomAdmissionToken` (RCP-013-MUST-019).
    #[error("RoomAdmissionToken signature verification failed")]
    InvalidSignature,

    /// Token is not yet valid (`now < issued_at`, RCP-013-MUST-019).
    #[error("RoomAdmissionToken not yet valid (now={now}, issued_at={issued_at})")]
    TokenNotYetValid {
        /// Current verification timestamp (Unix seconds).
        now: u64,
        /// Token issuance timestamp (Unix seconds).
        issued_at: u64,
    },

    /// Token has expired (`now > expires_at`, RCP-013-MUST-019).
    #[error("RoomAdmissionToken expired (now={now}, expires_at={expires_at})")]
    TokenExpired {
        /// Current verification timestamp (Unix seconds).
        now: u64,
        /// Token expiry timestamp (Unix seconds).
        expires_at: u64,
    },

    /// Token TTL exceeds `MAX_ADMISSION_TOKEN_TTL_SECS` (3,600 s, RCP-013-MUST-019, MUST-021).
    #[error("RoomAdmissionToken TTL {ttl}s exceeds maximum {max}s")]
    TokenTtlExceeded {
        /// Requested token lifetime in seconds.
        ttl: u64,
        /// Maximum allowed lifetime (`3600`).
        max: u64,
    },

    /// Token `room_id` does not match the target SFU room (RCP-013-MUST-019).
    #[error("RoomAdmissionToken room_id does not match target room")]
    RoomMismatch,

    /// Token `group_id` or roster `group_id` does not match the room's MLS group (RCP-013-MUST-019).
    #[error("RoomAdmissionToken group_id does not match room's MLS group")]
    GroupMismatch,

    /// Token or roster epoch is older than the room's minimum authorized epoch (RCP-013-MUST-019,
    /// MUST-020).
    #[error("stale epoch: got {got}, minimum required {min_epoch}")]
    StaleEpoch {
        /// Supplied epoch.
        got: u64,
        /// Room's current minimum authorized epoch.
        min_epoch: u64,
    },

    /// Device `(leaf_index, peer_id, device_id, dk)` is not in the room's authorized MLS roster
    /// (RCP-013-MUST-019, MUST-020).
    #[error("device is not authorized in this room's MLS roster")]
    UnauthorizedMember,

    /// Token `nonce` was already consumed in this room (anti-replay, RCP-013-MUST-019).
    #[error("RoomAdmissionToken nonce has already been used")]
    ReplayedNonce,

    /// Participant attempted to publish or subscribe without admission.
    #[error("participant {0} has not been admitted to this room")]
    ParticipantNotAdmitted(String),

    /// Receive-only participant (`ParticipantRole::Viewer`) attempted to publish a track.
    #[error("participant {0} has viewer role and cannot publish tracks")]
    PublishNotAllowed(String),

    /// Attempted to publish an SFrame track with a payload-mutating codec rewriter (`Vp8` or
    /// `Vp9`), violating the zero-plaintext SFU invariant (RCP-013-MUST-014, MUST-015).
    #[error("forbidden payload-mutating codec rewriter {0} on SFrame-encrypted SFU track")]
    ForbiddenPayloadRewriter(&'static str),

    /// Hard resource bound exceeded (RCP-013-MUST-021, RCP-001 §10.6).
    #[error("SFU resource limit exceeded for {what}: {actual} > {max}")]
    ResourceLimitExceeded {
        /// Resource name.
        what: &'static str,
        /// Attempted count/size.
        actual: usize,
        /// Hard limit.
        max: usize,
    },

    /// Underlying protocol CBOR encoding/decoding error.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    /// Underlying MLS inspection error.
    #[error("MLS error: {0}")]
    Mls(#[from] MlsError),
}
