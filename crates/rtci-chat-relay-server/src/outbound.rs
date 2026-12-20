//! The bounded outbound queue of one client WebSocket (RCP-001 §10.6, MUST-093).
//!
//! Every frame the relay sends a client goes through this queue. It holds at most
//! [`OUTBOUND_QUEUE_FRAMES`] data frames; a frame offered to a full queue is dropped (the
//! sender of a `message`, `gossip` or `presence` frame had no delivery guarantee), and a
//! socket that has had [`OUTBOUND_DROPS_BEFORE_CLOSE`] frames dropped in a row without
//! draining anything is closed (code 1008): a client that holds its socket open but does not
//! read it would otherwise make the relay buffer without bound. Close and error frames go on
//! a separate control lane that the writer drains first, so a close is never stuck behind
//! data.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub use axum::extract::ws::{CloseFrame, Message};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc};

/// Data frames one socket's queue holds.
pub const OUTBOUND_QUEUE_FRAMES: usize = 256;
/// Control frames (close, error) the control lane holds.
pub const OUTBOUND_CONTROL_FRAMES: usize = 4;
/// Consecutive dropped frames after which the socket is closed.
pub const OUTBOUND_DROPS_BEFORE_CLOSE: u32 = 32;
/// Minimum free queue slots reserved for keyframes and control/signaling frames before
/// non-keyframe SFU delta packets are shed gracefully.
pub const MEDIA_DELTA_MIN_HEADROOM: usize = OUTBOUND_QUEUE_FRAMES / 4;

/// Why a frame was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The queue is full: the frame is dropped, the socket stays (for now).
    Dropped,
    /// The writer is gone: the socket is closed.
    Closed,
}

/// The sending half: cheap to clone, one per socket, held by the registry.
#[derive(Clone)]
pub struct Outbound {
    data: mpsc::Sender<Message>,
    control: mpsc::Sender<Message>,
    consecutive_drops: Arc<AtomicU32>,
    media_drops: Arc<AtomicU64>,
    overflowed: Arc<Notify>,
}

/// The receiving half: the socket's writer task drains it.
pub struct OutboundRx {
    data: mpsc::Receiver<Message>,
    control: mpsc::Receiver<Message>,
}

impl Outbound {
    /// A queue for one socket.
    pub fn channel() -> (Outbound, OutboundRx) {
        let (data_tx, data_rx) = mpsc::channel(OUTBOUND_QUEUE_FRAMES);
        let (control_tx, control_rx) = mpsc::channel(OUTBOUND_CONTROL_FRAMES);
        (
            Outbound {
                data: data_tx,
                control: control_tx,
                consecutive_drops: Arc::new(AtomicU32::new(0)),
                media_drops: Arc::new(AtomicU64::new(0)),
                overflowed: Arc::new(Notify::new()),
            },
            OutboundRx {
                data: data_rx,
                control: control_rx,
            },
        )
    }

    /// Queue a data frame. A full queue drops it and counts the drop; the
    /// [`OUTBOUND_DROPS_BEFORE_CLOSE`]th drop in a row wakes [`Self::overflowed`].
    pub fn send(&self, msg: Message) -> Result<(), SendError> {
        match self.data.try_send(msg) {
            Ok(()) => {
                self.consecutive_drops.store(0, Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                let drops = self.consecutive_drops.fetch_add(1, Ordering::Relaxed) + 1;
                if drops >= OUTBOUND_DROPS_BEFORE_CLOSE {
                    self.overflowed.notify_one();
                }
                Err(SendError::Dropped)
            }
            Err(TrySendError::Closed(_)) => Err(SendError::Closed),
        }
    }

    /// Queue an SFU media frame without closing slow viewers on backpressure (no WS-1008 kick).
    ///
    /// Non-keyframe delta packets are shed early once free capacity drops below
    /// [`MEDIA_DELTA_MIN_HEADROOM`], preserving queue headroom for keyframes and signaling frames.
    /// Callers observing [`SendError::Dropped`] should down-switch the subscriber's simulcast/SVC
    /// layer via `update_subscriber_bwe`.
    pub fn send_media(&self, msg: Message, is_keyframe: bool) -> Result<(), SendError> {
        if self.data.is_closed() {
            return Err(SendError::Closed);
        }
        if !is_keyframe && self.data.capacity() < MEDIA_DELTA_MIN_HEADROOM {
            self.media_drops.fetch_add(1, Ordering::Relaxed);
            return Err(SendError::Dropped);
        }
        match self.data.try_send(msg) {
            Ok(()) => {
                self.consecutive_drops.store(0, Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                self.media_drops.fetch_add(1, Ordering::Relaxed);
                Err(SendError::Dropped)
            }
            Err(TrySendError::Closed(_)) => Err(SendError::Closed),
        }
    }

    /// Total SFU media frames shed gracefully under viewer backpressure.
    pub fn media_drops(&self) -> u64 {
        self.media_drops.load(Ordering::Relaxed)
    }

    /// Approximate number of data frames currently queued for this socket.
    pub fn queue_depth(&self) -> usize {
        OUTBOUND_QUEUE_FRAMES.saturating_sub(self.data.capacity())
    }

    /// Queue a control frame (close, error): never behind data.
    pub fn control(&self, msg: Message) -> Result<(), SendError> {
        match self.control.try_send(msg) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(SendError::Dropped),
            Err(TrySendError::Closed(_)) => Err(SendError::Closed),
        }
    }

    /// Resolves once the socket has dropped [`OUTBOUND_DROPS_BEFORE_CLOSE`] frames in a row:
    /// the owner closes it.
    pub async fn overflowed(&self) {
        self.overflowed.notified().await;
    }

    /// Frames dropped since the last frame that was queued.
    pub fn consecutive_drops(&self) -> u32 {
        self.consecutive_drops.load(Ordering::Relaxed)
    }
}

impl OutboundRx {
    /// The next frame to write: a control frame when one is queued, else the next data
    /// frame. `None` once every sender is gone and both lanes are drained.
    pub async fn recv(&mut self) -> Option<Message> {
        if let Ok(msg) = self.control.try_recv() {
            return Some(msg);
        }
        tokio::select! {
            biased;
            control = self.control.recv() => match control {
                Some(msg) => Some(msg),
                // The control lane is closed (every sender dropped): drain the data lane.
                None => self.data.recv().await,
            },
            data = self.data.recv() => data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn text(i: usize) -> Message {
        Message::Text(format!("{i}").into())
    }

    #[tokio::test]
    async fn a_full_queue_drops_frames_and_a_run_of_drops_closes_the_socket() {
        let (tx, mut rx) = Outbound::channel();
        for i in 0..OUTBOUND_QUEUE_FRAMES {
            assert_eq!(tx.send(text(i)), Ok(()), "frame {i} fits");
        }
        // Nobody reads: the next frames are dropped, the socket is not closed yet...
        for i in 0..OUTBOUND_DROPS_BEFORE_CLOSE - 1 {
            assert_eq!(tx.send(text(1_000 + i as usize)), Err(SendError::Dropped));
            assert!(
                tokio::time::timeout(Duration::from_millis(10), tx.overflowed())
                    .await
                    .is_err(),
                "not closed after {} drops",
                i + 1
            );
        }
        assert_eq!(tx.consecutive_drops(), OUTBOUND_DROPS_BEFORE_CLOSE - 1);
        // ... until the run reaches the limit.
        assert_eq!(tx.send(text(2_000)), Err(SendError::Dropped));
        tokio::time::timeout(Duration::from_millis(100), tx.overflowed())
            .await
            .expect("the socket is to be closed");
        // The close frame goes on the control lane and comes out before the queued data.
        tx.control(Message::Close(None)).unwrap();
        assert!(matches!(rx.recv().await, Some(Message::Close(None))));
        assert!(matches!(rx.recv().await, Some(Message::Text(t)) if t == "0"));
        // Memory is bounded by construction: the dropped frames were never stored.
        let mut queued = 1;
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(10), rx.recv()).await {
            queued += 1;
        }
        assert_eq!(queued, OUTBOUND_QUEUE_FRAMES);
    }

    #[tokio::test]
    async fn draining_resets_the_run_of_drops() {
        let (tx, mut rx) = Outbound::channel();
        for i in 0..OUTBOUND_QUEUE_FRAMES {
            tx.send(text(i)).unwrap();
        }
        for i in 0..OUTBOUND_DROPS_BEFORE_CLOSE - 1 {
            assert_eq!(tx.send(text(i as usize)), Err(SendError::Dropped));
        }
        // The client reads one frame: a frame fits again and the run starts over.
        assert!(rx.recv().await.is_some());
        assert_eq!(tx.send(text(7)), Ok(()));
        assert_eq!(tx.consecutive_drops(), 0);
        assert_eq!(tx.send(text(8)), Err(SendError::Dropped));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), tx.overflowed())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_closed_writer_is_reported_as_closed() {
        let (tx, rx) = Outbound::channel();
        drop(rx);
        assert_eq!(tx.send(text(0)), Err(SendError::Closed));
        assert_eq!(tx.send_media(text(0), true), Err(SendError::Closed));
        assert_eq!(tx.control(Message::Close(None)), Err(SendError::Closed));
    }

    #[tokio::test]
    async fn slow_media_viewer_drops_deltas_without_triggering_1008_overflow() {
        let (tx, _rx) = Outbound::channel();
        // Fill queue past delta headroom threshold.
        let fill_to = OUTBOUND_QUEUE_FRAMES - MEDIA_DELTA_MIN_HEADROOM + 1;
        for i in 0..fill_to {
            assert_eq!(tx.send_media(text(i), true), Ok(()));
        }
        // Shed many non-keyframe deltas — must NEVER trigger WS 1008 overflowed().
        for i in 0..(OUTBOUND_DROPS_BEFORE_CLOSE * 4) {
            assert_eq!(
                tx.send_media(text(10_000 + i as usize), false),
                Err(SendError::Dropped)
            );
        }
        // Keyframes still fit in the reserved headroom!
        assert_eq!(tx.send_media(text(99_999), true), Ok(()));
        assert!(tx.media_drops() >= u64::from(OUTBOUND_DROPS_BEFORE_CLOSE * 4));
        assert_eq!(tx.consecutive_drops(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), tx.overflowed())
                .await
                .is_err(),
            "slow SFU viewer must NOT be kicked with WS 1008"
        );
    }
}
