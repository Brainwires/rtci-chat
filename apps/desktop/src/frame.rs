//! Pictures in the form the platform draws, and the latest-frame slot between the media
//! threads and the UI. The frames themselves ([`I420Frame`]) live in `rtci-capture`.

use std::sync::{Arc, Mutex};

pub use rtci_capture::I420Frame;

/// View a tightly-packed [`I420Frame`] as an [`rtci_video::picture::I420`] for encoding.
pub fn i420_view(frame: &I420Frame) -> rtci_video::picture::I420<'_> {
    let (cw, _) = frame.chroma_dims();
    rtci_video::picture::I420 {
        width: frame.width,
        height: frame.height,
        y: frame.plane(0),
        u: frame.plane(1),
        v: frame.plane(2),
        y_stride: frame.width as usize,
        uv_stride: cw,
    }
}

/// Copy a (possibly padded-stride) decoded [`rtci_video::picture::I420`] into a tightly-packed
/// [`I420Frame`].
pub fn i420_from_picture(pic: &rtci_video::picture::I420<'_>) -> I420Frame {
    let mut out = I420Frame::new(pic.width, pic.height);
    let (w, h) = (pic.width as usize, pic.height as usize);
    let (cw, ch) = out.chroma_dims();
    let (y_dst, u_dst, v_dst) = out.planes_mut();
    for row in 0..h {
        let src = &pic.y[row * pic.y_stride..row * pic.y_stride + w];
        y_dst[row * w..row * w + w].copy_from_slice(src);
    }
    for row in 0..ch {
        let u_src = &pic.u[row * pic.uv_stride..row * pic.uv_stride + cw];
        let v_src = &pic.v[row * pic.uv_stride..row * pic.uv_stride + cw];
        u_dst[row * cw..row * cw + cw].copy_from_slice(u_src);
        v_dst[row * cw..row * cw + cw].copy_from_slice(v_src);
    }
    out
}

/// What the UI shows: the newest picture, already in the form the platform draws.
pub enum Presentable {
    /// macOS: an IOSurface-backed NV12 pixel buffer for `gpui::surface()`.
    #[cfg(target_os = "macos")]
    Surface(crate::macos::PixelBuffer),
    /// Elsewhere: BGRA pixels for a `RenderImage`.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Bgra {
        width: u32,
        height: u32,
        pixels: Vec<u8>,
    },
}

impl Presentable {
    /// Converts on the media thread, so the UI thread only uploads.
    pub fn from_frame(frame: &I420Frame, force_bgra: bool) -> Self {
        #[cfg(target_os = "macos")]
        if !force_bgra && let Some(buffer) = crate::macos::PixelBuffer::from_i420(frame) {
            return Presentable::Surface(buffer);
        }
        let _ = force_bgra;
        Presentable::Bgra {
            width: frame.width,
            height: frame.height,
            pixels: frame.to_bgra(),
        }
    }
}

#[derive(Default)]
struct SlotInner {
    latest: Option<Presentable>,
    sequence: u64,
    version: u64,
    status: String,
    width: u32,
    height: u32,
}

struct SlotShared {
    inner: Mutex<SlotInner>,
    notify: tokio::sync::Notify,
}

impl Default for SlotShared {
    fn default() -> Self {
        Self {
            inner: Mutex::default(),
            notify: tokio::sync::Notify::new(),
        }
    }
}

/// The latest-frame slot: the media thread overwrites, the UI takes. A late frame is simply
/// replaced, never queued. Wakes waiting UI tasks on new frames or status updates without
/// periodic polling.
#[derive(Clone, Default)]
pub struct FrameSlot(Arc<SlotShared>);

impl FrameSlot {
    pub fn publish(&self, frame: Presentable, width: u32, height: u32) {
        {
            let mut inner = self.0.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.latest = Some(frame);
            inner.sequence += 1;
            inner.version += 1;
            inner.width = width;
            inner.height = height;
        }
        self.0.notify.notify_waiters();
    }

    pub fn set_status(&self, status: impl Into<String>) {
        {
            let mut inner = self.0.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.status = status.into();
            inner.version += 1;
        }
        self.0.notify.notify_waiters();
    }

    /// (frames published so far, status line, last size)
    pub fn info(&self) -> (u64, String, u32, u32) {
        let inner = self.0.inner.lock().unwrap_or_else(|e| e.into_inner());
        (
            inner.sequence,
            inner.status.clone(),
            inner.width,
            inner.height,
        )
    }

    /// Monotonic update version (incremented on every frame publish or status change).
    pub fn version(&self) -> u64 {
        self.0
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .version
    }

    /// Suspend until `version()` advances past `seen_version`, returning the new version.
    pub async fn wait_for_update(&self, seen_version: u64) -> u64 {
        loop {
            let notified = self.0.notify.notified();
            {
                let v = self
                    .0
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .version;
                if v != seen_version {
                    return v;
                }
            }
            notified.await;
        }
    }

    pub fn take(&self) -> Option<Presentable> {
        self.0
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest
            .take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_slot_keeps_only_the_newest_picture() {
        let slot = FrameSlot::default();
        for n in 0..3u8 {
            slot.publish(
                Presentable::Bgra {
                    width: 1,
                    height: 1,
                    pixels: vec![n, 0, 0, 255],
                },
                1,
                1,
            );
        }
        let (sequence, ..) = slot.info();
        assert_eq!(sequence, 3);
        match slot.take() {
            Some(Presentable::Bgra { pixels, .. }) => assert_eq!(pixels[0], 2),
            _ => panic!("expected the last picture"),
        }
        assert!(slot.take().is_none());
    }
}
