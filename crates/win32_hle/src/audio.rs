use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use parking_lot::Mutex;

struct PcmRing {
    buf: Box<[i16]>,
    head: usize,
    tail: usize,
    len: usize,
}

impl PcmRing {
    fn new(cap: usize) -> Self {
        Self {
            buf: vec![0i16; cap.max(1024)].into_boxed_slice(),
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    #[inline]
    fn cap(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    fn push_sample(&mut self, s: i16) {
        let cap = self.buf.len();
        if self.len == cap {
            self.head += 1;
            if self.head == cap {
                self.head = 0;
            }
            self.len -= 1;
        }
        self.buf[self.tail] = s;
        self.tail += 1;
        if self.tail == cap {
            self.tail = 0;
        }
        self.len += 1;
    }

    fn push_slice(&mut self, samples: &[i16]) {
        let cap = self.buf.len();
        let src = if samples.len() > cap {
            &samples[samples.len() - cap..]
        } else {
            samples
        };
        let overflow = (self.len + src.len()).saturating_sub(cap);
        if overflow > 0 {
            self.head = (self.head + overflow) % cap;
            self.len -= overflow;
        }
        let first = src.len().min(cap - self.tail);
        self.buf[self.tail..self.tail + first].copy_from_slice(&src[..first]);
        let rem = src.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&src[first..]);
        }
        self.tail = (self.tail + src.len()) % cap;
        self.len += src.len();
    }

    fn pull_slice(&mut self, out: &mut [i16]) -> usize {
        let n = self.len.min(out.len());
        if n == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let first = n.min(cap - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        let rem = n - first;
        if rem > 0 {
            out[first..n].copy_from_slice(&self.buf[..rem]);
        }
        self.head = (self.head + n) % cap;
        self.len -= n;
        n
    }
}

/// Fixed-capacity zero-allocation PCM ring buffer bridging Windows WASAPI
/// (`IAudioRenderClient` from FMOD Studio) to Android AudioTrack.
pub struct WasapiAudioBridge {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    ring: Mutex<PcmRing>,
    queued_samples: AtomicUsize,
    pub started: AtomicBool,
}

impl WasapiAudioBridge {
    pub fn new(sample_rate: u32, channels: u16) -> Self {
        // 250ms stereo ring cap (keeps latency crisp while preventing underruns)
        let max_samples = (sample_rate as usize) * (channels as usize) / 4;
        Self {
            sample_rate,
            channels,
            bits_per_sample: 16,
            ring: Mutex::new(PcmRing::new(max_samples)),
            queued_samples: AtomicUsize::new(0),
            started: AtomicBool::new(false),
        }
    }

    /// Guest FMOD WASAPI thread pushes interleaved f32 stereo frames directly into ring (zero heap alloc).
    pub fn push_f32_frames(&self, samples: &[f32]) {
        self.push_f32_strided(samples, 2);
    }

    pub fn push_f32_strided(&self, samples: &[f32], src_channels: usize) {
        let ch = src_channels.max(1);
        let nframes = samples.len() / ch;
        if nframes == 0 {
            return;
        }
        let mut r = self.ring.lock();
        for f in 0..nframes {
            let l = (samples[f * ch].clamp(-1.0, 1.0) * 32767.0) as i16;
            let right_val = if ch >= 2 { samples[f * ch + 1] } else { samples[f * ch] };
            let r_s = (right_val.clamp(-1.0, 1.0) * 32767.0) as i16;
            r.push_sample(l);
            r.push_sample(r_s);
        }
        self.queued_samples.store(r.len, Ordering::Release);
    }

    pub fn push_i16_strided(&self, samples: &[i16], src_channels: usize) {
        let ch = src_channels.max(1);
        let nframes = samples.len() / ch;
        if nframes == 0 {
            return;
        }
        let mut r = self.ring.lock();
        if ch == 2 {
            r.push_slice(&samples[..nframes * 2]);
        } else {
            for f in 0..nframes {
                let l = samples[f * ch];
                let r_s = if ch >= 2 { samples[f * ch + 1] } else { l };
                r.push_sample(l);
                r.push_sample(r_s);
            }
        }
        self.queued_samples.store(r.len, Ordering::Release);
    }

    pub fn push_i16_frames(&self, samples: &[i16]) {
        let mut r = self.ring.lock();
        r.push_slice(samples);
        self.queued_samples.store(r.len, Ordering::Release);
    }

    /// Android audio callback pulls interleaved i16 frames (block copy, zero-fills remainder only if short).
    pub fn pull_i16_frames(&self, out: &mut [i16]) -> usize {
        let mut r = self.ring.lock();
        let copied = r.pull_slice(out);
        self.queued_samples.store(r.len, Ordering::Release);
        drop(r);
        if copied < out.len() {
            out[copied..].fill(0);
        }
        copied
    }

    #[inline]
    pub fn queued_frames(&self) -> usize {
        self.queued_samples.load(Ordering::Acquire) / (self.channels.max(1) as usize)
    }

    #[inline]
    pub fn capacity_frames(&self) -> usize {
        self.ring.lock().cap() / (self.channels.max(1) as usize)
    }
}
