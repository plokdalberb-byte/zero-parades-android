use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use parking_lot::Mutex;

use crate::ImportSymbol;

// COM / WASAPI standard GUIDs (little-endian struct bytes)
const CLSID_MMDEVICE_ENUMERATOR: [u8; 16] = [
    0x95, 0x03, 0xDE, 0xBC, 0x2F, 0xE5, 0x7C, 0x46, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E,
];
const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const IID_MMDEVICE_ENUMERATOR: [u8; 16] = [
    0xD2, 0x64, 0x56, 0xA9, 0x14, 0x96, 0x35, 0x4F, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6,
];
const IID_MMDEVICE_COLLECTION: [u8; 16] = [
    0x1A, 0xA7, 0xDD, 0x0B, 0x2D, 0xE7, 0x2B, 0x40, 0x98, 0x2F, 0xA9, 0x77, 0x15, 0x1A, 0xCE, 0xA2,
];
const IID_MMDEVICE: [u8; 16] = [
    0xA2, 0x63, 0x66, 0xD6, 0x10, 0xCA, 0x73, 0x4E, 0xAA, 0x3F, 0xE4, 0xC4, 0xFD, 0x61, 0x24, 0x04,
];
const IID_IPROPERTY_STORE: [u8; 16] = [
    0xEB, 0x8E, 0x6D, 0x88, 0xF2, 0x8C, 0x46, 0x44, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99,
];
const IID_IAUDIO_CLIENT: [u8; 16] = [
    0x4C, 0xAD, 0xB9, 0x1C, 0xFA, 0xDB, 0x32, 0x4C, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2,
];
const IID_IAUDIO_RENDER_CLIENT: [u8; 16] = [
    0xFC, 0xAC, 0x94, 0xF2, 0x46, 0x31, 0x83, 0x44, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2,
];
const IID_IAUDIO_CLOCK: [u8; 16] = [
    0x4F, 0x31, 0x63, 0xCD, 0xBA, 0x3F, 0x1B, 0x4A, 0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7,
];
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: [u8; 16] = [
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

const S_OK: u64 = 0;
const S_FALSE: u64 = 1;
const E_NOINTERFACE: u64 = 0x8000_4002;
const REGDB_E_CLASSNOTREG: u64 = 0x8004_0154;
const E_NOTFOUND: u64 = 0x8007_0490;

#[derive(Default)]
struct ClientConfig {
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    block_align: u16,
    is_float: bool,
    buffer_frames: u32,
    render_buf_va: u64,
    render_buf_cap: usize,
    event_handle: u64,
    frames_written: u64,
}

pub struct WasapiComHost {
    enumerator_obj: Mutex<u64>,
    collection_obj: Mutex<u64>,
    device_obj: Mutex<u64>,
    propstore_obj: Mutex<u64>,
    audio_client_obj: Mutex<u64>,
    render_client_obj: Mutex<u64>,
    audio_clock_obj: Mutex<u64>,
    client_cfg: Mutex<ClientConfig>,
    ticker_running: Arc<AtomicBool>,
    pub total_audio_pushes: AtomicU64,
}

impl WasapiComHost {
    pub fn new() -> Self {
        Self {
            enumerator_obj: Mutex::new(0),
            collection_obj: Mutex::new(0),
            device_obj: Mutex::new(0),
            propstore_obj: Mutex::new(0),
            audio_client_obj: Mutex::new(0),
            render_client_obj: Mutex::new(0),
            audio_clock_obj: Mutex::new(0),
            client_cfg: Mutex::new(ClientConfig {
                sample_rate: 48000,
                channels: 2,
                bits_per_sample: 32,
                block_align: 8,
                is_float: true,
                buffer_frames: 2048,
                ..Default::default()
            }),
            ticker_running: Arc::new(AtomicBool::new(false)),
            total_audio_pushes: AtomicU64::new(0),
        }
    }
}

pub fn read_guid(ptr: u64) -> Option<[u8; 16]> {
    if ptr < 0x10000 {
        return None;
    }
    let mut g = [0u8; 16];
    unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, g.as_mut_ptr(), 16) };
    Some(g)
}

pub fn format_guid(g: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes(g[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(g[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(g[6..8].try_into().unwrap());
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

fn alloc_com_obj<F>(slot: &Mutex<u64>, methods: &[&str], rt: &crate::Win32Runtime, heap_alloc: &F) -> u64
where
    F: Fn(usize) -> u64,
{
    let mut guard = slot.lock();
    if *guard != 0 {
        return *guard;
    }
    let vtable = heap_alloc(methods.len() * 8);
    for (idx, name) in methods.iter().enumerate() {
        let va = rt.resolve_or_register("wasapi_com.dll", &ImportSymbol::Name((*name).to_string()));
        unsafe { *((vtable + (idx * 8) as u64) as *mut u64) = va };
    }
    let obj = heap_alloc(16);
    unsafe { *(obj as *mut u64) = vtable };
    *guard = obj;
    obj
}

fn write_mix_format(dst: u64) {
    unsafe {
        core::ptr::write_bytes(dst as *mut u8, 0, 40);
        *(dst as *mut u16) = 0xFFFE; // WAVE_FORMAT_EXTENSIBLE
        *((dst + 2) as *mut u16) = 2; // nChannels
        *((dst + 4) as *mut u32) = 48000; // nSamplesPerSec
        *((dst + 8) as *mut u32) = 48000 * 8; // nAvgBytesPerSec
        *((dst + 12) as *mut u16) = 8; // nBlockAlign
        *((dst + 14) as *mut u16) = 32; // wBitsPerSample
        *((dst + 16) as *mut u16) = 22; // cbSize
        *((dst + 18) as *mut u16) = 32; // wValidBitsPerSample
        *((dst + 20) as *mut u32) = 3; // SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT
        core::ptr::copy_nonoverlapping(KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.as_ptr(), (dst + 24) as *mut u8, 16);
    }
}

impl crate::Win32Runtime {
    pub fn handle_cocreateinstance(&self, rclsid: u64, riid: u64, ppv: u64) -> u64 {
        let Some(clsid) = read_guid(rclsid) else {
            return REGDB_E_CLASSNOTREG;
        };
        if clsid == CLSID_MMDEVICE_ENUMERATOR {
            let enum_obj = self.wasapi_enumerator_obj();
            if ppv != 0 {
                unsafe { *(ppv as *mut u64) = enum_obj };
            }
            self.log_msg(&format!(
                "[wasapi] CoCreateInstance(MMDeviceEnumerator, riid={}) -> S_OK (obj=0x{:X})",
                read_guid(riid).map(|g| format_guid(&g)).unwrap_or_default(),
                enum_obj
            ));
            S_OK
        } else {
            REGDB_E_CLASSNOTREG
        }
    }

    fn wasapi_enumerator_obj(&self) -> u64 {
        alloc_com_obj(
            &self.wasapi.enumerator_obj,
            &[
                "Wasapi::Enum_QI",
                "Wasapi::AddRef",
                "Wasapi::Release",
                "Wasapi::EnumAudioEndpoints",
                "Wasapi::GetDefaultAudioEndpoint",
                "Wasapi::GetDevice",
                "Wasapi::RegisterEndpointNotificationCallback",
                "Wasapi::UnregisterEndpointNotificationCallback",
            ],
            self,
            &|sz| self.heap_alloc(sz, true),
        )
    }

    fn wasapi_collection_obj(&self) -> u64 {
        alloc_com_obj(
            &self.wasapi.collection_obj,
            &[
                "Wasapi::Col_QI",
                "Wasapi::AddRef",
                "Wasapi::Release",
                "Wasapi::ColGetCount",
                "Wasapi::ColItem",
            ],
            self,
            &|sz| self.heap_alloc(sz, true),
        )
    }

    fn wasapi_device_obj(&self) -> u64 {
        alloc_com_obj(
            &self.wasapi.device_obj,
            &[
                "Wasapi::Dev_QI",
                "Wasapi::AddRef",
                "Wasapi::Release",
                "Wasapi::DevActivate",
                "Wasapi::DevOpenPropertyStore",
                "Wasapi::DevGetId",
                "Wasapi::DevGetState",
            ],
            self,
            &|sz| self.heap_alloc(sz, true),
        )
    }

    fn wasapi_propstore_obj(&self) -> u64 {
        alloc_com_obj(
            &self.wasapi.propstore_obj,
            &[
                "Wasapi::Prop_QI",
                "Wasapi::AddRef",
                "Wasapi::Release",
                "Wasapi::PropGetCount",
                "Wasapi::PropGetAt",
                "Wasapi::PropGetValue",
                "Wasapi::PropSetValue",
                "Wasapi::PropCommit",
            ],
            self,
            &|sz| self.heap_alloc(sz, true),
        )
    }

    fn wasapi_audio_client_obj(&self) -> u64 {
        alloc_com_obj(
            &self.wasapi.audio_client_obj,
            &[
                "Wasapi::AC_QI",
                "Wasapi::AddRef",
                "Wasapi::Release",
                "Wasapi::ACInitialize",
                "Wasapi::ACGetBufferSize",
                "Wasapi::ACGetStreamLatency",
                "Wasapi::ACGetCurrentPadding",
                "Wasapi::ACIsFormatSupported",
                "Wasapi::ACGetMixFormat",
                "Wasapi::ACGetDevicePeriod",
                "Wasapi::ACStart",
                "Wasapi::ACStop",
                "Wasapi::ACReset",
                "Wasapi::ACSetEventHandle",
                "Wasapi::ACGetService",
            ],
            self,
            &|sz| self.heap_alloc(sz, true),
        )
    }

    fn wasapi_render_client_obj(&self) -> u64 {
        alloc_com_obj(
            &self.wasapi.render_client_obj,
            &[
                "Wasapi::RC_QI",
                "Wasapi::AddRef",
                "Wasapi::Release",
                "Wasapi::RCGetBuffer",
                "Wasapi::RCReleaseBuffer",
            ],
            self,
            &|sz| self.heap_alloc(sz, true),
        )
    }

    fn wasapi_clock_obj(&self) -> u64 {
        alloc_com_obj(
            &self.wasapi.audio_clock_obj,
            &[
                "Wasapi::Clk_QI",
                "Wasapi::AddRef",
                "Wasapi::Release",
                "Wasapi::ClkGetFrequency",
                "Wasapi::ClkGetPosition",
                "Wasapi::ClkGetCharacteristics",
            ],
            self,
            &|sz| self.heap_alloc(sz, true),
        )
    }

    pub fn dispatch_wasapi_com(
        &self,
        method: &str,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        s0: u64,
        s1: u64,
        s2: u64,
    ) -> u64 {
        match method {
            "Wasapi::AddRef" => 2,
            "Wasapi::Release" => 1,
            "Wasapi::Enum_QI" => {
                if let Some(g) = read_guid(a1) {
                    if g == IID_IUNKNOWN || g == IID_MMDEVICE_ENUMERATOR {
                        if a2 != 0 { unsafe { *(a2 as *mut u64) = a0 }; }
                        return S_OK;
                    }
                }
                E_NOINTERFACE
            }
            "Wasapi::Col_QI" => {
                if let Some(g) = read_guid(a1) {
                    if g == IID_IUNKNOWN || g == IID_MMDEVICE_COLLECTION {
                        if a2 != 0 { unsafe { *(a2 as *mut u64) = a0 }; }
                        return S_OK;
                    }
                }
                E_NOINTERFACE
            }
            "Wasapi::Dev_QI" => {
                if let Some(g) = read_guid(a1) {
                    if g == IID_IUNKNOWN || g == IID_MMDEVICE {
                        if a2 != 0 { unsafe { *(a2 as *mut u64) = a0 }; }
                        return S_OK;
                    }
                }
                E_NOINTERFACE
            }
            "Wasapi::Prop_QI" => {
                if let Some(g) = read_guid(a1) {
                    if g == IID_IUNKNOWN || g == IID_IPROPERTY_STORE {
                        if a2 != 0 { unsafe { *(a2 as *mut u64) = a0 }; }
                        return S_OK;
                    }
                }
                E_NOINTERFACE
            }
            "Wasapi::AC_QI" => {
                if let Some(g) = read_guid(a1) {
                    if g == IID_IUNKNOWN || g == IID_IAUDIO_CLIENT {
                        if a2 != 0 { unsafe { *(a2 as *mut u64) = a0 }; }
                        return S_OK;
                    }
                }
                E_NOINTERFACE
            }
            "Wasapi::RC_QI" => {
                if let Some(g) = read_guid(a1) {
                    if g == IID_IUNKNOWN || g == IID_IAUDIO_RENDER_CLIENT {
                        if a2 != 0 { unsafe { *(a2 as *mut u64) = a0 }; }
                        return S_OK;
                    }
                }
                E_NOINTERFACE
            }
            "Wasapi::Clk_QI" => {
                if let Some(g) = read_guid(a1) {
                    if g == IID_IUNKNOWN || g == IID_IAUDIO_CLOCK {
                        if a2 != 0 { unsafe { *(a2 as *mut u64) = a0 }; }
                        return S_OK;
                    }
                }
                E_NOINTERFACE
            }

            // IMMDeviceEnumerator
            "Wasapi::EnumAudioEndpoints" => {
                let flow = a1 as u32;
                let col = self.wasapi_collection_obj();
                if a3 != 0 { unsafe { *(a3 as *mut u64) = col }; }
                let _ = flow;
                S_OK
            }
            "Wasapi::GetDefaultAudioEndpoint" => {
                let flow = a1 as u32;
                if flow == 1 {
                    return E_NOTFOUND; // eCapture -> no microphone attached
                }
                let dev = self.wasapi_device_obj();
                if a3 != 0 { unsafe { *(a3 as *mut u64) = dev }; }
                S_OK
            }
            "Wasapi::GetDevice" => {
                let dev = self.wasapi_device_obj();
                if a2 != 0 { unsafe { *(a2 as *mut u64) = dev }; }
                S_OK
            }
            "Wasapi::RegisterEndpointNotificationCallback"
            | "Wasapi::UnregisterEndpointNotificationCallback" => S_OK,

            // IMMDeviceCollection
            "Wasapi::ColGetCount" => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 1 }; }
                S_OK
            }
            "Wasapi::ColItem" => {
                if (a1 as u32) == 0 && a2 != 0 {
                    unsafe { *(a2 as *mut u64) = self.wasapi_device_obj() };
                    S_OK
                } else {
                    0x8007_0057 // E_INVALIDARG
                }
            }

            // IMMDevice
            "Wasapi::DevActivate" => {
                let Some(iid) = read_guid(a1) else {
                    return E_NOINTERFACE;
                };
                if iid == IID_IAUDIO_CLIENT {
                    let ac = self.wasapi_audio_client_obj();
                    if s0 != 0 { unsafe { *(s0 as *mut u64) = ac }; }
                    S_OK
                } else if iid == IID_IPROPERTY_STORE {
                    let ps = self.wasapi_propstore_obj();
                    if s0 != 0 { unsafe { *(s0 as *mut u64) = ps }; }
                    S_OK
                } else {
                    self.log_msg(&format!("[wasapi] IMMDevice::Activate unsupported IID {}", format_guid(&iid)));
                    E_NOINTERFACE
                }
            }
            "Wasapi::DevOpenPropertyStore" => {
                if a2 != 0 { unsafe { *(a2 as *mut u64) = self.wasapi_propstore_obj() }; }
                S_OK
            }
            "Wasapi::DevGetId" => {
                if a1 != 0 {
                    let id_str = "{0.0.0.00000000}.{poco-x8-pro-audio}";
                    let units: Vec<u16> = id_str.encode_utf16().chain(core::iter::once(0)).collect();
                    let mem = self.heap_alloc(units.len() * 2, true);
                    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), mem as *mut u16, units.len()) };
                    unsafe { *(a1 as *mut u64) = mem };
                }
                S_OK
            }
            "Wasapi::DevGetState" => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 1 }; } // DEVICE_STATE_ACTIVE
                S_OK
            }

            // IPropertyStore
            "Wasapi::PropGetCount" => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 1 }; }
                S_OK
            }
            "Wasapi::PropGetAt" => 0x8000_4005, // E_FAIL
            "Wasapi::PropGetValue" => {
                if a2 != 0 {
                    let name = "POCO X8 Pro Speakers";
                    let units: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
                    let mem = self.heap_alloc(units.len() * 2, true);
                    unsafe {
                        core::ptr::copy_nonoverlapping(units.as_ptr(), mem as *mut u16, units.len());
                        core::ptr::write_bytes(a2 as *mut u8, 0, 24);
                        *(a2 as *mut u16) = 31; // VT_LPWSTR
                        *((a2 + 8) as *mut u64) = mem;
                    }
                }
                S_OK
            }
            "Wasapi::PropSetValue" | "Wasapi::PropCommit" => S_OK,

            // IAudioClient
            "Wasapi::ACInitialize" => {
                // a0=this, a1=ShareMode, a2=StreamFlags, a3=hnsBufferDuration, s0=hnsPeriodicity, s1=pFormat
                let hns_dur = a3;
                let p_fmt = s1;
                let mut sr = 48000u32;
                let mut ch = 2u16;
                let mut bps = 32u16;
                let mut ba = 8u16;
                let mut is_float = true;
                if p_fmt != 0 {
                    let tag = unsafe { *(p_fmt as *const u16) };
                    ch = unsafe { *((p_fmt + 2) as *const u16) }.max(1);
                    sr = unsafe { *((p_fmt + 4) as *const u32) }.max(8000);
                    ba = unsafe { *((p_fmt + 12) as *const u16) }.max(ch * 2);
                    bps = unsafe { *((p_fmt + 14) as *const u16) }.max(16);
                    if tag == 1 {
                        is_float = false;
                    } else if tag == 3 {
                        is_float = true;
                    } else if tag == 0xFFFE {
                        if let Some(sub) = read_guid(p_fmt + 24) {
                            is_float = sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
                        }
                    }
                }
                let buf_frames = if hns_dur > 0 {
                    ((hns_dur * sr as u64) / 10_000_000).clamp(480, 16384) as u32
                } else {
                    2048
                };
                let byte_cap = (buf_frames as usize) * (ba as usize);
                let buf_va = self.heap_alloc(byte_cap.max(4096), true);
                {
                    let mut cfg = self.wasapi.client_cfg.lock();
                    cfg.sample_rate = sr;
                    cfg.channels = ch;
                    cfg.bits_per_sample = bps;
                    cfg.block_align = ba;
                    cfg.is_float = is_float;
                    cfg.buffer_frames = buf_frames;
                    cfg.render_buf_va = buf_va;
                    cfg.render_buf_cap = byte_cap.max(4096);
                }
                self.log_msg(&format!(
                    "[wasapi] IAudioClient::Initialize(rate={}Hz, ch={}, {}bit, float={}, buf={} frames, flags=0x{:X})",
                    sr, ch, bps, is_float, buf_frames, a2
                ));
                let _ = s0;
                let _ = s2;
                S_OK
            }
            "Wasapi::ACGetBufferSize" => {
                let sz = self.wasapi.client_cfg.lock().buffer_frames.max(480);
                if a1 != 0 { unsafe { *(a1 as *mut u32) = sz }; }
                S_OK
            }
            "Wasapi::ACGetStreamLatency" => {
                if a1 != 0 { unsafe { *(a1 as *mut i64) = 100_000 }; } // 10ms
                S_OK
            }
            "Wasapi::ACGetCurrentPadding" => {
                // Report TRUE queued padding so FMOD gets natural real-time backpressure instead of spinning at 100% CPU!
                let buf_frames = self.wasapi.client_cfg.lock().buffer_frames.max(960);
                let q = self.audio.queued_frames() as u32;
                let pad = q.min(buf_frames);
                if a1 != 0 { unsafe { *(a1 as *mut u32) = pad }; }
                S_OK
            }
            "Wasapi::ACIsFormatSupported" => {
                // a2 = pFormat, a3 = ppClosestMatch
                if a2 != 0 {
                    let sr = unsafe { *((a2 + 4) as *const u32) };
                    let ch = unsafe { *((a2 + 2) as *const u16) };
                    if sr == 48000 && ch == 2 {
                        return S_OK;
                    }
                }
                if a3 != 0 {
                    let fmt = self.heap_alloc(40, true);
                    write_mix_format(fmt);
                    unsafe { *(a3 as *mut u64) = fmt };
                    return S_FALSE;
                }
                S_OK
            }
            "Wasapi::ACGetMixFormat" => {
                if a1 != 0 {
                    let fmt = self.heap_alloc(40, true);
                    write_mix_format(fmt);
                    unsafe { *(a1 as *mut u64) = fmt };
                }
                S_OK
            }
            "Wasapi::ACGetDevicePeriod" => {
                if a1 != 0 { unsafe { *(a1 as *mut i64) = 100_000 }; } // 10ms
                if a2 != 0 { unsafe { *(a2 as *mut i64) = 30_000 }; }  // 3ms
                S_OK
            }
            "Wasapi::ACStart" => {
                self.audio.started.store(true, Ordering::Release);
                let ev = self.wasapi.client_cfg.lock().event_handle;
                if ev != 0 && !self.wasapi.ticker_running.swap(true, Ordering::SeqCst) {
                    let sync = self.sync.clone();
                    let running = self.wasapi.ticker_running.clone();
                    let ev_copy = ev;
                    let _ = std::thread::Builder::new()
                        .name("zp-wasapi-tick".into())
                        .spawn(move || {
                            while running.load(Ordering::Relaxed) {
                                sync.set_event(ev_copy);
                                std::thread::sleep(std::time::Duration::from_millis(10));
                            }
                        });
                }
                self.log_msg("[wasapi] IAudioClient::Start -> streaming audio to Android AudioTrack");
                S_OK
            }
            "Wasapi::ACStop" => {
                self.audio.started.store(false, Ordering::Release);
                self.wasapi.ticker_running.store(false, Ordering::SeqCst);
                S_OK
            }
            "Wasapi::ACReset" => S_OK,
            "Wasapi::ACSetEventHandle" => {
                self.wasapi.client_cfg.lock().event_handle = a1;
                S_OK
            }
            "Wasapi::ACGetService" => {
                let Some(iid) = read_guid(a1) else {
                    return E_NOINTERFACE;
                };
                if iid == IID_IAUDIO_RENDER_CLIENT {
                    if a2 != 0 { unsafe { *(a2 as *mut u64) = self.wasapi_render_client_obj() }; }
                    S_OK
                } else if iid == IID_IAUDIO_CLOCK {
                    if a2 != 0 { unsafe { *(a2 as *mut u64) = self.wasapi_clock_obj() }; }
                    S_OK
                } else {
                    E_NOINTERFACE
                }
            }

            // IAudioRenderClient
            "Wasapi::RCGetBuffer" => {
                let req_frames = a1 as u32;
                let mut cfg = self.wasapi.client_cfg.lock();
                let need = (req_frames as usize) * (cfg.block_align.max(4) as usize);
                if need > cfg.render_buf_cap || cfg.render_buf_va == 0 {
                    let new_cap = need.max(4096);
                    cfg.render_buf_va = self.heap_alloc(new_cap, true);
                    cfg.render_buf_cap = new_cap;
                }
                if cfg.render_buf_va != 0 && need > 0 {
                    unsafe { core::ptr::write_bytes(cfg.render_buf_va as *mut u8, 0, need) };
                }
                if a2 != 0 { unsafe { *(a2 as *mut u64) = cfg.render_buf_va }; }
                S_OK
            }
            "Wasapi::RCReleaseBuffer" => {
                let written = a1 as u32;
                let flags = a2 as u32;
                let mut cfg = self.wasapi.client_cfg.lock();
                cfg.frames_written = cfg.frames_written.wrapping_add(written as u64);
                let src_va = cfg.render_buf_va;
                let ch = cfg.channels.max(1) as usize;
                let is_float = cfg.is_float;
                let bps = cfg.bits_per_sample;
                let ba = cfg.block_align.max(1) as usize;
                let buf_cap = cfg.render_buf_cap;
                drop(cfg);

                if written > 0 && src_va != 0 && (flags & 2) == 0 && (written as usize) * ba <= buf_cap {
                    let nframes = written as usize;
                    let pushed = if is_float && bps == 32 {
                        let floats = unsafe {
                            core::slice::from_raw_parts(src_va as *const f32, nframes * ch)
                        };
                        self.audio.push_f32_strided(floats, ch);
                        true
                    } else if !is_float && bps == 16 {
                        let ints = unsafe {
                            core::slice::from_raw_parts(src_va as *const i16, nframes * ch)
                        };
                        self.audio.push_i16_strided(ints, ch);
                        true
                    } else {
                        false
                    };
                    if pushed {
                        let pcount = self.wasapi.total_audio_pushes.fetch_add(1, Ordering::Relaxed) + 1;
                        if pcount == 1 || pcount % 5000 == 0 {
                            self.log_msg(&format!(
                                "[wasapi] Audio push #{} ({} frames -> Android AudioTrack)",
                                pcount, nframes
                            ));
                        }
                    }
                }
                S_OK
            }

            // IAudioClock
            "Wasapi::ClkGetFrequency" => {
                if a1 != 0 { unsafe { *(a1 as *mut u64) = 10_000_000 }; }
                S_OK
            }
            "Wasapi::ClkGetPosition" => {
                let cfg = self.wasapi.client_cfg.lock();
                let pos = (cfg.frames_written * 10_000_000) / (cfg.sample_rate.max(1) as u64);
                if a1 != 0 { unsafe { *(a1 as *mut u64) = pos }; }
                if a2 != 0 { unsafe { *(a2 as *mut u64) = self.sync.qpc_counter() as u64 }; }
                S_OK
            }
            "Wasapi::ClkGetCharacteristics" => {
                if a1 != 0 { unsafe { *(a1 as *mut u32) = 1 }; } // AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ
                S_OK
            }

            _ => 0x8000_4001, // E_NOTIMPL
        }
    }
}
