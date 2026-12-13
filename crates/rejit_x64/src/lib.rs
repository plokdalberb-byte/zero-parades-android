pub mod aot;
pub mod context;
pub mod lower;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use parking_lot::{Mutex, RwLock};

pub use aot::{
    append_disk_jit_cache, read_disk_jit_cache, AotBundle, AotError, AotFuncRecord,
    AotModuleBundle, ExecArena,
};
pub use context::{
    l1_index, ExitReason, GuestContext, HostCallbacks, DEFAULT_CALLBACKS, L1_CACHE_MASK,
    L1_CACHE_SIZE, L1_MAX_TAIL_DEPTH, L1_SET_BYTES_SHIFT, L1_SET_U64S, L1_WAYS,
};
pub use lower::{
    summarize_function_regs, CalleeRegSummary, CompiledFunction, LowerError, RawFuncRegSummary,
    TargetArch, Translator,
};

#[derive(Default)]
struct FastU64Hasher(u64);

impl Hasher for FastU64Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = (h ^ (b as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
        self.0 = h;
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i >> 32);
    }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FastU64Hasher>>;

pub fn mnemonic_name(id: u32) -> String {
    iced_x86::Mnemonic::values()
        .nth(id as usize)
        .map(|m| format!("{:?}", m))
        .unwrap_or_else(|| format!("Mnemonic({})", id))
}

pub type CompiledFnPtr = extern "C" fn(*mut GuestContext) -> u64;

/// Runtime JIT + AOT execution engine managing precompiled AOT bundles, persistent disk cache,
/// lock-free write-once L1 direct-mapped code cache, and Lazy JIT fallback.
pub struct JitEngine {
    translator: Translator,
    arena: Mutex<ExecArena>,
    /// Lock-free write-once 2-way set-associative L1 table (`L1_CACHE_SIZE * 4` u64s = 16 MiB).
    /// Each 32-byte set holds `[tag0, fn_ptr0, tag1, fn_ptr1]` inside a single 64-byte cacheline.
    /// Writers are serialized under `code_cache.write()`, storing `fn_ptr` (Release) before `tag` (Release).
    /// Generated ARM64 code probes way 0 then way 1 (Acquire) -> `BLR`.
    l1_table: Box<[AtomicU64]>,
    /// Backing L2 map from guest virtual address -> executable function pointer (fast FxHash).
    code_cache: RwLock<FastHashMap<u64, CompiledFnPtr>>,
    /// Guest VAs that must NEVER enter the L1 inline-BLR table (e.g., UnityScreen intercepted calls).
    no_l1_addrs: RwLock<HashSet<u64>>,
    compiling: Mutex<HashMap<u64, std::sync::Arc<Mutex<()>>>>,
    /// Newly lazy-compiled functions queued for background disk cache persistence.
    pending_disk_flush: Mutex<Vec<(u64, Vec<u8>)>>,
    pub aot_loaded_count: AtomicUsize,
    pub disk_loaded_count: AtomicUsize,
    pub lazy_compiled_count: AtomicUsize,
}

impl JitEngine {
    pub fn new(target: TargetArch, arena_bytes: usize) -> Result<Self, String> {
        Self::new_growable(target, arena_bytes, arena_bytes)
    }

    pub fn new_growable(target: TargetArch, chunk_bytes: usize, max_bytes: usize) -> Result<Self, String> {
        let translator = Translator::new(target).map_err(|e| e.to_string())?;
        let arena = ExecArena::new_growable(chunk_bytes, max_bytes).map_err(|e| e.to_string())?;
        let mut l1_vec = Vec::with_capacity(L1_CACHE_SIZE * L1_SET_U64S);
        l1_vec.resize_with(L1_CACHE_SIZE * L1_SET_U64S, || AtomicU64::new(0));
        Ok(Self {
            translator,
            arena: Mutex::new(arena),
            l1_table: l1_vec.into_boxed_slice(),
            code_cache: RwLock::new(FastHashMap::default()),
            no_l1_addrs: RwLock::new(HashSet::new()),
            compiling: Mutex::new(HashMap::new()),
            pending_disk_flush: Mutex::new(Vec::new()),
            aot_loaded_count: AtomicUsize::new(0),
            disk_loaded_count: AtomicUsize::new(0),
            lazy_compiled_count: AtomicUsize::new(0),
        })
    }

    /// Target triple string matching `AotBundle.arch` (e.g. `"aarch64-linux-android"`).
    pub fn arch_name(&self) -> String {
        self.translator.arch_name()
    }

    /// Raw pointer to the lock-free L1 table for storing in `GuestContext.l1_code_cache`.
    #[inline]
    pub fn l1_ptr(&self) -> *const u64 {
        self.l1_table.as_ptr() as *const u64
    }

    /// Returns `(used_bytes, chunk_ranges)` of the executable JIT/AOT arena for memory diagnostics.
    pub fn arena_stats(&self) -> (usize, Vec<(u64, usize)>) {
        let a = self.arena.lock();
        (a.used_bytes(), a.chunk_ranges())
    }

    /// Returns `(base, used_bytes)` for every populated `ExecArena` chunk (for async ZRAM pre-faulting).
    pub fn arena_used_ranges(&self) -> Vec<(u64, usize)> {
        self.arena.lock().used_chunk_ranges()
    }

    /// Returns true if `guest_va` is excluded from L1 direct BLR chaining / leaf inlining.
    #[inline]
    pub fn is_excluded_from_l1(&self, guest_va: u64) -> bool {
        self.no_l1_addrs.read().contains(&guest_va)
    }

    /// Marks a guest VA so it is excluded from direct L1 BLR chaining (always hits runtime dispatcher).
    pub fn exclude_from_l1(&self, guest_va: u64) {
        if guest_va == 0 {
            return;
        }
        self.no_l1_addrs.write().insert(guest_va);
        // Neutralize the tag in either way so readers miss cleanly to dispatcher.
        let base = l1_index(guest_va) * L1_SET_U64S;
        for way in 0..L1_WAYS {
            let slot = base + way * 2;
            let _ = self.l1_table[slot].compare_exchange(
                guest_va,
                u64::MAX,
                Ordering::Release,
                Ordering::Relaxed,
            );
        }
    }

    #[inline]
    fn try_publish_l1(&self, guest_va: u64, fn_ptr: CompiledFnPtr) {
        if guest_va == 0 || guest_va == u64::MAX {
            return;
        }
        if self.no_l1_addrs.read().contains(&guest_va) {
            return;
        }
        let base = l1_index(guest_va) * L1_SET_U64S;
        // Already published in either way?
        for way in 0..L1_WAYS {
            if self.l1_table[base + way * 2].load(Ordering::Relaxed) == guest_va {
                return;
            }
        }
        // Claim first free way (writers are serialized by `self.code_cache.write()`)
        for way in 0..L1_WAYS {
            let slot = base + way * 2;
            if self.l1_table[slot].load(Ordering::Relaxed) == 0 {
                self.l1_table[slot + 1].store(fn_ptr as usize as u64, Ordering::Release);
                let _ = self.l1_table[slot].compare_exchange(
                    0,
                    guest_va,
                    Ordering::Release,
                    Ordering::Relaxed,
                );
                return;
            }
        }
    }

    /// Lock-free 2-way L1 fast lookup followed by FxHash L2 read lookup.
    #[inline]
    pub fn lookup(&self, guest_va: u64) -> Option<CompiledFnPtr> {
        let base = l1_index(guest_va) * L1_SET_U64S;
        for way in 0..L1_WAYS {
            let slot = base + way * 2;
            if self.l1_table[slot].load(Ordering::Acquire) == guest_va {
                let p = self.l1_table[slot + 1].load(Ordering::Relaxed) as usize;
                if p != 0 {
                    return Some(unsafe { core::mem::transmute::<usize, CompiledFnPtr>(p) });
                }
            }
        }
        self.code_cache.read().get(&guest_va).copied()
    }

    pub fn stream_module(&self, index: &aot::index::ModuleIndex) -> Result<usize, AotError> {
        let mut loaded = 0;
        index.visit(|va, code| {
            let mut cache = self.code_cache.write();
            if !cache.contains_key(&va) {
                let ptr = self.arena.lock().emit(code)?;
                let f: CompiledFnPtr = unsafe { core::mem::transmute(ptr) };
                cache.insert(va, f);
                self.try_publish_l1(va, f);
                loaded += 1;
            }
            Ok(())
        })?;
        self.aot_loaded_count.fetch_add(loaded, Ordering::Relaxed);
        Ok(loaded)
    }

    /// Loads precompiled AOT functions for a mapped PE64 module into the executable arena.
    pub fn load_aot_module(&self, module_base: u64, bundle: &AotModuleBundle) -> Result<usize, AotError> {
        let mut cache = self.code_cache.write();
        let mut arena = self.arena.lock();
        let mut loaded = 0usize;
        for rec in &bundle.functions {
            let va = module_base.wrapping_add(rec.guest_rva as u64);
            if cache.contains_key(&va) {
                continue;
            }
            let ptr = arena.emit(&rec.code)?;
            let fn_ptr: CompiledFnPtr = unsafe { core::mem::transmute(ptr) };
            cache.insert(va, fn_ptr);
            self.try_publish_l1(va, fn_ptr);
            loaded += 1;
        }
        self.aot_loaded_count.fetch_add(loaded, Ordering::Relaxed);
        Ok(loaded)
    }

    /// Loads previously persisted on-device JIT machine code into the executable arena.
    pub fn load_disk_cache(&self, records: Vec<(u64, Vec<u8>)>) -> Result<usize, AotError> {
        let mut cache = self.code_cache.write();
        let mut arena = self.arena.lock();
        let mut loaded = 0usize;
        for (va, code) in records {
            if cache.contains_key(&va) {
                continue;
            }
            let ptr = arena.emit(&code)?;
            let fn_ptr: CompiledFnPtr = unsafe { core::mem::transmute(ptr) };
            cache.insert(va, fn_ptr);
            self.try_publish_l1(va, fn_ptr);
            loaded += 1;
        }
        self.disk_loaded_count.fetch_add(loaded, Ordering::Relaxed);
        Ok(loaded)
    }

    /// Called during startup, before guest threads can execute.
    pub fn stream_disk_cache(
        &self,
        path: &std::path::Path,
        signature: u64,
        mut on_load: impl FnMut(u64),
    ) -> Result<usize, AotError> {
        self.stream_disk_cache_filtered(path, signature, |_| false, |va| on_load(va))
    }

    /// Like `stream_disk_cache`, skipping any guest VA for which `skip(va)` returns true
    /// (e.g., functions already provided by clean RO `libzphot.so`).
    pub fn stream_disk_cache_filtered(
        &self,
        path: &std::path::Path,
        signature: u64,
        mut skip: impl FnMut(u64) -> bool,
        mut on_load: impl FnMut(u64),
    ) -> Result<usize, AotError> {
        let mut loaded = 0;
        let mut cache = self.code_cache.write();
        let mut arena = self.arena.lock();
        aot::stream_disk_jit_cache(path, signature, |va, code| {
            on_load(va);
            if !skip(va) && !cache.contains_key(&va) {
                let ptr = arena.emit(code)?;
                let f: CompiledFnPtr = unsafe { core::mem::transmute(ptr) };
                cache.insert(va, f);
                self.try_publish_l1(va, f);
                loaded += 1;
            }
            Ok(())
        })?;
        self.disk_loaded_count.fetch_add(loaded, Ordering::Relaxed);
        Ok(loaded)
    }

    /// Drains newly compiled functions for background persistence to disk.
    pub fn drain_pending_disk_cache(&self) -> Vec<(u64, Vec<u8>)> {
        let mut g = self.pending_disk_flush.lock();
        core::mem::take(&mut *g)
    }

    /// Queues an externally fetched native function (e.g. from FUSE external storage)
    /// for background promotion into the private F2FS disk cache (`jit_cache_v5.bin`).
    pub fn queue_disk_cache_promotion(&self, guest_va: u64, code: Vec<u8>) {
        if !code.is_empty() {
            self.pending_disk_flush.lock().push((guest_va, code));
        }
    }

    /// Registers an already-mapped clean read-only executable function pointer (e.g., from
    /// `libzphot.so`'s `r-xp` `.text` segment) directly into L2 and L1 with zero `ExecArena` RAM.
    pub fn register_readonly_fn_ptr(&self, guest_va: u64, fn_ptr: CompiledFnPtr) -> CompiledFnPtr {
        let mut cache = self.code_cache.write();
        if let Some(&existing) = cache.get(&guest_va) {
            return existing;
        }
        cache.insert(guest_va, fn_ptr);
        self.try_publish_l1(guest_va, fn_ptr);
        self.aot_loaded_count.fetch_add(1, Ordering::Relaxed);
        fn_ptr
    }

    /// Emits a pre-encoded native machine-code stub (e.g., an AArch64 Vulkan passthrough stub)
    /// into the executable arena and publishes it into the lock-free 2-way L1 cache at `guest_va`.
    pub fn register_native_stub(&self, guest_va: u64, code: &[u8]) -> Result<CompiledFnPtr, String> {
        let mut cache = self.code_cache.write();
        if let Some(&ptr) = cache.get(&guest_va) {
            return Ok(ptr);
        }
        let ptr = self
            .arena
            .lock()
            .emit(code)
            .map_err(|e| e.to_string())?;
        let fn_ptr: CompiledFnPtr = unsafe { core::mem::transmute(ptr) };
        cache.insert(guest_va, fn_ptr);
        self.try_publish_l1(guest_va, fn_ptr);
        Ok(fn_ptr)
    }

    /// Looks up a compiled function or lazily compiles it from guest x86-64 bytes.
    pub fn get_or_compile(&self, guest_va: u64, guest_bytes: &[u8]) -> Result<CompiledFnPtr, String> {
        self.resolve_cold(guest_va,guest_bytes,||None)
    }

    /// Fetch PC code only on an L2 miss, inside the existing per-address gate.
    /// A failed fetch has exactly the same runtime fallback as an absent pack.
    pub fn resolve_cold(&self, guest_va:u64, guest_bytes:&[u8], fetch:impl FnOnce()->Option<Vec<u8>>)->Result<CompiledFnPtr,String>{
        self.resolve_cold_with_inliner(guest_va, guest_bytes, fetch, |_| None)
    }

    /// Cold resolver with optional pure-leaf inlining (never inlines L1-excluded hook targets).
    pub fn resolve_cold_with_inliner<'a>(
        &self,
        guest_va: u64,
        guest_bytes: &[u8],
        fetch: impl FnOnce() -> Option<Vec<u8>>,
        mut resolve_callee: impl FnMut(u64) -> Option<Cow<'a, [u8]>>,
    ) -> Result<CompiledFnPtr, String> {
        if let Some(ptr) = self.lookup(guest_va) {
            return Ok(ptr);
        }
        // Never hold the registry lock during compilation or while waiting on another VA.
        let gate = self.compiling.lock().entry(guest_va).or_default().clone();
        let guard = gate.lock();
        let result = if let Some(ptr) = self.lookup(guest_va) {
            Ok(ptr)
        } else if let Some(code) = fetch().filter(|v| !v.is_empty()) {
            let result = self.register_native_stub(guest_va, &code);
            if result.is_ok() {
                self.aot_loaded_count.fetch_add(1, Ordering::Relaxed);
            }
            result
        } else {
            self.compile_once_with_inliner(guest_va, guest_bytes, |va| {
                if self.is_excluded_from_l1(va) {
                    None
                } else {
                    resolve_callee(va)
                }
            })
        };
        drop(guard);
        let mut registry = self.compiling.lock();
        if std::sync::Arc::strong_count(&gate) == 2 {
            registry.remove(&guest_va);
        }
        result
    }

    /// Cold resolver that checks AOT/disk caches BEFORE copying guest x86-64 bytes from PE memory,
    /// avoiding module lock contention and temporary `Vec` copies on every lazy AOT / disk cache hit.
    /// Returns `Ok(None)` only when `load_guest_bytes()` reports the VA is unmapped.
    pub fn resolve_cold_lazy<'a>(
        &self,
        guest_va: u64,
        fetch_fast: impl FnOnce() -> Option<Vec<u8>>,
        load_guest_bytes: impl FnOnce() -> Option<Vec<u8>>,
        fetch_with_span: impl FnOnce(usize) -> Option<Vec<u8>>,
        mut resolve_callee: impl FnMut(u64) -> Option<Cow<'a, [u8]>>,
    ) -> Result<Option<CompiledFnPtr>, String> {
        if let Some(ptr) = self.lookup(guest_va) {
            return Ok(Some(ptr));
        }
        let gate = self.compiling.lock().entry(guest_va).or_default().clone();
        let guard = gate.lock();
        let result = if let Some(ptr) = self.lookup(guest_va) {
            Ok(Some(ptr))
        } else if let Some(code) = fetch_fast().filter(|v| !v.is_empty()) {
            let res = self.register_native_stub(guest_va, &code);
            if res.is_ok() {
                self.aot_loaded_count.fetch_add(1, Ordering::Relaxed);
            }
            res.map(Some)
        } else if let Some(bytes) = load_guest_bytes() {
            if let Some(code) = fetch_with_span(bytes.len()).filter(|v| !v.is_empty()) {
                let res = self.register_native_stub(guest_va, &code);
                if res.is_ok() {
                    self.aot_loaded_count.fetch_add(1, Ordering::Relaxed);
                }
                res.map(Some)
            } else {
                self.compile_once_with_inliner(guest_va, &bytes, |va| {
                    if self.is_excluded_from_l1(va) {
                        None
                    } else {
                        resolve_callee(va)
                    }
                })
                .map(Some)
            }
        } else {
            Ok(None)
        };
        drop(guard);
        let mut registry = self.compiling.lock();
        if std::sync::Arc::strong_count(&gate) == 2 {
            registry.remove(&guest_va);
        }
        result
    }

    fn compile_once_with_inliner<'a>(
        &self,
        guest_va: u64,
        guest_bytes: &[u8],
        resolve_callee: impl FnMut(u64) -> Option<Cow<'a, [u8]>>,
    ) -> Result<CompiledFnPtr, String> {
        if let Some(ptr) = self.lookup(guest_va) {
            return Ok(ptr);
        }
        let compiled = self
            .translator
            .compile_function_with_inliner(guest_va, lower::leaf_extent(guest_bytes), resolve_callee)
            .map_err(|e| e.to_string())?;
        let mut cache = self.code_cache.write();
        if let Some(&ptr) = cache.get(&guest_va) {
            return Ok(ptr);
        }
        let ptr = self
            .arena
            .lock()
            .emit(&compiled.code)
            .map_err(|e| e.to_string())?;
        let fn_ptr: CompiledFnPtr = unsafe { core::mem::transmute(ptr) };
        cache.insert(guest_va, fn_ptr);
        self.try_publish_l1(guest_va, fn_ptr);
        self.lazy_compiled_count.fetch_add(1, Ordering::Relaxed);
        self.pending_disk_flush.lock().push((guest_va, compiled.code));
        Ok(fn_ptr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::default_cpuid;

    #[test]
    fn cold_functions_obey_dispatch_and_do_not_enter_disk_jit() {
        let e=JitEngine::new(TargetArch::HostNative,65536).unwrap();
        let va=0x2000001100;
        e.exclude_from_l1(va);
        let bytes=[0x31,0xc0,0xc3];
        let code=e.translator.compile_function(va,&bytes).unwrap().code;
        let f=e.resolve_cold(va,&bytes,||Some(code)).unwrap();
        assert_eq!(e.resolve_cold(va,&bytes,||panic!()).unwrap() as usize,f as usize);
        assert_eq!(e.l1_table[l1_index(va)*L1_SET_U64S].load(Ordering::Acquire),0);
        assert!(e.drain_pending_disk_cache().is_empty());
        e.resolve_cold(va+32,&bytes,||None).unwrap();
        assert_eq!(e.drain_pending_disk_cache().len(),1);
    }

    #[test]
    fn test_compile_to_real_aarch64_machine_code() {
        let tr = Translator::new(TargetArch::AArch64Android).unwrap();
        // x86-64 function: add eax, ecx; imul eax, edx; ret
        // 01 C8 (add eax, ecx) | 0F AF C2 (imul eax, edx) | C3 (ret)
        let x64_code: &[u8] = &[0x01, 0xC8, 0x0F, 0xAF, 0xC2, 0xC3];
        let compiled = tr.compile_function(0x140001000, x64_code).unwrap();
        assert!(compiled.unsupported_opcodes.is_empty());
        assert!(!compiled.code.is_empty());
        assert_eq!(compiled.code.len() % 4, 0, "AArch64 instructions must be 4-byte aligned");
        // Verify AArch64 RET instruction (0xD65F03C0 LE -> C0 03 5F D6) appears in generated code
        let has_arm64_ret = compiled.code.chunks_exact(4).any(|w| w == [0xC0, 0x03, 0x5F, 0xD6]);
        assert!(has_arm64_ret, "Expected AArch64 RET opcode in emitted ARM64 buffer");
    }

    #[test]
    fn test_live_execution_loop_and_sse_fp_on_host() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        // x86-64: sum integers 1..=RCX in RAX:
        //   xor eax, eax        ; 31 C0
        // loop:
        //   test rcx, rcx       ; 48 85 C9
        //   je done             ; 74 08
        //   add rax, rcx        ; 48 01 C8
        //   dec rcx             ; 48 FF C9
        //   jmp loop            ; EB F3
        // done:
        //   ret                 ; C3
        let x64_loop: &[u8] = &[
            0x31, 0xC0,
            0x48, 0x85, 0xC9,
            0x74, 0x08,
            0x48, 0x01, 0xC8,
            0x48, 0xFF, 0xC9,
            0xEB, 0xF3,
            0xC3,
        ];
        let fn_ptr = engine.get_or_compile(0x140002000, x64_loop).unwrap();

        let mut stack = vec![0u64; 64];
        let stack_top = unsafe { stack.as_mut_ptr().add(60) } as u64;
        // Write sentinel return address at [rsp]
        stack[60] = 0xDEAD_BEEF;

        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[1] = 100; // RCX = 100
        ctx.regs[4] = stack_top; // RSP

        let ret_rip = fn_ptr(&mut ctx);
        assert_eq!(ret_rip, 0xDEAD_BEEF);
        assert_eq!(ctx.regs[0], 5050, "Sum 1..=100 must equal 5050");
        assert_eq!(ctx.regs[1], 0);
        assert_eq!(ctx.exit_reason, ExitReason::Return as u32);
    }

    #[test]
    fn test_live_execution_sse_and_cpuid_no_avx2() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        // x86-64: addss xmm0, xmm1; mulss xmm0, xmm2; ret
        // F3 0F 58 C1 | F3 0F 59 C2 | C3
        let sse_code: &[u8] = &[0xF3, 0x0F, 0x58, 0xC1, 0xF3, 0x0F, 0x59, 0xC2, 0xC3];
        let fn_ptr = engine.get_or_compile(0x140003000, sse_code).unwrap();

        let mut stack = vec![0u64; 32];
        stack[28] = 0xCAFE_BABE;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.xmm[0][0] = 2.5f32.to_bits() as u64;
        ctx.xmm[1][0] = 1.5f32.to_bits() as u64;
        ctx.xmm[2][0] = 3.0f32.to_bits() as u64;

        let ret_rip = fn_ptr(&mut ctx);
        assert_eq!(ret_rip, 0xCAFE_BABE);
        let result = f32::from_bits(ctx.xmm[0][0] as u32);
        assert!((result - 12.0).abs() < 1e-6, "Expected (2.5+1.5)*3.0 = 12.0, got {}", result);

        // Verify CPUID reports SSE4.2 but NO AVX/AVX2 (critical for Unity Burst _x64_sse2 fallback!)
        ctx.regs[0] = 1;
        default_cpuid(&mut ctx);
        assert_ne!(ctx.regs[1] & (1 << 19), 0, "SSE4.1 bit must be set");
        assert_eq!(ctx.regs[1] & (1 << 20), 0, "SSE4.2 bit must be cleared so MSVC uses SSE2 string ops");
        assert_eq!(ctx.regs[1] & (1 << 28), 0, "AVX bit must be cleared");
    }

    #[test]
    fn test_aot_bundle_roundtrip() {
        let tr = Translator::new(TargetArch::AArch64Android).unwrap();
        let c = tr.compile_function(0x140001000, &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]).unwrap();
        let bundle = AotBundle {
            arch: tr.arch_name(),
            modules: vec![AotModuleBundle {
                module_name: "ZeroParades.exe".into(),
                content_hash: 0x123456789ABCDEF0,
                expected_base: 0x20_0000_0000,
                image_size: 0x100000,
                functions: vec![AotFuncRecord {
                    guest_rva: 0x1000,
                    guest_size: c.guest_size,
                    code: c.code.clone(),
                }],
            }],
        };
        let mut bytes = Vec::new();
        bundle.write_to(&mut bytes).unwrap();
        let decoded = AotBundle::read_from(&mut &bytes[..]).unwrap();
        assert_eq!(decoded.total_functions(), 1);
        assert_eq!(decoded.modules[0].functions[0].code, c.code);
    }

    #[test]
    fn test_growable_exec_arena_expands_across_chunks() {
        let mut arena = ExecArena::new_growable(0x10000, 0x40000).unwrap();
        let initial_cap = arena.total_capacity_bytes();
        let big = vec![0xD5, 0x03, 0x20, 0x1F]; // ARM64 NOP repeated
        let mut blob = Vec::with_capacity(0x10000);
        while blob.len() < 0x10000 {
            blob.extend_from_slice(&big);
        }
        let p1 = arena.emit(&blob[..0x8000]).unwrap();
        let p2 = arena.emit(&blob[..0x9000]).unwrap();
        assert_ne!(p1, p2);
        assert!(arena.total_capacity_bytes() > initial_cap);
    }

    #[test]
    fn test_cmpss_scalar_float_compare() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        // F3 0F C2 C1 01  -> cmpss xmm0, xmm1, 1 (LessThan)
        // C3              -> ret
        let code: &[u8] = &[0xF3, 0x0F, 0xC2, 0xC1, 0x01, 0xC3];
        let fn_ptr = engine.get_or_compile(0x140004000, code).unwrap();
        let mut stack = vec![0u64; 32];
        stack[28] = 0xCAFE_0001;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.xmm[0][0] = ((0xDEAD_BEEFu64) << 32) | (1.0f32.to_bits() as u64);
        ctx.xmm[1][0] = 2.0f32.to_bits() as u64;
        let _ = fn_ptr(&mut ctx);
        assert_eq!(ctx.xmm[0][0] & 0xFFFF_FFFF, 0xFFFF_FFFF);
        assert_eq!(ctx.xmm[0][0] >> 32, 0xDEAD_BEEF, "Upper lanes must be preserved");
    }

    #[test]
    fn test_aarch64_compiles_all_sse_fcmp_predicates_without_panic() {
        let tr = Translator::new(TargetArch::AArch64Android).unwrap();
        for pred in 0..8u8 {
            // cmpps xmm0, xmm1, pred | cmpss xmm0, xmm1, pred | cmpsd xmm0, xmm1, pred | cmppd xmm0, xmm1, pred | ret
            let code = [
                0x0F, 0xC2, 0xC1, pred,
                0xF3, 0x0F, 0xC2, 0xC1, pred,
                0xF2, 0x0F, 0xC2, 0xC1, pred,
                0x66, 0x0F, 0xC2, 0xC1, pred,
                0xC3,
            ];
            let res = tr.compile_function(0x140005000 + pred as u64, &code).unwrap();
            assert!(!res.code.is_empty());
        }
    }

    #[test]
    fn test_fxsave_fxrstor_mxcsr_and_aarch64() {
        // fxsave [rcx]; fxrstor [rcx]; ret
        let code: &[u8] = &[0x0F, 0xAE, 0x01, 0x0F, 0xAE, 0x09, 0xC3];
        let aarch = Translator::new(TargetArch::AArch64Android).unwrap();
        let aarch_res = aarch.compile_function(0x140006000, code).unwrap();
        assert!(!aarch_res.code.is_empty());

        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        let fn_ptr = engine.get_or_compile(0x140006000, &[0x0F, 0xAE, 0x01, 0xC3]).unwrap();
        let mut buf = vec![0xAAu8; 512];
        let mut stack = vec![0u64; 32];
        stack[28] = 0xCAFE_0001;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[1] = buf.as_mut_ptr() as u64; // RCX = buf
        ctx.mxcsr = 0x1F80;
        ctx.xmm[3] = [0x1122_3344_5566_7788, 0x99AA_BBCC_DDEE_FF00];
        let _ = fn_ptr(&mut ctx);
        let saved_mxcsr = u32::from_le_bytes(buf[0x18..0x1C].try_into().unwrap());
        let saved_mask = u32::from_le_bytes(buf[0x1C..0x20].try_into().unwrap());
        let saved_xmm3_lo = u64::from_le_bytes(buf[0xD0..0xD8].try_into().unwrap());
        let saved_xmm3_hi = u64::from_le_bytes(buf[0xD8..0xE0].try_into().unwrap());
        assert_eq!(saved_mxcsr, 0x1F80);
        assert_eq!(saved_mask, 0xFFFF);
        assert_eq!(saved_xmm3_lo, 0x1122_3344_5566_7788);
        assert_eq!(saved_xmm3_hi, 0x99AA_BBCC_DDEE_FF00);
    }

    #[test]
    fn test_aarch64_and_host_neon_simd_comprehensive() {
        // Exercises all new native 128-bit SIMD lowerings on BOTH AArch64Android and HostNative!
        let code: &[u8] = &[
            // addps xmm0, xmm1; mulps xmm0, xmm2; subps xmm0, xmm1; minps xmm0, xmm2; maxps xmm0, xmm1
            0x0F, 0x58, 0xC1,
            0x0F, 0x59, 0xC2,
            0x0F, 0x5C, 0xC1,
            0x0F, 0x5D, 0xC2,
            0x0F, 0x5F, 0xC1,
            // paddb/w/d/q xmm0, xmm1
            0x66, 0x0F, 0xFC, 0xC1,
            0x66, 0x0F, 0xFD, 0xC1,
            0x66, 0x0F, 0xFE, 0xC1,
            0x66, 0x0F, 0xD4, 0xC1,
            // paddsb/sw/usb/usw + psubsb/sw/usb/usw
            0x66, 0x0F, 0xEC, 0xC1,
            0x66, 0x0F, 0xED, 0xC1,
            0x66, 0x0F, 0xDC, 0xC1,
            0x66, 0x0F, 0xDD, 0xC1,
            0x66, 0x0F, 0xE8, 0xC1,
            0x66, 0x0F, 0xE9, 0xC1,
            0x66, 0x0F, 0xD8, 0xC1,
            0x66, 0x0F, 0xD9, 0xC1,
            // pcmpeqb/w/d/q + pcmpgtb/w/d
            0x66, 0x0F, 0x74, 0xC1,
            0x66, 0x0F, 0x75, 0xC1,
            0x66, 0x0F, 0x76, 0xC1,
            0x66, 0x0F, 0x38, 0x29, 0xC1,
            0x66, 0x0F, 0x64, 0xC1,
            0x66, 0x0F, 0x65, 0xC1,
            0x66, 0x0F, 0x66, 0xC1,
            // pminub/maxub/minsw/maxsw/minsd/maxsd/minud/maxud + pmullw/pmulld
            0x66, 0x0F, 0xDA, 0xC1,
            0x66, 0x0F, 0xDE, 0xC1,
            0x66, 0x0F, 0xEA, 0xC1,
            0x66, 0x0F, 0xEE, 0xC1,
            0x66, 0x0F, 0x38, 0x39, 0xC1,
            0x66, 0x0F, 0x38, 0x3D, 0xC1,
            0x66, 0x0F, 0x38, 0x3B, 0xC1,
            0x66, 0x0F, 0x38, 0x3F, 0xC1,
            0x66, 0x0F, 0xD5, 0xC1,
            0x66, 0x0F, 0x38, 0x40, 0xC1,
            // pshufb xmm0, xmm1; pshufd xmm0, xmm1, 0xE4; shufps xmm0, xmm1, 0x4E
            0x66, 0x0F, 0x38, 0x00, 0xC1,
            0x66, 0x0F, 0x70, 0xC1, 0xE4,
            0x0F, 0xC6, 0xC1, 0x4E,
            // packuswb/packsswb/packssdw/packusdw
            0x66, 0x0F, 0x67, 0xC1,
            0x66, 0x0F, 0x63, 0xC1,
            0x66, 0x0F, 0x6B, 0xC1,
            0x66, 0x0F, 0x38, 0x2B, 0xC1,
            // pmovzxbw/bd/wd/dq + pmovsxbw/bd/wd/dq
            0x66, 0x0F, 0x38, 0x30, 0xC1,
            0x66, 0x0F, 0x38, 0x31, 0xC1,
            0x66, 0x0F, 0x38, 0x33, 0xC1,
            0x66, 0x0F, 0x38, 0x35, 0xC1,
            0x66, 0x0F, 0x38, 0x20, 0xC1,
            0x66, 0x0F, 0x38, 0x21, 0xC1,
            0x66, 0x0F, 0x38, 0x23, 0xC1,
            0x66, 0x0F, 0x38, 0x25, 0xC1,
            // pmovmskb eax, xmm0; movmskps ecx, xmm0; movmskpd edx, xmm0; ptest xmm0, xmm1
            0x66, 0x0F, 0xD7, 0xC0,
            0x0F, 0x50, 0xC8,
            0x66, 0x0F, 0x50, 0xD0,
            0x66, 0x0F, 0x38, 0x17, 0xC1,
            // psllw/psrlw/psraw/pslld/psrld/psrad/psllq/psrlq imm + reg
            0x66, 0x0F, 0x71, 0xF0, 0x02,
            0x66, 0x0F, 0x71, 0xD0, 0x02,
            0x66, 0x0F, 0x71, 0xE0, 0x02,
            0x66, 0x0F, 0x72, 0xF0, 0x03,
            0x66, 0x0F, 0x72, 0xD0, 0x03,
            0x66, 0x0F, 0x72, 0xE0, 0x03,
            0x66, 0x0F, 0x73, 0xF0, 0x04,
            0x66, 0x0F, 0x73, 0xD0, 0x04,
            0x66, 0x0F, 0xF2, 0xC1,
            0x66, 0x0F, 0xD2, 0xC1,
            0x66, 0x0F, 0xE2, 0xC1,
            // blendps, blendvps, pblendvb, palignr, roundps, haddps
            0x66, 0x0F, 0x3A, 0x0C, 0xC1, 0x05,
            0x66, 0x0F, 0x38, 0x14, 0xC8,
            0x66, 0x0F, 0x38, 0x10, 0xC8,
            0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x04,
            0x66, 0x0F, 0x3A, 0x08, 0xC1, 0x00,
            0xF2, 0x0F, 0x7C, 0xC1,
            // pinsrb/pinsrd/pextrb/pextrd
            0x66, 0x0F, 0x3A, 0x20, 0xC0, 0x03,
            0x66, 0x0F, 0x3A, 0x22, 0xC0, 0x01,
            0x66, 0x0F, 0x3A, 0x14, 0xC0, 0x03,
            0x66, 0x0F, 0x3A, 0x16, 0xC0, 0x01,
            0xC3,
        ];
        let aarch = Translator::new(TargetArch::AArch64Android).unwrap();
        let aarch_res = aarch.compile_function(0x20_0000_1000, code).unwrap();
        assert!(!aarch_res.code.is_empty());

        let host = Translator::new(TargetArch::HostNative).unwrap();
        let host_res = host.compile_function(0x20_0000_1000, code).unwrap();
        assert!(!host_res.code.is_empty());
    }

    #[test]
    fn test_live_simd_semantics_pshufb_pmovmskb_ptest_shifts_pack() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        let mut stack = vec![0u64; 32];
        stack[28] = 0xCAFE_1111;

        // 1. PSHUFB (including bit-7 zeroing) + PMOVMSKB
        // pshufb xmm0, xmm1 (66 0F 38 00 C1); pmovmskb eax, xmm0 (66 0F D7 C0); ret (C3)
        let f1 = engine
            .get_or_compile(0x20_0001_0000, &[0x66, 0x0F, 0x38, 0x00, 0xC1, 0x66, 0x0F, 0xD7, 0xC0, 0xC3])
            .unwrap();
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        // xmm0 bytes: [0x80, 0x01, 0x82, 0x03, 0x84, ...]
        let src_bytes: [u8; 16] = [
            0x80, 0x01, 0x82, 0x03, 0x84, 0x05, 0x86, 0x07,
            0x88, 0x09, 0x8A, 0x0B, 0x8C, 0x0D, 0x8E, 0x0F,
        ];
        // mask: reverse first 4, zero lanes 4..7 via 0x80, pick lanes 0,2,4,6,8,10,12,14
        let mask_bytes: [u8; 16] = [
            3, 2, 1, 0, 0x80, 0xFF, 0x81, 0x80,
            0, 2, 4, 6, 8, 10, 12, 14,
        ];
        ctx.xmm[0] = [
            u64::from_le_bytes(src_bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(src_bytes[8..16].try_into().unwrap()),
        ];
        ctx.xmm[1] = [
            u64::from_le_bytes(mask_bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(mask_bytes[8..16].try_into().unwrap()),
        ];
        let _ = f1(&mut ctx);
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&ctx.xmm[0][0].to_le_bytes());
        out[8..16].copy_from_slice(&ctx.xmm[0][1].to_le_bytes());
        assert_eq!(
            out,
            [0x03, 0x82, 0x01, 0x80, 0, 0, 0, 0, 0x80, 0x82, 0x84, 0x86, 0x88, 0x8A, 0x8C, 0x8E]
        );
        // High bits set at lanes: 1, 3, 8, 9, 10, 11, 12, 13, 14, 15 => 0xFF0A
        assert_eq!(ctx.regs[0] as u32, 0xFF0A);

        // 2. PTEST + JZ / JNC (verify both ZF and CF)
        // ptest xmm0, xmm1 (66 0F 38 17 C1); setz al (0F 94 C0); setc dl (0F 92 C2); ret (C3)
        let f2 = engine
            .get_or_compile(
                0x20_0001_0100,
                &[0x66, 0x0F, 0x38, 0x17, 0xC1, 0x0F, 0x94, 0xC0, 0x0F, 0x92, 0xC2, 0xC3],
            )
            .unwrap();
        let mut ctx2 = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx2.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx2.xmm[0] = [0xFF00, 0]; // dst
        ctx2.xmm[1] = [0x00FF, 0]; // src -> dst&src == 0 (ZF=1), (~dst)&src != 0 (CF=0)
        let _ = f2(&mut ctx2);
        assert_eq!(ctx2.regs[0] & 0xFF, 1, "PTEST ZF should be 1");
        assert_eq!(ctx2.regs[2] & 0xFF, 0, "PTEST CF should be 0");

        ctx2.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx2.xmm[0] = [0xFFFF, 0];
        ctx2.xmm[1] = [0x00FF, 0]; // dst&src != 0 (ZF=0), (~dst)&src == 0 (CF=1)
        let _ = f2(&mut ctx2);
        assert_eq!(ctx2.regs[0] & 0xFF, 0, "PTEST ZF should be 0");
        assert_eq!(ctx2.regs[2] & 0xFF, 1, "PTEST CF should be 1");

        // 3. PSRLD imm >= 32 must zero all lanes, and PSLLD/PSRAD normal shift
        // psrld xmm0, 32 (66 0F 72 D0 20); psrad xmm1, 4 (66 0F 72 E1 04); ret
        let f3 = engine
            .get_or_compile(
                0x20_0001_0200,
                &[0x66, 0x0F, 0x72, 0xD0, 0x20, 0x66, 0x0F, 0x72, 0xE1, 0x04, 0xC3],
            )
            .unwrap();
        let mut ctx3 = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx3.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx3.xmm[0] = [0xFFFF_FFFF_FFFF_FFFF, 0x1234_5678_9ABC_DEF0];
        ctx3.xmm[1] = [((-160i32 as u32) as u64) | ((320u32 as u64) << 32), 0];
        let _ = f3(&mut ctx3);
        assert_eq!(ctx3.xmm[0], [0, 0], "PSRLD by 32 must produce zero");
        assert_eq!(ctx3.xmm[1][0] as u32 as i32, -10);
        assert_eq!((ctx3.xmm[1][0] >> 32) as u32 as i32, 20);

        // 4. PACKUSWB (signed i16 -> saturated u8)
        // packuswb xmm0, xmm1 (66 0F 67 C1); ret
        let f4 = engine
            .get_or_compile(0x20_0001_0300, &[0x66, 0x0F, 0x67, 0xC1, 0xC3])
            .unwrap();
        let mut ctx4 = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx4.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        let a_i16: [i16; 8] = [-10, 0, 100, 300, -32768, 32767, 255, 256];
        let b_i16: [i16; 8] = [1, -1, 42, 500, 127, 128, -50, 99];
        let pack_i16 = |arr: [i16; 8]| -> [u64; 2] {
            let mut b = [0u8; 16];
            for (i, v) in arr.iter().enumerate() {
                b[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
            }
            [
                u64::from_le_bytes(b[0..8].try_into().unwrap()),
                u64::from_le_bytes(b[8..16].try_into().unwrap()),
            ]
        };
        ctx4.xmm[0] = pack_i16(a_i16);
        ctx4.xmm[1] = pack_i16(b_i16);
        let _ = f4(&mut ctx4);
        let mut out4 = [0u8; 16];
        out4[0..8].copy_from_slice(&ctx4.xmm[0][0].to_le_bytes());
        out4[8..16].copy_from_slice(&ctx4.xmm[0][1].to_le_bytes());
        assert_eq!(out4, [0, 0, 100, 255, 0, 255, 255, 255, 1, 0, 42, 255, 127, 128, 0, 99]);
    }

    #[test]
    fn test_atomics_fast_div_and_fused_cmp() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        let aarch = Translator::new(TargetArch::AArch64Android).unwrap();
        let mut stack = vec![0u64; 32];
        stack[28] = 0xCAFE_2222;

        // LOCK CMPXCHG [rcx], edx; LOCK XADD [r8], r9d; ret
        let atomic_code: &[u8] = &[
            0xF0, 0x0F, 0xB1, 0x11,       // lock cmpxchg [rcx], edx
            0xF0, 0x45, 0x0F, 0xC1, 0x08, // lock xadd [r8], r9d
            0xC3,
        ];
        assert!(!aarch.compile_function(0x20_0002_0000, atomic_code).unwrap().code.is_empty());
        let f_atom = engine.get_or_compile(0x20_0002_0000, atomic_code).unwrap();
        let mut cell_cas: u32 = 42;
        let mut cell_xadd: u32 = 100;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[0] = 42; // EAX expected
        ctx.regs[1] = (&mut cell_cas as *mut u32) as u64; // RCX
        ctx.regs[2] = 99; // EDX desired
        ctx.regs[8] = (&mut cell_xadd as *mut u32) as u64; // R8
        ctx.regs[9] = 7; // R9D addend
        let _ = f_atom(&mut ctx);
        assert_eq!(cell_cas, 99);
        assert_eq!(cell_xadd, 107);
        assert_eq!(ctx.regs[9] as u32, 100, "XADD returns previous value");

        // Fast IDIV (negative signed division) + 64-bit DIV
        // mov rax, rcx; cqo; idiv r8; ret  (48 89 C8 | 48 99 | 49 F7 F8 | C3)
        let div_code: &[u8] = &[0x48, 0x89, 0xC8, 0x48, 0x99, 0x49, 0xF7, 0xF8, 0xC3];
        assert!(!aarch.compile_function(0x20_0002_0100, div_code).unwrap().code.is_empty());
        let f_div = engine.get_or_compile(0x20_0002_0100, div_code).unwrap();
        let mut ctx2 = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx2.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx2.regs[1] = (-1000i64) as u64;
        ctx2.regs[8] = 37;
        let _ = f_div(&mut ctx2);
        assert_eq!(ctx2.regs[0] as i64, -1000 / 37);
        assert_eq!(ctx2.regs[2] as i64, -1000 % 37);
    }

    #[test]
    fn test_inline_l1_blr_call_chaining_and_tail_call() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SLOW_CALL_HITS: AtomicUsize = AtomicUsize::new(0);
        static TAIL_CALL_HITS: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn test_call_guest(ctx: *mut GuestContext, target: u64) -> u64 {
            SLOW_CALL_HITS.fetch_add(1, Ordering::Relaxed);
            // Pop return address and add 100 to rax to prove slow path ran
            unsafe {
                let c = &mut *ctx;
                let rsp = c.regs[4];
                let ret_va = *(rsp as *const u64);
                c.regs[4] = rsp + 8;
                c.regs[0] = c.regs[0].wrapping_add(100 + (target & 0xF));
                ret_va
            }
        }

        extern "C" fn test_call_tail(ctx: *mut GuestContext, target: u64, stop_rsp: u64) -> u64 {
            TAIL_CALL_HITS.fetch_add(1, Ordering::Relaxed);
            unsafe {
                let c = &mut *ctx;
                // Simulate running the tail target (`add rax, 7; ret`)
                c.regs[0] = c.regs[0].wrapping_add(7);
                let ret_va = *(c.regs[4] as *const u64);
                c.regs[4] = stop_rsp;
                assert_eq!(target, 0x20_0003_0300);
                ret_va
            }
        }

        let mut cbs = DEFAULT_CALLBACKS;
        cbs.call_guest = test_call_guest;
        cbs.call_tail = test_call_tail;

        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        // Callee A at 0x20_0003_0100: add rax, 10; ret
        let callee_a: &[u8] = &[0x48, 0x83, 0xC0, 0x0A, 0xC3];
        let _ = engine.get_or_compile(0x20_0003_0100, callee_a).unwrap();

        // Callee B at 0x20_0003_0200: add rax, 3; jmp +0xF7 (to 0x20_0003_0300 -> JumpExternal!)
        // 48 83 C0 03 (4 bytes) | E9 F7 00 00 00 (5 bytes, next=0x209, target=0x300 => rel32=0xF7)
        let callee_b: &[u8] = &[0x48, 0x83, 0xC0, 0x03, 0xE9, 0xF7, 0x00, 0x00, 0x00];
        let _ = engine.get_or_compile(0x20_0003_0200, callee_b).unwrap();

        // Callee C (excluded from L1) at 0x20_0003_0400: ret
        let _ = engine.get_or_compile(0x20_0003_0400, &[0xC3]).unwrap();
        engine.exclude_from_l1(0x20_0003_0400);

        // Caller at 0x20_0003_0000:
        //   mov rax, 1          (48 C7 C0 01 00 00 00) -> 7 bytes, next=0x07
        //   call 0x20_0003_0100 (E8 F4 00 00 00)       -> 5 bytes, next=0x0C (L1 HIT!)
        //   call 0x20_0003_0200 (E8 EF 01 00 00)       -> 5 bytes, next=0x11 (L1 HIT -> JumpExternal -> call_tail!)
        //   call 0x20_0003_0400 (E8 EA 03 00 00)       -> 5 bytes, next=0x16 (L1 EXCLUDED -> call_guest!)
        //   ret                 (C3)
        let caller: &[u8] = &[
            0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00,
            0xE8, 0xF4, 0x00, 0x00, 0x00,
            0xE8, 0xEF, 0x01, 0x00, 0x00,
            0xE8, 0xEA, 0x03, 0x00, 0x00,
            0xC3,
        ];
        let f_caller = engine.get_or_compile(0x20_0003_0000, caller).unwrap();

        SLOW_CALL_HITS.store(0, Ordering::Relaxed);
        TAIL_CALL_HITS.store(0, Ordering::Relaxed);

        let mut stack = vec![0u64; 64];
        stack[56] = 0xDEAD_C0DE;
        let mut ctx = GuestContext::new(&cbs);
        ctx.l1_code_cache = engine.l1_ptr();
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(56) } as u64;

        let ret_va = f_caller(&mut ctx);
        assert_eq!(ret_va, 0xDEAD_C0DE);
        // 1 + 10 (callee A direct L1) + 3 (callee B) + 7 (tail_call) + 100 (excluded C slow path) = 121
        assert_eq!(ctx.regs[0], 121);
        assert_eq!(SLOW_CALL_HITS.load(Ordering::Relaxed), 1, "Only excluded C should hit call_guest");
        assert_eq!(TAIL_CALL_HITS.load(Ordering::Relaxed), 1, "Callee B tail jump should hit call_tail");
    }

    #[test]
    fn test_disk_jit_cache_roundtrip_and_truncation_safety() {
        let path = std::env::temp_dir().join("zp_test_disk_jit_cache_v2.bin");
        let _ = std::fs::remove_file(&path);
        let sig = 0x1122_3344_5566_7788u64;
        let recs = vec![
            (0x20_0000_1000u64, vec![0x90, 0x90, 0xC3]),
            (0x20_0000_2000u64, vec![0xD5, 0x03, 0x20, 0x1F, 0xC0, 0x03, 0x5F, 0xD6]),
        ];
        aot::append_disk_jit_cache(&path, sig, &recs).unwrap();
        // Append partial truncated record (simulating mid-write crash)
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&[0x01, 0x02, 0x03, 0x04, 0x05]).unwrap();
        }
        let decoded = aot::read_disk_jit_cache(&path, sig);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].0, 0x20_0000_1000);
        assert_eq!(decoded[1].1, vec![0xD5, 0x03, 0x20, 0x1F, 0xC0, 0x03, 0x5F, 0xD6]);
        // Subsequent append after healed truncation must be fully readable on next boot!
        aot::append_disk_jit_cache(&path, sig, &[(0x20_0000_3000u64, vec![0xC3])]).unwrap();
        let decoded2 = aot::read_disk_jit_cache(&path, sig);
        assert_eq!(decoded2.len(), 3, "Healed cache must retain newly appended records");
        assert_eq!(decoded2[2].0, 0x20_0000_3000);
        // Mismatched signature must cleanly ignore stale cache
        assert!(aot::read_disk_jit_cache(&path, sig ^ 1).is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_carry_flag_preserved_across_call_and_ret_upx_pattern() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        // UPX getbit helper at 0x20_0004_0100: add ebx, ebx (01 DB); ret (C3) -> returns MSB of ebx in CF!
        let _ = engine.get_or_compile(0x20_0004_0100, &[0x01, 0xDB, 0xC3]).unwrap();
        // Caller at 0x20_0004_0000:
        //   xor eax, eax         (31 C0)               -> 2 bytes, next=0x02
        //   call 0x20_0004_0100  (E8 F9 00 00 00)      -> 5 bytes, next=0x07
        //   adc eax, eax         (11 C0)               -> 2 bytes, next=0x09
        //   call 0x20_0004_0100  (E8 F2 00 00 00)      -> 5 bytes, next=0x0E
        //   adc eax, eax         (11 C0)               -> 2 bytes, next=0x10
        //   call 0x20_0004_0100  (E8 EB 00 00 00)      -> 5 bytes, next=0x15
        //   adc eax, eax         (11 C0)               -> 2 bytes, next=0x17
        //   ret                  (C3)
        let caller: &[u8] = &[
            0x31, 0xC0,
            0xE8, 0xF9, 0x00, 0x00, 0x00,
            0x11, 0xC0,
            0xE8, 0xF2, 0x00, 0x00, 0x00,
            0x11, 0xC0,
            0xE8, 0xEB, 0x00, 0x00, 0x00,
            0x11, 0xC0,
            0xC3,
        ];
        let f_caller = engine.get_or_compile(0x20_0004_0000, caller).unwrap();
        let mut stack = vec![0u64; 32];
        stack[28] = 0xCAFE_9999;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.l1_code_cache = engine.l1_ptr();
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[3] = 0xA000_0000; // EBX top 3 bits = 1, 0, 1 => binary 101 = 5!
        let ret = f_caller(&mut ctx);
        assert_eq!(ret, 0xCAFE_9999);
        assert_eq!(ctx.regs[0] as u32, 0b101, "UPX call+adc bitstream must read CF across RET");
    }

    #[test]
    fn test_libvpx_simd_ops_aarch64_and_host() {
        // Exercises SSE2/SSSE3/SSE4.1 ops used heavily by libvpx/FMOD/Burst:
        //   pmaddwd xmm0, xmm1 (66 0F F5 C1)
        //   pavgb   xmm2, xmm3 (66 0F E0 D3)
        //   pabsw   xmm4, xmm4 (66 0F 38 1D E4)
        //   phaddw  xmm5, xmm6 (66 0F 38 01 EE)
        //   pmulhrsw xmm7, xmm1 (66 0F 38 0B F9)
        //   ret                 (C3)
        let code: &[u8] = &[
            0x66, 0x0F, 0xF5, 0xC1,
            0x66, 0x0F, 0xE0, 0xD3,
            0x66, 0x0F, 0x38, 0x1D, 0xE4,
            0x66, 0x0F, 0x38, 0x01, 0xEE,
            0x66, 0x0F, 0x38, 0x0B, 0xF9,
            0xC3,
        ];
        // Verify AArch64 NEON codegen succeeds with 0 unsupported ops
        let arm_tr = Translator::new(TargetArch::AArch64Android).unwrap();
        let arm_res = arm_tr.compile_function(0x20_0005_0000, code).unwrap();
        assert!(arm_res.unsupported_opcodes.is_empty(), "AArch64 unsupported: {:?}", arm_res.unsupported_opcodes);

        // Execute on HostNative and verify exact math
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        let f = engine.get_or_compile(0x20_0005_0000, code).unwrap();
        let mut stack = vec![0u64; 16];
        stack[12] = 0x1234;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(12) } as u64;

        let set_xmm = |dst: &mut [u64; 2], bytes: &[u8]| unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.as_mut_ptr() as *mut u8, 16);
        };
        let get_xmm = |src: &[u64; 2]| -> [u8; 16] {
            let mut out = [0u8; 16];
            unsafe { std::ptr::copy_nonoverlapping(src.as_ptr() as *const u8, out.as_mut_ptr(), 16); }
            out
        };

        // xmm0 = [2, 3, -4, 5, 10, 20, -30, 40] (i16x8)
        // xmm1 = [10, 20, 30, 40, 1, 2, 3, 4]   (i16x8)
        // pmaddwd -> [2*10+3*20=80, -4*30+5*40=80, 10*1+20*2=50, -30*3+40*4=70]
        let x0: [i16; 8] = [2, 3, -4, 5, 10, 20, -30, 40];
        let x1: [i16; 8] = [10, 20, 30, 40, 1, 2, 3, 4];
        set_xmm(&mut ctx.xmm[0], unsafe { std::slice::from_raw_parts(x0.as_ptr() as *const u8, 16) });
        set_xmm(&mut ctx.xmm[1], unsafe { std::slice::from_raw_parts(x1.as_ptr() as *const u8, 16) });
        // pavgb: (10 + 21 + 1) >> 1 = 16; (255 + 255 + 1) >> 1 = 255
        set_xmm(&mut ctx.xmm[2], &[10, 255, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        set_xmm(&mut ctx.xmm[3], &[21, 255, 1, 101, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // pabsw: [-5, 7, -32767, 0, ...]
        let x4: [i16; 8] = [-5, 7, -32767, 0, -1, 1, -100, 200];
        set_xmm(&mut ctx.xmm[4], unsafe { std::slice::from_raw_parts(x4.as_ptr() as *const u8, 16) });
        // phaddw xmm5, xmm6: [1+2, 3+4, 5+6, 7+8, 10+20, 30+40, 50+60, 70+80]
        let x5: [i16; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
        let x6: [i16; 8] = [10, 20, 30, 40, 50, 60, 70, 80];
        set_xmm(&mut ctx.xmm[5], unsafe { std::slice::from_raw_parts(x5.as_ptr() as *const u8, 16) });
        set_xmm(&mut ctx.xmm[6], unsafe { std::slice::from_raw_parts(x6.as_ptr() as *const u8, 16) });
        // pmulhrsw xmm7, xmm1: xmm7[0]=16384, xmm1[0]=10 -> (163840 + 16384) >> 15 = 5
        let x7: [i16; 8] = [16384, -16384, 32767, 0, 0, 0, 0, 0];
        set_xmm(&mut ctx.xmm[7], unsafe { std::slice::from_raw_parts(x7.as_ptr() as *const u8, 16) });

        assert_eq!(f(&mut ctx), 0x1234);

        let b0 = get_xmm(&ctx.xmm[0]);
        let r0: [i32; 4] = unsafe { std::ptr::read_unaligned(b0.as_ptr() as *const [i32; 4]) };
        assert_eq!(r0, [80, 80, 50, 70], "PMADDWD mismatch");
        let b2 = get_xmm(&ctx.xmm[2]);
        assert_eq!(&b2[0..4], &[16, 255, 1, 101], "PAVGB mismatch");

        let b4 = get_xmm(&ctx.xmm[4]);
        let r4: [i16; 8] = unsafe { std::ptr::read_unaligned(b4.as_ptr() as *const [i16; 8]) };
        assert_eq!(r4, [5, 7, 32767, 0, 1, 1, 100, 200], "PABSW mismatch");

        let b5 = get_xmm(&ctx.xmm[5]);
        let r5: [i16; 8] = unsafe { std::ptr::read_unaligned(b5.as_ptr() as *const [i16; 8]) };
        assert_eq!(r5, [3, 7, 11, 15, 30, 70, 110, 150], "PHADDW mismatch");

        let b7 = get_xmm(&ctx.xmm[7]);
        let r7: [i16; 8] = unsafe { std::ptr::read_unaligned(b7.as_ptr() as *const [i16; 8]) };
        assert_eq!(r7[0], 5, "PMULHRSW[0] mismatch");
        assert_eq!(r7[1], -10, "PMULHRSW[1] mismatch");
        assert_eq!(r7[2], 30, "PMULHRSW[2] mismatch");
    }

    #[test]
    fn test_rep_movsq_cmpsb_and_sse3_fmod_ops() {
        // 1) REP MOVSQ (F3 48 A5) + RET (C3) — exact instruction from UnityPlayer.dll+0xAA5E5B!
        let movsq_code: &[u8] = &[0xF3, 0x48, 0xA5, 0xC3];
        let arm_tr = Translator::new(TargetArch::AArch64Android).unwrap();
        let arm_movsq = arm_tr.compile_function(0x20_0006_0000, movsq_code).unwrap();
        assert!(
            arm_movsq.unsupported_opcodes.is_empty(),
            "REP MOVSQ must NOT hit unsupported: {:?}",
            arm_movsq.unsupported_opcodes
        );

        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        let f_movsq = engine.get_or_compile(0x20_0006_0000, movsq_code).unwrap();
        let src: [u64; 4] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 0xAAAA_BBBB_CCCC_DDDD, 0xCAFE_BABE_DEAD_BEEF];
        let mut dst: [u64; 4] = [0; 4];
        let mut stack = vec![0u64; 16];
        stack[12] = 0x7777;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(12) } as u64;
        ctx.regs[1] = 4; // RCX = 4 qwords
        ctx.regs[6] = src.as_ptr() as u64; // RSI
        ctx.regs[7] = dst.as_mut_ptr() as u64; // RDI
        assert_eq!(f_movsq(&mut ctx), 0x7777);
        assert_eq!(dst, src, "REP MOVSQ must copy all 4 qwords");
        assert_eq!(ctx.regs[1], 0);

        // 2) REPE CMPSB (F3 A6) + RET (C3)
        let cmpsb_code: &[u8] = &[0xF3, 0xA6, 0xC3];
        let arm_cmpsb = arm_tr.compile_function(0x20_0006_0080, cmpsb_code).unwrap();
        assert!(arm_cmpsb.unsupported_opcodes.is_empty(), "REPE CMPSB must compile cleanly");

        // 3) SSE3 FMOD DSP ops: addsubps xmm0, xmm1 (F2 0F D0 C1) | hsubps xmm2, xmm3 (F2 0F 7D D3)
        //    | movshdup xmm4, xmm0 (F3 0F 16 E0) | movsldup xmm5, xmm1 (F3 0F 12 E9) | addsubpd xmm6, xmm7 (66 0F D0 F7) | ret
        let sse3_code: &[u8] = &[
            0xF2, 0x0F, 0xD0, 0xC1,
            0xF2, 0x0F, 0x7D, 0xD3,
            0xF3, 0x0F, 0x16, 0xE0,
            0xF3, 0x0F, 0x12, 0xE9,
            0x66, 0x0F, 0xD0, 0xF7,
            0xC3,
        ];
        let arm_sse3 = arm_tr.compile_function(0x20_0006_0100, sse3_code).unwrap();
        assert!(arm_sse3.unsupported_opcodes.is_empty(), "SSE3 unsupported: {:?}", arm_sse3.unsupported_opcodes);

        let f_sse3 = engine.get_or_compile(0x20_0006_0100, sse3_code).unwrap();
        let mut ctx2 = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx2.regs[4] = unsafe { stack.as_mut_ptr().add(12) } as u64;
        let write_f32x4 = |dst: &mut [u64; 2], v: [f32; 4]| unsafe {
            std::ptr::copy_nonoverlapping(v.as_ptr() as *const u8, dst.as_mut_ptr() as *mut u8, 16);
        };
        let read_f32x4 = |src: &[u64; 2]| -> [f32; 4] {
            unsafe { std::ptr::read_unaligned(src.as_ptr() as *const [f32; 4]) }
        };
        let write_f64x2 = |dst: &mut [u64; 2], v: [f64; 2]| unsafe {
            std::ptr::copy_nonoverlapping(v.as_ptr() as *const u8, dst.as_mut_ptr() as *mut u8, 16);
        };
        let read_f64x2 = |src: &[u64; 2]| -> [f64; 2] {
            unsafe { std::ptr::read_unaligned(src.as_ptr() as *const [f64; 2]) }
        };

        write_f32x4(&mut ctx2.xmm[0], [10.0, 20.0, 30.0, 40.0]);
        write_f32x4(&mut ctx2.xmm[1], [1.0, 2.0, 3.0, 4.0]);
        write_f32x4(&mut ctx2.xmm[2], [10.0, 3.0, 20.0, 5.0]);
        write_f32x4(&mut ctx2.xmm[3], [8.0, 2.0, 15.0, 10.0]);
        write_f64x2(&mut ctx2.xmm[6], [100.0, 200.0]);
        write_f64x2(&mut ctx2.xmm[7], [15.0, 25.0]);

        assert_eq!(f_sse3(&mut ctx2), 0x7777);
        assert_eq!(read_f32x4(&ctx2.xmm[0]), [9.0, 22.0, 27.0, 44.0], "ADDSUBPS mismatch");
        assert_eq!(read_f32x4(&ctx2.xmm[2]), [7.0, 15.0, 6.0, 5.0], "HSUBPS mismatch");
        assert_eq!(read_f32x4(&ctx2.xmm[4]), [22.0, 22.0, 44.0, 44.0], "MOVSHDUP mismatch");
        assert_eq!(read_f32x4(&ctx2.xmm[5]), [1.0, 1.0, 3.0, 3.0], "MOVSLDUP mismatch");
        assert_eq!(read_f64x2(&ctx2.xmm[6]), [85.0, 225.0], "ADDSUBPD mismatch");
    }

    #[test]
    fn test_2way_l1_collision_and_inline_tail_call() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();
        // Pick two distinct VAs that intentionally collide into the SAME L1 set!
        // Because l1_index(va) = (va ^ (va >> 4) ^ (va >> 21)) & ((1<<19)-1), adding (1<<40) keeps l1_index identical!
        let va_a: u64 = 0x20_0007_0000;
        let va_b: u64 = va_a + (1u64 << 40);
        assert_eq!(l1_index(va_a), l1_index(va_b), "Test VAs must share an L1 set");

        // Function A: mov eax, 111; ret
        let f_a = engine.get_or_compile(va_a, &[0xB8, 111, 0, 0, 0, 0xC3]).unwrap();
        // Function B: mov eax, 222; ret
        let f_b = engine.get_or_compile(va_b, &[0xB8, 222, 0, 0, 0, 0xC3]).unwrap();
        // Both must live in L1 simultaneously (way 0 and way 1)!
        assert_eq!(engine.lookup(va_a).unwrap() as usize, f_a as usize);
        assert_eq!(engine.lookup(va_b).unwrap() as usize, f_b as usize);
        // Verify way 1 actually holds va_b in l1_table
        let set_base = l1_index(va_a) * L1_SET_U64S;
        assert_eq!(engine.l1_table[set_base].load(Ordering::Acquire), va_a);
        assert_eq!(engine.l1_table[set_base + 2].load(Ordering::Acquire), va_b);

        // Tail-call thunk at va_thunk = 0x20_0007_0100: jmp rel32 -> va_a (-0x105 = 0xFFFF_FEFB)
        let va_thunk: u64 = 0x20_0007_0100;
        let rel = (va_a as i64 - (va_thunk as i64 + 5)) as i32;
        let mut thunk_code = vec![0xE9];
        thunk_code.extend_from_slice(&rel.to_le_bytes());
        let f_thunk = engine.get_or_compile(va_thunk, &thunk_code).unwrap();

        let mut stack = vec![0u64; 16];
        stack[12] = 0xBEEF_1234;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.l1_code_cache = engine.l1_ptr();
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(12) } as u64;
        // Executing thunk must chain directly through L1 to va_a and return 0xBEEF_1234 with RAX=111 and tail_depth=0!
        let ret = f_thunk(&mut ctx);
        assert_eq!(ret, 0xBEEF_1234);
        assert_eq!(ctx.regs[0], 111);
        assert_eq!(ctx.exit_reason, ExitReason::Return as u32);
        assert_eq!(ctx.tail_depth, 0);

        // Exclusion must neutralize way 1 cleanly
        engine.exclude_from_l1(va_b);
        assert_eq!(engine.l1_table[set_base + 2].load(Ordering::Acquire), u64::MAX);
    }

    #[test]
    fn test_exact_liveness_diamond_partial_write_and_indirect_l1_jmp() {
        let engine = JitEngine::new(TargetArch::HostNative, 1024 * 1024).unwrap();

        // 1) Diamond partial write: only one path modifies R10 (`mov r10d, 777`).
        //    Path RCX==0 must preserve caller's original R10 (0x1234_5678_9ABC_DEF0)!
        //    Path RCX!=0 must overwrite R10 with 777!
        //    0: test rcx, rcx      (48 85 C9)
        //    3: je +7 -> 12        (74 07)
        //    5: mov r10d, 777      (41 BA 09 03 00 00) -> 6 bytes? Wait: 41 BA 09 03 00 00 is 6 bytes, so next is 11!
        //    11: ret               (C3)
        let diamond_code: &[u8] = &[
            0x48, 0x85, 0xC9,                   // test rcx, rcx
            0x74, 0x06,                         // je +6 -> ret
            0x41, 0xBA, 0x09, 0x03, 0x00, 0x00, // mov r10d, 777
            0xC3,                               // ret
        ];
        let f_dia = engine.get_or_compile(0x20_0008_0000, diamond_code).unwrap();
        let mut stack = vec![0u64; 32];
        stack[28] = 0xDEAD_0001;
        let mut ctx = GuestContext::new(&DEFAULT_CALLBACKS);
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[1] = 0; // skip write to R10
        ctx.regs[10] = 0x1234_5678_9ABC_DEF0;
        assert_eq!(f_dia(&mut ctx), 0xDEAD_0001);
        assert_eq!(ctx.regs[10], 0x1234_5678_9ABC_DEF0, "Untouched path must preserve R10");

        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[1] = 1; // take write to R10
        assert_eq!(f_dia(&mut ctx), 0xDEAD_0001);
        assert_eq!(ctx.regs[10], 777, "Taken path must update R10");

        // 2) Callee sets RAX=42; caller calls callee via L1 and returns WITHOUT touching RAX,
        //    and another diamond caller preserves callee's RAX=42 on one branch and overrides on the other.
        let va_callee: u64 = 0x20_0008_1000;
        let _f_callee = engine
            .get_or_compile(va_callee, &[0xB8, 42, 0, 0, 0, 0xC3]) // mov eax, 42; ret
            .unwrap();

        let va_caller: u64 = 0x20_0008_1100;
        let call_rel = (va_callee as i64 - (va_caller as i64 + 5)) as i32;
        let mut caller_code = vec![0xE8]; // call va_callee
        caller_code.extend_from_slice(&call_rel.to_le_bytes());
        caller_code.extend_from_slice(&[
            0x48, 0x85, 0xD2,       // test rdx, rdx
            0x74, 0x05,             // je +5 -> ret (preserve RAX=42!)
            0xB8, 99, 0, 0, 0,      // mov eax, 99
            0xC3,                   // ret
        ]);
        let f_caller = engine.get_or_compile(va_caller, &caller_code).unwrap();

        stack[28] = 0xDEAD_0002;
        ctx.l1_code_cache = engine.l1_ptr();
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[0] = 0;
        ctx.regs[2] = 0; // preserve callee RAX=42
        assert_eq!(f_caller(&mut ctx), 0xDEAD_0002);
        assert_eq!(ctx.regs[0], 42, "Diamond path after CALL must preserve callee RAX=42");

        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[2] = 1; // override RAX=99
        assert_eq!(f_caller(&mut ctx), 0xDEAD_0002);
        assert_eq!(ctx.regs[0], 99);

        // 3) Partial byte write (`mov al, 0x77`) must preserve upper 56 bits of RAX,
        //    and scalar `movss xmm0, xmm1` must preserve upper 96 bits of XMM0!
        let partial_code: &[u8] = &[
            0xB0, 0x77,             // mov al, 0x77
            0xF3, 0x0F, 0x10, 0xC1, // movss xmm0, xmm1
            0xC3,                   // ret
        ];
        let f_partial = engine.get_or_compile(0x20_0008_2000, partial_code).unwrap();
        stack[28] = 0xDEAD_0003;
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[0] = 0xAABB_CCDD_EEFF_0011;
        ctx.xmm[0] = [0x1122_3344_0000_0000, 0x5566_7788_99AA_BBCC];
        ctx.xmm[1] = [0x0000_0000_3F80_0000, 0xDEAD_BEEF_DEAD_BEEF];
        assert_eq!(f_partial(&mut ctx), 0xDEAD_0003);
        assert_eq!(ctx.regs[0], 0xAABB_CCDD_EEFF_0077, "mov al must preserve upper 56 bits of RAX");
        assert_eq!(ctx.xmm[0][0], 0x1122_3344_3F80_0000, "movss reg,reg must preserve bits 32..63");
        assert_eq!(ctx.xmm[0][1], 0x5566_7788_99AA_BBCC, "movss reg,reg must preserve bits 64..127");

        // 4) Indirect `jmp rcx` must chain directly through L1 to va_callee (ExitReason::Return, RAX=42)!
        let f_ind = engine.get_or_compile(0x20_0008_3000, &[0xFF, 0xE1]).unwrap(); // jmp rcx
        stack[28] = 0xDEAD_0004;
        ctx.regs[4] = unsafe { stack.as_mut_ptr().add(28) } as u64;
        ctx.regs[0] = 0;
        ctx.regs[1] = va_callee;
        assert_eq!(f_ind(&mut ctx), 0xDEAD_0004);
        assert_eq!(ctx.regs[0], 42, "Indirect jmp rcx must chain via L1 to callee");
        assert_eq!(ctx.exit_reason, ExitReason::Return as u32);
        assert_eq!(ctx.tail_depth, 0);
    }

    #[test]
    fn leaf_inlining_matches_non_inlined_and_rejects_unsafe_leaves() {
        let tr = Translator::new(TargetArch::HostNative).unwrap();

        // 1) Pure leaf helper at 0x20_0009_1000:
        //    lea eax, [rcx + rdx*2 + 5] ; 67/8D 44 51 05 -> 8D 44 51 05
        //    addss xmm0, xmm1           ; F3 0F 58 C1
        //    ret                        ; C3
        let leaf_va: u64 = 0x20_0009_1000;
        let leaf_bytes: &[u8] = &[0x8D, 0x44, 0x51, 0x05, 0xF3, 0x0F, 0x58, 0xC1, 0xC3];

        // 2) Pure empty `ret` stub at 0x20_0009_1100:
        let noop_va: u64 = 0x20_0009_1100;
        let noop_bytes: &[u8] = &[0xC3];

        // 3) Unsafe leaves that MUST be rejected:
        //    - touches RSP (`mov rax, [rsp+8]; ret`)
        assert!(lower::extract_inlinable_leaf(0x1000, &[0x48, 0x8B, 0x44, 0x24, 0x08, 0xC3]).is_none());
        //    - contains conditional branch (`test rcx, rcx; je +2; xor eax, eax; ret`)
        assert!(lower::extract_inlinable_leaf(0x1000, &[0x48, 0x85, 0xC9, 0x74, 0x02, 0x31, 0xC0, 0xC3]).is_none());
        //    - contains LOCK prefix (`lock add dword ptr [rcx], 1; ret`)
        assert!(lower::extract_inlinable_leaf(0x1000, &[0xF0, 0x83, 0x01, 0x01, 0xC3]).is_none());
        //    - contains trapping integer `div ecx; ret`
        assert!(lower::extract_inlinable_leaf(0x1000, &[0xF7, 0xF1, 0xC3]).is_none());
        //    - > 24 instructions before ret
        let mut long_leaf = vec![0x90u8; 25];
        long_leaf.push(0xC3);
        assert!(lower::extract_inlinable_leaf(0x1000, &long_leaf).is_none());

        // Caller at 0x20_0009_0000:
        //   0x00: test r8d, r8d           (45 85 C0)
        //   0x03: je +5 -> 0x0A           (74 05)
        //   0x05: call noop_va            (E8 <rel32>)  -- branch fallthrough leader!
        //   0x0A: call leaf_va            (E8 <rel32>)  -- branch target leader!
        //   0x0F: mov ecx, eax            (89 C1)
        //   0x11: call leaf_va            (E8 <rel32>)  -- second inline of same callee!
        //   0x16: ret                     (C3)
        let caller_va: u64 = 0x20_0009_0000;
        let rel_noop = (noop_va as i64 - (caller_va + 0x0A) as i64) as i32;
        let rel_leaf1 = (leaf_va as i64 - (caller_va + 0x0F) as i64) as i32;
        let rel_leaf2 = (leaf_va as i64 - (caller_va + 0x16) as i64) as i32;
        let mut caller_bytes = Vec::new();
        caller_bytes.extend_from_slice(&[0x45, 0x85, 0xC0, 0x74, 0x05]);
        caller_bytes.push(0xE8);
        caller_bytes.extend_from_slice(&rel_noop.to_le_bytes());
        caller_bytes.push(0xE8);
        caller_bytes.extend_from_slice(&rel_leaf1.to_le_bytes());
        caller_bytes.extend_from_slice(&[0x89, 0xC1]);
        caller_bytes.push(0xE8);
        caller_bytes.extend_from_slice(&rel_leaf2.to_le_bytes());
        caller_bytes.push(0xC3);

        // Compile WITH leaf inlining: all 3 calls inline cleanly (zero L1 calls needed at runtime!).
        let cf_inlined = tr
            .compile_function_with_inliner(caller_va, &caller_bytes, |va| {
                if va == leaf_va {
                    Some(Cow::Borrowed(leaf_bytes))
                } else if va == noop_va {
                    Some(Cow::Borrowed(noop_bytes))
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(cf_inlined.inlined_calls, 3);
        assert!(cf_inlined.unsupported_opcodes.is_empty());

        // Execute inlined caller via JitEngine WITHOUT ever compiling leaf_va or noop_va —
        // proves 100% of calls were elided and verifies exact integer + SSE results!
        let eng_inlined = JitEngine::new(TargetArch::HostNative, 0x100000).unwrap();
        let f_inlined = eng_inlined
            .register_native_stub(caller_va, &cf_inlined.code)
            .unwrap();

        // Also execute non-inlined baseline via JitEngine with L1 chaining to leaf_va & noop_va.
        let eng_base = JitEngine::new(TargetArch::HostNative, 0x100000).unwrap();
        let _ = eng_base.get_or_compile(leaf_va, leaf_bytes).unwrap();
        let _ = eng_base.get_or_compile(noop_va, noop_bytes).unwrap();
        let f_base = eng_base.get_or_compile(caller_va, &caller_bytes).unwrap();

        for r8 in [0u64, 1u64] {
            let mut stack1 = [0u64; 32];
            let mut stack2 = [0u64; 32];
            stack1[28] = 0xDEAD_9001;
            stack2[28] = 0xDEAD_9001;
            let mut ctx1 = GuestContext::new(&DEFAULT_CALLBACKS);
            let mut ctx2 = GuestContext::new(&DEFAULT_CALLBACKS);
            ctx1.l1_code_cache = eng_inlined.l1_ptr();
            ctx2.l1_code_cache = eng_base.l1_ptr();
            ctx1.regs[4] = unsafe { stack1.as_mut_ptr().add(28) } as u64;
            ctx2.regs[4] = unsafe { stack2.as_mut_ptr().add(28) } as u64;
            ctx1.regs[1] = 10; // rcx
            ctx2.regs[1] = 10;
            ctx1.regs[2] = 7;  // rdx -> 1st call: 10 + 14 + 5 = 29; 2nd call: 29 + 14 + 5 = 48
            ctx2.regs[2] = 7;
            ctx1.regs[8] = r8;
            ctx2.regs[8] = r8;
            ctx1.xmm[0] = [1.5f32.to_bits() as u64, 0];
            ctx2.xmm[0] = [1.5f32.to_bits() as u64, 0];
            ctx1.xmm[1] = [2.25f32.to_bits() as u64, 0];
            ctx2.xmm[1] = [2.25f32.to_bits() as u64, 0];

            assert_eq!(f_inlined(&mut ctx1), 0xDEAD_9001);
            assert_eq!(f_base(&mut ctx2), 0xDEAD_9001);
            assert_eq!(ctx1.regs[0], 48);
            assert_eq!(ctx1.regs[0], ctx2.regs[0]);
            assert_eq!(ctx1.regs[1], ctx2.regs[1]);
            assert_eq!(ctx1.xmm[0][0] as u32, (6.0f32).to_bits());
            assert_eq!(ctx1.xmm[0], ctx2.xmm[0]);
            assert_eq!(ctx1.regs[4], unsafe { stack1.as_mut_ptr().add(29) } as u64);
        }

        // Verify L1-excluded target is NEVER inlined by JitEngine::resolve_cold_with_inliner.
        let eng_excl = JitEngine::new(TargetArch::HostNative, 0x100000).unwrap();
        eng_excl.exclude_from_l1(leaf_va);
        let mut saw_leaf = false;
        let _ = eng_excl
            .resolve_cold_with_inliner(
                caller_va,
                &caller_bytes,
                || None,
                |va| {
                    if va == leaf_va {
                        saw_leaf = true;
                        Some(Cow::Borrowed(leaf_bytes))
                    } else {
                        None
                    }
                },
            )
            .unwrap();
        assert!(!saw_leaf, "L1-excluded VA must never be resolved for leaf inlining");
    }

    #[test]
    fn test_aarch64_direct_bl_and_tail_call_relocations() {
        let tr = Translator::new(TargetArch::AArch64Android).unwrap();
        let caller_va = 0x18000_1000u64;
        let callee_a = 0x18000_2000u64;
        let callee_b = 0x18000_3000u64;
        let excluded_c = 0x18000_4000u64;

        // call callee_a; call excluded_c; jmp callee_b (tail call)
        let mut code = Vec::new();
        let rel_a = (callee_a as i64 - (caller_va + 5) as i64) as i32;
        code.push(0xE8);
        code.extend_from_slice(&rel_a.to_le_bytes());
        let rel_c = (excluded_c as i64 - (caller_va + 10) as i64) as i32;
        code.push(0xE8);
        code.extend_from_slice(&rel_c.to_le_bytes());
        let rel_b = (callee_b as i64 - (caller_va + 15) as i64) as i32;
        code.push(0xE9);
        code.extend_from_slice(&rel_b.to_le_bytes());

        let base = tr.compile_function(caller_va, &code).unwrap();
        assert!(base.direct_relocs.is_empty());

        let direct = tr
            .compile_function_with_opts(
                caller_va,
                &code,
                |_| None,
                |va| va == callee_a || va == callee_b,
                true,
            )
            .unwrap();
        assert!(direct.unsupported_opcodes.is_empty());
        assert_eq!(direct.direct_relocs.len(), 2, "expected 2 direct BL relocs (call + tail jmp)");
        assert!(
            direct.direct_relocs.iter().any(|&(_, t)| t == callee_a),
            "missing direct BL reloc for callee_a"
        );
        assert!(
            direct.direct_relocs.iter().any(|&(_, t)| t == callee_b),
            "missing direct BL reloc for tail callee_b"
        );
        assert!(
            !direct.direct_relocs.iter().any(|&(_, t)| t == excluded_c),
            "excluded target must never emit a direct BL"
        );
        for &(off, _) in &direct.direct_relocs {
            let off = off as usize;
            assert_eq!(off % 4, 0);
            let insn = u32::from_le_bytes(direct.code[off..off + 4].try_into().unwrap());
            assert_eq!(insn, 0x9400_0000, "expected unpatched AArch64 BL 0 at offset {}", off);
        }
        assert!(
            direct.code.len() < base.code.len(),
            "direct BL should shrink code: direct={} base={}",
            direct.code.len(),
            base.code.len()
        );
    }

    #[test]
    fn test_scalar_sse_shadow_cache_bit_exact() {
        let tr = Translator::new(TargetArch::HostNative).unwrap();
        let va = 0x18000_5000u64;
        // Function testing scalar f32/f64 chains, reg-to-reg movss upper-lane preservation,
        // f32<->f64 conversions, and branch boundary materialization:
        //   movss xmm0, [rcx]          ; f3 0f 10 01        (zeros upper 96 bits)
        //   mulss xmm0, [rcx+4]        ; f3 0f 59 41 04     (deferred scalar f32)
        //   addss xmm0, [rcx+8]        ; f3 0f 58 41 08     (deferred scalar f32)
        //   movss xmm1, xmm0           ; f3 0f 10 c8        (MUST preserve xmm1 upper 96 bits!)
        //   subss xmm1, [rcx+12]       ; f3 0f 5c 49 0c     (deferred scalar f32 on xmm1)
        //   movss [rdx], xmm1          ; f3 0f 11 0a        (store lane 0)
        //   cvtss2sd xmm2, xmm1        ; f3 0f 5a d1        (preserves xmm2 upper 64 bits!)
        //   addsd xmm2, [rcx+16]       ; f2 0f 58 51 10     (deferred scalar f64)
        //   cvtsd2ss xmm3, xmm2        ; f2 0f 5a da        (preserves xmm3 upper 96 bits!)
        //   movss [rdx+4], xmm3        ; f3 0f 11 5a 04
        //   test r8d, r8d              ; 45 85 c0
        //   je +5                      ; 74 05
        //   addss xmm0, [rcx+4]        ; f3 0f 58 41 04
        //   ret                        ; c3
        let code: &[u8] = &[
            0xf3, 0x0f, 0x10, 0x01,
            0xf3, 0x0f, 0x59, 0x41, 0x04,
            0xf3, 0x0f, 0x58, 0x41, 0x08,
            0xf3, 0x0f, 0x10, 0xc8,
            0xf3, 0x0f, 0x5c, 0x49, 0x0c,
            0xf3, 0x0f, 0x11, 0x0a,
            0xf3, 0x0f, 0x5a, 0xd1,
            0xf2, 0x0f, 0x58, 0x51, 0x10,
            0xf2, 0x0f, 0x5a, 0xda,
            0xf3, 0x0f, 0x11, 0x5a, 0x04,
            0x45, 0x85, 0xc0,
            0x74, 0x05,
            0xf3, 0x0f, 0x58, 0x41, 0x04,
            0xc3,
        ];

        let cf_ref = tr
            .compile_function_with_summary(va, code, |_| None, |_| false, |_| CalleeRegSummary::ALL, false, false)
            .unwrap();
        let cf_opt = tr
            .compile_function_with_summary(va, code, |_| None, |_| false, |_| CalleeRegSummary::ALL, true, true)
            .unwrap();
        assert!(cf_ref.unsupported_opcodes.is_empty());
        assert!(cf_opt.unsupported_opcodes.is_empty());

        let eng_ref = JitEngine::new(TargetArch::HostNative, 0x100000).unwrap();
        let eng_opt = JitEngine::new(TargetArch::HostNative, 0x100000).unwrap();
        let f_ref = eng_ref.register_native_stub(va, &cf_ref.code).unwrap();
        let f_opt = eng_opt.register_native_stub(va, &cf_opt.code).unwrap();

        #[repr(C, align(16))]
        struct InBuf { a: f32, b: f32, c: f32, d: f32, e: f64 }
        let inp = InBuf { a: 3.5, b: -2.25, c: 10.75, d: 1.5, e: 0.125 };

        for r8 in [0u64, 1u64] {
            let mut out1 = [0f32; 4];
            let mut out2 = [0f32; 4];
            let mut s1 = [0u64; 16];
            let mut s2 = [0u64; 16];
            s1[8] = 0xCAFE_1234;
            s2[8] = 0xCAFE_1234;
            let mut c1 = GuestContext::new(&DEFAULT_CALLBACKS);
            let mut c2 = GuestContext::new(&DEFAULT_CALLBACKS);
            for c in [&mut c1, &mut c2] {
                c.regs[1] = &inp as *const _ as u64;
                c.regs[8] = r8;
                // Seed distinct upper lanes in xmm0..xmm3 to verify exact bit preservation!
                c.xmm[0] = [0xAAAA_BBBB_CCCC_DDDD, 0x1111_2222_3333_4444];
                c.xmm[1] = [0xDEAD_BEEF_1234_5678, 0x9988_7766_5544_3322];
                c.xmm[2] = [0x0102_0304_0506_0708, 0xFACE_B00C_C0DE_F00D];
                c.xmm[3] = [0x7777_8888_9999_AAAA, 0xBBBB_CCCC_DDDD_EEEE];
            }
            c1.regs[2] = out1.as_mut_ptr() as u64;
            c2.regs[2] = out2.as_mut_ptr() as u64;
            c1.regs[4] = unsafe { s1.as_mut_ptr().add(8) } as u64;
            c2.regs[4] = unsafe { s2.as_mut_ptr().add(8) } as u64;

            assert_eq!(f_ref(&mut c1), 0xCAFE_1234);
            assert_eq!(f_opt(&mut c2), 0xCAFE_1234);
            assert_eq!(out1, out2);
            assert_eq!(c1.xmm, c2.xmm, "scalar SSE shadow cache must preserve all 128 bits identically");
        }

        // Verify AArch64 code shrinks with scalar SSE shadow cache enabled!
        let tr_arm = Translator::new(TargetArch::AArch64Android).unwrap();
        let arm_ref = tr_arm
            .compile_function_with_summary(va, code, |_| None, |_| false, |_| CalleeRegSummary::ALL, false, false)
            .unwrap();
        let arm_opt = tr_arm
            .compile_function_with_summary(va, code, |_| None, |_| false, |_| CalleeRegSummary::ALL, false, true)
            .unwrap();
        assert!(
            arm_opt.code.len() < arm_ref.code.len(),
            "scalar SSE cache should shrink AArch64 code: opt={} ref={}",
            arm_opt.code.len(),
            arm_ref.code.len()
        );
    }

    #[test]
    fn test_aarch64_interprocedural_clobber_summary() {
        // Pure leaf callee: only writes RAX and XMM0 (plus RSP on ret).
        let callee_va = 0x18000_9000u64;
        let callee_bytes: &[u8] = &[
            0x48, 0x8d, 0x41, 0x01,       // lea rax, [rcx+1]
            0xf3, 0x0f, 0x58, 0xc1,       // addss xmm0, xmm1
            0xc3,                         // ret
        ];
        let raw = summarize_function_regs(callee_va, callee_bytes);
        assert!(!raw.has_unknown);
        assert!(raw.direct_callees.is_empty());
        assert_eq!(raw.local_gpr_write, (1 << 0) | (1 << 4));
        assert_eq!(raw.local_xmm_write, 1 << 0);

        // Caller keeps RBX, RBP, R12, R13 live across 3 direct BL calls (like a loop body).
        let caller_va = 0x18000_8000u64;
        let mut caller = vec![
            0x48, 0x01, 0xcb,             // add rbx, rcx
            0x48, 0x01, 0xd5,             // add rbp, rdx
            0x49, 0x01, 0xcc,             // add r12, rcx
            0x49, 0x01, 0xd5,             // add r13, rdx
        ];
        for _ in 0..3 {
            let next_ip = caller_va + caller.len() as u64 + 5;
            let rel = (callee_va as i64 - next_ip as i64) as i32;
            caller.push(0xE8);
            caller.extend_from_slice(&rel.to_le_bytes());
            caller.extend_from_slice(&[
                0x48, 0x01, 0xd8,         // add rax, rbx
                0x48, 0x01, 0xe8,         // add rax, rbp
                0x4c, 0x01, 0xe0,         // add rax, r12
                0x4c, 0x01, 0xe8,         // add rax, r13
                0x48, 0x89, 0xc1,         // mov rcx, rax
            ]);
        }
        caller.push(0xC3);

        let tr = Translator::new(TargetArch::AArch64Android).unwrap();
        let cf_all = tr
            .compile_function_with_summary(
                caller_va,
                &caller,
                |_| None,
                |va| va == callee_va,
                |_| CalleeRegSummary::ALL,
                true,
                true,
            )
            .unwrap();
        let sum = CalleeRegSummary {
            clobbers_gpr: raw.local_gpr_write,
            clobbers_xmm: raw.local_xmm_write,
        };
        let cf_sum = tr
            .compile_function_with_summary(
                caller_va,
                &caller,
                |_| None,
                |va| va == callee_va,
                |va| if va == callee_va { sum } else { CalleeRegSummary::ALL },
                true,
                true,
            )
            .unwrap();
        assert_eq!(cf_sum.direct_relocs.len(), 3);
        assert!(
            cf_sum.code.len() < cf_all.code.len(),
            "interprocedural clobber summary must eliminate post-BL reloads: sum={} all={}",
            cf_sum.code.len(),
            cf_all.code.len()
        );
    }
}

#[cfg(test)]
mod concurrency_tests {
    use super::*;
    #[test]
    fn concurrent_pause_compiles_once_and_preserves_return() {
        let engine=JitEngine::new(TargetArch::HostNative,0x100000).unwrap();
        let start=std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(||{
                    start.wait();
                    let _=engine.get_or_compile(0x140002000,&[0xf3,0x90,0xb8,42,0,0,0,0xc3]).unwrap();
                });
            }
        });
        assert_eq!(engine.lazy_compiled_count.load(Ordering::Relaxed),1);
        assert!(engine.compiling.lock().is_empty());
        assert_eq!(engine.drain_pending_disk_cache().len(),1);
        let mut ctx=GuestContext::new(&DEFAULT_CALLBACKS);
        let mut stack=[0x1234u64;8];
        ctx.regs[4]=stack.as_mut_ptr() as u64;
        let f=engine.lookup(0x140002000).unwrap();
        assert_eq!(f(&mut ctx),0x1234);
        assert_eq!(ctx.regs[0],42);
    }
}
