use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use cranelift_codegen::binemit::Reloc;
use cranelift_codegen::entity::EntityRef;
use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::{
    types, AbiParam, AtomicRmwOp, ConstantData, Endianness, ExtFuncData, ExternalName, FuncRef,
    InstBuilder, MemFlags, SigRef, Signature, Type, UserExternalName, Value,
};
use cranelift_codegen::isa::{self, CallConv, TargetIsa};
use cranelift_codegen::FinalizedRelocTarget;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::Context;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use target_lexicon::{Architecture, Triple};
use thiserror::Error;

use crate::context::{
    l1_index, ExitReason, GuestContext, L1_CACHE_MASK, L1_MAX_TAIL_DEPTH, L1_SET_BYTES_SHIFT,
};

// Arithmetic flag liveness bits
const FL_CF: u8 = 1 << 0;
const FL_ZF: u8 = 1 << 1;
const FL_SF: u8 = 1 << 2;
const FL_OF: u8 = 1 << 3;
const FL_PF: u8 = 1 << 4;
const FL_ALL: u8 = FL_CF | FL_ZF | FL_SF | FL_OF | FL_PF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    AArch64Android,
    HostNative,
}

#[derive(Debug, Error)]
pub enum LowerError {
    #[error("ISA setup failed: {0}")]
    Isa(String),
    #[error("Cranelift compile error: {0}")]
    Compile(String),
    #[error("Empty guest function at 0x{0:x}")]
    EmptyFunction(u64),
}

#[derive(Debug, Clone)]
pub struct CompiledFunction {
    pub guest_va: u64,
    pub guest_size: u32,
    pub code: Vec<u8>,
    pub instruction_count: usize,
    pub inlined_calls: usize,
    pub unsupported_opcodes: Vec<Mnemonic>,
    /// Intra-module AArch64 direct `BL` relocations `(code_offset_in_func, target_guest_va)`
    /// produced when `compile_function_with_opts` enables direct linking.
    pub direct_relocs: Vec<(u32, u64)>,
}

/// Interprocedural register-clobber summary for an intra-module direct `BL` callee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalleeRegSummary {
    /// Bitmask of GPRs (0..15) that the callee or any transitive callee may modify.
    pub clobbers_gpr: u16,
    /// Bitmask of XMMs (0..15) that the callee or any transitive callee may modify.
    pub clobbers_xmm: u16,
}

impl CalleeRegSummary {
    pub const ALL: Self = Self {
        clobbers_gpr: 0xFFFF,
        clobbers_xmm: 0xFFFF,
    };
}

/// Raw local register-write & direct-call summary of one guest function, used by `aot_cli`
/// to compute a conservative bottom-up fixed-point `CalleeRegSummary` across a PE module.
#[derive(Debug, Clone)]
pub struct RawFuncRegSummary {
    pub local_gpr_write: u16,
    pub local_xmm_write: u16,
    pub direct_callees: Vec<u64>,
    pub has_unknown: bool,
}

/// Decodes one guest function and extracts its local GPR/XMM write masks and external
/// direct-branch/call targets for whole-module interprocedural clobber analysis.
pub fn summarize_function_regs(guest_va: u64, bytes: &[u8]) -> RawFuncRegSummary {
    if bytes.is_empty() {
        return RawFuncRegSummary {
            local_gpr_write: 0xFFFF,
            local_xmm_write: 0xFFFF,
            direct_callees: Vec::new(),
            has_unknown: true,
        };
    }
    let func_end = guest_va.wrapping_add(bytes.len() as u64);
    let mut decoder = Decoder::with_ip(64, bytes, guest_va, DecoderOptions::NONE);
    let mut local_gpr_write = 1u16 << 4; // RSP always touched by CALL/RET
    let mut local_xmm_write = 0u16;
    let mut direct_callees = Vec::new();
    let mut has_unknown = false;
    let mut last_ins: Option<Instruction> = None;

    while decoder.can_decode() {
        let ins = decoder.decode();
        if ins.is_invalid() {
            has_unknown = true;
            break;
        }
        let m = ins.mnemonic();
        if matches!(
            m,
            Mnemonic::Syscall
                | Mnemonic::Int
                | Mnemonic::Int3
                | Mnemonic::Into
                | Mnemonic::Ud2
                | Mnemonic::Xrstor
                | Mnemonic::Xrstor64
                | Mnemonic::Fxrstor
                | Mnemonic::Fxrstor64
        ) {
            has_unknown = true;
        }
        let (_, _, gw, _, _, xw) = ins_reg_effects(&ins);
        local_gpr_write |= gw;
        local_xmm_write |= xw;

        match ins.flow_control() {
            FlowControl::Call => {
                if ins.op_kind(0) == OpKind::NearBranch64 || ins.op_kind(0) == OpKind::NearBranch32
                {
                    direct_callees.push(ins.near_branch_target());
                } else {
                    has_unknown = true;
                }
            }
            FlowControl::IndirectCall
            | FlowControl::IndirectBranch
            | FlowControl::Exception
            | FlowControl::Interrupt => {
                has_unknown = true;
            }
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                let target = ins.near_branch_target();
                if target < guest_va || target >= func_end {
                    direct_callees.push(target);
                }
            }
            _ => {}
        }
        last_ins = Some(ins);
    }

    if let Some(last) = last_ins {
        if !matches!(
            last.flow_control(),
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Exception
                | FlowControl::Interrupt
        ) {
            direct_callees.push(last.next_ip());
        }
    }

    RawFuncRegSummary {
        local_gpr_write,
        local_xmm_write,
        direct_callees,
        has_unknown,
    }
}

const MAX_INLINE_LEAF_INSNS: usize = 24;
const MAX_INLINE_BUDGET_PER_FUNC: usize = 96;

#[inline]
fn is_rsp_reg(reg: Register) -> bool {
    matches!(reg, Register::RSP | Register::ESP | Register::SP | Register::SPL)
}

#[inline]
fn is_supported_inline_reg(reg: Register) -> bool {
    reg == Register::None
        || reg == Register::RIP
        || Lowerer::gpr_slot(reg).is_some()
        || Lowerer::xmm_slot(reg).is_some()
}

#[inline]
fn is_pure_inlinable_mnemonic(m: Mnemonic) -> bool {
    use Mnemonic::*;
    matches!(
        m,
        Nop | Mov
            | Movsx
            | Movsxd
            | Movzx
            | Lea
            | Cmove
            | Cmovne
            | Cmova
            | Cmovae
            | Cmovb
            | Cmovbe
            | Cmovg
            | Cmovge
            | Cmovl
            | Cmovle
            | Cmovs
            | Cmovns
            | Cmovo
            | Cmovno
            | Cmovp
            | Cmovnp
            | Sete
            | Setne
            | Seta
            | Setae
            | Setb
            | Setbe
            | Setg
            | Setge
            | Setl
            | Setle
            | Sets
            | Setns
            | Seto
            | Setno
            | Setp
            | Setnp
            | Bswap
            | Cwde
            | Cdqe
            | Cdq
            | Cqo
            | Add
            | Sub
            | Adc
            | Sbb
            | Inc
            | Dec
            | Neg
            | Not
            | And
            | Or
            | Xor
            | Test
            | Cmp
            | Shl
            | Shr
            | Sar
            | Rol
            | Ror
            | Imul
            | Bsf
            | Bsr
            | Tzcnt
            | Lzcnt
            | Popcnt
            | Movss
            | Movsd
            | Movaps
            | Movups
            | Movapd
            | Movupd
            | Movdqa
            | Movdqu
            | Movd
            | Movq
            | Vmovss
            | Vmovsd
            | Vmovaps
            | Vmovups
            | Vmovapd
            | Vmovupd
            | Vmovdqa
            | Vmovdqu
            | Vmovd
            | Vmovq
            | Addss
            | Addsd
            | Addps
            | Addpd
            | Subss
            | Subsd
            | Subps
            | Subpd
            | Mulss
            | Mulsd
            | Mulps
            | Mulpd
            | Divss
            | Divsd
            | Divps
            | Divpd
            | Sqrtss
            | Sqrtsd
            | Minss
            | Minsd
            | Minps
            | Minpd
            | Maxss
            | Maxsd
            | Maxps
            | Maxpd
            | Vaddss
            | Vaddsd
            | Vaddps
            | Vaddpd
            | Vsubss
            | Vsubsd
            | Vsubps
            | Vsubpd
            | Vmulss
            | Vmulsd
            | Vmulps
            | Vmulpd
            | Vdivss
            | Vdivsd
            | Vdivps
            | Vdivpd
            | Vsqrtss
            | Vsqrtsd
            | Vminss
            | Vminsd
            | Vminps
            | Vminpd
            | Vmaxss
            | Vmaxsd
            | Vmaxps
            | Vmaxpd
            | Xorps
            | Xorpd
            | Pxor
            | Vxorps
            | Vxorpd
            | Vpxor
            | Andps
            | Andpd
            | Pand
            | Vandps
            | Vandpd
            | Vpand
            | Andnps
            | Andnpd
            | Pandn
            | Vandnps
            | Vandnpd
            | Vpandn
            | Orps
            | Orpd
            | Por
            | Vorps
            | Vorpd
            | Vpor
            | Shufps
            | Pshufd
            | Unpcklps
            | Unpckhps
            | Movlhps
            | Movhlps
            | Cvtss2sd
            | Cvtsd2ss
            | Cvtsi2ss
            | Cvtsi2sd
            | Cvtss2si
            | Cvtsd2si
            | Cvttss2si
            | Cvttsd2si
            | Ucomiss
            | Ucomisd
            | Comiss
            | Comisd
            | Vucomiss
            | Vcomiss
    )
}

/// Validates and decodes a pure straight-line leaf function (`<= 12` instructions + bare `ret`)
/// with zero `RSP` references, zero atomics/locks, zero branches/calls, and 100% natively lowered
/// non-trapping opcodes so eliding the `CALL`/`RET` frame is semantically exact.
pub fn extract_inlinable_leaf(target_va: u64, bytes: &[u8]) -> Option<Vec<Instruction>> {
    if bytes.is_empty() {
        return None;
    }
    let slice = &bytes[..bytes.len().min(192)];
    let mut dec = Decoder::with_ip(64, slice, target_va, DecoderOptions::NONE);
    let mut body = Vec::with_capacity(MAX_INLINE_LEAF_INSNS);
    while dec.can_decode() {
        let ins = dec.decode();
        if ins.is_invalid() {
            return None;
        }
        if ins.mnemonic() == Mnemonic::Ret && ins.op_count() == 0 {
            return Some(body);
        }
        if body.len() >= MAX_INLINE_LEAF_INSNS {
            return None;
        }
        if ins.flow_control() != FlowControl::Next
            || ins.has_lock_prefix()
            || ins.has_rep_prefix()
            || ins.has_repne_prefix()
            || ins.has_xacquire_prefix()
            || ins.has_xrelease_prefix()
            || ins.segment_prefix() != Register::None
            || !is_pure_inlinable_mnemonic(ins.mnemonic())
        {
            return None;
        }
        for op_idx in 0..ins.op_count() {
            match ins.op_kind(op_idx) {
                OpKind::Register => {
                    let r = ins.op_register(op_idx);
                    if is_rsp_reg(r) || !is_supported_inline_reg(r) {
                        return None;
                    }
                }
                OpKind::Memory => {
                    let base = ins.memory_base();
                    let idx = ins.memory_index();
                    if is_rsp_reg(base)
                        || is_rsp_reg(idx)
                        || !is_supported_inline_reg(base)
                        || !is_supported_inline_reg(idx)
                    {
                        return None;
                    }
                }
                OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64 => {}
                _ => return None,
            }
        }
        body.push(ins);
    }
    None
}

pub struct Translator {
    isa: Arc<dyn TargetIsa>,
    call_conv: CallConv,
}

// The PE loader supplies a 1 KiB window when no .pdata bounds exist.
// Never compile following functions after a straight-line leaf returns.
pub fn leaf_extent(bytes:&[u8])->&[u8] {
    if bytes.len()!=1024 {return bytes}
    let mut dec=Decoder::new(64,bytes,DecoderOptions::NONE);
    while dec.can_decode(){
        let ins=dec.decode();
        if ins.is_invalid(){break}
        match ins.flow_control(){
            FlowControl::Next=>continue,
            FlowControl::Return if ins.mnemonic()==Mnemonic::Ret=>return &bytes[..dec.position()],
            _=>break,
        }
    }
    bytes
}
#[test]
fn leaf_ends_before_unrelated_functions() {
    let mut b=[0x90;1024];
    b[..6].copy_from_slice(&[0xb8,0xc3,0,0,0,0xc3]);
    assert_eq!(leaf_extent(&b).len(),6);
    b[..2].copy_from_slice(&[0x74,8]);
    assert_eq!(leaf_extent(&b).len(),1024);
    assert_eq!(leaf_extent(&b[..99]).len(),99);
}

impl Translator {
    pub fn new(target: TargetArch) -> Result<Self, LowerError> {
        let mut flag_builder = settings::builder();
        flag_builder
            .set("opt_level", "speed")
            .map_err(|e| LowerError::Isa(e.to_string()))?;
        flag_builder
            .set("is_pic", "true")
            .map_err(|e| LowerError::Isa(e.to_string()))?;
        let flags = settings::Flags::new(flag_builder);

        let triple: Triple = match target {
            TargetArch::AArch64Android => "aarch64-unknown-linux-android"
                .parse()
                .map_err(|e: target_lexicon::ParseError| LowerError::Isa(e.to_string()))?,
            TargetArch::HostNative => Triple::host(),
        };

        let mut isa_builder =
            isa::lookup(triple).map_err(|e| LowerError::Isa(e.to_string()))?;
        match target {
            TargetArch::AArch64Android => {
                // Cortex-A725 (Dimensity 8500-Ultra) supports ARMv8.1 LSE (CASAL/LDADDAL/SWPAL)
                let _ = isa_builder.set("has_lse", "true");
            }
            TargetArch::HostNative => {
                // Enable SSE3..SSE4.2 on x86_64 hosts so 128-bit Cranelift vector ops lower cleanly in tests
                let _ = isa_builder.set("has_sse3", "true");
                let _ = isa_builder.set("has_ssse3", "true");
                let _ = isa_builder.set("has_sse41", "true");
                let _ = isa_builder.set("has_sse42", "true");
                let _ = isa_builder.set("has_popcnt", "true");
            }
        }
        let isa = isa_builder
            .finish(flags)
            .map_err(|e| LowerError::Isa(e.to_string()))?;

        let call_conv = isa.default_call_conv();
        Ok(Self { isa, call_conv })
    }

    pub fn arch_name(&self) -> String {
        self.isa.triple().to_string()
    }

    /// Translates one x86-64 guest function into optimized AArch64 (or host native) machine code
    /// using selective SSA register promotion, CFG dead-flag elimination, CMP/TEST fusion,
    /// 128-bit NEON SIMD, ARMv8.1 LSE atomics, and inline L1 BLR call chaining.
    pub fn compile_function(
        &self,
        guest_va: u64,
        bytes: &[u8],
    ) -> Result<CompiledFunction, LowerError> {
        self.compile_function_with_summary(
            guest_va,
            bytes,
            |_| None,
            |_| false,
            |_| CalleeRegSummary::ALL,
            false,
            false,
        )
    }

    /// Like `compile_function`, additionally inlining short pure straight-line leaf callees
    /// (`<= 24` instructions, zero `RSP` references, non-trapping) resolved via `resolve_callee`,
    /// splitting cold blocks, and eliding redundant scalar SSE lane-0 insert/extract hops.
    pub fn compile_function_with_inliner<'a, F>(
        &self,
        guest_va: u64,
        bytes: &[u8],
        resolve_callee: F,
    ) -> Result<CompiledFunction, LowerError>
    where
        F: FnMut(u64) -> Option<Cow<'a, [u8]>>,
    {
        self.compile_function_with_summary(
            guest_va,
            bytes,
            resolve_callee,
            |_| false,
            |_| CalleeRegSummary::ALL,
            true,
            true,
        )
    }

    /// Full AOT/JIT compilation entry point with optional leaf inlining, intra-module direct
    /// AArch64 `BL` call linking (returning patch offsets in `CompiledFunction::direct_relocs`),
    /// and Cranelift cold-block splitting for rare error/tail/miss paths.
    pub fn compile_function_with_opts<'a, F, D>(
        &self,
        guest_va: u64,
        bytes: &[u8],
        resolve_callee: F,
        can_direct_call: D,
        split_cold_blocks: bool,
    ) -> Result<CompiledFunction, LowerError>
    where
        F: FnMut(u64) -> Option<Cow<'a, [u8]>>,
        D: FnMut(u64) -> bool,
    {
        self.compile_function_with_summary(
            guest_va,
            bytes,
            resolve_callee,
            can_direct_call,
            |_| CalleeRegSummary::ALL,
            split_cold_blocks,
            split_cold_blocks,
        )
    }

    /// Full AOT/JIT compilation entry point additionally accepting whole-module interprocedural
    /// `CalleeRegSummary` clobber masks for direct `BL` calls (eliminating redundant reloads of
    /// callee-preserved GPR/XMM registers across intra-module calls) and scalar SSE shadow caching.
    pub fn compile_function_with_summary<'a, F, D, S>(
        &self,
        guest_va: u64,
        bytes: &[u8],
        mut resolve_callee: F,
        mut can_direct_call: D,
        mut callee_summary: S,
        split_cold_blocks: bool,
        opt_scalar_sse: bool,
    ) -> Result<CompiledFunction, LowerError>
    where
        F: FnMut(u64) -> Option<Cow<'a, [u8]>>,
        D: FnMut(u64) -> bool,
        S: FnMut(u64) -> CalleeRegSummary,
    {
        if bytes.is_empty() {
            return Err(LowerError::EmptyFunction(guest_va));
        }

        let func_end = guest_va.wrapping_add(bytes.len() as u64);

        // Pass 1: Decode instructions and discover intra-function CFG basic block leaders.
        let mut decoder = Decoder::with_ip(64, bytes, guest_va, DecoderOptions::NONE);
        let mut raw_instrs: Vec<Instruction> = Vec::with_capacity(bytes.len() / 3 + 4);
        let mut leaders: BTreeSet<u64> = BTreeSet::new();
        leaders.insert(guest_va);

        while decoder.can_decode() {
            let ins = decoder.decode();
            if ins.is_invalid() {
                break;
            }
            let next_ip = ins.next_ip();
            match ins.flow_control() {
                FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                    let target = ins.near_branch_target();
                    if target >= guest_va && target < func_end {
                        leaders.insert(target);
                    }
                    if next_ip < func_end {
                        leaders.insert(next_ip);
                    }
                }
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Exception
                | FlowControl::Interrupt => {
                    if next_ip < func_end {
                        leaders.insert(next_ip);
                    }
                }
                _ => {}
            }
            raw_instrs.push(ins);
        }

        if raw_instrs.is_empty() {
            return Err(LowerError::EmptyFunction(guest_va));
        }

        let caller_end_ip = raw_instrs.last().map(|i| i.next_ip()).unwrap_or(func_end);
        let valid_ips: HashSet<u64> = raw_instrs.iter().map(|i| i.ip()).collect();
        leaders.retain(|ip| valid_ips.contains(ip));

        // Pass 1.25: Inline short pure straight-line leaf calls before CFG liveness & SSA promotion
        // so callers skip GuestContext spill/reload, push/pop ret_ip, and L1 BLR dispatch overhead.
        let mut instrs: Vec<Instruction> = Vec::with_capacity(raw_instrs.len());
        let mut block_leader_ip: Vec<Option<u64>> = Vec::with_capacity(raw_instrs.len());
        let mut inlined_calls = 0usize;
        let mut inline_budget = MAX_INLINE_BUDGET_PER_FUNC;

        for ins in raw_instrs {
            let call_ip = ins.ip();
            let is_leader = leaders.contains(&call_ip);
            if inline_budget > 0
                && ins.mnemonic() == Mnemonic::Call
                && ins.op0_kind() == OpKind::NearBranch64
            {
                let target = ins.near_branch_target();
                if target != guest_va {
                    if let Some(callee_bytes) = resolve_callee(target) {
                        if let Some(body) = extract_inlinable_leaf(target, callee_bytes.as_ref()) {
                            let cost = body.len().max(1);
                            if cost <= inline_budget {
                                inline_budget -= cost;
                                inlined_calls += 1;
                                if body.is_empty() {
                                    // Pure `ret` stub: preserve basic-block attachment with a Nop.
                                    let nop = Decoder::with_ip(64, &[0x90], call_ip, DecoderOptions::NONE).decode();
                                    instrs.push(nop);
                                    block_leader_ip.push(is_leader.then_some(call_ip));
                                } else {
                                    for (k, leaf_ins) in body.into_iter().enumerate() {
                                        instrs.push(leaf_ins);
                                        block_leader_ip.push(if k == 0 && is_leader {
                                            Some(call_ip)
                                        } else {
                                            None
                                        });
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }
            }
            instrs.push(ins);
            block_leader_ip.push(is_leader.then_some(call_ip));
        }

        // Pass 1.5: Register touch masks, interprocedural direct-BL clobbers & CFG backward liveness.
        let allow_direct_bl = matches!(self.isa.triple().architecture, Architecture::Aarch64(_));
        let mut call_clobbers: Vec<(u16, u16)> = Vec::with_capacity(instrs.len());
        for ins in &instrs {
            if ins.mnemonic() == Mnemonic::Call
                && (ins.op_kind(0) == OpKind::NearBranch64
                    || ins.op_kind(0) == OpKind::NearBranch32)
            {
                let t_va = ins.near_branch_target();
                if allow_direct_bl && can_direct_call(t_va) {
                    let s = callee_summary(t_va);
                    // AAPCS64 has no 128-bit callee-saved SIMD registers (only low 64-bit d8..d15),
                    // so always reload live 128-bit XMMs from GuestContext rather than forcing
                    // Cranelift to double-spill Q registers onto the native stack.
                    // GPRs stay in callee-saved x19..x28 across BL with zero post-call reloads!
                    call_clobbers.push((s.clobbers_gpr | (1 << 4), 0xFFFF));
                    continue;
                }
            }
            call_clobbers.push((0xFFFF, 0xFFFF));
        }
        let analysis = analyze_function(&instrs, &block_leader_ip, &call_clobbers, guest_va, func_end);

        // Build Cranelift function: extern "C" fn(ctx: *mut GuestContext) -> u64
        let mut ctx = Context::new();
        ctx.func.signature = Signature::new(self.call_conv);
        ctx.func.signature.params.push(AbiParam::new(types::I64));
        ctx.func.signature.returns.push(AbiParam::new(types::I64));

        let mut fb_ctx = FunctionBuilderContext::new();
        let mut unsupported_opcodes: Vec<Mnemonic> = Vec::new();
        let mut direct_callee_vas: Vec<u64> = Vec::new();
        {
            let mut builder = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
            let entry_block = builder.create_block();
            builder.append_block_params_for_function_params(entry_block);

            let mut block_map: HashMap<u64, cranelift_codegen::ir::Block> =
                HashMap::with_capacity(leaders.len());
            for &ip in &leaders {
                block_map.insert(ip, builder.create_block());
            }

            builder.switch_to_block(entry_block);
            let ctx_ptr = builder.block_params(entry_block)[0];

            // Declare SSA variables densely starting at 0 for touched GPRs, XMMs, and flags.
            let mut next_var = 0u32;
            let mut gpr_vars = [None; 16];
            let mut xmm_vars = [None; 16];
            let mut flag_vars = [None; 5]; // 0:CF 1:ZF 2:SF 3:OF 4:PF

            let trusted = MemFlags::trusted();
            for i in 0..16usize {
                if (analysis.gpr_mask & (1u16 << i)) != 0 {
                    let v = Variable::new(next_var as usize);
                    next_var += 1;
                    builder.declare_var(v, types::I64);
                    let init = if (analysis.gpr_live_in_entry & (1u16 << i)) != 0 {
                        builder
                            .ins()
                            .load(types::I64, trusted, ctx_ptr, Lowerer::reg_off(i))
                    } else {
                        builder.ins().iconst(types::I64, 0)
                    };
                    builder.def_var(v, init);
                    gpr_vars[i] = Some(v);
                }
            }
            let mut zero_vec_const = None;
            for i in 0..16usize {
                if (analysis.xmm_mask & (1u16 << i)) != 0 {
                    let v = Variable::new(next_var as usize);
                    next_var += 1;
                    builder.declare_var(v, types::I8X16);
                    let init = if (analysis.xmm_live_in_entry & (1u16 << i)) != 0 {
                        builder
                            .ins()
                            .load(types::I8X16, trusted, ctx_ptr, Lowerer::xmm_off(i))
                    } else {
                        let handle = *zero_vec_const.get_or_insert_with(|| {
                            builder
                                .func
                                .dfg
                                .constants
                                .insert(ConstantData::from([0u8; 16].as_slice()))
                        });
                        builder.ins().vconst(types::I8X16, handle)
                    };
                    builder.def_var(v, init);
                    xmm_vars[i] = Some(v);
                }
            }
            let flag_offs = [
                GuestContext::OFF_CF,
                GuestContext::OFF_ZF,
                GuestContext::OFF_SF,
                GuestContext::OFF_OF,
                GuestContext::OFF_PF,
            ];
            for f in 0..5usize {
                let bit = 1u8 << f;
                if (analysis.flags_used & bit) != 0 {
                    let v = Variable::new(next_var as usize);
                    next_var += 1;
                    builder.declare_var(v, types::I64);
                    let init = if (analysis.live_in_entry & bit) != 0 {
                        builder.ins().load(types::I64, trusted, ctx_ptr, flag_offs[f])
                    } else {
                        builder.ins().iconst(types::I64, 0)
                    };
                    builder.def_var(v, init);
                    flag_vars[f] = Some(v);
                }
            }

            let first_blk = block_map[&guest_va];
            builder.ins().jump(first_blk, &[]);
            builder.switch_to_block(first_blk);

            let mut lowerer = Lowerer {
                builder: &mut builder,
                ctx_ptr,
                call_conv: self.call_conv,
                block_map: &block_map,
                unsupported_opcodes: &mut unsupported_opcodes,
                terminated: false,
                gpr_vars,
                xmm_vars,
                flag_vars,
                flags_used: analysis.flags_used,
                live_flags: FL_ALL,
                cur_gpr_dirty_before: 0,
                cur_xmm_dirty_before: 0,
                cur_gpr_dirty_after: 0,
                cur_xmm_dirty_after: 0,
                cur_gpr_live_after: analysis.gpr_mask,
                cur_xmm_live_after: analysis.xmm_mask,
                can_direct_call: &mut can_direct_call,
                allow_direct_bl,
                split_cold_blocks,
                opt_scalar_sse,
                direct_callee_map: HashMap::new(),
                direct_callee_vas: &mut direct_callee_vas,
                direct_callee_sig: None,
                shared_propagate_blk: None,
                shared_unwind_blk: None,
                xmm_f32: [None; 16],
                xmm_f64: [None; 16],
                xmm_pending_f32: [None; 16],
                xmm_pending_f64: [None; 16],
            };

            let mut idx = 0usize;
            while idx < instrs.len() {
                let ins = &instrs[idx];
                if idx > 0 {
                    if let Some(leader_ip) = block_leader_ip[idx] {
                        if let Some(&blk) = lowerer.block_map.get(&leader_ip) {
                            if !lowerer.terminated {
                                lowerer.materialize_all_xmms();
                                lowerer.builder.ins().jump(blk, &[]);
                            }
                            lowerer.clear_all_xmm_scalars();
                            lowerer.builder.switch_to_block(blk);
                            lowerer.terminated = false;
                        }
                    }
                }
                if lowerer.terminated {
                    idx += 1;
                    continue;
                }

                // Peephole fusion: CMP / TEST directly followed by Jcc / CMOVcc / SETcc
                // in the same basic block when flags are dead after the consumer!
                if idx + 1 < instrs.len() {
                    let next_ins = &instrs[idx + 1];
                    if block_leader_ip[idx + 1].is_none()
                        && analysis.live_after[idx + 1] == 0
                    {
                        lowerer.cur_gpr_dirty_before = analysis.gpr_dirty_before[idx + 1];
                        lowerer.cur_xmm_dirty_before = analysis.xmm_dirty_before[idx + 1];
                        lowerer.cur_gpr_dirty_after = analysis.gpr_dirty_after[idx + 1];
                        lowerer.cur_xmm_dirty_after = analysis.xmm_dirty_after[idx + 1];
                        lowerer.cur_gpr_live_after = analysis.gpr_live_after[idx + 1];
                        lowerer.cur_xmm_live_after = analysis.xmm_live_after[idx + 1];
                        if lowerer.try_lower_fused_cmp_or_test(ins, next_ins) {
                            idx += 2;
                            continue;
                        }
                    }
                }

                lowerer.live_flags = analysis.live_after[idx];
                lowerer.cur_gpr_dirty_before = analysis.gpr_dirty_before[idx];
                lowerer.cur_xmm_dirty_before = analysis.xmm_dirty_before[idx];
                lowerer.cur_gpr_dirty_after = analysis.gpr_dirty_after[idx];
                lowerer.cur_xmm_dirty_after = analysis.xmm_dirty_after[idx];
                lowerer.cur_gpr_live_after = analysis.gpr_live_after[idx];
                lowerer.cur_xmm_live_after = analysis.xmm_live_after[idx];
                lowerer.lower_instruction(ins);
                idx += 1;
            }

            if !lowerer.terminated {
                lowerer.cur_gpr_dirty_after = analysis.gpr_dirty_after.last().copied().unwrap_or(0);
                lowerer.cur_xmm_dirty_after = analysis.xmm_dirty_after.last().copied().unwrap_or(0);
                lowerer.emit_tail_jump_external(caller_end_ip);
            }
            lowerer.emit_shared_cold_exits();

            builder.seal_all_blocks();
            builder.finalize();
        }

        let mut ctrl = Default::default();
        let (code, raw_relocs) = {
            let compiled = ctx
                .compile(self.isa.as_ref(), &mut ctrl)
                .map_err(|e| LowerError::Compile(format!("at 0x{:x}: {:?}", guest_va, e)))?;
            let code = compiled.code_buffer().to_vec();
            let mut raw_relocs = Vec::new();
            if !direct_callee_vas.is_empty() {
                for rel in compiled.buffer.relocs() {
                    if rel.kind == Reloc::Arm64Call {
                        if let FinalizedRelocTarget::ExternalName(ExternalName::User(uref)) =
                            rel.target
                        {
                            debug_assert_eq!(rel.addend, 0);
                            raw_relocs.push((rel.offset, uref));
                        }
                    }
                }
            }
            (code, raw_relocs)
        };

        let mut direct_relocs = Vec::with_capacity(raw_relocs.len());
        if !raw_relocs.is_empty() {
            let user_funcs = ctx.func.params.user_named_funcs();
            for (offset, uref) in raw_relocs {
                let uname = &user_funcs[uref];
                if uname.namespace == 0 {
                    if let Some(&target_va) = direct_callee_vas.get(uname.index as usize) {
                        direct_relocs.push((offset, target_va));
                    }
                }
            }
        }

        Ok(CompiledFunction {
            guest_va,
            guest_size: bytes.len() as u32,
            code,
            instruction_count: instrs.len(),
            inlined_calls,
            unsupported_opcodes,
            direct_relocs,
        })
    }
}

struct FuncAnalysis {
    gpr_mask: u16,
    xmm_mask: u16,
    gpr_live_in_entry: u16,
    xmm_live_in_entry: u16,
    gpr_dirty_before: Vec<u16>,
    xmm_dirty_before: Vec<u16>,
    gpr_dirty_after: Vec<u16>,
    xmm_dirty_after: Vec<u16>,
    gpr_live_after: Vec<u16>,
    xmm_live_after: Vec<u16>,
    flags_used: u8,
    live_in_entry: u8,
    live_after: Vec<u8>,
}

/// Computes exact conservative per-instruction `(gpr_read, gpr_kill, gpr_write, xmm_read, xmm_kill, xmm_write)`.
/// `kill` only includes registers guaranteed to be 100% overwritten (full 64-bit GPR or full 128-bit XMM)
/// without reading their previous value; partial/conditional writes remain in `read` + `write` with `kill = 0`.
fn ins_reg_effects(ins: &Instruction) -> (u16, u16, u16, u16, u16, u16) {
    use Mnemonic::*;
    let m = ins.mnemonic();
    let op_count = ins.op_count();

    // Fast recognition of self-zeroing idioms (`xor eax, eax`, `sub rax, rax`, `xorps xmm0, xmm0`, `vpxor xmm0, xmm1, xmm1`)
    if matches!(m, Xor | Sub)
        && op_count == 2
        && ins.op_kind(0) == OpKind::Register
        && ins.op_kind(1) == OpKind::Register
        && ins.op_register(0) == ins.op_register(1)
    {
        if let Some((idx, width, _)) = Lowerer::gpr_slot(ins.op_register(0)) {
            if width >= 4 {
                let bit = 1u16 << idx;
                return (0, bit, bit, 0, 0, 0);
            }
        }
    }
    if matches!(m, Xorps | Xorpd | Pxor | Psubb | Psubw | Psubd | Psubq)
        && op_count == 2
        && ins.op_kind(0) == OpKind::Register
        && ins.op_kind(1) == OpKind::Register
        && ins.op_register(0) == ins.op_register(1)
    {
        if let Some(idx) = Lowerer::xmm_slot(ins.op_register(0)) {
            let bit = 1u16 << idx;
            return (0, 0, 0, 0, bit, bit);
        }
    }
    if matches!(m, Vxorps | Vxorpd | Vpxor | Vpsubb | Vpsubw | Vpsubd | Vpsubq)
        && op_count == 3
        && ins.op_kind(0) == OpKind::Register
        && ins.op_kind(1) == OpKind::Register
        && ins.op_kind(2) == OpKind::Register
        && ins.op_register(1) == ins.op_register(2)
    {
        if let Some(idx) = Lowerer::xmm_slot(ins.op_register(0)) {
            let bit = 1u16 << idx;
            return (0, 0, 0, 0, bit, bit);
        }
    }

    let mut gpr_read = 0u16;
    let mut gpr_kill = 0u16;
    let mut gpr_write = 0u16;
    let mut xmm_read = 0u16;
    let mut xmm_kill = 0u16;
    let mut xmm_write = 0u16;

    let op0_read_only = matches!(
        m,
        Cmp | Test
            | Bt
            | Ucomiss
            | Comiss
            | Vucomiss
            | Vcomiss
            | Ucomisd
            | Comisd
            | Vucomisd
            | Vcomisd
            | Ptest
            | Vptest
            | Push
            | Jmp
            | Call
            | Prefetcht0
            | Prefetcht1
            | Prefetcht2
            | Prefetchnta
            | Prefetchw
    );

    let op0_pure_gpr_write = matches!(
        m,
        Mov | Movzx
            | Movsx
            | Movsxd
            | Lea
            | Pop
            | Movd
            | Movq
            | Vmovd
            | Vmovq
            | Pmovmskb
            | Movmskps
            | Movmskpd
            | Vpmovmskb
            | Vmovmskps
            | Vmovmskpd
            | Pextrw
            | Pextrd
            | Pextrq
            | Pextrb
            | Vpextrw
            | Vpextrd
            | Vpextrq
            | Vpextrb
            | Cvttss2si
            | Cvttsd2si
            | Cvtss2si
            | Cvtsd2si
            | Vcvttss2si
            | Vcvttsd2si
            | Vcvtss2si
            | Vcvtsd2si
            | Popcnt
            | Tzcnt
            | Lzcnt
    ) || (m == Imul && op_count == 3);

    let op0_pure_xmm_write = matches!(
        m,
        Movaps
            | Movups
            | Movapd
            | Movupd
            | Movdqa
            | Movdqu
            | Lddqu
            | Vmovaps
            | Vmovups
            | Vmovapd
            | Vmovupd
            | Vmovdqa
            | Vmovdqu
            | Vlddqu
            | Movd
            | Movq
            | Vmovd
            | Vmovq
            | Pshufd
            | Pshufhw
            | Pshuflw
            | Vpshufd
            | Vpshufhw
            | Vpshuflw
            | Cvtdq2ps
            | Cvtps2dq
            | Cvttps2dq
            | Cvtdq2pd
            | Cvtpd2dq
            | Cvttpd2dq
            | Cvtps2pd
            | Cvtpd2ps
            | Sqrtps
            | Sqrtpd
            | Rsqrtps
            | Rcpps
            | Movsldup
            | Movshdup
            | Movddup
            | Pmovzxbw
            | Pmovzxbd
            | Pmovzxbq
            | Pmovzxwd
            | Pmovzxwq
            | Pmovzxdq
            | Pmovsxbw
            | Pmovsxbd
            | Pmovsxbq
            | Pmovsxwd
            | Pmovsxwq
            | Pmovsxdq
            | Vbroadcastss
            | Vbroadcastsd
            | Vpbroadcastb
            | Vpbroadcastw
            | Vpbroadcastd
            | Vpbroadcastq
    ) || (matches!(m, Movss | Movsd | Vmovss | Vmovsd)
        && op_count == 2
        && ins.op_kind(1) == OpKind::Memory)
        || (op_count >= 3
            && matches!(
                m,
                Vmovss
                    | Vmovsd
                    | Vaddps
                    | Vsubps
                    | Vmulps
                    | Vdivps
                    | Vminps
                    | Vmaxps
                    | Vaddpd
                    | Vsubpd
                    | Vmulpd
                    | Vdivpd
                    | Vminpd
                    | Vmaxpd
                    | Vaddss
                    | Vsubss
                    | Vmulss
                    | Vdivss
                    | Vminss
                    | Vmaxss
                    | Vaddsd
                    | Vsubsd
                    | Vmulsd
                    | Vdivsd
                    | Vminsd
                    | Vmaxsd
                    | Vandps
                    | Vandnps
                    | Vorps
                    | Vxorps
                    | Vandpd
                    | Vandnpd
                    | Vorpd
                    | Vxorpd
                    | Vpand
                    | Vpandn
                    | Vpor
                    | Vpxor
                    | Vshufps
                    | Vshufpd
                    | Vunpcklps
                    | Vunpckhps
                    | Vunpcklpd
                    | Vunpckhpd
                    | Vpaddb
                    | Vpaddw
                    | Vpaddd
                    | Vpaddq
                    | Vpsubb
                    | Vpsubw
                    | Vpsubd
                    | Vpsubq
                    | Vpmullw
                    | Vpmulld
                    | Vpmuludq
                    | Vpshufb
                    | Vpcmpeqb
                    | Vpcmpeqw
                    | Vpcmpeqd
                    | Vpcmpgtb
                    | Vpcmpgtw
                    | Vpcmpgtd
                    | Vcmpps
                    | Vcmppd
                    | Vcmpss
                    | Vcmpsd
                    | Vcvtsi2ss
                    | Vcvtsi2sd
                    | Vcvtss2sd
                    | Vcvtsd2ss
            ));

    for op in 0..op_count {
        match ins.op_kind(op) {
            OpKind::Register => {
                let r = ins.op_register(op);
                if let Some((idx, width, _)) = Lowerer::gpr_slot(r) {
                    let bit = 1u16 << idx;
                    if op == 0 {
                        if op0_read_only {
                            gpr_read |= bit;
                        } else if op0_pure_gpr_write && width >= 4 {
                            gpr_write |= bit;
                            gpr_kill |= bit;
                        } else {
                            gpr_read |= bit;
                            gpr_write |= bit;
                        }
                    } else {
                        gpr_read |= bit;
                        if matches!(m, Xchg | Xadd | Mulx) {
                            gpr_write |= bit;
                        }
                    }
                } else if let Some(idx) = Lowerer::xmm_slot(r) {
                    let bit = 1u16 << idx;
                    if op == 0 {
                        if op0_read_only {
                            xmm_read |= bit;
                        } else if op0_pure_xmm_write {
                            xmm_write |= bit;
                            xmm_kill |= bit;
                        } else {
                            xmm_read |= bit;
                            xmm_write |= bit;
                        }
                    } else {
                        xmm_read |= bit;
                    }
                }
            }
            OpKind::Memory => {
                let base = ins.memory_base();
                if base != Register::None && base != Register::RIP {
                    if let Some((idx, _, _)) = Lowerer::gpr_slot(base) {
                        gpr_read |= 1u16 << idx;
                    }
                }
                let idx_r = ins.memory_index();
                if idx_r != Register::None {
                    if let Some((idx, _, _)) = Lowerer::gpr_slot(idx_r) {
                        gpr_read |= 1u16 << idx;
                    }
                }
            }
            _ => {}
        }
    }

    // Implicit registers
    match m {
        Push | Pop | Call | Ret | Pushfq | Popfq => {
            gpr_read |= 1 << 4;
            gpr_write |= 1 << 4;
        }
        Leave => {
            gpr_read |= 1 << 5;
            gpr_write |= (1 << 4) | (1 << 5);
            gpr_kill |= 1 << 4;
        }
        Cbw | Cwde | Cdqe => {
            gpr_read |= 1 << 0;
            gpr_write |= 1 << 0;
        }
        Cdq | Cqo => {
            gpr_read |= 1 << 0;
            gpr_write |= 1 << 2;
            gpr_kill |= 1 << 2;
        }
        Mul | Div | Idiv => {
            gpr_read |= (1 << 0) | (1 << 2);
            gpr_write |= (1 << 0) | (1 << 2);
        }
        Imul if op_count == 1 => {
            gpr_read |= 1 << 0;
            gpr_write |= (1 << 0) | (1 << 2);
        }
        Mulx => {
            gpr_read |= 1 << 2;
        }
        Cmpxchg => {
            gpr_read |= 1 << 0;
            gpr_write |= 1 << 0;
        }
        Cmpxchg16b => {
            gpr_read |= (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
            gpr_write |= (1 << 0) | (1 << 2);
        }
        Cpuid => {
            gpr_read |= (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
            gpr_write |= (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
        }
        Rdtsc | Rdtscp | Xgetbv => {
            gpr_read |= (1 << 0) | (1 << 1) | (1 << 2);
            gpr_write |= (1 << 0) | (1 << 1) | (1 << 2);
        }
        Movsb | Movsw | Movsd | Movsq | Cmpsb | Cmpsw | Cmpsd | Cmpsq
            if op_count == 2
                && ins.op_kind(0) != OpKind::Register
                && ins.op_kind(1) != OpKind::Register =>
        {
            gpr_read |= (1 << 1) | (1 << 6) | (1 << 7);
            gpr_write |= (1 << 1) | (1 << 6) | (1 << 7);
        }
        Stosb | Stosw | Stosd | Stosq | Scasb | Scasw | Scasd | Scasq => {
            gpr_read |= (1 << 0) | (1 << 1) | (1 << 7);
            gpr_write |= (1 << 1) | (1 << 7);
        }
        Lodsb | Lodsw | Lodsd | Lodsq => {
            gpr_read |= (1 << 0) | (1 << 6);
            gpr_write |= (1 << 0) | (1 << 6);
        }
        Blendvps | Blendvpd | Pblendvb => {
            xmm_read |= 1 << 0; // implicit XMM0 mask in SSE4.1
        }
        Fxsave | Fxsave64 => {
            xmm_read = 0xFFFF;
        }
        Fxrstor | Fxrstor64 => {
            xmm_write = 0xFFFF;
            xmm_kill = 0xFFFF;
        }
        _ => {}
    }

    (gpr_read, gpr_kill, gpr_write, xmm_read, xmm_kill, xmm_write)
}

fn cc_flags_read(cc: ConditionCode) -> u8 {
    match cc {
        ConditionCode::o | ConditionCode::no => FL_OF,
        ConditionCode::b | ConditionCode::ae => FL_CF,
        ConditionCode::e | ConditionCode::ne => FL_ZF,
        ConditionCode::be | ConditionCode::a => FL_CF | FL_ZF,
        ConditionCode::s | ConditionCode::ns => FL_SF,
        ConditionCode::p | ConditionCode::np => FL_PF,
        ConditionCode::l | ConditionCode::ge => FL_SF | FL_OF,
        ConditionCode::le | ConditionCode::g => FL_ZF | FL_SF | FL_OF,
        _ => FL_ALL,
    }
}

fn ins_flag_effects(ins: &Instruction) -> (u8, u8) {
    use Mnemonic::*;
    let m = ins.mnemonic();
    match m {
        Jo | Jno | Jb | Jae | Je | Jne | Jbe | Ja | Js | Jns | Jp | Jnp | Jl | Jge | Jle | Jg
        | Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns
        | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg | Seto | Setno | Setb | Setae
        | Sete | Setne | Setbe | Seta | Sets | Setns | Setp | Setnp | Setl | Setge | Setle
        | Setg => (cc_flags_read(ins.condition_code()), 0),

        Add | Sub | Cmp | Neg | And | Andn | Or | Xor | Test | Popcnt | Xadd => {
            (0, FL_CF | FL_ZF | FL_SF | FL_OF)
        }
        Adc | Sbb => (FL_CF, FL_CF | FL_ZF | FL_SF | FL_OF),
        Inc | Dec => (0, FL_ZF | FL_SF | FL_OF),
        Shl | Sal | Shr | Sar => {
            let imm_nz = matches!(ins.op_kind(1), OpKind::Immediate8) && ins.immediate8() != 0;
            if imm_nz {
                (0, FL_CF | FL_ZF | FL_SF)
            } else {
                // Dynamic CL count might be 0, preserving flags
                (FL_CF | FL_ZF | FL_SF, 0)
            }
        }
        Shld | Shrd => {
            let imm_nz = matches!(ins.op_kind(2), OpKind::Immediate8) && ins.immediate8() != 0;
            if imm_nz {
                (0, FL_ZF | FL_SF)
            } else {
                (FL_ZF | FL_SF, 0)
            }
        }
        Rcr | Rcl => (FL_CF, FL_CF),
        Bt | Bts | Btr | Btc | Clc | Stc => (0, FL_CF),
        Bsf | Tzcnt | Bsr | Lzcnt | Cmpxchg | Cmpxchg16b => (0, FL_ZF),
        Blsi | Blsr | Blsmsk => (0, FL_ZF | FL_SF),
        Ucomiss | Comiss | Vucomiss | Vcomiss | Ucomisd | Comisd => (0, FL_ALL),
        Ptest => (0, FL_ZF | FL_CF),
        Pushfq => (FL_ALL, 0),
        Popfq => (0, FL_ALL),
        Scasb | Scasw | Scasd | Scasq | Cmpsb | Cmpsw | Cmpsd | Cmpsq => {
            (0, FL_CF | FL_ZF | FL_SF)
        }
        // Preserve CF across hand-written asm helpers (e.g. UPX bit-reader `call r11; adc eax, eax`)
        Call => (FL_CF, FL_ALL),
        _ => (0, 0),
    }
}

fn analyze_function(
    instrs: &[Instruction],
    block_leader_ip: &[Option<u64>],
    call_clobbers: &[(u16, u16)],
    guest_va: u64,
    func_end: u64,
) -> FuncAnalysis {
    let n = instrs.len();
    let mut gpr_mask = 0u16;
    let mut xmm_mask = 0u16;
    let mut ins_g_read = Vec::with_capacity(n);
    let mut ins_g_kill = Vec::with_capacity(n);
    let mut ins_g_write = Vec::with_capacity(n);
    let mut ins_x_read = Vec::with_capacity(n);
    let mut ins_x_kill = Vec::with_capacity(n);
    let mut ins_x_write = Vec::with_capacity(n);

    for ins in instrs {
        let (gr, gk, gw, xr, xk, xw) = ins_reg_effects(ins);
        gpr_mask |= gr | gw;
        xmm_mask |= xr | xw;
        ins_g_read.push(gr);
        ins_g_kill.push(gk);
        ins_g_write.push(gw);
        ins_x_read.push(xr);
        ins_x_kill.push(xk);
        ins_x_write.push(xw);
    }

    // Partition into basic blocks for exact forward dirty + backward flag/GPR/XMM liveness
    let mut blk_starts: Vec<usize> = Vec::with_capacity(16);
    let mut ip_to_blk: HashMap<u64, usize> = HashMap::with_capacity(16);
    for (idx, leader_opt) in block_leader_ip.iter().enumerate() {
        if idx == 0 || leader_opt.is_some() {
            let b = blk_starts.len();
            blk_starts.push(idx);
            if let Some(ip) = *leader_opt {
                ip_to_blk.insert(ip, b);
            }
        }
    }
    let nb = blk_starts.len();
    let mut blk_ranges: Vec<(usize, usize)> = Vec::with_capacity(nb);
    for b in 0..nb {
        let start = blk_starts[b];
        let end = if b + 1 < nb { blk_starts[b + 1] } else { n };
        blk_ranges.push((start, end));
    }

    // Precompute block flag gen/kill, forward dirty gen, and CFG successors
    // succs[b] = (s0, s1, ext_flags, has_external_exit)
    let mut succs: Vec<(Option<usize>, Option<usize>, u8, bool)> = Vec::with_capacity(nb);
    let mut blk_use: Vec<u8> = vec![0; nb];
    let mut blk_def: Vec<u8> = vec![0; nb];
    let mut blk_has_call: Vec<bool> = vec![false; nb];
    let mut blk_gen_dg: Vec<u16> = vec![0; nb];
    let mut blk_gen_dx: Vec<u16> = vec![0; nb];

    for b in 0..nb {
        let (s, e) = blk_ranges[b];
        let mut u = 0u8;
        let mut d = 0u8;
        let mut has_call = false;
        let mut dg = 0u16;
        let mut dx = 0u16;
        for i in s..e {
            let ins = &instrs[i];
            let (r, w) = ins_flag_effects(ins);
            u |= r & !d;
            d |= w;
            if ins.mnemonic() == Mnemonic::Call {
                has_call = true;
                dg = 0;
                dx = 0;
            } else {
                dg |= ins_g_write[i];
                dx |= ins_x_write[i];
            }
        }
        blk_use[b] = u;
        blk_def[b] = d;
        blk_has_call[b] = has_call;
        blk_gen_dg[b] = dg;
        blk_gen_dx[b] = dx;

        let last = &instrs[e - 1];
        let mut s0 = None;
        let mut s1 = None;
        let mut ext_flags = 0u8;
        let mut has_ext_exit = false;
        match last.flow_control() {
            FlowControl::Return => {
                // Hand-written assembly helpers (e.g. UPX unpacker) return carry in CF across RET
                ext_flags = FL_CF;
                has_ext_exit = true;
            }
            FlowControl::Exception | FlowControl::Interrupt => {
                has_ext_exit = true;
            }
            FlowControl::IndirectBranch => {
                ext_flags = FL_ALL;
                has_ext_exit = true;
            }
            FlowControl::UnconditionalBranch => {
                let t = last.near_branch_target();
                if t >= guest_va && t < func_end {
                    if let Some(&tb) = ip_to_blk.get(&t) {
                        s0 = Some(tb);
                    } else {
                        ext_flags = FL_ALL;
                        has_ext_exit = true;
                    }
                } else {
                    ext_flags = FL_ALL;
                    has_ext_exit = true;
                }
            }
            FlowControl::ConditionalBranch => {
                let t = last.near_branch_target();
                if t >= guest_va && t < func_end {
                    if let Some(&tb) = ip_to_blk.get(&t) {
                        s0 = Some(tb);
                    } else {
                        ext_flags = FL_ALL;
                        has_ext_exit = true;
                    }
                } else {
                    ext_flags = FL_ALL;
                    has_ext_exit = true;
                }
                if b + 1 < nb {
                    s1 = Some(b + 1);
                } else {
                    ext_flags = FL_ALL;
                    has_ext_exit = true;
                }
            }
            _ => {
                if b + 1 < nb {
                    s0 = Some(b + 1);
                } else {
                    ext_flags = FL_ALL;
                    has_ext_exit = true;
                }
            }
        }
        succs.push((s0, s1, ext_flags, has_ext_exit));
    }

    // 1. Forward may-be-dirty fixed-point for GPR & XMM (reset to 0 at every CALL after flush)
    let mut dirty_in_g = vec![0u16; nb];
    let mut dirty_in_x = vec![0u16; nb];
    for _ in 0..64 {
        let mut changed = false;
        for b in 0..nb {
            let out_g = if blk_has_call[b] {
                blk_gen_dg[b]
            } else {
                dirty_in_g[b] | blk_gen_dg[b]
            };
            let out_x = if blk_has_call[b] {
                blk_gen_dx[b]
            } else {
                dirty_in_x[b] | blk_gen_dx[b]
            };
            let (s0, s1, _, _) = succs[b];
            for sb in [s0, s1].into_iter().flatten() {
                let ng = dirty_in_g[sb] | out_g;
                let nx = dirty_in_x[sb] | out_x;
                if ng != dirty_in_g[sb] || nx != dirty_in_x[sb] {
                    dirty_in_g[sb] = ng;
                    dirty_in_x[sb] = nx;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut gpr_dirty_before = vec![0u16; n];
    let mut xmm_dirty_before = vec![0u16; n];
    let mut gpr_dirty_after = vec![0u16; n];
    let mut xmm_dirty_after = vec![0u16; n];
    for b in 0..nb {
        let (s, e) = blk_ranges[b];
        let mut dg = dirty_in_g[b];
        let mut dx = dirty_in_x[b];
        for i in s..e {
            if instrs[i].mnemonic() == Mnemonic::Call {
                gpr_dirty_before[i] = dg | (1 << 4); // RSP updated by push(ret_ip) right before flush
                xmm_dirty_before[i] = dx;
                gpr_dirty_after[i] = 0;
                xmm_dirty_after[i] = 0;
                dg = 0;
                dx = 0;
            } else {
                gpr_dirty_before[i] = dg;
                xmm_dirty_before[i] = dx;
                dg |= ins_g_write[i];
                dx |= ins_x_write[i];
                gpr_dirty_after[i] = dg;
                xmm_dirty_after[i] = dx;
            }
        }
    }

    // 2. Backward flag liveness fixed-point
    let mut live_in = vec![0u8; nb];
    let mut live_out = vec![0u8; nb];
    for _ in 0..64 {
        let mut changed = false;
        for b in (0..nb).rev() {
            let (s0, s1, ext_flags, _) = succs[b];
            let mut out = ext_flags;
            if let Some(sb) = s0 {
                out |= live_in[sb];
            }
            if let Some(sb) = s1 {
                out |= live_in[sb];
            }
            let inp = blk_use[b] | (out & !blk_def[b]);
            if out != live_out[b] || inp != live_in[b] {
                live_out[b] = out;
                live_in[b] = inp;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut live_after = vec![0u8; n];
    let mut flags_used = live_in[0];
    for b in 0..nb {
        let (s, e) = blk_ranges[b];
        let mut live = live_out[b];
        flags_used |= live;
        for i in (s..e).rev() {
            live_after[i] = live;
            let (r, w) = ins_flag_effects(&instrs[i]);
            flags_used |= r | (w & live);
            live = (live & !w) | r;
        }
    }

    // 3. Backward exact GPR & XMM liveness fixed-point:
    //    - Every CALL flushes `dirty_before[i]` (uses it) and kills all SSA regs across the call boundary
    //      (live-after regs are reloaded from GuestContext in `cont_blk`).
    //    - Every external exit (RET / JumpExternal / Trap / fallthrough) flushes `dirty_after[i]` (uses it),
    //      guaranteeing that any register partially written along only one branch is loaded from GuestContext
    //      at entry (or after the preceding CALL) so untouched paths never overwrite GuestContext with 0!
    let mut blk_use_g = vec![0u16; nb];
    let mut blk_kill_g = vec![0u16; nb];
    let mut blk_use_x = vec![0u16; nb];
    let mut blk_kill_x = vec![0u16; nb];
    for b in 0..nb {
        let (s, e) = blk_ranges[b];
        let mut ug = 0u16;
        let mut kg = 0u16;
        let mut ux = 0u16;
        let mut kx = 0u16;
        for i in s..e {
            let m = instrs[i].mnemonic();
            if m == Mnemonic::Call {
                let (cg, cx) = call_clobbers[i];
                let req_g = ins_g_read[i] | gpr_dirty_before[i];
                let req_x = ins_x_read[i] | xmm_dirty_before[i];
                ug |= req_g & !kg;
                ux |= req_x & !kx;
                kg |= cg;
                kx |= cx;
            } else {
                let mut req_g = ins_g_read[i];
                let mut req_x = ins_x_read[i];
                if matches!(m, Mnemonic::Int3 | Mnemonic::Ud2) {
                    req_g |= gpr_dirty_after[i];
                    req_x |= xmm_dirty_after[i];
                }
                ug |= req_g & !kg;
                ux |= req_x & !kx;
                kg |= ins_g_kill[i];
                kx |= ins_x_kill[i];
            }
        }
        blk_use_g[b] = ug;
        blk_kill_g[b] = kg;
        blk_use_x[b] = ux;
        blk_kill_x[b] = kx;
    }

    let mut reg_live_in_g = vec![0u16; nb];
    let mut reg_live_out_g = vec![0u16; nb];
    let mut reg_live_in_x = vec![0u16; nb];
    let mut reg_live_out_x = vec![0u16; nb];
    for _ in 0..64 {
        let mut changed = false;
        for b in (0..nb).rev() {
            let (_, e) = blk_ranges[b];
            let (s0, s1, _, has_ext_exit) = succs[b];
            let mut og = if has_ext_exit { gpr_dirty_after[e - 1] } else { 0 };
            let mut ox = if has_ext_exit { xmm_dirty_after[e - 1] } else { 0 };
            if let Some(sb) = s0 {
                og |= reg_live_in_g[sb];
                ox |= reg_live_in_x[sb];
            }
            if let Some(sb) = s1 {
                og |= reg_live_in_g[sb];
                ox |= reg_live_in_x[sb];
            }
            let ig = blk_use_g[b] | (og & !blk_kill_g[b]);
            let ix = blk_use_x[b] | (ox & !blk_kill_x[b]);
            if og != reg_live_out_g[b]
                || ig != reg_live_in_g[b]
                || ox != reg_live_out_x[b]
                || ix != reg_live_in_x[b]
            {
                reg_live_out_g[b] = og;
                reg_live_in_g[b] = ig;
                reg_live_out_x[b] = ox;
                reg_live_in_x[b] = ix;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut gpr_live_after = vec![0u16; n];
    let mut xmm_live_after = vec![0u16; n];
    for b in 0..nb {
        let (s, e) = blk_ranges[b];
        let mut lg = reg_live_out_g[b];
        let mut lx = reg_live_out_x[b];
        for i in (s..e).rev() {
            let m = instrs[i].mnemonic();
            if m == Mnemonic::Call {
                let (cg, cx) = call_clobbers[i];
                gpr_live_after[i] = lg & cg;
                xmm_live_after[i] = lx & cx;
                let req_g = ins_g_read[i] | gpr_dirty_before[i];
                let req_x = ins_x_read[i] | xmm_dirty_before[i];
                lg = (lg & !cg) | req_g;
                lx = (lx & !cx) | req_x;
            } else {
                gpr_live_after[i] = lg;
                xmm_live_after[i] = lx;
                let mut req_g = ins_g_read[i];
                let mut req_x = ins_x_read[i];
                if matches!(m, Mnemonic::Int3 | Mnemonic::Ud2) {
                    req_g |= gpr_dirty_after[i];
                    req_x |= xmm_dirty_after[i];
                }
                lg = (lg & !ins_g_kill[i]) | req_g;
                lx = (lx & !ins_x_kill[i]) | req_x;
            }
        }
    }

    FuncAnalysis {
        gpr_mask,
        xmm_mask,
        gpr_live_in_entry: reg_live_in_g[0],
        xmm_live_in_entry: reg_live_in_x[0],
        gpr_dirty_before,
        xmm_dirty_before,
        gpr_dirty_after,
        xmm_dirty_after,
        gpr_live_after,
        xmm_live_after,
        flags_used,
        live_in_entry: live_in[0],
        live_after,
    }
}

struct Lowerer<'a, 'b> {
    builder: &'a mut FunctionBuilder<'b>,
    ctx_ptr: Value,
    call_conv: CallConv,
    block_map: &'a HashMap<u64, cranelift_codegen::ir::Block>,
    unsupported_opcodes: &'a mut Vec<Mnemonic>,
    terminated: bool,
    gpr_vars: [Option<Variable>; 16],
    xmm_vars: [Option<Variable>; 16],
    flag_vars: [Option<Variable>; 5],
    flags_used: u8,
    live_flags: u8,
    cur_gpr_dirty_before: u16,
    cur_xmm_dirty_before: u16,
    cur_gpr_dirty_after: u16,
    cur_xmm_dirty_after: u16,
    cur_gpr_live_after: u16,
    cur_xmm_live_after: u16,
    can_direct_call: &'a mut dyn FnMut(u64) -> bool,
    allow_direct_bl: bool,
    split_cold_blocks: bool,
    opt_scalar_sse: bool,
    direct_callee_map: HashMap<u64, FuncRef>,
    direct_callee_vas: &'a mut Vec<u64>,
    direct_callee_sig: Option<SigRef>,
    /// Shared cold propagate/unwind exit blocks per function (eliminates duplicated epilogues!).
    shared_propagate_blk: Option<cranelift_codegen::ir::Block>,
    shared_unwind_blk: Option<cranelift_codegen::ir::Block>,
    /// Per-basic-block scalar SSE shadow cache (avoids redundant `extractlane`/`insertlane`).
    xmm_f32: [Option<Value>; 16],
    xmm_f64: [Option<Value>; 16],
    xmm_pending_f32: [Option<Value>; 16],
    xmm_pending_f64: [Option<Value>; 16],
}

#[inline]
fn le_flags() -> MemFlags {
    MemFlags::new().with_endianness(Endianness::Little)
}

impl<'a, 'b> Lowerer<'a, 'b> {
    #[inline]
    fn mark_cold(&mut self, blk: cranelift_codegen::ir::Block) {
        if self.split_cold_blocks {
            self.builder.set_cold_block(blk);
        }
    }

    fn get_or_create_shared_propagate_blk(&mut self) -> cranelift_codegen::ir::Block {
        if let Some(b) = self.shared_propagate_blk {
            return b;
        }
        let b = self.builder.create_block();
        self.mark_cold(b);
        self.builder.append_block_param(b, types::I64);
        self.shared_propagate_blk = Some(b);
        b
    }

    fn get_or_create_shared_unwind_blk(&mut self) -> cranelift_codegen::ir::Block {
        if let Some(b) = self.shared_unwind_blk {
            return b;
        }
        let b = self.builder.create_block();
        self.mark_cold(b);
        self.builder.append_block_param(b, types::I64);
        self.shared_unwind_blk = Some(b);
        b
    }

    fn emit_shared_cold_exits(&mut self) {
        if let Some(b) = self.shared_propagate_blk.take() {
            self.builder.switch_to_block(b);
            let prop_ret = self.builder.block_params(b)[0];
            self.builder.ins().return_(&[prop_ret]);
        }
        if let Some(b) = self.shared_unwind_blk.take() {
            self.builder.switch_to_block(b);
            let unw_ret = self.builder.block_params(b)[0];
            let er_v = self.builder.ins().iconst(types::I32, ExitReason::Return as i64);
            self.store_ctx_u32(GuestContext::OFF_EXIT_REASON, er_v);
            self.store_ctx_u64(GuestContext::OFF_EXIT_TARGET, unw_ret);
            self.store_ctx_u64(GuestContext::OFF_RIP, unw_ret);
            self.builder.ins().return_(&[unw_ret]);
        }
    }

    fn try_direct_callee(&mut self, target_va: u64) -> Option<FuncRef> {
        if !self.allow_direct_bl {
            return None;
        }
        if let Some(&fref) = self.direct_callee_map.get(&target_va) {
            return Some(fref);
        }
        if !(self.can_direct_call)(target_va) {
            return None;
        }
        let idx = self.direct_callee_vas.len() as u32;
        self.direct_callee_vas.push(target_va);
        let sig = *self.direct_callee_sig.get_or_insert_with(|| {
            let mut s = Signature::new(self.call_conv);
            s.params.push(AbiParam::new(types::I64));
            s.returns.push(AbiParam::new(types::I64));
            self.builder.import_signature(s)
        });
        let name_ref = self
            .builder
            .func
            .declare_imported_user_function(UserExternalName::new(0, idx));
        let fref = self.builder.import_function(ExtFuncData {
            name: ExternalName::user(name_ref),
            signature: sig,
            colocated: true,
        });
        self.direct_callee_map.insert(target_va, fref);
        Some(fref)
    }

    fn load_ctx_u64(&mut self, off: i32) -> Value {
        self.builder
            .ins()
            .load(types::I64, MemFlags::trusted(), self.ctx_ptr, off)
    }

    fn store_ctx_u64(&mut self, off: i32, val: Value) {
        self.builder
            .ins()
            .store(MemFlags::trusted(), val, self.ctx_ptr, off);
    }

    fn load_ctx_u32(&mut self, off: i32) -> Value {
        self.builder
            .ins()
            .load(types::I32, MemFlags::trusted(), self.ctx_ptr, off)
    }

    fn store_ctx_u32(&mut self, off: i32, val: Value) {
        self.builder
            .ins()
            .store(MemFlags::trusted(), val, self.ctx_ptr, off);
    }

    fn read_flag(&mut self, idx: usize) -> Value {
        if let Some(var) = self.flag_vars[idx] {
            self.builder.use_var(var)
        } else {
            let offs = [
                GuestContext::OFF_CF,
                GuestContext::OFF_ZF,
                GuestContext::OFF_SF,
                GuestContext::OFF_OF,
                GuestContext::OFF_PF,
            ];
            self.load_ctx_u64(offs[idx])
        }
    }

    fn write_flag(&mut self, idx: usize, val: Value) {
        if let Some(var) = self.flag_vars[idx] {
            self.builder.def_var(var, val);
        }
    }

    #[inline]
    fn clear_xmm_scalar(&mut self, idx: usize) {
        self.xmm_f32[idx] = None;
        self.xmm_f64[idx] = None;
        self.xmm_pending_f32[idx] = None;
        self.xmm_pending_f64[idx] = None;
    }

    #[inline]
    fn clear_all_xmm_scalars(&mut self) {
        self.xmm_f32 = [None; 16];
        self.xmm_f64 = [None; 16];
        self.xmm_pending_f32 = [None; 16];
        self.xmm_pending_f64 = [None; 16];
    }

    #[inline]
    fn materialize_xmm(&mut self, idx: usize) {
        if let Some(f) = self.xmm_pending_f32[idx].take() {
            let raw = self.read_xmm_vec_raw(idx);
            let v32 = self.vec_cast(types::F32X4, raw);
            let updated = self.builder.ins().insertlane(v32, f, 0);
            let v8 = self.vec_cast(types::I8X16, updated);
            self.write_xmm_vec_raw(idx, v8);
        } else if let Some(d) = self.xmm_pending_f64[idx].take() {
            let raw = self.read_xmm_vec_raw(idx);
            let v64 = self.vec_cast(types::F64X2, raw);
            let updated = self.builder.ins().insertlane(v64, d, 0);
            let v8 = self.vec_cast(types::I8X16, updated);
            self.write_xmm_vec_raw(idx, v8);
        }
    }

    #[inline]
    fn materialize_all_xmms(&mut self) {
        if !self.opt_scalar_sse {
            return;
        }
        for i in 0..16usize {
            if self.xmm_pending_f32[i].is_some() || self.xmm_pending_f64[i].is_some() {
                self.materialize_xmm(i);
            }
        }
    }

    #[inline]
    fn write_xmm_scalar_f32(&mut self, idx: usize, f: Value, zero_upper: bool) {
        if !self.opt_scalar_sse {
            if zero_upper {
                let v = self.builder.ins().scalar_to_vector(types::F32X4, f);
                let v8 = self.vec_cast(types::I8X16, v);
                self.write_xmm_vec(idx, v8);
            } else {
                let dst = self.read_xmm_vec_as(idx, types::F32X4);
                let r = self.builder.ins().insertlane(dst, f, 0);
                let v8 = self.vec_cast(types::I8X16, r);
                self.write_xmm_vec(idx, v8);
            }
            return;
        }
        if zero_upper {
            let v = self.builder.ins().scalar_to_vector(types::F32X4, f);
            let v8 = self.vec_cast(types::I8X16, v);
            self.clear_xmm_scalar(idx);
            self.write_xmm_vec_raw(idx, v8);
            self.xmm_f32[idx] = Some(f);
        } else {
            if self.xmm_pending_f64[idx].is_some() {
                self.materialize_xmm(idx);
            }
            self.xmm_f32[idx] = Some(f);
            self.xmm_f64[idx] = None;
            self.xmm_pending_f32[idx] = Some(f);
        }
    }

    #[inline]
    fn write_xmm_scalar_f64(&mut self, idx: usize, d: Value, zero_upper: bool) {
        if !self.opt_scalar_sse {
            if zero_upper {
                let v = self.builder.ins().scalar_to_vector(types::F64X2, d);
                let v8 = self.vec_cast(types::I8X16, v);
                self.write_xmm_vec(idx, v8);
            } else {
                let dst = self.read_xmm_vec_as(idx, types::F64X2);
                let r = self.builder.ins().insertlane(dst, d, 0);
                let v8 = self.vec_cast(types::I8X16, r);
                self.write_xmm_vec(idx, v8);
            }
            return;
        }
        if zero_upper {
            let v = self.builder.ins().scalar_to_vector(types::F64X2, d);
            let v8 = self.vec_cast(types::I8X16, v);
            self.clear_xmm_scalar(idx);
            self.write_xmm_vec_raw(idx, v8);
            self.xmm_f64[idx] = Some(d);
        } else {
            self.xmm_pending_f32[idx] = None;
            self.xmm_f32[idx] = None;
            self.xmm_f64[idx] = Some(d);
            self.xmm_pending_f64[idx] = Some(d);
        }
    }

    fn flush_masks_to_ctx(&mut self, gpr_bits: u16, xmm_bits: u16, flush_flags_mask: u8) {
        if self.opt_scalar_sse && xmm_bits != 0 {
            for i in 0..16usize {
                if (xmm_bits & (1u16 << i)) != 0 {
                    self.materialize_xmm(i);
                }
            }
        }
        let trusted = MemFlags::trusted();
        for i in 0..16usize {
            if (gpr_bits & (1u16 << i)) != 0 {
                if let Some(var) = self.gpr_vars[i] {
                    let v = self.builder.use_var(var);
                    self.builder
                        .ins()
                        .store(trusted, v, self.ctx_ptr, Self::reg_off(i));
                }
            }
        }
        for i in 0..16usize {
            if (xmm_bits & (1u16 << i)) != 0 {
                self.clear_xmm_scalar(i);
                if let Some(var) = self.xmm_vars[i] {
                    let v = self.builder.use_var(var);
                    self.builder
                        .ins()
                        .store(trusted, v, self.ctx_ptr, Self::xmm_off(i));
                }
            }
        }
        if flush_flags_mask != 0 {
            let flag_offs = [
                GuestContext::OFF_CF,
                GuestContext::OFF_ZF,
                GuestContext::OFF_SF,
                GuestContext::OFF_OF,
                GuestContext::OFF_PF,
            ];
            for f in 0..5usize {
                if (flush_flags_mask & (1u8 << f)) != 0 {
                    if let Some(var) = self.flag_vars[f] {
                        let v = self.builder.use_var(var);
                        self.builder.ins().store(trusted, v, self.ctx_ptr, flag_offs[f]);
                    }
                }
            }
        }
    }

    fn flush_subset_gprs(&mut self, gpr_bits: u16) {
        let trusted = MemFlags::trusted();
        for i in 0..16usize {
            if (gpr_bits & (1u16 << i)) != 0 {
                if let Some(var) = self.gpr_vars[i] {
                    let v = self.builder.use_var(var);
                    self.builder
                        .ins()
                        .store(trusted, v, self.ctx_ptr, Self::reg_off(i));
                }
            }
        }
    }

    fn reload_subset_gprs(&mut self, gpr_bits: u16) {
        let trusted = MemFlags::trusted();
        for i in 0..16usize {
            if (gpr_bits & (1u16 << i)) != 0 {
                if let Some(var) = self.gpr_vars[i] {
                    let v = self
                        .builder
                        .ins()
                        .load(types::I64, trusted, self.ctx_ptr, Self::reg_off(i));
                    self.builder.def_var(var, v);
                }
            }
        }
    }

    fn reload_masks_from_ctx(&mut self, gpr_bits: u16, xmm_bits: u16, reload_flags_mask: u8) {
        let trusted = MemFlags::trusted();
        for i in 0..16usize {
            if (gpr_bits & (1u16 << i)) != 0 {
                if let Some(var) = self.gpr_vars[i] {
                    let v = self
                        .builder
                        .ins()
                        .load(types::I64, trusted, self.ctx_ptr, Self::reg_off(i));
                    self.builder.def_var(var, v);
                }
            }
        }
        for i in 0..16usize {
            if (xmm_bits & (1u16 << i)) != 0 {
                self.clear_xmm_scalar(i);
                if let Some(var) = self.xmm_vars[i] {
                    let v = self
                        .builder
                        .ins()
                        .load(types::I8X16, trusted, self.ctx_ptr, Self::xmm_off(i));
                    self.builder.def_var(var, v);
                }
            }
        }
        if reload_flags_mask != 0 {
            let flag_offs = [
                GuestContext::OFF_CF,
                GuestContext::OFF_ZF,
                GuestContext::OFF_SF,
                GuestContext::OFF_OF,
                GuestContext::OFF_PF,
            ];
            for f in 0..5usize {
                if (reload_flags_mask & (1u8 << f)) != 0 {
                    if let Some(var) = self.flag_vars[f] {
                        let v = self
                            .builder
                            .ins()
                            .load(types::I64, trusted, self.ctx_ptr, flag_offs[f]);
                        self.builder.def_var(var, v);
                    }
                }
            }
        }
    }

    fn gpr_slot(reg: Register) -> Option<(usize, u32, bool)> {
        use Register::*;
        let res = match reg {
            RAX => (0, 8, false), EAX => (0, 4, false), AX => (0, 2, false), AL => (0, 1, false), AH => (0, 1, true),
            RCX => (1, 8, false), ECX => (1, 4, false), CX => (1, 2, false), CL => (1, 1, false), CH => (1, 1, true),
            RDX => (2, 8, false), EDX => (2, 4, false), DX => (2, 2, false), DL => (2, 1, false), DH => (2, 1, true),
            RBX => (3, 8, false), EBX => (3, 4, false), BX => (3, 2, false), BL => (3, 1, false), BH => (3, 1, true),
            RSP => (4, 8, false), ESP => (4, 4, false), SP => (4, 2, false), SPL => (4, 1, false),
            RBP => (5, 8, false), EBP => (5, 4, false), BP => (5, 2, false), BPL => (5, 1, false),
            RSI => (6, 8, false), ESI => (6, 4, false), SI => (6, 2, false), SIL => (6, 1, false),
            RDI => (7, 8, false), EDI => (7, 4, false), DI => (7, 2, false), DIL => (7, 1, false),
            R8 => (8, 8, false), R8D => (8, 4, false), R8W => (8, 2, false), R8L => (8, 1, false),
            R9 => (9, 8, false), R9D => (9, 4, false), R9W => (9, 2, false), R9L => (9, 1, false),
            R10 => (10, 8, false), R10D => (10, 4, false), R10W => (10, 2, false), R10L => (10, 1, false),
            R11 => (11, 8, false), R11D => (11, 4, false), R11W => (11, 2, false), R11L => (11, 1, false),
            R12 => (12, 8, false), R12D => (12, 4, false), R12W => (12, 2, false), R12L => (12, 1, false),
            R13 => (13, 8, false), R13D => (13, 4, false), R13W => (13, 2, false), R13L => (13, 1, false),
            R14 => (14, 8, false), R14D => (14, 4, false), R14W => (14, 2, false), R14L => (14, 1, false),
            R15 => (15, 8, false), R15D => (15, 4, false), R15W => (15, 2, false), R15L => (15, 1, false),
            _ => return Option::None,
        };
        Some(res)
    }

    fn xmm_slot(reg: Register) -> Option<usize> {
        use Register::*;
        let idx = match reg {
            XMM0 | YMM0 => 0, XMM1 | YMM1 => 1, XMM2 | YMM2 => 2, XMM3 | YMM3 => 3,
            XMM4 | YMM4 => 4, XMM5 | YMM5 => 5, XMM6 | YMM6 => 6, XMM7 | YMM7 => 7,
            XMM8 | YMM8 => 8, XMM9 | YMM9 => 9, XMM10 | YMM10 => 10, XMM11 | YMM11 => 11,
            XMM12 | YMM12 => 12, XMM13 | YMM13 => 13, XMM14 | YMM14 => 14, XMM15 | YMM15 => 15,
            _ => return Option::None,
        };
        Some(idx)
    }

    fn reg_off(idx: usize) -> i32 {
        GuestContext::OFF_REGS + (idx as i32) * 8
    }

    fn xmm_off(idx: usize) -> i32 {
        GuestContext::OFF_XMM + (idx as i32) * 16
    }

    #[inline]
    fn read_gpr64(&mut self, idx: usize) -> Value {
        if let Some(var) = self.gpr_vars[idx] {
            self.builder.use_var(var)
        } else {
            self.load_ctx_u64(Self::reg_off(idx))
        }
    }

    #[inline]
    fn write_gpr64(&mut self, idx: usize, val: Value) {
        if let Some(var) = self.gpr_vars[idx] {
            self.builder.def_var(var, val);
        } else {
            self.store_ctx_u64(Self::reg_off(idx), val);
        }
    }

    #[inline]
    fn read_xmm_vec_raw(&mut self, idx: usize) -> Value {
        if let Some(var) = self.xmm_vars[idx] {
            self.builder.use_var(var)
        } else {
            self.builder
                .ins()
                .load(types::I8X16, MemFlags::trusted(), self.ctx_ptr, Self::xmm_off(idx))
        }
    }

    #[inline]
    fn write_xmm_vec_raw(&mut self, idx: usize, val: Value) {
        if let Some(var) = self.xmm_vars[idx] {
            self.builder.def_var(var, val);
        } else {
            self.builder
                .ins()
                .store(MemFlags::trusted(), val, self.ctx_ptr, Self::xmm_off(idx));
        }
    }

    #[inline]
    fn read_xmm_vec(&mut self, idx: usize) -> Value {
        if self.opt_scalar_sse {
            self.materialize_xmm(idx);
        }
        self.read_xmm_vec_raw(idx)
    }

    #[inline]
    fn write_xmm_vec(&mut self, idx: usize, val: Value) {
        if self.opt_scalar_sse {
            self.clear_xmm_scalar(idx);
        }
        self.write_xmm_vec_raw(idx, val);
    }

    #[inline]
    fn vec_cast(&mut self, ty: Type, v: Value) -> Value {
        if self.builder.func.dfg.value_type(v) == ty {
            v
        } else {
            self.builder.ins().bitcast(ty, le_flags(), v)
        }
    }

    #[inline]
    fn vconst_bytes(&mut self, bytes: [u8; 16]) -> Value {
        let handle = self
            .builder
            .func
            .dfg
            .constants
            .insert(ConstantData::from(bytes.as_slice()));
        self.builder.ins().vconst(types::I8X16, handle)
    }

    #[inline]
    fn vec_shuffle(&mut self, a: Value, b: Value, mask: [u8; 16]) -> Value {
        let a8 = self.vec_cast(types::I8X16, a);
        let b8 = self.vec_cast(types::I8X16, b);
        let imm = self
            .builder
            .func
            .dfg
            .immediates
            .push(ConstantData::from(mask.as_slice()));
        self.builder.ins().shuffle(a8, b8, imm)
    }

    fn pack_u64_pair(&mut self, lo: Value, hi: Value) -> Value {
        let v = self.builder.ins().scalar_to_vector(types::I64X2, lo);
        let v = self.builder.ins().insertlane(v, hi, 1);
        self.vec_cast(types::I8X16, v)
    }

    fn read_reg(&mut self, reg: Register) -> (Value, u32) {
        if let Some((idx, width, high8)) = Self::gpr_slot(reg) {
            let full = self.read_gpr64(idx);
            let v = if high8 {
                let s = self.builder.ins().ushr_imm(full, 8);
                self.builder.ins().band_imm(s, 0xFF)
            } else {
                match width {
                    1 => self.builder.ins().band_imm(full, 0xFF),
                    2 => self.builder.ins().band_imm(full, 0xFFFF),
                    4 => {
                        let d = self.builder.ins().ireduce(types::I32, full);
                        self.builder.ins().uextend(types::I64, d)
                    }
                    _ => full,
                }
            };
            (v, width)
        } else {
            (self.builder.ins().iconst(types::I64, 0), 8)
        }
    }

    fn write_reg(&mut self, reg: Register, val: Value) {
        if let Some((idx, width, high8)) = Self::gpr_slot(reg) {
            if width == 8 {
                self.write_gpr64(idx, val);
            } else if width == 4 {
                let d = self.builder.ins().ireduce(types::I32, val);
                let z = self.builder.ins().uextend(types::I64, d);
                self.write_gpr64(idx, z);
            } else if high8 {
                let old = self.read_gpr64(idx);
                let cleared = self.builder.ins().band_imm(old, !0xFF00i64);
                let b = self.builder.ins().band_imm(val, 0xFF);
                let shifted = self.builder.ins().ishl_imm(b, 8);
                let merged = self.builder.ins().bor(cleared, shifted);
                self.write_gpr64(idx, merged);
            } else {
                let old = self.read_gpr64(idx);
                let mask: i64 = if width == 1 { 0xFF } else { 0xFFFF };
                let cleared = self.builder.ins().band_imm(old, !mask);
                let low = self.builder.ins().band_imm(val, mask);
                let merged = self.builder.ins().bor(cleared, low);
                self.write_gpr64(idx, merged);
            }
        }
    }

    fn compute_ea(&mut self, ins: &Instruction) -> Value {
        let mut acc: Option<Value> = None;
        let base = ins.memory_base();
        if base == Register::RIP {
            acc = Some(
                self.builder
                    .ins()
                    .iconst(types::I64, ins.memory_displacement64() as i64),
            );
        } else {
            if base != Register::None {
                let (b, _) = self.read_reg(base);
                acc = Some(b);
            }
            let index = ins.memory_index();
            if index != Register::None {
                let (mut idx_val, _) = self.read_reg(index);
                let scale = ins.memory_index_scale();
                if scale > 1 {
                    let shift = scale.trailing_zeros() as i64;
                    idx_val = self.builder.ins().ishl_imm(idx_val, shift);
                }
                acc = Some(match acc {
                    Some(a) => self.builder.ins().iadd(a, idx_val),
                    None => idx_val,
                });
            }
            let disp = ins.memory_displacement64();
            if disp != 0 || acc.is_none() {
                let d = self.builder.ins().iconst(types::I64, disp as i64);
                acc = Some(match acc {
                    Some(a) => self.builder.ins().iadd(a, d),
                    None => d,
                });
            }
        }

        let mut ea = acc.unwrap();
        match ins.segment_prefix() {
            Register::GS => {
                let gs = self.load_ctx_u64(GuestContext::OFF_GS_BASE);
                ea = self.builder.ins().iadd(gs, ea);
            }
            Register::FS => {
                let fs = self.load_ctx_u64(GuestContext::OFF_FS_BASE);
                ea = self.builder.ins().iadd(fs, ea);
            }
            _ => {}
        }
        ea
    }

    fn op_byte_width(&self, ins: &Instruction, op: u32) -> u32 {
        match ins.op_kind(op) {
            OpKind::Register => {
                let r = ins.op_register(op);
                if let Some((_, w, _)) = Self::gpr_slot(r) {
                    w
                } else if Self::xmm_slot(r).is_some() {
                    16
                } else {
                    8
                }
            }
            OpKind::Memory => ins.memory_size().size() as u32,
            OpKind::Immediate8 | OpKind::Immediate8_2nd => 1,
            OpKind::Immediate16 => 2,
            OpKind::Immediate32 | OpKind::Immediate8to32 => 4,
            OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => 8,
            _ => 8,
        }
    }

    fn load_mem(&mut self, addr: Value, width: u32) -> Value {
        let mf = MemFlags::new();
        match width {
            1 => {
                let b = self.builder.ins().load(types::I8, mf, addr, 0);
                self.builder.ins().uextend(types::I64, b)
            }
            2 => {
                let w = self.builder.ins().load(types::I16, mf, addr, 0);
                self.builder.ins().uextend(types::I64, w)
            }
            4 => {
                let d = self.builder.ins().load(types::I32, mf, addr, 0);
                self.builder.ins().uextend(types::I64, d)
            }
            _ => self.builder.ins().load(types::I64, mf, addr, 0),
        }
    }

    fn store_mem(&mut self, addr: Value, val: Value, width: u32) {
        let mf = MemFlags::new();
        match width {
            1 => {
                let b = self.builder.ins().ireduce(types::I8, val);
                self.builder.ins().store(mf, b, addr, 0);
            }
            2 => {
                let w = self.builder.ins().ireduce(types::I16, val);
                self.builder.ins().store(mf, w, addr, 0);
            }
            4 => {
                let d = self.builder.ins().ireduce(types::I32, val);
                self.builder.ins().store(mf, d, addr, 0);
            }
            _ => {
                self.builder.ins().store(mf, val, addr, 0);
            }
        }
    }

    fn read_op_int(&mut self, ins: &Instruction, op: u32, target_width: u32) -> Value {
        match ins.op_kind(op) {
            OpKind::Register => self.read_reg(ins.op_register(op)).0,
            OpKind::Memory => {
                let ea = self.compute_ea(ins);
                let w = if target_width > 0 {
                    target_width
                } else {
                    self.op_byte_width(ins, op)
                };
                self.load_mem(ea, w)
            }
            OpKind::Immediate8 => self.builder.ins().iconst(types::I64, ins.immediate8() as i64),
            OpKind::Immediate8_2nd => {
                self.builder
                    .ins()
                    .iconst(types::I64, ins.immediate8_2nd() as i64)
            }
            OpKind::Immediate16 => self.builder.ins().iconst(types::I64, ins.immediate16() as i64),
            OpKind::Immediate32 => self.builder.ins().iconst(types::I64, ins.immediate32() as i64),
            OpKind::Immediate64 => self.builder.ins().iconst(types::I64, ins.immediate64() as i64),
            OpKind::Immediate8to16 => {
                self.builder
                    .ins()
                    .iconst(types::I64, (ins.immediate8to16() as u16) as i64)
            }
            OpKind::Immediate8to32 => {
                self.builder
                    .ins()
                    .iconst(types::I64, (ins.immediate8to32() as u32) as i64)
            }
            OpKind::Immediate8to64 => self.builder.ins().iconst(types::I64, ins.immediate8to64()),
            OpKind::Immediate32to64 => self.builder.ins().iconst(types::I64, ins.immediate32to64()),
            _ => self.builder.ins().iconst(types::I64, 0),
        }
    }

    fn write_op_int(&mut self, ins: &Instruction, op: u32, val: Value, width: u32) {
        match ins.op_kind(op) {
            OpKind::Register => self.write_reg(ins.op_register(op), val),
            OpKind::Memory => {
                let ea = self.compute_ea(ins);
                self.store_mem(ea, val, width);
            }
            _ => {}
        }
    }

    /// Reads an XMM/memory/GPR operand into a 128-bit `types::I8X16` vector.
    fn read_op_vec(&mut self, ins: &Instruction, op: u32, scalar_bytes: u32) -> Value {
        match ins.op_kind(op) {
            OpKind::Register => {
                if let Some(idx) = Self::xmm_slot(ins.op_register(op)) {
                    self.read_xmm_vec(idx)
                } else {
                    let (v, _) = self.read_reg(ins.op_register(op));
                    let v64 = self.builder.ins().scalar_to_vector(types::I64X2, v);
                    self.vec_cast(types::I8X16, v64)
                }
            }
            OpKind::Memory => {
                let ea = self.compute_ea(ins);
                let mf = MemFlags::new();
                match scalar_bytes {
                    4 => {
                        let d = self.builder.ins().load(types::I32, mf, ea, 0);
                        let v32 = self.builder.ins().scalar_to_vector(types::I32X4, d);
                        self.vec_cast(types::I8X16, v32)
                    }
                    8 => {
                        let q = self.builder.ins().load(types::I64, mf, ea, 0);
                        let v64 = self.builder.ins().scalar_to_vector(types::I64X2, q);
                        self.vec_cast(types::I8X16, v64)
                    }
                    _ => self.builder.ins().load(types::I8X16, mf, ea, 0),
                }
            }
            _ => self.vconst_bytes([0u8; 16]),
        }
    }

    /// Writes a 128-bit vector (cast to `I8X16`) to an XMM register, GPR, or memory operand.
    fn write_op_vec(&mut self, ins: &Instruction, op: u32, val: Value, scalar_bytes: u32) {
        let v8 = self.vec_cast(types::I8X16, val);
        match ins.op_kind(op) {
            OpKind::Register => {
                if let Some(idx) = Self::xmm_slot(ins.op_register(op)) {
                    self.write_xmm_vec(idx, v8);
                } else {
                    let v64 = self.vec_cast(types::I64X2, v8);
                    let lo = self.builder.ins().extractlane(v64, 0);
                    self.write_reg(ins.op_register(op), lo);
                }
            }
            OpKind::Memory => {
                let ea = self.compute_ea(ins);
                let mf = MemFlags::new();
                match scalar_bytes {
                    4 => {
                        let v32 = self.vec_cast(types::I32X4, v8);
                        let d = self.builder.ins().extractlane(v32, 0);
                        self.builder.ins().store(mf, d, ea, 0);
                    }
                    8 => {
                        let v64 = self.vec_cast(types::I64X2, v8);
                        let q = self.builder.ins().extractlane(v64, 0);
                        self.builder.ins().store(mf, q, ea, 0);
                    }
                    _ => {
                        self.builder.ins().store(mf, v8, ea, 0);
                    }
                }
            }
            _ => {}
        }
    }

    /// Reads scalar f32 lane 0 from an XMM register or 4-byte memory operand directly into `F32`.
    fn read_op_f32(&mut self, ins: &Instruction, op: u32) -> Value {
        match ins.op_kind(op) {
            OpKind::Memory => {
                let ea = self.compute_ea(ins);
                self.builder.ins().load(types::F32, MemFlags::new(), ea, 0)
            }
            OpKind::Register if self.opt_scalar_sse => {
                if let Some(idx) = Self::xmm_slot(ins.op_register(op)) {
                    if let Some(f) = self.xmm_f32[idx] {
                        return f;
                    }
                    let vf = self.read_xmm_vec_as(idx, types::F32X4);
                    let f = self.builder.ins().extractlane(vf, 0);
                    self.xmm_f32[idx] = Some(f);
                    return f;
                }
                let v = self.read_op_vec(ins, op, 4);
                let vf = self.vec_cast(types::F32X4, v);
                self.builder.ins().extractlane(vf, 0)
            }
            _ => {
                let v = self.read_op_vec(ins, op, 4);
                let vf = self.vec_cast(types::F32X4, v);
                self.builder.ins().extractlane(vf, 0)
            }
        }
    }

    /// Reads scalar f64 lane 0 from an XMM register or 8-byte memory operand directly into `F64`.
    fn read_op_f64(&mut self, ins: &Instruction, op: u32) -> Value {
        match ins.op_kind(op) {
            OpKind::Memory => {
                let ea = self.compute_ea(ins);
                self.builder.ins().load(types::F64, MemFlags::new(), ea, 0)
            }
            OpKind::Register if self.opt_scalar_sse => {
                if let Some(idx) = Self::xmm_slot(ins.op_register(op)) {
                    if let Some(d) = self.xmm_f64[idx] {
                        return d;
                    }
                    let vf = self.read_xmm_vec_as(idx, types::F64X2);
                    let d = self.builder.ins().extractlane(vf, 0);
                    self.xmm_f64[idx] = Some(d);
                    return d;
                }
                let v = self.read_op_vec(ins, op, 8);
                let vf = self.vec_cast(types::F64X2, v);
                self.builder.ins().extractlane(vf, 0)
            }
            _ => {
                let v = self.read_op_vec(ins, op, 8);
                let vf = self.vec_cast(types::F64X2, v);
                self.builder.ins().extractlane(vf, 0)
            }
        }
    }

    fn read_op_vec_as(&mut self, ins: &Instruction, op: u32, scalar_bytes: u32, ty: Type) -> Value {
        let v = self.read_op_vec(ins, op, scalar_bytes);
        self.vec_cast(ty, v)
    }

    fn read_xmm_vec_as(&mut self, idx: usize, ty: Type) -> Value {
        let v = self.read_xmm_vec(idx);
        self.vec_cast(ty, v)
    }

    fn read_op_xmm(&mut self, ins: &Instruction, op: u32, scalar_bytes: u32) -> (Value, Value) {
        let v = self.read_op_vec(ins, op, scalar_bytes);
        let v64 = self.vec_cast(types::I64X2, v);
        let lo = self.builder.ins().extractlane(v64, 0);
        let hi = self.builder.ins().extractlane(v64, 1);
        (lo, hi)
    }

    fn write_op_xmm(&mut self, ins: &Instruction, op: u32, lo: Value, hi: Value, scalar_bytes: u32) {
        let v = self.pack_u64_pair(lo, hi);
        self.write_op_vec(ins, op, v, scalar_bytes);
    }

    fn mask_val(&mut self, v: Value, width: u32) -> Value {
        match width {
            1 => self.builder.ins().band_imm(v, 0xFF),
            2 => self.builder.ins().band_imm(v, 0xFFFF),
            4 => {
                let d = self.builder.ins().ireduce(types::I32, v);
                self.builder.ins().uextend(types::I64, d)
            }
            _ => v,
        }
    }

    fn sign_bit_shift(width: u32) -> i64 {
        (width * 8 - 1) as i64
    }

    fn bool_to_u64(&mut self, b: Value) -> Value {
        self.builder.ins().uextend(types::I64, b)
    }

    fn set_zsf(&mut self, res: Value, width: u32) {
        let need_zf = (self.live_flags & FL_ZF) != 0;
        let need_sf = (self.live_flags & FL_SF) != 0;
        if !need_zf && !need_sf {
            return;
        }
        let masked = self.mask_val(res, width);
        if need_zf {
            let z = self.builder.ins().icmp_imm(IntCC::Equal, masked, 0);
            let z64 = self.bool_to_u64(z);
            self.write_flag(1, z64);
        }
        if need_sf {
            let sf = self.builder.ins().ushr_imm(masked, Self::sign_bit_shift(width));
            let sf1 = self.builder.ins().band_imm(sf, 1);
            self.write_flag(2, sf1);
        }
    }

    fn set_logic_flags(&mut self, res: Value, width: u32) {
        if self.live_flags == 0 {
            return;
        }
        self.set_zsf(res, width);
        if (self.live_flags & (FL_CF | FL_OF)) != 0 {
            let zero = self.builder.ins().iconst(types::I64, 0);
            if (self.live_flags & FL_CF) != 0 {
                self.write_flag(0, zero);
            }
            if (self.live_flags & FL_OF) != 0 {
                self.write_flag(3, zero);
            }
        }
    }

    fn set_add_flags(&mut self, lhs: Value, rhs: Value, res: Value, width: u32) {
        if (self.live_flags & (FL_CF | FL_ZF | FL_SF | FL_OF)) == 0 {
            return;
        }
        let r = self.mask_val(res, width);
        self.set_zsf(r, width);

        let need_cf = (self.live_flags & FL_CF) != 0;
        let need_of = (self.live_flags & FL_OF) != 0;
        if !need_cf && !need_of {
            return;
        }
        let a = self.mask_val(lhs, width);
        if need_cf {
            let cf = self.builder.ins().icmp(IntCC::UnsignedLessThan, r, a);
            let cf64 = self.bool_to_u64(cf);
            self.write_flag(0, cf64);
        }
        if need_of {
            let b = self.mask_val(rhs, width);
            let ar = self.builder.ins().bxor(a, r);
            let br = self.builder.ins().bxor(b, r);
            let ov = self.builder.ins().band(ar, br);
            let of = self.builder.ins().ushr_imm(ov, Self::sign_bit_shift(width));
            let of1 = self.builder.ins().band_imm(of, 1);
            self.write_flag(3, of1);
        }
    }

    fn set_adc_flags(
        &mut self,
        lhs: Value,
        rhs: Value,
        _cf_in: Value,
        t_sum: Value,
        res: Value,
        width: u32,
    ) {
        if (self.live_flags & (FL_CF | FL_ZF | FL_SF | FL_OF)) == 0 {
            return;
        }
        let r = self.mask_val(res, width);
        self.set_zsf(r, width);

        let need_cf = (self.live_flags & FL_CF) != 0;
        let need_of = (self.live_flags & FL_OF) != 0;
        if !need_cf && !need_of {
            return;
        }
        let a = self.mask_val(lhs, width);
        if need_cf {
            let t = self.mask_val(t_sum, width);
            let c1 = self.builder.ins().icmp(IntCC::UnsignedLessThan, t, a);
            let c2 = self.builder.ins().icmp(IntCC::UnsignedLessThan, r, t);
            let cf = self.builder.ins().bor(c1, c2);
            let cf64 = self.bool_to_u64(cf);
            self.write_flag(0, cf64);
        }
        if need_of {
            let b = self.mask_val(rhs, width);
            let ar = self.builder.ins().bxor(a, r);
            let br = self.builder.ins().bxor(b, r);
            let ov = self.builder.ins().band(ar, br);
            let of = self.builder.ins().ushr_imm(ov, Self::sign_bit_shift(width));
            let of1 = self.builder.ins().band_imm(of, 1);
            self.write_flag(3, of1);
        }
    }

    fn set_sbb_flags(
        &mut self,
        lhs: Value,
        rhs: Value,
        cf_in: Value,
        t_sub: Value,
        res: Value,
        width: u32,
    ) {
        if (self.live_flags & (FL_CF | FL_ZF | FL_SF | FL_OF)) == 0 {
            return;
        }
        let r = self.mask_val(res, width);
        self.set_zsf(r, width);

        let need_cf = (self.live_flags & FL_CF) != 0;
        let need_of = (self.live_flags & FL_OF) != 0;
        if !need_cf && !need_of {
            return;
        }
        let a = self.mask_val(lhs, width);
        let b = self.mask_val(rhs, width);
        if need_cf {
            let t = self.mask_val(t_sub, width);
            let c = self.builder.ins().band_imm(cf_in, 1);
            let b1 = self.builder.ins().icmp(IntCC::UnsignedLessThan, a, b);
            let b2 = self.builder.ins().icmp(IntCC::UnsignedLessThan, t, c);
            let cf = self.builder.ins().bor(b1, b2);
            let cf64 = self.bool_to_u64(cf);
            self.write_flag(0, cf64);
        }
        if need_of {
            let ab = self.builder.ins().bxor(a, b);
            let ar = self.builder.ins().bxor(a, r);
            let ov = self.builder.ins().band(ab, ar);
            let of = self.builder.ins().ushr_imm(ov, Self::sign_bit_shift(width));
            let of1 = self.builder.ins().band_imm(of, 1);
            self.write_flag(3, of1);
        }
    }

    fn set_sub_flags(&mut self, lhs: Value, rhs: Value, res: Value, width: u32) {
        if (self.live_flags & (FL_CF | FL_ZF | FL_SF | FL_OF)) == 0 {
            return;
        }
        let r = self.mask_val(res, width);
        self.set_zsf(r, width);

        let need_cf = (self.live_flags & FL_CF) != 0;
        let need_of = (self.live_flags & FL_OF) != 0;
        if !need_cf && !need_of {
            return;
        }
        let a = self.mask_val(lhs, width);
        let b = self.mask_val(rhs, width);
        if need_cf {
            let cf = self.builder.ins().icmp(IntCC::UnsignedLessThan, a, b);
            let cf64 = self.bool_to_u64(cf);
            self.write_flag(0, cf64);
        }
        if need_of {
            let ab = self.builder.ins().bxor(a, b);
            let ar = self.builder.ins().bxor(a, r);
            let ov = self.builder.ins().band(ab, ar);
            let of = self.builder.ins().ushr_imm(ov, Self::sign_bit_shift(width));
            let of1 = self.builder.ins().band_imm(of, 1);
            self.write_flag(3, of1);
        }
    }

    fn eval_condition(&mut self, cc: ConditionCode) -> Value {
        match cc {
            ConditionCode::o => {
                let of = self.read_flag(3);
                self.builder.ins().icmp_imm(IntCC::NotEqual, of, 0)
            }
            ConditionCode::no => {
                let of = self.read_flag(3);
                self.builder.ins().icmp_imm(IntCC::Equal, of, 0)
            }
            ConditionCode::b => {
                let cf = self.read_flag(0);
                self.builder.ins().icmp_imm(IntCC::NotEqual, cf, 0)
            }
            ConditionCode::ae => {
                let cf = self.read_flag(0);
                self.builder.ins().icmp_imm(IntCC::Equal, cf, 0)
            }
            ConditionCode::e => {
                let zf = self.read_flag(1);
                self.builder.ins().icmp_imm(IntCC::NotEqual, zf, 0)
            }
            ConditionCode::ne => {
                let zf = self.read_flag(1);
                self.builder.ins().icmp_imm(IntCC::Equal, zf, 0)
            }
            ConditionCode::be => {
                let cf = self.read_flag(0);
                let zf = self.read_flag(1);
                let both = self.builder.ins().bor(cf, zf);
                self.builder.ins().icmp_imm(IntCC::NotEqual, both, 0)
            }
            ConditionCode::a => {
                let cf = self.read_flag(0);
                let zf = self.read_flag(1);
                let both = self.builder.ins().bor(cf, zf);
                self.builder.ins().icmp_imm(IntCC::Equal, both, 0)
            }
            ConditionCode::s => {
                let sf = self.read_flag(2);
                self.builder.ins().icmp_imm(IntCC::NotEqual, sf, 0)
            }
            ConditionCode::ns => {
                let sf = self.read_flag(2);
                self.builder.ins().icmp_imm(IntCC::Equal, sf, 0)
            }
            ConditionCode::p => {
                let pf = self.read_flag(4);
                self.builder.ins().icmp_imm(IntCC::NotEqual, pf, 0)
            }
            ConditionCode::np => {
                let pf = self.read_flag(4);
                self.builder.ins().icmp_imm(IntCC::Equal, pf, 0)
            }
            ConditionCode::l => {
                let sf = self.read_flag(2);
                let of = self.read_flag(3);
                self.builder.ins().icmp(IntCC::NotEqual, sf, of)
            }
            ConditionCode::ge => {
                let sf = self.read_flag(2);
                let of = self.read_flag(3);
                self.builder.ins().icmp(IntCC::Equal, sf, of)
            }
            ConditionCode::le => {
                let zf = self.read_flag(1);
                let sf = self.read_flag(2);
                let of = self.read_flag(3);
                let lt = self.builder.ins().bxor(sf, of);
                let c = self.builder.ins().bor(zf, lt);
                self.builder.ins().icmp_imm(IntCC::NotEqual, c, 0)
            }
            ConditionCode::g => {
                let zf = self.read_flag(1);
                let sf = self.read_flag(2);
                let of = self.read_flag(3);
                let lt = self.builder.ins().bxor(sf, of);
                let c = self.builder.ins().bor(zf, lt);
                self.builder.ins().icmp_imm(IntCC::Equal, c, 0)
            }
            _ => {
                let z = self.builder.ins().iconst(types::I64, 0);
                self.builder.ins().icmp_imm(IntCC::Equal, z, 0)
            }
        }
    }

    /// Peephole fusion: `CMP`/`TEST` immediately followed by `Jcc`/`CMOVcc`/`SETcc`
    /// when no flags survive past the consumer. Emits native AArch64 `CMP + B.cc/CSEL/CSET`.
    fn try_lower_fused_cmp_or_test(&mut self, first: &Instruction, second: &Instruction) -> bool {
        use Mnemonic::*;
        let m1 = first.mnemonic();
        if !matches!(m1, Cmp | Test) {
            return false;
        }
        let m2 = second.mnemonic();
        let is_jcc = matches!(
            m2,
            Jo | Jno | Jb | Jae | Je | Jne | Jbe | Ja | Js | Jns | Jp | Jnp | Jl | Jge | Jle | Jg
        );
        let is_cmov = matches!(
            m2,
            Cmovo
                | Cmovno
                | Cmovb
                | Cmovae
                | Cmove
                | Cmovne
                | Cmovbe
                | Cmova
                | Cmovs
                | Cmovns
                | Cmovp
                | Cmovnp
                | Cmovl
                | Cmovge
                | Cmovle
                | Cmovg
        );
        let is_set = matches!(
            m2,
            Seto | Setno
                | Setb
                | Setae
                | Sete
                | Setne
                | Setbe
                | Seta
                | Sets
                | Setns
                | Setp
                | Setnp
                | Setl
                | Setge
                | Setle
                | Setg
        );
        if !is_jcc && !is_cmov && !is_set {
            return false;
        }

        let cc = second.condition_code();
        let cond = if m1 == Cmp {
            let icc = match cc {
                ConditionCode::e => Some((IntCC::Equal, false)),
                ConditionCode::ne => Some((IntCC::NotEqual, false)),
                ConditionCode::b => Some((IntCC::UnsignedLessThan, false)),
                ConditionCode::ae => Some((IntCC::UnsignedGreaterThanOrEqual, false)),
                ConditionCode::be => Some((IntCC::UnsignedLessThanOrEqual, false)),
                ConditionCode::a => Some((IntCC::UnsignedGreaterThan, false)),
                ConditionCode::l => Some((IntCC::SignedLessThan, true)),
                ConditionCode::ge => Some((IntCC::SignedGreaterThanOrEqual, true)),
                ConditionCode::le => Some((IntCC::SignedLessThanOrEqual, true)),
                ConditionCode::g => Some((IntCC::SignedGreaterThan, true)),
                _ => None,
            };
            let Some((int_cc, signed)) = icc else {
                return false;
            };
            let w = self.op_byte_width(first, 0);
            let a_raw = self.read_op_int(first, 0, w);
            let b_raw = self.read_op_int(first, 1, w);
            if w == 4 {
                let a32 = self.builder.ins().ireduce(types::I32, a_raw);
                let b32 = self.builder.ins().ireduce(types::I32, b_raw);
                self.builder.ins().icmp(int_cc, a32, b32)
            } else if w == 8 {
                self.builder.ins().icmp(int_cc, a_raw, b_raw)
            } else if signed {
                let asx = self.sign_extend_from_width(a_raw, w);
                let bsx = self.sign_extend_from_width(b_raw, w);
                self.builder.ins().icmp(int_cc, asx, bsx)
            } else {
                let az = self.mask_val(a_raw, w);
                let bz = self.mask_val(b_raw, w);
                self.builder.ins().icmp(int_cc, az, bz)
            }
        } else {
            // TEST sets CF=0, OF=0 -> e/ne/s/ns/l/ge/le/g are exact direct checks on (a & b)
            let w = self.op_byte_width(first, 0);
            let mode = match cc {
                ConditionCode::e => Some((IntCC::Equal, false)),
                ConditionCode::ne => Some((IntCC::NotEqual, false)),
                ConditionCode::s | ConditionCode::l => Some((IntCC::SignedLessThan, true)),
                ConditionCode::ns | ConditionCode::ge => {
                    Some((IntCC::SignedGreaterThanOrEqual, true))
                }
                ConditionCode::le => Some((IntCC::SignedLessThanOrEqual, true)),
                ConditionCode::g => Some((IntCC::SignedGreaterThan, true)),
                _ => None,
            };
            let Some((int_cc, signed)) = mode else {
                return false;
            };
            let a = self.read_op_int(first, 0, w);
            let same_reg = first.op_kind(0) == OpKind::Register
                && first.op_kind(1) == OpKind::Register
                && first.op_register(0) == first.op_register(1);
            let res = if same_reg {
                a
            } else {
                let b = self.read_op_int(first, 1, w);
                self.builder.ins().band(a, b)
            };
            if w == 4 {
                let r32 = self.builder.ins().ireduce(types::I32, res);
                self.builder.ins().icmp_imm(int_cc, r32, 0)
            } else if w == 8 {
                self.builder.ins().icmp_imm(int_cc, res, 0)
            } else if signed {
                let rsx = self.sign_extend_from_width(res, w);
                self.builder.ins().icmp_imm(int_cc, rsx, 0)
            } else {
                let rz = self.mask_val(res, w);
                self.builder.ins().icmp_imm(int_cc, rz, 0)
            }
        };

        if is_jcc {
            self.emit_jcc_with_cond(second, cond);
        } else if is_cmov {
            let w = self.op_byte_width(second, 0);
            let cur = self.read_op_int(second, 0, w);
            let src = self.read_op_int(second, 1, w);
            let chosen = self.builder.ins().select(cond, src, cur);
            self.write_op_int(second, 0, chosen, w);
        } else {
            let v = self.bool_to_u64(cond);
            self.write_op_int(second, 0, v, 1);
        }
        true
    }

    fn emit_jcc_with_cond(&mut self, ins: &Instruction, cond: Value) {
        self.materialize_all_xmms();
        self.clear_all_xmm_scalars();
        let target = ins.near_branch_target();
        let next_ip = ins.next_ip();

        let taken_blk = if let Some(&blk) = self.block_map.get(&target) {
            blk
        } else {
            let ext = self.builder.create_block();
            let cur_saved = self.builder.current_block().unwrap();
            self.builder.switch_to_block(ext);
            self.emit_tail_jump_external(target);
            self.terminated = false;
            self.builder.switch_to_block(cur_saved);
            ext
        };

        let fall_blk = if let Some(&blk) = self.block_map.get(&next_ip) {
            blk
        } else {
            let ext = self.builder.create_block();
            let cur_saved = self.builder.current_block().unwrap();
            self.builder.switch_to_block(ext);
            self.emit_tail_jump_external(next_ip);
            self.terminated = false;
            self.builder.switch_to_block(cur_saved);
            ext
        };

        self.builder.ins().brif(cond, taken_blk, &[], fall_blk, &[]);
        self.terminated = true;
    }

    fn emit_exit(&mut self, reason: ExitReason, target: u64) {
        let flush_flags = if matches!(reason, ExitReason::JumpExternal) {
            self.flags_used
        } else if matches!(reason, ExitReason::Return) {
            self.flags_used & FL_CF
        } else {
            0
        };
        self.flush_masks_to_ctx(
            self.cur_gpr_dirty_after,
            self.cur_xmm_dirty_after,
            flush_flags,
        );
        let r = self.builder.ins().iconst(types::I32, reason as i64);
        self.store_ctx_u32(GuestContext::OFF_EXIT_REASON, r);
        let t = self.builder.ins().iconst(types::I64, target as i64);
        self.store_ctx_u64(GuestContext::OFF_EXIT_TARGET, t);
        self.store_ctx_u64(GuestContext::OFF_RIP, t);
        self.builder.ins().return_(&[t]);
        self.terminated = true;
    }

    fn emit_exit_dynamic(&mut self, reason: ExitReason, target: Value) {
        let flush_flags = if matches!(reason, ExitReason::JumpExternal) {
            self.flags_used
        } else if matches!(reason, ExitReason::Return) {
            self.flags_used & FL_CF
        } else {
            0
        };
        self.flush_masks_to_ctx(
            self.cur_gpr_dirty_after,
            self.cur_xmm_dirty_after,
            flush_flags,
        );
        let r = self.builder.ins().iconst(types::I32, reason as i64);
        self.store_ctx_u32(GuestContext::OFF_EXIT_REASON, r);
        self.store_ctx_u64(GuestContext::OFF_EXIT_TARGET, target);
        self.store_ctx_u64(GuestContext::OFF_RIP, target);
        self.builder.ins().return_(&[target]);
        self.terminated = true;
    }

    /// Emits a lock-free 2-way L1 cache probe on `l1_base` (already checked non-null).
    /// On hit in way 0 or way 1, jumps to `hit_blk` passing `(fn_ptr: i64)`. On miss, jumps to `miss_blk`.
    fn emit_l1_probe(
        &mut self,
        l1_base: Value,
        target: Value,
        const_target: Option<u64>,
        hit_blk: cranelift_codegen::ir::Block,
        miss_blk: cranelift_codegen::ir::Block,
    ) {
        let set_ptr = if let Some(t) = const_target {
            let off = ((l1_index(t) as u64) << (L1_SET_BYTES_SHIFT as u32)) as i64;
            let off_v = self.builder.ins().iconst(types::I64, off);
            self.builder.ins().iadd(l1_base, off_v)
        } else {
            let sh4 = self.builder.ins().ushr_imm(target, 4);
            let sh21 = self.builder.ins().ushr_imm(target, 21);
            let h0 = self.builder.ins().bxor(target, sh4);
            let h1 = self.builder.ins().bxor(h0, sh21);
            let idx = self.builder.ins().band_imm(h1, L1_CACHE_MASK as i64);
            let byte_off = self.builder.ins().ishl_imm(idx, L1_SET_BYTES_SHIFT);
            self.builder.ins().iadd(l1_base, byte_off)
        };

        let w0_hit_blk = self.builder.create_block();
        let w1_probe_blk = self.builder.create_block();
        let w1_hit_blk = self.builder.create_block();

        // Barrier-free write-once 2-way L1 probe (no ARM64 LDAR pipeline stalls!):
        // Slots are strictly write-once (fn_ptr published with Release before tag with Release).
        // Checking BOTH `tag == target` and `fn_ptr != 0` guarantees a valid published pointer
        // even under weak ARM64 load-load reordering, with BLR providing the address dependency.
        let tag0 = self
            .builder
            .ins()
            .load(types::I64, MemFlags::trusted(), set_ptr, 0);
        let ptr0 = self
            .builder
            .ins()
            .load(types::I64, MemFlags::trusted(), set_ptr, 8);
        let eq0 = self.builder.ins().icmp(IntCC::Equal, tag0, target);
        let nz0 = self.builder.ins().icmp_imm(IntCC::NotEqual, ptr0, 0);
        let hit0 = self.builder.ins().band(eq0, nz0);
        self.builder
            .ins()
            .brif(hit0, w0_hit_blk, &[], w1_probe_blk, &[]);

        self.builder.switch_to_block(w0_hit_blk);
        self.builder.ins().jump(hit_blk, &[ptr0]);

        self.builder.switch_to_block(w1_probe_blk);
        let tag1 = self
            .builder
            .ins()
            .load(types::I64, MemFlags::trusted(), set_ptr, 16);
        let ptr1 = self
            .builder
            .ins()
            .load(types::I64, MemFlags::trusted(), set_ptr, 24);
        let eq1 = self.builder.ins().icmp(IntCC::Equal, tag1, target);
        let nz1 = self.builder.ins().icmp_imm(IntCC::NotEqual, ptr1, 0);
        let hit1 = self.builder.ins().band(eq1, nz1);
        self.builder
            .ins()
            .brif(hit1, w1_hit_blk, &[], miss_blk, &[]);

        self.builder.switch_to_block(w1_hit_blk);
        self.builder.ins().jump(hit_blk, &[ptr1]);
    }

    /// Direct external `JMP rel32` / external `Jcc` tail-call chaining through 2-way L1.
    fn emit_tail_jump_external(&mut self, target_va: u64) {
        let target_v = self.builder.ins().iconst(types::I64, target_va as i64);
        self.emit_tail_jump_external_val(target_v, Some(target_va));
    }

    /// Direct or indirect external tail-jump chaining through direct `BL` (when AOT-colocated)
    /// or 2-way L1 (bounded by `L1_MAX_TAIL_DEPTH`).
    fn emit_tail_jump_external_val(&mut self, target_v: Value, const_target: Option<u64>) {
        self.flush_masks_to_ctx(
            self.cur_gpr_dirty_after,
            self.cur_xmm_dirty_after,
            self.flags_used,
        );
        if let Some(direct_fn) = const_target.and_then(|t_va| self.try_direct_callee(t_va)) {
            let depth = self.load_ctx_u32(GuestContext::OFF_TAIL_DEPTH);
            let depth_ok = self
                .builder
                .ins()
                .icmp_imm(IntCC::UnsignedLessThan, depth, L1_MAX_TAIL_DEPTH);
            let hit_blk = self.builder.create_block();
            let miss_blk = self.builder.create_block();
            self.mark_cold(miss_blk);

            self.builder
                .ins()
                .brif(depth_ok, hit_blk, &[], miss_blk, &[]);

            self.builder.switch_to_block(hit_blk);
            let next_depth = self.builder.ins().iadd_imm(depth, 1);
            self.store_ctx_u32(GuestContext::OFF_TAIL_DEPTH, next_depth);
            let call = self.builder.ins().call(direct_fn, &[self.ctx_ptr]);
            let ret_val = self.builder.inst_results(call)[0];
            self.store_ctx_u32(GuestContext::OFF_TAIL_DEPTH, depth);
            self.builder.ins().return_(&[ret_val]);

            self.builder.switch_to_block(miss_blk);
            let r = self
                .builder
                .ins()
                .iconst(types::I32, ExitReason::JumpExternal as i64);
            self.store_ctx_u32(GuestContext::OFF_EXIT_REASON, r);
            self.store_ctx_u64(GuestContext::OFF_EXIT_TARGET, target_v);
            self.store_ctx_u64(GuestContext::OFF_RIP, target_v);
            self.builder.ins().return_(&[target_v]);
            self.terminated = true;
            return;
        }

        let l1_base = self.load_ctx_u64(GuestContext::OFF_L1_CODE_CACHE);
        let has_l1 = self.builder.ins().icmp_imm(IntCC::NotEqual, l1_base, 0);
        let depth = self.load_ctx_u32(GuestContext::OFF_TAIL_DEPTH);
        let depth_ok = self
            .builder
            .ins()
            .icmp_imm(IntCC::UnsignedLessThan, depth, L1_MAX_TAIL_DEPTH);
        let can_chain = self.builder.ins().band(has_l1, depth_ok);

        let probe_blk = self.builder.create_block();
        let hit_blk = self.builder.create_block();
        let miss_blk = self.builder.create_block();
        self.mark_cold(miss_blk);
        self.builder.append_block_param(hit_blk, types::I64);

        self.builder
            .ins()
            .brif(can_chain, probe_blk, &[], miss_blk, &[]);

        self.builder.switch_to_block(probe_blk);
        self.emit_l1_probe(l1_base, target_v, const_target, hit_blk, miss_blk);

        self.builder.switch_to_block(hit_blk);
        let fn_ptr = self.builder.block_params(hit_blk)[0];
        let next_depth = self.builder.ins().iadd_imm(depth, 1);
        self.store_ctx_u32(GuestContext::OFF_TAIL_DEPTH, next_depth);
        let mut callee_sig = Signature::new(self.call_conv);
        callee_sig.params.push(AbiParam::new(types::I64));
        callee_sig.returns.push(AbiParam::new(types::I64));
        let callee_sig_ref = self.builder.import_signature(callee_sig);
        let call = self
            .builder
            .ins()
            .call_indirect(callee_sig_ref, fn_ptr, &[self.ctx_ptr]);
        let ret_val = self.builder.inst_results(call)[0];
        self.store_ctx_u32(GuestContext::OFF_TAIL_DEPTH, depth);
        self.builder.ins().return_(&[ret_val]);

        self.builder.switch_to_block(miss_blk);
        let r = self
            .builder
            .ins()
            .iconst(types::I32, ExitReason::JumpExternal as i64);
        self.store_ctx_u32(GuestContext::OFF_EXIT_REASON, r);
        self.store_ctx_u64(GuestContext::OFF_EXIT_TARGET, target_v);
        self.store_ctx_u64(GuestContext::OFF_RIP, target_v);
        self.builder.ins().return_(&[target_v]);
        self.terminated = true;
    }

    fn call_cb_1(&mut self, cb_off: i32, flush_gprs: u16, reload_gprs: u16) {
        self.flush_subset_gprs(flush_gprs);
        let cbs = self.load_ctx_u64(GuestContext::OFF_CALLBACKS);
        let fn_ptr = self
            .builder
            .ins()
            .load(types::I64, MemFlags::trusted(), cbs, cb_off);
        let mut sig = Signature::new(self.call_conv);
        sig.params.push(AbiParam::new(types::I64));
        let sig_ref = self.builder.import_signature(sig);
        self.builder
            .ins()
            .call_indirect(sig_ref, fn_ptr, &[self.ctx_ptr]);
        self.reload_subset_gprs(reload_gprs);
    }

    fn call_cb_u64_u32(
        &mut self,
        cb_off: i32,
        a1: Value,
        a2: u32,
        flush_gprs: u16,
        reload_gprs: u16,
    ) {
        self.flush_subset_gprs(flush_gprs);
        let cbs = self.load_ctx_u64(GuestContext::OFF_CALLBACKS);
        let fn_ptr = self
            .builder
            .ins()
            .load(types::I64, MemFlags::trusted(), cbs, cb_off);
        let mut sig = Signature::new(self.call_conv);
        sig.params.push(AbiParam::new(types::I64));
        sig.params.push(AbiParam::new(types::I64));
        sig.params.push(AbiParam::new(types::I32));
        let sig_ref = self.builder.import_signature(sig);
        let c2 = self.builder.ins().iconst(types::I32, a2 as i64);
        self.builder
            .ins()
            .call_indirect(sig_ref, fn_ptr, &[self.ctx_ptr, a1, c2]);
        self.reload_subset_gprs(reload_gprs);
    }

    fn call_cb_u32_u32(
        &mut self,
        cb_off: i32,
        a1: u32,
        a2: u32,
        flush_gprs: u16,
        reload_gprs: u16,
        reload_flags: u8,
    ) {
        self.flush_subset_gprs(flush_gprs);
        let cbs = self.load_ctx_u64(GuestContext::OFF_CALLBACKS);
        let fn_ptr = self
            .builder
            .ins()
            .load(types::I64, MemFlags::trusted(), cbs, cb_off);
        let mut sig = Signature::new(self.call_conv);
        sig.params.push(AbiParam::new(types::I64));
        sig.params.push(AbiParam::new(types::I32));
        sig.params.push(AbiParam::new(types::I32));
        let sig_ref = self.builder.import_signature(sig);
        let c1 = self.builder.ins().iconst(types::I32, a1 as i64);
        let c2 = self.builder.ins().iconst(types::I32, a2 as i64);
        self.builder
            .ins()
            .call_indirect(sig_ref, fn_ptr, &[self.ctx_ptr, c1, c2]);
        self.reload_subset_gprs(reload_gprs);
        if reload_flags != 0 {
            let trusted = MemFlags::trusted();
            let flag_offs = [
                GuestContext::OFF_CF,
                GuestContext::OFF_ZF,
                GuestContext::OFF_SF,
                GuestContext::OFF_OF,
                GuestContext::OFF_PF,
            ];
            for f in 0..5usize {
                if (reload_flags & (1u8 << f)) != 0 {
                    if let Some(var) = self.flag_vars[f] {
                        let v = self
                            .builder
                            .ins()
                            .load(types::I64, trusted, self.ctx_ptr, flag_offs[f]);
                        self.builder.def_var(var, v);
                    }
                }
            }
        }
    }

    fn push_u64(&mut self, val: Value) {
        let rsp = self.read_gpr64(4);
        let new_rsp = self.builder.ins().iadd_imm(rsp, -8);
        self.write_gpr64(4, new_rsp);
        self.store_mem(new_rsp, val, 8);
    }

    fn pop_u64(&mut self) -> Value {
        let rsp = self.read_gpr64(4);
        let val = self.load_mem(rsp, 8);
        let new_rsp = self.builder.ins().iadd_imm(rsp, 8);
        self.write_gpr64(4, new_rsp);
        val
    }

    fn sign_extend_from_width(&mut self, v: Value, width: u32) -> Value {
        match width {
            1 => {
                let b = self.builder.ins().ireduce(types::I8, v);
                self.builder.ins().sextend(types::I64, b)
            }
            2 => {
                let w = self.builder.ins().ireduce(types::I16, v);
                self.builder.ins().sextend(types::I64, w)
            }
            4 => {
                let d = self.builder.ins().ireduce(types::I32, v);
                self.builder.ins().sextend(types::I64, d)
            }
            _ => v,
        }
    }

    fn emit_atomic_rmw(&mut self, addr: Value, val: Value, width: u32, op: AtomicRmwOp) -> Value {
        let flags = MemFlags::new();
        match width {
            1 => {
                let v8 = self.builder.ins().ireduce(types::I8, val);
                let old = self.builder.ins().atomic_rmw(types::I8, flags, op, addr, v8);
                self.builder.ins().uextend(types::I64, old)
            }
            2 => {
                let v16 = self.builder.ins().ireduce(types::I16, val);
                let old = self
                    .builder
                    .ins()
                    .atomic_rmw(types::I16, flags, op, addr, v16);
                self.builder.ins().uextend(types::I64, old)
            }
            4 => {
                let v32 = self.builder.ins().ireduce(types::I32, val);
                let old = self
                    .builder
                    .ins()
                    .atomic_rmw(types::I32, flags, op, addr, v32);
                self.builder.ins().uextend(types::I64, old)
            }
            _ => self.builder.ins().atomic_rmw(types::I64, flags, op, addr, val),
        }
    }

    fn emit_atomic_cas(&mut self, addr: Value, expected: Value, desired: Value, width: u32) -> Value {
        let flags = MemFlags::new();
        match width {
            1 => {
                let e = self.builder.ins().ireduce(types::I8, expected);
                let d = self.builder.ins().ireduce(types::I8, desired);
                let old = self.builder.ins().atomic_cas(flags, addr, e, d);
                self.builder.ins().uextend(types::I64, old)
            }
            2 => {
                let e = self.builder.ins().ireduce(types::I16, expected);
                let d = self.builder.ins().ireduce(types::I16, desired);
                let old = self.builder.ins().atomic_cas(flags, addr, e, d);
                self.builder.ins().uextend(types::I64, old)
            }
            4 => {
                let e = self.builder.ins().ireduce(types::I32, expected);
                let d = self.builder.ins().ireduce(types::I32, desired);
                let old = self.builder.ins().atomic_cas(flags, addr, e, d);
                self.builder.ins().uextend(types::I64, old)
            }
            _ => self.builder.ins().atomic_cas(flags, addr, expected, desired),
        }
    }

    /// Emits fast inline hardware division for 32/64-bit `DIV`/`IDIV` when the upper half
    /// is trivial (`0` for unsigned, sign-extension for signed), falling back to the 128-bit
    /// helper only for true double-width dividends or divisor == 0.
    fn emit_div_or_idiv(&mut self, ins: &Instruction, signed: bool) {
        let w = self.op_byte_width(ins, 0);
        let div = self.read_op_int(ins, 0, w);
        let cb_off = if signed {
            GuestContext::CB_OFF_IDIV128
        } else {
            GuestContext::CB_OFF_DIV128
        };

        if w != 4 && w != 8 {
            self.call_cb_u64_u32(cb_off, div, w, (1 << 0) | (1 << 2), (1 << 0) | (1 << 2));
            return;
        }

        let rax = self.read_gpr64(0);
        let rdx = self.read_gpr64(2);
        let fast_blk = self.builder.create_block();
        let slow_blk = self.builder.create_block();
        let done_blk = self.builder.create_block();

        let (div_nz, hi_ok) = if w == 4 {
            let d32 = self.builder.ins().ireduce(types::I32, div);
            let a32 = self.builder.ins().ireduce(types::I32, rax);
            let hi32 = self.builder.ins().ireduce(types::I32, rdx);
            let nz = self.builder.ins().icmp_imm(IntCC::NotEqual, d32, 0);
            if signed {
                let expected_hi = self.builder.ins().sshr_imm(a32, 31);
                let hi_match = self.builder.ins().icmp(IntCC::Equal, hi32, expected_hi);
                // Guard i32::MIN / -1 trap
                let not_min = self.builder.ins().icmp_imm(IntCC::NotEqual, a32, i32::MIN as i64);
                let not_m1 = self.builder.ins().icmp_imm(IntCC::NotEqual, d32, -1);
                let no_ov = self.builder.ins().bor(not_min, not_m1);
                let ok = self.builder.ins().band(hi_match, no_ov);
                (nz, ok)
            } else {
                let hi_z = self.builder.ins().icmp_imm(IntCC::Equal, hi32, 0);
                (nz, hi_z)
            }
        } else {
            let nz = self.builder.ins().icmp_imm(IntCC::NotEqual, div, 0);
            if signed {
                let expected_hi = self.builder.ins().sshr_imm(rax, 63);
                let hi_match = self.builder.ins().icmp(IntCC::Equal, rdx, expected_hi);
                let not_min = self.builder.ins().icmp_imm(IntCC::NotEqual, rax, i64::MIN);
                let not_m1 = self.builder.ins().icmp_imm(IntCC::NotEqual, div, -1);
                let no_ov = self.builder.ins().bor(not_min, not_m1);
                let ok = self.builder.ins().band(hi_match, no_ov);
                (nz, ok)
            } else {
                let hi_z = self.builder.ins().icmp_imm(IntCC::Equal, rdx, 0);
                (nz, hi_z)
            }
        };

        let can_fast = self.builder.ins().band(div_nz, hi_ok);
        self.builder.ins().brif(can_fast, fast_blk, &[], slow_blk, &[]);

        self.builder.switch_to_block(fast_blk);
        if w == 4 {
            let a32 = self.builder.ins().ireduce(types::I32, rax);
            let d32 = self.builder.ins().ireduce(types::I32, div);
            let (q32, r32) = if signed {
                (
                    self.builder.ins().sdiv(a32, d32),
                    self.builder.ins().srem(a32, d32),
                )
            } else {
                (
                    self.builder.ins().udiv(a32, d32),
                    self.builder.ins().urem(a32, d32),
                )
            };
            let q64 = self.builder.ins().uextend(types::I64, q32);
            let r64 = self.builder.ins().uextend(types::I64, r32);
            self.write_gpr64(0, q64);
            self.write_gpr64(2, r64);
        } else {
            let (q64, r64) = if signed {
                (
                    self.builder.ins().sdiv(rax, div),
                    self.builder.ins().srem(rax, div),
                )
            } else {
                (
                    self.builder.ins().udiv(rax, div),
                    self.builder.ins().urem(rax, div),
                )
            };
            self.write_gpr64(0, q64);
            self.write_gpr64(2, r64);
        }
        self.builder.ins().jump(done_blk, &[]);

        self.builder.switch_to_block(slow_blk);
        self.call_cb_u64_u32(cb_off, div, w, (1 << 0) | (1 << 2), (1 << 0) | (1 << 2));
        self.builder.ins().jump(done_blk, &[]);

        self.builder.switch_to_block(done_blk);
    }

    fn lower_instruction(&mut self, ins: &Instruction) {
        use Mnemonic::*;
        let m = ins.mnemonic();
        match m {
            Pause => {
                let ip = self.builder.ins().iconst(types::I64, ins.ip() as i64);
                self.call_cb_u64_u32(GuestContext::CB_OFF_PAUSE, ip, 0, 0, 0);
            }
            Nop | Fnop | Emms | Prefetcht0 | Prefetcht1 | Prefetcht2 | Prefetchnta
            | Prefetchw | Endbr64 | Endbr32 | Clflush | Clflushopt | Vzeroupper | Vzeroall => {}

            Mfence | Lfence | Sfence => {
                self.builder.ins().fence();
            }

            Fnstcw | Fstcw => {
                let cw = self.builder.ins().iconst(types::I64, 0x037F);
                self.write_op_int(ins, 0, cw, 2);
            }

            Int3 | Ud2 => {
                self.emit_exit(ExitReason::TrapOrException, ins.ip());
            }

            // Data movement
            Mov => {
                let w = self.op_byte_width(ins, 0);
                let src = self.read_op_int(ins, 1, w);
                self.write_op_int(ins, 0, src, w);
            }
            Movzx => {
                let src_w = self.op_byte_width(ins, 1);
                let dst_w = self.op_byte_width(ins, 0);
                let src = self.read_op_int(ins, 1, src_w);
                let z = self.mask_val(src, src_w);
                self.write_op_int(ins, 0, z, dst_w);
            }
            Movsx | Movsxd => {
                let src_w = self.op_byte_width(ins, 1);
                let dst_w = self.op_byte_width(ins, 0);
                let src = self.read_op_int(ins, 1, src_w);
                let s = self.sign_extend_from_width(src, src_w);
                self.write_op_int(ins, 0, s, dst_w);
            }
            Lea => {
                let ea = self.compute_ea(ins);
                let dst_w = self.op_byte_width(ins, 0);
                self.write_op_int(ins, 0, ea, dst_w);
            }
            Xchg => {
                let w = self.op_byte_width(ins, 0);
                if ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let b = self.read_op_int(ins, 1, w);
                    let old = self.emit_atomic_rmw(ea, b, w, AtomicRmwOp::Xchg);
                    self.write_op_int(ins, 1, old, w);
                } else if ins.op_kind(1) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let a = self.read_op_int(ins, 0, w);
                    let old = self.emit_atomic_rmw(ea, a, w, AtomicRmwOp::Xchg);
                    self.write_op_int(ins, 0, old, w);
                } else {
                    let a = self.read_op_int(ins, 0, w);
                    let b = self.read_op_int(ins, 1, w);
                    self.write_op_int(ins, 0, b, w);
                    self.write_op_int(ins, 1, a, w);
                }
            }
            Bswap => {
                let w = self.op_byte_width(ins, 0);
                let v = self.read_op_int(ins, 0, w);
                let swapped = if w == 4 {
                    let v32 = self.builder.ins().ireduce(types::I32, v);
                    let s32 = self.builder.ins().bswap(v32);
                    self.builder.ins().uextend(types::I64, s32)
                } else {
                    self.builder.ins().bswap(v)
                };
                self.write_op_int(ins, 0, swapped, w);
            }
            Cbw => {
                let al = self.read_reg(Register::AL).0;
                let s = self.sign_extend_from_width(al, 1);
                self.write_reg(Register::AX, s);
            }
            Cwde => {
                let ax = self.read_reg(Register::AX).0;
                let s = self.sign_extend_from_width(ax, 2);
                self.write_reg(Register::EAX, s);
            }
            Cdqe => {
                let eax = self.read_reg(Register::EAX).0;
                let s = self.sign_extend_from_width(eax, 4);
                self.write_reg(Register::RAX, s);
            }
            Cdq => {
                let eax = self.read_reg(Register::EAX).0;
                let s = self.sign_extend_from_width(eax, 4);
                let hi = self.builder.ins().sshr_imm(s, 63);
                self.write_reg(Register::EDX, hi);
            }
            Cqo => {
                let rax = self.read_gpr64(0);
                let hi = self.builder.ins().sshr_imm(rax, 63);
                self.write_gpr64(2, hi);
            }

            // Stack
            Push => {
                let v = self.read_op_int(ins, 0, 8);
                self.push_u64(v);
            }
            Pop => {
                let v = self.pop_u64();
                self.write_op_int(ins, 0, v, 8);
            }
            Leave => {
                let rbp = self.read_gpr64(5);
                self.write_gpr64(4, rbp);
                let old_rbp = self.pop_u64();
                self.write_gpr64(5, old_rbp);
            }
            Pushfq => {
                let cf = self.read_flag(0);
                let zf = self.read_flag(1);
                let sf = self.read_flag(2);
                let of = self.read_flag(3);
                let df = self.load_ctx_u64(GuestContext::OFF_DF);
                let mut f = self.builder.ins().iconst(types::I64, 0x202);
                f = self.builder.ins().bor(f, cf);
                let z = self.builder.ins().ishl_imm(zf, 6);
                let s = self.builder.ins().ishl_imm(sf, 7);
                let d = self.builder.ins().ishl_imm(df, 10);
                let o = self.builder.ins().ishl_imm(of, 11);
                f = self.builder.ins().bor(f, z);
                f = self.builder.ins().bor(f, s);
                f = self.builder.ins().bor(f, d);
                f = self.builder.ins().bor(f, o);
                self.push_u64(f);
            }
            Popfq => {
                let f = self.pop_u64();
                let cf = self.builder.ins().band_imm(f, 1);
                let zf = self.builder.ins().ushr_imm(f, 6);
                let zf = self.builder.ins().band_imm(zf, 1);
                let sf = self.builder.ins().ushr_imm(f, 7);
                let sf = self.builder.ins().band_imm(sf, 1);
                let df = self.builder.ins().ushr_imm(f, 10);
                let df = self.builder.ins().band_imm(df, 1);
                let of = self.builder.ins().ushr_imm(f, 11);
                let of = self.builder.ins().band_imm(of, 1);
                self.write_flag(0, cf);
                self.write_flag(1, zf);
                self.write_flag(2, sf);
                self.write_flag(3, of);
                self.store_ctx_u64(GuestContext::OFF_DF, df);
            }
            Cld => {
                let z = self.builder.ins().iconst(types::I64, 0);
                self.store_ctx_u64(GuestContext::OFF_DF, z);
            }
            Std => {
                let o = self.builder.ins().iconst(types::I64, 1);
                self.store_ctx_u64(GuestContext::OFF_DF, o);
            }
            Clc => {
                if (self.live_flags & FL_CF) != 0 {
                    let z = self.builder.ins().iconst(types::I64, 0);
                    self.write_flag(0, z);
                }
            }
            Stc => {
                if (self.live_flags & FL_CF) != 0 {
                    let o = self.builder.ins().iconst(types::I64, 1);
                    self.write_flag(0, o);
                }
            }

            // Integer Arithmetic
            Add => {
                let w = self.op_byte_width(ins, 0);
                let b = self.read_op_int(ins, 1, w);
                if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let a = self.emit_atomic_rmw(ea, b, w, AtomicRmwOp::Add);
                    if self.live_flags != 0 {
                        let res = self.builder.ins().iadd(a, b);
                        self.set_add_flags(a, b, res, w);
                    }
                } else {
                    let a = self.read_op_int(ins, 0, w);
                    let res = self.builder.ins().iadd(a, b);
                    self.write_op_int(ins, 0, res, w);
                    self.set_add_flags(a, b, res, w);
                }
            }
            Adc => {
                let w = self.op_byte_width(ins, 0);
                let a = self.read_op_int(ins, 0, w);
                let b = self.read_op_int(ins, 1, w);
                let cf = self.read_flag(0);
                let cf1 = self.builder.ins().band_imm(cf, 1);
                let t = self.builder.ins().iadd(a, b);
                let res = self.builder.ins().iadd(t, cf1);
                self.write_op_int(ins, 0, res, w);
                self.set_adc_flags(a, b, cf1, t, res, w);
            }
            Sub => {
                let w = self.op_byte_width(ins, 0);
                let b = self.read_op_int(ins, 1, w);
                if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let a = self.emit_atomic_rmw(ea, b, w, AtomicRmwOp::Sub);
                    if self.live_flags != 0 {
                        let res = self.builder.ins().isub(a, b);
                        self.set_sub_flags(a, b, res, w);
                    }
                } else {
                    let a = self.read_op_int(ins, 0, w);
                    let res = self.builder.ins().isub(a, b);
                    self.write_op_int(ins, 0, res, w);
                    self.set_sub_flags(a, b, res, w);
                }
            }
            Sbb => {
                let w = self.op_byte_width(ins, 0);
                let a = self.read_op_int(ins, 0, w);
                let b = self.read_op_int(ins, 1, w);
                let cf = self.read_flag(0);
                let cf1 = self.builder.ins().band_imm(cf, 1);
                let t = self.builder.ins().isub(a, b);
                let res = self.builder.ins().isub(t, cf1);
                self.write_op_int(ins, 0, res, w);
                self.set_sbb_flags(a, b, cf1, t, res, w);
            }
            Cmp => {
                if self.live_flags != 0 {
                    let w = self.op_byte_width(ins, 0);
                    let a = self.read_op_int(ins, 0, w);
                    let b = self.read_op_int(ins, 1, w);
                    let res = self.builder.ins().isub(a, b);
                    self.set_sub_flags(a, b, res, w);
                }
            }
            Inc => {
                let w = self.op_byte_width(ins, 0);
                let one = self.builder.ins().iconst(types::I64, 1);
                let (a, res) = if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let old = self.emit_atomic_rmw(ea, one, w, AtomicRmwOp::Add);
                    let r = self.builder.ins().iadd_imm(old, 1);
                    (old, r)
                } else {
                    let old = self.read_op_int(ins, 0, w);
                    let r = self.builder.ins().iadd_imm(old, 1);
                    self.write_op_int(ins, 0, r, w);
                    (old, r)
                };
                // INC does not modify CF!
                let saved_live = self.live_flags;
                self.live_flags &= !FL_CF;
                self.set_add_flags(a, one, res, w);
                self.live_flags = saved_live;
            }
            Dec => {
                let w = self.op_byte_width(ins, 0);
                let one = self.builder.ins().iconst(types::I64, 1);
                let (a, res) = if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let old = self.emit_atomic_rmw(ea, one, w, AtomicRmwOp::Sub);
                    let r = self.builder.ins().iadd_imm(old, -1);
                    (old, r)
                } else {
                    let old = self.read_op_int(ins, 0, w);
                    let r = self.builder.ins().iadd_imm(old, -1);
                    self.write_op_int(ins, 0, r, w);
                    (old, r)
                };
                // DEC does not modify CF!
                let saved_live = self.live_flags;
                self.live_flags &= !FL_CF;
                self.set_sub_flags(a, one, res, w);
                self.live_flags = saved_live;
            }
            Neg => {
                let w = self.op_byte_width(ins, 0);
                let a = self.read_op_int(ins, 0, w);
                let zero = self.builder.ins().iconst(types::I64, 0);
                let res = self.builder.ins().isub(zero, a);
                self.write_op_int(ins, 0, res, w);
                self.set_sub_flags(zero, a, res, w);
            }
            Not => {
                let w = self.op_byte_width(ins, 0);
                let a = self.read_op_int(ins, 0, w);
                let res = self.builder.ins().bnot(a);
                self.write_op_int(ins, 0, res, w);
            }

            // Logical
            And => {
                let w = self.op_byte_width(ins, 0);
                let b = self.read_op_int(ins, 1, w);
                if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let a = self.emit_atomic_rmw(ea, b, w, AtomicRmwOp::And);
                    if self.live_flags != 0 {
                        let res = self.builder.ins().band(a, b);
                        self.set_logic_flags(res, w);
                    }
                } else {
                    let a = self.read_op_int(ins, 0, w);
                    let res = self.builder.ins().band(a, b);
                    self.write_op_int(ins, 0, res, w);
                    self.set_logic_flags(res, w);
                }
            }
            Andn => {
                let w = self.op_byte_width(ins, 0);
                let b = self.read_op_int(ins, 1, w);
                let c = self.read_op_int(ins, 2, w);
                let nb = self.builder.ins().bnot(b);
                let res = self.builder.ins().band(nb, c);
                self.write_op_int(ins, 0, res, w);
                self.set_logic_flags(res, w);
            }
            Or => {
                let w = self.op_byte_width(ins, 0);
                let b = self.read_op_int(ins, 1, w);
                if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let a = self.emit_atomic_rmw(ea, b, w, AtomicRmwOp::Or);
                    if self.live_flags != 0 {
                        let res = self.builder.ins().bor(a, b);
                        self.set_logic_flags(res, w);
                    }
                } else {
                    let a = self.read_op_int(ins, 0, w);
                    let res = self.builder.ins().bor(a, b);
                    self.write_op_int(ins, 0, res, w);
                    self.set_logic_flags(res, w);
                }
            }
            Xor => {
                let w = self.op_byte_width(ins, 0);
                if ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(1) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(1)
                {
                    let z = self.builder.ins().iconst(types::I64, 0);
                    self.write_op_int(ins, 0, z, w);
                    if self.live_flags != 0 {
                        if (self.live_flags & FL_ZF) != 0 {
                            let one = self.builder.ins().iconst(types::I64, 1);
                            self.write_flag(1, one);
                        }
                        if (self.live_flags & FL_SF) != 0 {
                            self.write_flag(2, z);
                        }
                        if (self.live_flags & FL_CF) != 0 {
                            self.write_flag(0, z);
                        }
                        if (self.live_flags & FL_OF) != 0 {
                            self.write_flag(3, z);
                        }
                    }
                } else if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let b = self.read_op_int(ins, 1, w);
                    let a = self.emit_atomic_rmw(ea, b, w, AtomicRmwOp::Xor);
                    if self.live_flags != 0 {
                        let res = self.builder.ins().bxor(a, b);
                        self.set_logic_flags(res, w);
                    }
                } else {
                    let a = self.read_op_int(ins, 0, w);
                    let b = self.read_op_int(ins, 1, w);
                    let res = self.builder.ins().bxor(a, b);
                    self.write_op_int(ins, 0, res, w);
                    self.set_logic_flags(res, w);
                }
            }
            Test => {
                if self.live_flags != 0 {
                    let w = self.op_byte_width(ins, 0);
                    let a = self.read_op_int(ins, 0, w);
                    let res = if ins.op_kind(0) == OpKind::Register
                        && ins.op_kind(1) == OpKind::Register
                        && ins.op_register(0) == ins.op_register(1)
                    {
                        a
                    } else {
                        let b = self.read_op_int(ins, 1, w);
                        self.builder.ins().band(a, b)
                    };
                    self.set_logic_flags(res, w);
                }
            }

            // Shifts & Rotates
            Shl | Sal | Shlx => {
                let w = self.op_byte_width(ins, 0);
                let (a, raw_cnt) = if m == Shlx {
                    (self.read_op_int(ins, 1, w), self.read_op_int(ins, 2, 1))
                } else {
                    (self.read_op_int(ins, 0, w), self.read_op_int(ins, 1, 1))
                };
                let am = self.mask_val(a, w);
                let cnt_mask = if w == 8 { 63 } else { 31 };
                let cnt = self.builder.ins().band_imm(raw_cnt, cnt_mask);
                let res = self.builder.ins().ishl(am, cnt);
                self.write_op_int(ins, 0, res, w);
                if m != Shlx && (self.live_flags & (FL_CF | FL_ZF | FL_SF)) != 0 {
                    let imm_nz =
                        matches!(ins.op_kind(1), OpKind::Immediate8) && ins.immediate8() != 0;
                    let old_cf = if !imm_nz && (self.live_flags & FL_CF) != 0 {
                        Some(self.read_flag(0))
                    } else {
                        None
                    };
                    let old_zf = if !imm_nz && (self.live_flags & FL_ZF) != 0 {
                        Some(self.read_flag(1))
                    } else {
                        None
                    };
                    let old_sf = if !imm_nz && (self.live_flags & FL_SF) != 0 {
                        Some(self.read_flag(2))
                    } else {
                        None
                    };
                    let nz = if imm_nz {
                        None
                    } else {
                        Some(self.builder.ins().icmp_imm(IntCC::NotEqual, cnt, 0))
                    };
                    if (self.live_flags & FL_CF) != 0 {
                        let bits = self.builder.ins().iconst(types::I64, (w * 8) as i64);
                        let sh = self.builder.ins().isub(bits, cnt);
                        let shifted = self.builder.ins().ushr(am, sh);
                        let new_cf = self.builder.ins().band_imm(shifted, 1);
                        let fin = if let (Some(c), Some(o)) = (nz, old_cf) {
                            self.builder.ins().select(c, new_cf, o)
                        } else {
                            new_cf
                        };
                        self.write_flag(0, fin);
                    }
                    self.set_zsf(res, w);
                    if let Some(c) = nz {
                        if let Some(oz) = old_zf {
                            let cz = self.read_flag(1);
                            let fz = self.builder.ins().select(c, cz, oz);
                            self.write_flag(1, fz);
                        }
                        if let Some(os) = old_sf {
                            let cs = self.read_flag(2);
                            let fs = self.builder.ins().select(c, cs, os);
                            self.write_flag(2, fs);
                        }
                    }
                }
            }
            Shr | Shrx => {
                let w = self.op_byte_width(ins, 0);
                let (a, raw_cnt) = if m == Shrx {
                    (self.read_op_int(ins, 1, w), self.read_op_int(ins, 2, 1))
                } else {
                    (self.read_op_int(ins, 0, w), self.read_op_int(ins, 1, 1))
                };
                let am = self.mask_val(a, w);
                let cnt_mask = if w == 8 { 63 } else { 31 };
                let cnt = self.builder.ins().band_imm(raw_cnt, cnt_mask);
                let res = self.builder.ins().ushr(am, cnt);
                self.write_op_int(ins, 0, res, w);
                if m != Shrx && (self.live_flags & (FL_CF | FL_ZF | FL_SF)) != 0 {
                    let imm_nz =
                        matches!(ins.op_kind(1), OpKind::Immediate8) && ins.immediate8() != 0;
                    let old_cf = if !imm_nz && (self.live_flags & FL_CF) != 0 {
                        Some(self.read_flag(0))
                    } else {
                        None
                    };
                    let old_zf = if !imm_nz && (self.live_flags & FL_ZF) != 0 {
                        Some(self.read_flag(1))
                    } else {
                        None
                    };
                    let old_sf = if !imm_nz && (self.live_flags & FL_SF) != 0 {
                        Some(self.read_flag(2))
                    } else {
                        None
                    };
                    let nz = if imm_nz {
                        None
                    } else {
                        Some(self.builder.ins().icmp_imm(IntCC::NotEqual, cnt, 0))
                    };
                    if (self.live_flags & FL_CF) != 0 {
                        let cnt_m1 = self.builder.ins().iadd_imm(cnt, -1);
                        let shifted = self.builder.ins().ushr(am, cnt_m1);
                        let new_cf = self.builder.ins().band_imm(shifted, 1);
                        let fin = if let (Some(c), Some(o)) = (nz, old_cf) {
                            self.builder.ins().select(c, new_cf, o)
                        } else {
                            new_cf
                        };
                        self.write_flag(0, fin);
                    }
                    self.set_zsf(res, w);
                    if let Some(c) = nz {
                        if let Some(oz) = old_zf {
                            let cz = self.read_flag(1);
                            let fz = self.builder.ins().select(c, cz, oz);
                            self.write_flag(1, fz);
                        }
                        if let Some(os) = old_sf {
                            let cs = self.read_flag(2);
                            let fs = self.builder.ins().select(c, cs, os);
                            self.write_flag(2, fs);
                        }
                    }
                }
            }
            Sar | Sarx => {
                let w = self.op_byte_width(ins, 0);
                let (a, raw_cnt) = if m == Sarx {
                    (self.read_op_int(ins, 1, w), self.read_op_int(ins, 2, 1))
                } else {
                    (self.read_op_int(ins, 0, w), self.read_op_int(ins, 1, 1))
                };
                let ase = self.sign_extend_from_width(a, w);
                let cnt_mask = if w == 8 { 63 } else { 31 };
                let cnt = self.builder.ins().band_imm(raw_cnt, cnt_mask);
                let res = self.builder.ins().sshr(ase, cnt);
                self.write_op_int(ins, 0, res, w);
                if m != Sarx && (self.live_flags & (FL_CF | FL_ZF | FL_SF)) != 0 {
                    let imm_nz =
                        matches!(ins.op_kind(1), OpKind::Immediate8) && ins.immediate8() != 0;
                    let old_cf = if !imm_nz && (self.live_flags & FL_CF) != 0 {
                        Some(self.read_flag(0))
                    } else {
                        None
                    };
                    let old_zf = if !imm_nz && (self.live_flags & FL_ZF) != 0 {
                        Some(self.read_flag(1))
                    } else {
                        None
                    };
                    let old_sf = if !imm_nz && (self.live_flags & FL_SF) != 0 {
                        Some(self.read_flag(2))
                    } else {
                        None
                    };
                    let nz = if imm_nz {
                        None
                    } else {
                        Some(self.builder.ins().icmp_imm(IntCC::NotEqual, cnt, 0))
                    };
                    if (self.live_flags & FL_CF) != 0 {
                        let cnt_m1 = self.builder.ins().iadd_imm(cnt, -1);
                        let shifted = self.builder.ins().sshr(ase, cnt_m1);
                        let new_cf = self.builder.ins().band_imm(shifted, 1);
                        let fin = if let (Some(c), Some(o)) = (nz, old_cf) {
                            self.builder.ins().select(c, new_cf, o)
                        } else {
                            new_cf
                        };
                        self.write_flag(0, fin);
                    }
                    self.set_zsf(res, w);
                    if let Some(c) = nz {
                        if let Some(oz) = old_zf {
                            let cz = self.read_flag(1);
                            let fz = self.builder.ins().select(c, cz, oz);
                            self.write_flag(1, fz);
                        }
                        if let Some(os) = old_sf {
                            let cs = self.read_flag(2);
                            let fs = self.builder.ins().select(c, cs, os);
                            self.write_flag(2, fs);
                        }
                    }
                }
            }
            Rol | Ror | Rorx => {
                let w = self.op_byte_width(ins, 0);
                let (a, raw_cnt) = if m == Rorx {
                    (self.read_op_int(ins, 1, w), self.read_op_int(ins, 2, 1))
                } else {
                    (self.read_op_int(ins, 0, w), self.read_op_int(ins, 1, 1))
                };
                let res = match w {
                    1 => {
                        let a8 = self.builder.ins().ireduce(types::I8, a);
                        let c8 = self.builder.ins().ireduce(types::I8, raw_cnt);
                        let r = if m == Rol {
                            self.builder.ins().rotl(a8, c8)
                        } else {
                            self.builder.ins().rotr(a8, c8)
                        };
                        self.builder.ins().uextend(types::I64, r)
                    }
                    2 => {
                        let a16 = self.builder.ins().ireduce(types::I16, a);
                        let c16 = self.builder.ins().ireduce(types::I16, raw_cnt);
                        let r = if m == Rol {
                            self.builder.ins().rotl(a16, c16)
                        } else {
                            self.builder.ins().rotr(a16, c16)
                        };
                        self.builder.ins().uextend(types::I64, r)
                    }
                    4 => {
                        let a32 = self.builder.ins().ireduce(types::I32, a);
                        let c32 = self.builder.ins().ireduce(types::I32, raw_cnt);
                        let r = if m == Rol {
                            self.builder.ins().rotl(a32, c32)
                        } else {
                            self.builder.ins().rotr(a32, c32)
                        };
                        self.builder.ins().uextend(types::I64, r)
                    }
                    _ => {
                        if m == Rol {
                            self.builder.ins().rotl(a, raw_cnt)
                        } else {
                            self.builder.ins().rotr(a, raw_cnt)
                        }
                    }
                };
                self.write_op_int(ins, 0, res, w);
            }
            Rcr | Rcl => {
                let w = self.op_byte_width(ins, 0);
                let bits = (w * 8) as i64;
                let a = self.read_op_int(ins, 0, w);
                let am = self.mask_val(a, w);
                let cf = self.read_flag(0);
                let cf1 = self.builder.ins().band_imm(cf, 1);
                let (res, new_cf) = if m == Rcr {
                    let lo = self.builder.ins().ushr_imm(am, 1);
                    let hi = self.builder.ins().ishl_imm(cf1, bits - 1);
                    let r = self.builder.ins().bor(lo, hi);
                    let ncf = self.builder.ins().band_imm(am, 1);
                    (r, ncf)
                } else {
                    let hi = self.builder.ins().ishl_imm(am, 1);
                    let r = self.builder.ins().bor(hi, cf1);
                    let ncf_s = self.builder.ins().ushr_imm(am, bits - 1);
                    let ncf = self.builder.ins().band_imm(ncf_s, 1);
                    (r, ncf)
                };
                self.write_op_int(ins, 0, res, w);
                if (self.live_flags & FL_CF) != 0 {
                    self.write_flag(0, new_cf);
                }
            }
            Shld | Shrd => {
                let w = self.op_byte_width(ins, 0);
                let bits = (w * 8) as i64;
                let dst_raw = self.read_op_int(ins, 0, w);
                let dst = self.mask_val(dst_raw, w);
                let src_raw = self.read_op_int(ins, 1, w);
                let src = self.mask_val(src_raw, w);
                let raw_cnt = self.read_op_int(ins, 2, 1);
                let cnt = self.builder.ins().band_imm(raw_cnt, bits - 1);
                let inv_cnt = {
                    let b = self.builder.ins().iconst(types::I64, bits);
                    self.builder.ins().isub(b, cnt)
                };
                let is_zero = self.builder.ins().icmp_imm(IntCC::Equal, cnt, 0);
                let shifted = if m == Shld {
                    let p1 = self.builder.ins().ishl(dst, cnt);
                    let p2 = self.builder.ins().ushr(src, inv_cnt);
                    self.builder.ins().bor(p1, p2)
                } else {
                    let p1 = self.builder.ins().ushr(dst, cnt);
                    let p2 = self.builder.ins().ishl(src, inv_cnt);
                    self.builder.ins().bor(p1, p2)
                };
                let res = self.builder.ins().select(is_zero, dst, shifted);
                self.write_op_int(ins, 0, res, w);
                self.set_zsf(res, w);
            }

            // Multiply & Divide
            Imul => {
                let w = self.op_byte_width(ins, 0);
                match ins.op_count() {
                    1 => {
                        let a_raw = self.read_gpr64(0);
                        let a = self.sign_extend_from_width(a_raw, w);
                        let b_raw = self.read_op_int(ins, 0, w);
                        let b = self.sign_extend_from_width(b_raw, w);
                        let lo = self.builder.ins().imul(a, b);
                        if w == 8 {
                            let hi = self.builder.ins().smulhi(a, b);
                            self.write_gpr64(0, lo);
                            self.write_gpr64(2, hi);
                        } else if w == 4 {
                            let hi = self.builder.ins().ushr_imm(lo, 32);
                            self.write_reg(Register::EAX, lo);
                            self.write_reg(Register::EDX, hi);
                        } else {
                            self.write_reg(Register::AX, lo);
                        }
                    }
                    2 => {
                        let a_raw = self.read_op_int(ins, 0, w);
                        let a = self.sign_extend_from_width(a_raw, w);
                        let b_raw = self.read_op_int(ins, 1, w);
                        let b = self.sign_extend_from_width(b_raw, w);
                        let res = self.builder.ins().imul(a, b);
                        self.write_op_int(ins, 0, res, w);
                    }
                    _ => {
                        let a_raw = self.read_op_int(ins, 1, w);
                        let a = self.sign_extend_from_width(a_raw, w);
                        let b_raw = self.read_op_int(ins, 2, w);
                        let b = self.sign_extend_from_width(b_raw, w);
                        let res = self.builder.ins().imul(a, b);
                        self.write_op_int(ins, 0, res, w);
                    }
                }
            }
            Mul => {
                let w = self.op_byte_width(ins, 0);
                let a_raw = self.read_gpr64(0);
                let a = self.mask_val(a_raw, w);
                let b_raw = self.read_op_int(ins, 0, w);
                let b = self.mask_val(b_raw, w);
                let lo = self.builder.ins().imul(a, b);
                if w == 8 {
                    let hi = self.builder.ins().umulhi(a, b);
                    self.write_gpr64(0, lo);
                    self.write_gpr64(2, hi);
                } else if w == 4 {
                    let hi = self.builder.ins().ushr_imm(lo, 32);
                    self.write_reg(Register::EAX, lo);
                    self.write_reg(Register::EDX, hi);
                } else {
                    self.write_reg(Register::AX, lo);
                }
            }
            Mulx => {
                let w = self.op_byte_width(ins, 0);
                let rdx_raw = self.read_gpr64(2);
                let rdx = self.mask_val(rdx_raw, w);
                let src_raw = self.read_op_int(ins, 2, w);
                let src = self.mask_val(src_raw, w);
                let lo = self.builder.ins().imul(rdx, src);
                let hi = if w == 8 {
                    self.builder.ins().umulhi(rdx, src)
                } else {
                    self.builder.ins().ushr_imm(lo, 32)
                };
                self.write_op_int(ins, 1, lo, w);
                self.write_op_int(ins, 0, hi, w);
            }
            Idiv => self.emit_div_or_idiv(ins, true),
            Div => self.emit_div_or_idiv(ins, false),

            // Bit manipulation
            Bt | Bts | Btr | Btc => {
                let w = self.op_byte_width(ins, 0);
                let bits = (w * 8) as i64;
                let bit_idx = self.read_op_int(ins, 1, w);
                let idx = self.builder.ins().band_imm(bit_idx, bits - 1);
                let one = self.builder.ins().iconst(types::I64, 1);
                let mask = self.builder.ins().ishl(one, idx);
                let base = if ins.has_lock_prefix() && ins.op_kind(0) == OpKind::Memory && m != Bt {
                    let ea = self.compute_ea(ins);
                    match m {
                        Bts => self.emit_atomic_rmw(ea, mask, w, AtomicRmwOp::Or),
                        Btr => {
                            let nm = self.builder.ins().bnot(mask);
                            self.emit_atomic_rmw(ea, nm, w, AtomicRmwOp::And)
                        }
                        _ => self.emit_atomic_rmw(ea, mask, w, AtomicRmwOp::Xor),
                    }
                } else {
                    let b = self.read_op_int(ins, 0, w);
                    match m {
                        Bts => {
                            let r = self.builder.ins().bor(b, mask);
                            self.write_op_int(ins, 0, r, w);
                        }
                        Btr => {
                            let nm = self.builder.ins().bnot(mask);
                            let r = self.builder.ins().band(b, nm);
                            self.write_op_int(ins, 0, r, w);
                        }
                        Btc => {
                            let r = self.builder.ins().bxor(b, mask);
                            self.write_op_int(ins, 0, r, w);
                        }
                        _ => {}
                    }
                    b
                };
                if (self.live_flags & FL_CF) != 0 {
                    let tested = self.builder.ins().band(base, mask);
                    let cf_b = self.builder.ins().icmp_imm(IntCC::NotEqual, tested, 0);
                    let cf64 = self.bool_to_u64(cf_b);
                    self.write_flag(0, cf64);
                }
            }
            Bsf | Tzcnt => {
                let w = self.op_byte_width(ins, 0);
                let src_raw = self.read_op_int(ins, 1, w);
                let src = self.mask_val(src_raw, w);
                if (self.live_flags & FL_ZF) != 0 {
                    let z = self.builder.ins().icmp_imm(IntCC::Equal, src, 0);
                    let z64 = self.bool_to_u64(z);
                    self.write_flag(1, z64);
                }
                let cnt = if w == 4 {
                    let s32 = self.builder.ins().ireduce(types::I32, src);
                    let c = self.builder.ins().ctz(s32);
                    self.builder.ins().uextend(types::I64, c)
                } else {
                    self.builder.ins().ctz(src)
                };
                self.write_op_int(ins, 0, cnt, w);
            }
            Bsr | Lzcnt => {
                let w = self.op_byte_width(ins, 0);
                let src_raw = self.read_op_int(ins, 1, w);
                let src = self.mask_val(src_raw, w);
                if (self.live_flags & FL_ZF) != 0 {
                    let z = self.builder.ins().icmp_imm(IntCC::Equal, src, 0);
                    let z64 = self.bool_to_u64(z);
                    self.write_flag(1, z64);
                }
                let lz = if w == 4 {
                    let s32 = self.builder.ins().ireduce(types::I32, src);
                    let c = self.builder.ins().clz(s32);
                    self.builder.ins().uextend(types::I64, c)
                } else {
                    self.builder.ins().clz(src)
                };
                let res = if m == Bsr {
                    let top = self.builder.ins().iconst(types::I64, (w * 8 - 1) as i64);
                    self.builder.ins().isub(top, lz)
                } else {
                    lz
                };
                self.write_op_int(ins, 0, res, w);
            }
            Popcnt => {
                let w = self.op_byte_width(ins, 0);
                let src_raw = self.read_op_int(ins, 1, w);
                let src = self.mask_val(src_raw, w);
                let p = self.builder.ins().popcnt(src);
                self.write_op_int(ins, 0, p, w);
                self.set_logic_flags(src, w);
            }
            Blsi => {
                let w = self.op_byte_width(ins, 0);
                let s = self.read_op_int(ins, 1, w);
                let zero = self.builder.ins().iconst(types::I64, 0);
                let neg = self.builder.ins().isub(zero, s);
                let r = self.builder.ins().band(s, neg);
                self.write_op_int(ins, 0, r, w);
                self.set_zsf(r, w);
            }
            Blsr => {
                let w = self.op_byte_width(ins, 0);
                let s = self.read_op_int(ins, 1, w);
                let sm1 = self.builder.ins().iadd_imm(s, -1);
                let r = self.builder.ins().band(s, sm1);
                self.write_op_int(ins, 0, r, w);
                self.set_zsf(r, w);
            }
            Blsmsk => {
                let w = self.op_byte_width(ins, 0);
                let s = self.read_op_int(ins, 1, w);
                let sm1 = self.builder.ins().iadd_imm(s, -1);
                let r = self.builder.ins().bxor(s, sm1);
                self.write_op_int(ins, 0, r, w);
                self.set_zsf(r, w);
            }

            // Conditional moves & byte sets
            Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns
            | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg => {
                let w = self.op_byte_width(ins, 0);
                let cond = self.eval_condition(ins.condition_code());
                let cur = self.read_op_int(ins, 0, w);
                let src = self.read_op_int(ins, 1, w);
                let chosen = self.builder.ins().select(cond, src, cur);
                self.write_op_int(ins, 0, chosen, w);
            }
            Seto | Setno | Setb | Setae | Sete | Setne | Setbe | Seta | Sets | Setns | Setp
            | Setnp | Setl | Setge | Setle | Setg => {
                let cond = self.eval_condition(ins.condition_code());
                let v = self.bool_to_u64(cond);
                self.write_op_int(ins, 0, v, 1);
            }

            // Control flow
            Jmp => {
                if ins.op_kind(0) == OpKind::NearBranch64 || ins.op_kind(0) == OpKind::NearBranch32
                {
                    let target = ins.near_branch_target();
                    if let Some(&blk) = self.block_map.get(&target) {
                        self.materialize_all_xmms();
                        self.clear_all_xmm_scalars();
                        self.builder.ins().jump(blk, &[]);
                        self.terminated = true;
                    } else {
                        self.emit_tail_jump_external(target);
                    }
                } else {
                    let target = self.read_op_int(ins, 0, 8);
                    self.emit_tail_jump_external_val(target, None);
                }
            }
            Jo | Jno | Jb | Jae | Je | Jne | Jbe | Ja | Js | Jns | Jp | Jnp | Jl | Jge | Jle
            | Jg => {
                let cond = self.eval_condition(ins.condition_code());
                self.emit_jcc_with_cond(ins, cond);
            }
            Call => {
                // Evaluate target BEFORE pushing return IP (in case target uses [rsp+...])
                let direct_target_va = if ins.op_kind(0) == OpKind::NearBranch64
                    || ins.op_kind(0) == OpKind::NearBranch32
                {
                    Some(ins.near_branch_target())
                } else {
                    None
                };
                let direct_fn = direct_target_va.and_then(|t_va| self.try_direct_callee(t_va));
                let (target, const_target) = if direct_fn.is_some() {
                    (self.ctx_ptr, direct_target_va) // unused in direct BL path
                } else if let Some(t_va) = direct_target_va {
                    (
                        self.builder.ins().iconst(types::I64, t_va as i64),
                        Some(t_va),
                    )
                } else {
                    (self.read_op_int(ins, 0, 8), None)
                };
                let orig_rsp = self.read_gpr64(4);
                let ret_ip = self.builder.ins().iconst(types::I64, ins.next_ip() as i64);
                self.push_u64(ret_ip);
                // Flush only GPRs/XMMs actually dirtied since entry/last CALL (+ CF for asm helpers)
                self.materialize_all_xmms();
                self.clear_all_xmm_scalars();
                self.flush_masks_to_ctx(
                    self.cur_gpr_dirty_before,
                    self.cur_xmm_dirty_before,
                    self.flags_used & FL_CF,
                );

                let share_exits = self.split_cold_blocks;
                let (l1_check_tail_blk, l1_tail_blk, l1_propagate_blk, slow_blk_opt, unwind_blk, cont_blk, fast_ret, er) =
                    if let Some(fref) = direct_fn {
                        let l1_check_tail_blk = self.builder.create_block();
                        let l1_tail_blk = self.builder.create_block();
                        let l1_propagate_blk = if share_exits {
                            self.get_or_create_shared_propagate_blk()
                        } else {
                            let b = self.builder.create_block();
                            self.builder.append_block_param(b, types::I64);
                            b
                        };
                        let unwind_blk = if share_exits {
                            self.get_or_create_shared_unwind_blk()
                        } else {
                            let b = self.builder.create_block();
                            self.builder.append_block_param(b, types::I64);
                            b
                        };
                        let cont_blk = self.builder.create_block();
                        self.mark_cold(l1_check_tail_blk);
                        self.mark_cold(l1_tail_blk);

                        // Direct intra-module AArch64 `BL`: zero L1 lookup, zero BLR, zero miss stub!
                        let fast_call = self.builder.ins().call(fref, &[self.ctx_ptr]);
                        let fast_ret = self.builder.inst_results(fast_call)[0];
                        let er = self.load_ctx_u32(GuestContext::OFF_EXIT_REASON);
                        let er_ret = self
                            .builder
                            .ins()
                            .icmp_imm(IntCC::Equal, er, ExitReason::Return as i64);
                        let ip_ok = self.builder.ins().icmp(IntCC::Equal, fast_ret, ret_ip);
                        let fast_ok = self.builder.ins().band(er_ret, ip_ok);
                        self.builder
                            .ins()
                            .brif(fast_ok, cont_blk, &[], l1_check_tail_blk, &[]);
                        (
                            l1_check_tail_blk,
                            l1_tail_blk,
                            l1_propagate_blk,
                            None,
                            unwind_blk,
                            cont_blk,
                            fast_ret,
                            er,
                        )
                    } else {
                        // Inline lock-free 2-way L1 BLR call chaining!
                        let l1_base = self.load_ctx_u64(GuestContext::OFF_L1_CODE_CACHE);
                        let has_l1 = self.builder.ins().icmp_imm(IntCC::NotEqual, l1_base, 0);

                        let l1_probe_blk = self.builder.create_block();
                        let l1_call_blk = self.builder.create_block();
                        let l1_check_tail_blk = self.builder.create_block();
                        let l1_tail_blk = self.builder.create_block();
                        let l1_propagate_blk = if share_exits {
                            self.get_or_create_shared_propagate_blk()
                        } else {
                            self.builder.create_block()
                        };
                        let slow_blk = self.builder.create_block();
                        let unwind_blk = if share_exits {
                            self.get_or_create_shared_unwind_blk()
                        } else {
                            self.builder.create_block()
                        };
                        let cont_blk = self.builder.create_block();
                        self.mark_cold(l1_check_tail_blk);
                        self.mark_cold(l1_tail_blk);
                        self.mark_cold(slow_blk);
                        self.builder.append_block_param(l1_call_blk, types::I64);
                        if !share_exits {
                            self.builder.append_block_param(unwind_blk, types::I64);
                            self.builder.append_block_param(l1_propagate_blk, types::I64);
                        }

                        self.builder
                            .ins()
                            .brif(has_l1, l1_probe_blk, &[], slow_blk, &[]);

                        // Probe 2-way L1 table (compile-time constant offset for direct CALL rel32!)
                        self.builder.switch_to_block(l1_probe_blk);
                        self.emit_l1_probe(l1_base, target, const_target, l1_call_blk, slow_blk);

                        // Direct BLR to compiled AArch64 callee (zero dispatcher overhead!)
                        self.builder.switch_to_block(l1_call_blk);
                        let fn_ptr = self.builder.block_params(l1_call_blk)[0];
                        let mut callee_sig = Signature::new(self.call_conv);
                        callee_sig.params.push(AbiParam::new(types::I64));
                        callee_sig.returns.push(AbiParam::new(types::I64));
                        let callee_sig_ref = self.builder.import_signature(callee_sig);
                        let fast_call =
                            self.builder
                                .ins()
                                .call_indirect(callee_sig_ref, fn_ptr, &[self.ctx_ptr]);
                        let fast_ret = self.builder.inst_results(fast_call)[0];
                        let er = self.load_ctx_u32(GuestContext::OFF_EXIT_REASON);
                        let er_ret = self
                            .builder
                            .ins()
                            .icmp_imm(IntCC::Equal, er, ExitReason::Return as i64);
                        let ip_ok = self.builder.ins().icmp(IntCC::Equal, fast_ret, ret_ip);
                        let fast_ok = self.builder.ins().band(er_ret, ip_ok);
                        self.builder
                            .ins()
                            .brif(fast_ok, cont_blk, &[], l1_check_tail_blk, &[]);
                        (
                            l1_check_tail_blk,
                            l1_tail_blk,
                            l1_propagate_blk,
                            Some(slow_blk),
                            unwind_blk,
                            cont_blk,
                            fast_ret,
                            er,
                        )
                    };

                // Non-fast return from callee: handle tail-call (JumpExternal) vs unwind/trap
                self.builder.switch_to_block(l1_check_tail_blk);
                let is_tail = self
                    .builder
                    .ins()
                    .icmp_imm(IntCC::Equal, er, ExitReason::JumpExternal as i64);
                self.builder
                    .ins()
                    .brif(is_tail, l1_tail_blk, &[], l1_propagate_blk, &[fast_ret]);

                // Callee tail-jumped externally: finish in dispatcher until orig_rsp is reached
                self.builder.switch_to_block(l1_tail_blk);
                let cbs_t = self.load_ctx_u64(GuestContext::OFF_CALLBACKS);
                let tail_fn = self.builder.ins().load(
                    types::I64,
                    MemFlags::trusted(),
                    cbs_t,
                    GuestContext::CB_OFF_CALL_TAIL,
                );
                let mut tail_sig = Signature::new(self.call_conv);
                tail_sig.params.push(AbiParam::new(types::I64));
                tail_sig.params.push(AbiParam::new(types::I64));
                tail_sig.params.push(AbiParam::new(types::I64));
                tail_sig.returns.push(AbiParam::new(types::I64));
                let tail_sig_ref = self.builder.import_signature(tail_sig);
                let tail_call = self.builder.ins().call_indirect(
                    tail_sig_ref,
                    tail_fn,
                    &[self.ctx_ptr, fast_ret, orig_rsp],
                );
                let tail_ret = self.builder.inst_results(tail_call)[0];
                let tail_ok = self.builder.ins().icmp(IntCC::Equal, tail_ret, ret_ip);
                self.builder
                    .ins()
                    .brif(tail_ok, cont_blk, &[], unwind_blk, &[tail_ret]);

                if !share_exits {
                    // Propagate Trap / Unsupported / non-local Return preserving callee's ctx.exit_reason/rip
                    self.builder.switch_to_block(l1_propagate_blk);
                    let prop_ret = self.builder.block_params(l1_propagate_blk)[0];
                    self.builder.ins().return_(&[prop_ret]);
                }

                if let Some(slow_blk) = slow_blk_opt {
                    // Slow path: L1 miss or host Win32/Vulkan call -> runtime_call_guest
                    self.builder.switch_to_block(slow_blk);
                    let cbs = self.load_ctx_u64(GuestContext::OFF_CALLBACKS);
                    let cb_fn = self.builder.ins().load(
                        types::I64,
                        MemFlags::trusted(),
                        cbs,
                        GuestContext::CB_OFF_CALL_GUEST,
                    );
                    let mut sig = Signature::new(self.call_conv);
                    sig.params.push(AbiParam::new(types::I64));
                    sig.params.push(AbiParam::new(types::I64));
                    sig.returns.push(AbiParam::new(types::I64));
                    let sig_ref = self.builder.import_signature(sig);
                    let call_inst =
                        self.builder
                            .ins()
                            .call_indirect(sig_ref, cb_fn, &[self.ctx_ptr, target]);
                    let actual_ret = self.builder.inst_results(call_inst)[0];
                    let matched = self.builder.ins().icmp(IntCC::Equal, actual_ret, ret_ip);
                    self.builder
                        .ins()
                        .brif(matched, cont_blk, &[], unwind_blk, &[actual_ret]);
                }

                if !share_exits {
                    // Unwind propagation (regs already flushed in ctx by callee/dispatcher!)
                    self.builder.switch_to_block(unwind_blk);
                    let unw_ret = self.builder.block_params(unwind_blk)[0];
                    let er_v = self.builder.ins().iconst(types::I32, ExitReason::Return as i64);
                    self.store_ctx_u32(GuestContext::OFF_EXIT_REASON, er_v);
                    self.store_ctx_u64(GuestContext::OFF_EXIT_TARGET, unw_ret);
                    self.store_ctx_u64(GuestContext::OFF_RIP, unw_ret);
                    self.builder.ins().return_(&[unw_ret]);
                }

                // Normal return: reload ONLY registers & flags actually live after this CALL!
                self.builder.switch_to_block(cont_blk);
                self.reload_masks_from_ctx(
                    self.cur_gpr_live_after,
                    self.cur_xmm_live_after,
                    self.live_flags,
                );
                self.terminated = false;
            }
            Ret => {
                let ret_addr = self.pop_u64();
                if ins.op_count() > 0 {
                    let imm = ins.immediate16() as i64;
                    let rsp = self.read_gpr64(4);
                    let adj = self.builder.ins().iadd_imm(rsp, imm);
                    self.write_gpr64(4, adj);
                }
                self.emit_exit_dynamic(ExitReason::Return, ret_addr);
            }

            // Atomics (native ARMv8.1 LSE CASAL / LDADDAL!) & String & CPU
            Cmpxchg => {
                let w = self.op_byte_width(ins, 0);
                let desired = self.read_op_int(ins, 1, w);
                let rax_v = self.read_gpr64(0);
                let expected = self.mask_val(rax_v, w);
                if ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let prev = self.emit_atomic_cas(ea, expected, desired, w);
                    let eq = self.builder.ins().icmp(IntCC::Equal, prev, expected);
                    if (self.live_flags & FL_ZF) != 0 {
                        let eq64 = self.bool_to_u64(eq);
                        self.write_flag(1, eq64);
                    }
                    // On failure, update AL/AX/EAX/RAX with prev; on success keep RAX unchanged
                    let cur_rax = self.read_gpr64(0);
                    let fail_rax = match w {
                        1 => {
                            let cleared = self.builder.ins().band_imm(cur_rax, !0xFFi64);
                            let lo = self.builder.ins().band_imm(prev, 0xFF);
                            self.builder.ins().bor(cleared, lo)
                        }
                        2 => {
                            let cleared = self.builder.ins().band_imm(cur_rax, !0xFFFFi64);
                            let lo = self.builder.ins().band_imm(prev, 0xFFFF);
                            self.builder.ins().bor(cleared, lo)
                        }
                        4 => {
                            let d = self.builder.ins().ireduce(types::I32, prev);
                            self.builder.ins().uextend(types::I64, d)
                        }
                        _ => prev,
                    };
                    let next_rax = self.builder.ins().select(eq, cur_rax, fail_rax);
                    self.write_gpr64(0, next_rax);
                } else {
                    let cur_raw = self.read_op_int(ins, 0, w);
                    let cur = self.mask_val(cur_raw, w);
                    let eq = self.builder.ins().icmp(IntCC::Equal, cur, expected);
                    if (self.live_flags & FL_ZF) != 0 {
                        let eq64 = self.bool_to_u64(eq);
                        self.write_flag(1, eq64);
                    }
                    let new_dst = self.builder.ins().select(eq, desired, cur);
                    self.write_op_int(ins, 0, new_dst, w);
                    let cur_rax = self.read_gpr64(0);
                    let fail_rax = match w {
                        1 => {
                            let cleared = self.builder.ins().band_imm(cur_rax, !0xFFi64);
                            self.builder.ins().bor(cleared, cur)
                        }
                        2 => {
                            let cleared = self.builder.ins().band_imm(cur_rax, !0xFFFFi64);
                            self.builder.ins().bor(cleared, cur)
                        }
                        4 => cur,
                        _ => cur,
                    };
                    let next_rax = self.builder.ins().select(eq, cur_rax, fail_rax);
                    self.write_gpr64(0, next_rax);
                }
            }
            Cmpxchg16b => {
                let ea = self.compute_ea(ins);
                let bits = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
                self.flush_subset_gprs(bits);
                let cbs = self.load_ctx_u64(GuestContext::OFF_CALLBACKS);
                let fn_ptr = self.builder.ins().load(
                    types::I64,
                    MemFlags::trusted(),
                    cbs,
                    GuestContext::CB_OFF_LOCK_CMPXCHG16B,
                );
                let mut sig = Signature::new(self.call_conv);
                sig.params.push(AbiParam::new(types::I64));
                sig.params.push(AbiParam::new(types::I64));
                let sig_ref = self.builder.import_signature(sig);
                self.builder
                    .ins()
                    .call_indirect(sig_ref, fn_ptr, &[self.ctx_ptr, ea]);
                self.reload_subset_gprs((1 << 0) | (1 << 2));
                if let Some(var) = self.flag_vars[1] {
                    let zf = self.load_ctx_u64(GuestContext::OFF_ZF);
                    self.builder.def_var(var, zf);
                }
            }
            Xadd => {
                let w = self.op_byte_width(ins, 0);
                let src = self.read_op_int(ins, 1, w);
                if ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let prev = self.emit_atomic_rmw(ea, src, w, AtomicRmwOp::Add);
                    self.write_op_int(ins, 1, prev, w);
                    if self.live_flags != 0 {
                        let sum = self.builder.ins().iadd(prev, src);
                        self.set_add_flags(prev, src, sum, w);
                    }
                } else {
                    let dst = self.read_op_int(ins, 0, w);
                    let sum = self.builder.ins().iadd(dst, src);
                    self.write_op_int(ins, 0, sum, w);
                    self.write_op_int(ins, 1, dst, w);
                    self.set_add_flags(dst, src, sum, w);
                }
            }
            Movsb | Movsw | Movsd | Movsq
                if ins.op_count() == 2
                    && ins.op_kind(0) != OpKind::Register
                    && ins.op_kind(1) != OpKind::Register =>
            {
                let elem = match m {
                    Movsb => 1,
                    Movsw => 2,
                    Movsd => 4,
                    _ => 8,
                };
                let rep = if ins.has_rep_prefix() { 1 } else { 0 };
                let bits = (1 << 1) | (1 << 6) | (1 << 7);
                self.call_cb_u32_u32(GuestContext::CB_OFF_REP_MOVS, elem, rep, bits, bits, 0);
            }
            Stosb | Stosw | Stosd | Stosq => {
                let elem = match m {
                    Stosb => 1,
                    Stosw => 2,
                    Stosd => 4,
                    _ => 8,
                };
                let rep = if ins.has_rep_prefix() { 1 } else { 0 };
                let flush_b = (1 << 0) | (1 << 1) | (1 << 7);
                let reload_b = (1 << 1) | (1 << 7);
                self.call_cb_u32_u32(
                    GuestContext::CB_OFF_REP_STOS,
                    elem,
                    rep,
                    flush_b,
                    reload_b,
                    0,
                );
            }
            Lodsb | Lodsw | Lodsd | Lodsq => {
                let elem: u32 = match m {
                    Lodsb => 1,
                    Lodsw => 2,
                    Lodsd => 4,
                    _ => 8,
                };
                let rsi = self.read_gpr64(6);
                let val = self.load_mem(rsi, elem);
                let reg = match m {
                    Lodsb => Register::AL,
                    Lodsw => Register::AX,
                    Lodsd => Register::EAX,
                    _ => Register::RAX,
                };
                self.write_reg(reg, val);
                let df = self.load_ctx_u64(GuestContext::OFF_DF);
                let is_df = self.builder.ins().icmp_imm(IntCC::NotEqual, df, 0);
                let pos = self.builder.ins().iconst(types::I64, elem as i64);
                let neg = self.builder.ins().iconst(types::I64, -(elem as i64));
                let step = self.builder.ins().select(is_df, neg, pos);
                let new_rsi = self.builder.ins().iadd(rsi, step);
                self.write_gpr64(6, new_rsi);
            }
            Scasb | Scasw | Scasd | Scasq => {
                let elem = match m {
                    Scasb => 1,
                    Scasw => 2,
                    Scasd => 4,
                    _ => 8,
                };
                let rep = if ins.has_repe_prefix() {
                    1
                } else if ins.has_repne_prefix() {
                    2
                } else {
                    0
                };
                let flush_b = (1 << 0) | (1 << 1) | (1 << 7);
                let reload_b = (1 << 1) | (1 << 7);
                self.call_cb_u32_u32(
                    GuestContext::CB_OFF_REP_SCAS,
                    elem,
                    rep,
                    flush_b,
                    reload_b,
                    FL_CF | FL_ZF | FL_SF,
                );
            }
            Cmpsb | Cmpsw | Cmpsd | Cmpsq
                if ins.op_count() == 2
                    && ins.op_kind(0) != OpKind::Register
                    && ins.op_kind(1) != OpKind::Register =>
            {
                let elem = match m {
                    Cmpsb => 1,
                    Cmpsw => 2,
                    Cmpsd => 4,
                    _ => 8,
                };
                let rep = if ins.has_repe_prefix() {
                    1
                } else if ins.has_repne_prefix() {
                    2
                } else {
                    0
                };
                let bits = (1 << 1) | (1 << 6) | (1 << 7);
                self.call_cb_u32_u32(
                    GuestContext::CB_OFF_REP_CMPS,
                    elem,
                    rep,
                    bits,
                    bits,
                    FL_CF | FL_ZF | FL_SF,
                );
            }
            Cpuid => {
                let bits = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
                self.call_cb_1(GuestContext::CB_OFF_CPUID, (1 << 0) | (1 << 1), bits);
            }
            Rdtsc | Rdtscp => {
                self.call_cb_1(GuestContext::CB_OFF_RDTSC, 0, (1 << 0) | (1 << 2));
            }
            Xgetbv => {
                self.call_cb_1(GuestContext::CB_OFF_XGETBV, 1 << 1, (1 << 0) | (1 << 2));
            }
            Stmxcsr => {
                let mx = self.load_ctx_u32(GuestContext::OFF_MXCSR);
                let mx64 = self.builder.ins().uextend(types::I64, mx);
                self.write_op_int(ins, 0, mx64, 4);
            }
            Ldmxcsr => {
                let v = self.read_op_int(ins, 0, 4);
                let v32 = self.builder.ins().ireduce(types::I32, v);
                self.store_ctx_u32(GuestContext::OFF_MXCSR, v32);
            }
            Fxsave | Fxsave64 => {
                if ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let zero64 = self.builder.ins().iconst(types::I64, 0);
                    for off in (0..0xA0i32).step_by(8) {
                        self.builder.ins().store(MemFlags::new(), zero64, ea, off);
                    }
                    let fcw = self.builder.ins().iconst(types::I16, 0x037F);
                    self.builder.ins().store(MemFlags::new(), fcw, ea, 0);
                    let mxcsr = self.load_ctx_u32(GuestContext::OFF_MXCSR);
                    self.builder.ins().store(MemFlags::new(), mxcsr, ea, 0x18);
                    let mxcsr_mask = self.builder.ins().iconst(types::I32, 0xFFFF);
                    self.builder
                        .ins()
                        .store(MemFlags::new(), mxcsr_mask, ea, 0x1C);
                    for i in 0..16usize {
                        let v = self.read_xmm_vec(i);
                        let base_off = 0xA0 + (i as i32) * 16;
                        self.builder.ins().store(MemFlags::new(), v, ea, base_off);
                    }
                }
            }
            Fxrstor | Fxrstor64 => {
                if ins.op_kind(0) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let mxcsr = self.builder.ins().load(types::I32, MemFlags::new(), ea, 0x18);
                    self.store_ctx_u32(GuestContext::OFF_MXCSR, mxcsr);
                    for i in 0..16usize {
                        let base_off = 0xA0 + (i as i32) * 16;
                        let v = self
                            .builder
                            .ins()
                            .load(types::I8X16, MemFlags::new(), ea, base_off);
                        self.write_xmm_vec(i, v);
                    }
                }
            }

            // ================================================================
            // Native 128-bit NEON SIMD (SSE / SSE2 / SSSE3 / SSE4.1 / VEX-128)
            // ================================================================
            Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu | Lddqu | Movntdq | Movntps
            | Movntpd | Vmovaps | Vmovups | Vmovapd | Vmovupd | Vmovdqa | Vmovdqu | Vlddqu => {
                let v = self.read_op_vec(ins, 1, 16);
                self.write_op_vec(ins, 0, v, 16);
            }
            Vbroadcastss => {
                let f = self.read_op_f32(ins, 1);
                let v = self.builder.ins().splat(types::F32X4, f);
                self.write_op_vec(ins, 0, v, 16);
            }
            Movss | Vmovss => {
                if ins.op_count() == 3 {
                    let f = self.read_op_f32(ins, 2);
                    if self.opt_scalar_sse
                        && ins.op_kind(0) == OpKind::Register
                        && ins.op_kind(1) == OpKind::Register
                        && ins.op_register(0) == ins.op_register(1)
                    {
                        if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                            self.write_xmm_scalar_f32(dst_idx, f, false);
                        }
                    } else {
                        let a = self.read_op_vec_as(ins, 1, 16, types::F32X4);
                        let r = self.builder.ins().insertlane(a, f, 0);
                        self.write_op_vec(ins, 0, r, 16);
                        if self.opt_scalar_sse && ins.op_kind(0) == OpKind::Register {
                            if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                                self.xmm_f32[dst_idx] = Some(f);
                            }
                        }
                    }
                } else if ins.op_kind(0) == OpKind::Memory {
                    let f = self.read_op_f32(ins, 1);
                    let ea = self.compute_ea(ins);
                    self.builder.ins().store(MemFlags::new(), f, ea, 0);
                } else if ins.op_kind(1) == OpKind::Memory {
                    let f = self.read_op_f32(ins, 1);
                    if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                        self.write_xmm_scalar_f32(dst_idx, f, true);
                    }
                } else {
                    let f = self.read_op_f32(ins, 1);
                    if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                        self.write_xmm_scalar_f32(dst_idx, f, false);
                    }
                }
            }
            Movsd | Vmovsd => {
                if ins.op_count() == 3 {
                    let f = self.read_op_f64(ins, 2);
                    if self.opt_scalar_sse
                        && ins.op_kind(0) == OpKind::Register
                        && ins.op_kind(1) == OpKind::Register
                        && ins.op_register(0) == ins.op_register(1)
                    {
                        if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                            self.write_xmm_scalar_f64(dst_idx, f, false);
                        }
                    } else {
                        let a = self.read_op_vec_as(ins, 1, 16, types::F64X2);
                        let r = self.builder.ins().insertlane(a, f, 0);
                        self.write_op_vec(ins, 0, r, 16);
                        if self.opt_scalar_sse && ins.op_kind(0) == OpKind::Register {
                            if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                                self.xmm_f64[dst_idx] = Some(f);
                            }
                        }
                    }
                } else if ins.op_kind(0) == OpKind::Memory {
                    let f = self.read_op_f64(ins, 1);
                    let ea = self.compute_ea(ins);
                    self.builder.ins().store(MemFlags::new(), f, ea, 0);
                } else if ins.op_kind(1) == OpKind::Memory {
                    let f = self.read_op_f64(ins, 1);
                    if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                        self.write_xmm_scalar_f64(dst_idx, f, true);
                    }
                } else {
                    let f = self.read_op_f64(ins, 1);
                    if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                        self.write_xmm_scalar_f64(dst_idx, f, false);
                    }
                }
            }
            Movd | Vmovd => {
                if ins.op_kind(0) == OpKind::Register
                    && Self::xmm_slot(ins.op_register(0)).is_some()
                {
                    let d = match ins.op_kind(1) {
                        OpKind::Register => {
                            let (v, _) = self.read_reg(ins.op_register(1));
                            self.builder.ins().ireduce(types::I32, v)
                        }
                        OpKind::Memory => {
                            let ea = self.compute_ea(ins);
                            self.builder.ins().load(types::I32, MemFlags::new(), ea, 0)
                        }
                        _ => self.builder.ins().iconst(types::I32, 0),
                    };
                    let v = self.builder.ins().scalar_to_vector(types::I32X4, d);
                    self.write_op_vec(ins, 0, v, 16);
                } else {
                    let v32 = self.read_op_vec_as(ins, 1, 4, types::I32X4);
                    let d = self.builder.ins().extractlane(v32, 0);
                    let u = self.builder.ins().uextend(types::I64, d);
                    self.write_op_int(ins, 0, u, 4);
                }
            }
            Movq | Vmovq => {
                if ins.op_kind(0) == OpKind::Register
                    && Self::xmm_slot(ins.op_register(0)).is_some()
                {
                    let q = match ins.op_kind(1) {
                        OpKind::Register => {
                            if let Some(idx) = Self::xmm_slot(ins.op_register(1)) {
                                let v64 = self.read_xmm_vec_as(idx, types::I64X2);
                                self.builder.ins().extractlane(v64, 0)
                            } else {
                                self.read_reg(ins.op_register(1)).0
                            }
                        }
                        OpKind::Memory => {
                            let ea = self.compute_ea(ins);
                            self.builder.ins().load(types::I64, MemFlags::new(), ea, 0)
                        }
                        _ => self.builder.ins().iconst(types::I64, 0),
                    };
                    let v = self.builder.ins().scalar_to_vector(types::I64X2, q);
                    self.write_op_vec(ins, 0, v, 16);
                } else {
                    let v64 = self.read_op_vec_as(ins, 1, 8, types::I64X2);
                    let q = self.builder.ins().extractlane(v64, 0);
                    self.write_op_int(ins, 0, q, 8);
                }
            }
            Movlps | Movlpd => {
                if ins.op_kind(0) == OpKind::Memory {
                    let v64 = self.read_op_vec_as(ins, 1, 16, types::I64X2);
                    let lo = self.builder.ins().extractlane(v64, 0);
                    let ea = self.compute_ea(ins);
                    self.builder.ins().store(MemFlags::new(), lo, ea, 0);
                } else {
                    let src_v = self.read_op_vec_as(ins, 1, 8, types::I64X2);
                    let lo = self.builder.ins().extractlane(src_v, 0);
                    let dst = self.read_op_vec_as(ins, 0, 16, types::I64X2);
                    let r = self.builder.ins().insertlane(dst, lo, 0);
                    self.write_op_vec(ins, 0, r, 16);
                }
            }
            Movhps | Movhpd => {
                if ins.op_kind(0) == OpKind::Memory {
                    let v64 = self.read_op_vec_as(ins, 1, 16, types::I64X2);
                    let hi = self.builder.ins().extractlane(v64, 1);
                    let ea = self.compute_ea(ins);
                    self.builder.ins().store(MemFlags::new(), hi, ea, 0);
                } else {
                    let src_v = self.read_op_vec_as(ins, 1, 8, types::I64X2);
                    let lo = self.builder.ins().extractlane(src_v, 0);
                    let dst = self.read_op_vec_as(ins, 0, 16, types::I64X2);
                    let r = self.builder.ins().insertlane(dst, lo, 1);
                    self.write_op_vec(ins, 0, r, 16);
                }
            }
            Movlhps => {
                let a = self.read_op_vec(ins, 0, 16);
                let b = self.read_op_vec(ins, 1, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Movhlps => {
                let a = self.read_op_vec(ins, 0, 16);
                let b = self.read_op_vec(ins, 1, 16);
                let r = self.vec_shuffle(
                    b,
                    a,
                    [8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29, 30, 31],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Movddup => {
                let v = self.read_op_vec(ins, 1, 8);
                let r = self.vec_shuffle(
                    v,
                    v,
                    [0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7],
                );
                self.write_op_vec(ins, 0, r, 16);
            }

            // SSE / VEX-128 bitwise (single 128-bit NEON op!)
            Xorps | Xorpd | Pxor | Vxorps | Vxorpd | Vpxor => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                if ins.op_kind(lhs_op) == OpKind::Register
                    && ins.op_kind(rhs_op) == OpKind::Register
                    && ins.op_register(lhs_op) == ins.op_register(rhs_op)
                {
                    let z = self.vconst_bytes([0u8; 16]);
                    self.write_op_vec(ins, 0, z, 16);
                } else {
                    let a = self.read_op_vec(ins, lhs_op, 16);
                    let b = self.read_op_vec(ins, rhs_op, 16);
                    let r = self.builder.ins().bxor(a, b);
                    self.write_op_vec(ins, 0, r, 16);
                }
            }
            Andps | Andpd | Pand | Vandps | Vandpd | Vpand => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.builder.ins().band(a, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Andnps | Andnpd | Pandn | Vandnps | Vandnpd | Vpandn => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let na = self.builder.ins().bnot(a);
                let r = self.builder.ins().band(na, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Orps | Orpd | Por | Vorps | Vorpd | Vpor => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.builder.ins().bor(a, b);
                self.write_op_vec(ins, 0, r, 16);
            }

            // SSE / VEX-128 scalar FP (stay directly in NEON scalar registers via deferred lane-0 write!)
            Addss | Subss | Mulss | Divss | Minss | Maxss | Sqrtss | Vaddss | Vsubss | Vmulss
            | Vdivss | Vminss | Vmaxss | Vsqrtss => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let same_dst_lhs = ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(lhs_op) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(lhs_op);
                if self.opt_scalar_sse && same_dst_lhs {
                    let fb = self.read_op_f32(ins, rhs_op);
                    let fr = if matches!(m, Sqrtss | Vsqrtss) {
                        self.builder.ins().sqrt(fb)
                    } else {
                        let fa = self.read_op_f32(ins, lhs_op);
                        match m {
                            Addss | Vaddss => self.builder.ins().fadd(fa, fb),
                            Subss | Vsubss => self.builder.ins().fsub(fa, fb),
                            Mulss | Vmulss => self.builder.ins().fmul(fa, fb),
                            Divss | Vdivss => self.builder.ins().fdiv(fa, fb),
                            Minss | Vminss => self.builder.ins().fmin(fa, fb),
                            _ => self.builder.ins().fmax(fa, fb),
                        }
                    };
                    if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                        self.write_xmm_scalar_f32(dst_idx, fr, false);
                    }
                } else {
                    let dst_v = self.read_op_vec_as(ins, lhs_op, 16, types::F32X4);
                    let fa = self.builder.ins().extractlane(dst_v, 0);
                    let fb = self.read_op_f32(ins, rhs_op);
                    let fr = match m {
                        Addss | Vaddss => self.builder.ins().fadd(fa, fb),
                        Subss | Vsubss => self.builder.ins().fsub(fa, fb),
                        Mulss | Vmulss => self.builder.ins().fmul(fa, fb),
                        Divss | Vdivss => self.builder.ins().fdiv(fa, fb),
                        Minss | Vminss => self.builder.ins().fmin(fa, fb),
                        Maxss | Vmaxss => self.builder.ins().fmax(fa, fb),
                        _ => self.builder.ins().sqrt(fb),
                    };
                    let res = self.builder.ins().insertlane(dst_v, fr, 0);
                    self.write_op_vec(ins, 0, res, 16);
                    if self.opt_scalar_sse && ins.op_kind(0) == OpKind::Register {
                        if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                            self.xmm_f32[dst_idx] = Some(fr);
                        }
                    }
                }
            }
            Addsd | Subsd | Mulsd | Divsd | Minsd | Maxsd | Sqrtsd | Vaddsd | Vsubsd | Vmulsd
            | Vdivsd | Vminsd | Vmaxsd | Vsqrtsd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let same_dst_lhs = ins.op_kind(0) == OpKind::Register
                    && ins.op_kind(lhs_op) == OpKind::Register
                    && ins.op_register(0) == ins.op_register(lhs_op);
                if self.opt_scalar_sse && same_dst_lhs {
                    let fb = self.read_op_f64(ins, rhs_op);
                    let fr = if matches!(m, Sqrtsd | Vsqrtsd) {
                        self.builder.ins().sqrt(fb)
                    } else {
                        let fa = self.read_op_f64(ins, lhs_op);
                        match m {
                            Addsd | Vaddsd => self.builder.ins().fadd(fa, fb),
                            Subsd | Vsubsd => self.builder.ins().fsub(fa, fb),
                            Mulsd | Vmulsd => self.builder.ins().fmul(fa, fb),
                            Divsd | Vdivsd => self.builder.ins().fdiv(fa, fb),
                            Minsd | Vminsd => self.builder.ins().fmin(fa, fb),
                            _ => self.builder.ins().fmax(fa, fb),
                        }
                    };
                    if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                        self.write_xmm_scalar_f64(dst_idx, fr, false);
                    }
                } else {
                    let dst_v = self.read_op_vec_as(ins, lhs_op, 16, types::F64X2);
                    let fa = self.builder.ins().extractlane(dst_v, 0);
                    let fb = self.read_op_f64(ins, rhs_op);
                    let fr = match m {
                        Addsd | Vaddsd => self.builder.ins().fadd(fa, fb),
                        Subsd | Vsubsd => self.builder.ins().fsub(fa, fb),
                        Mulsd | Vmulsd => self.builder.ins().fmul(fa, fb),
                        Divsd | Vdivsd => self.builder.ins().fdiv(fa, fb),
                        Minsd | Vminsd => self.builder.ins().fmin(fa, fb),
                        Maxsd | Vmaxsd => self.builder.ins().fmax(fa, fb),
                        _ => self.builder.ins().sqrt(fb),
                    };
                    let res = self.builder.ins().insertlane(dst_v, fr, 0);
                    self.write_op_vec(ins, 0, res, 16);
                    if self.opt_scalar_sse && ins.op_kind(0) == OpKind::Register {
                        if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                            self.xmm_f64[dst_idx] = Some(fr);
                        }
                    }
                }
            }

            // Packed 4×f32 / 2×f64 — SINGLE 128-bit NEON instruction!!
            Addps | Subps | Mulps | Divps | Minps | Maxps | Sqrtps | Vaddps | Vsubps | Vmulps
            | Vdivps | Vminps | Vmaxps | Vsqrtps => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let fb = self.read_op_vec_as(ins, rhs_op, 16, types::F32X4);
                let fr = if matches!(m, Sqrtps | Vsqrtps) {
                    self.builder.ins().sqrt(fb)
                } else {
                    let fa = self.read_op_vec_as(ins, lhs_op, 16, types::F32X4);
                    match m {
                        Addps | Vaddps => self.builder.ins().fadd(fa, fb),
                        Subps | Vsubps => self.builder.ins().fsub(fa, fb),
                        Mulps | Vmulps => self.builder.ins().fmul(fa, fb),
                        Divps | Vdivps => self.builder.ins().fdiv(fa, fb),
                        Minps | Vminps => self.builder.ins().fmin(fa, fb),
                        _ => self.builder.ins().fmax(fa, fb),
                    }
                };
                self.write_op_vec(ins, 0, fr, 16);
            }
            Addpd | Subpd | Mulpd | Divpd | Minpd | Maxpd | Sqrtpd | Vaddpd | Vsubpd | Vmulpd
            | Vdivpd | Vminpd | Vmaxpd | Vsqrtpd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let fb = self.read_op_vec_as(ins, rhs_op, 16, types::F64X2);
                let fr = if matches!(m, Sqrtpd | Vsqrtpd) {
                    self.builder.ins().sqrt(fb)
                } else {
                    let fa = self.read_op_vec_as(ins, lhs_op, 16, types::F64X2);
                    match m {
                        Addpd | Vaddpd => self.builder.ins().fadd(fa, fb),
                        Subpd | Vsubpd => self.builder.ins().fsub(fa, fb),
                        Mulpd | Vmulpd => self.builder.ins().fmul(fa, fb),
                        Divpd | Vdivpd => self.builder.ins().fdiv(fa, fb),
                        Minpd | Vminpd => self.builder.ins().fmin(fa, fb),
                        _ => self.builder.ins().fmax(fa, fb),
                    }
                };
                self.write_op_vec(ins, 0, fr, 16);
            }
            Ucomiss | Comiss | Vucomiss | Vcomiss => {
                if self.live_flags != 0 {
                    let fa = self.read_op_f32(ins, 0);
                    let fb = self.read_op_f32(ins, 1);
                    self.set_fp_cmp_flags(fa, fb);
                }
            }
            Ucomisd | Comisd => {
                if self.live_flags != 0 {
                    let fa = self.read_op_f64(ins, 0);
                    let fb = self.read_op_f64(ins, 1);
                    self.set_fp_cmp_flags(fa, fb);
                }
            }
            Cvtsi2ss => {
                let w = self.op_byte_width(ins, 1);
                let src_raw = self.read_op_int(ins, 1, w);
                let src = self.sign_extend_from_width(src_raw, w);
                let f = self.builder.ins().fcvt_from_sint(types::F32, src);
                if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                    self.write_xmm_scalar_f32(dst_idx, f, false);
                }
            }
            Cvtsi2sd => {
                let w = self.op_byte_width(ins, 1);
                let src_raw = self.read_op_int(ins, 1, w);
                let src = self.sign_extend_from_width(src_raw, w);
                let f = self.builder.ins().fcvt_from_sint(types::F64, src);
                if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                    self.write_xmm_scalar_f64(dst_idx, f, false);
                }
            }
            Cvttss2si | Cvtss2si => {
                let dst_w = self.op_byte_width(ins, 0);
                let f = self.read_op_f32(ins, 1);
                let f_adj = if m == Cvtss2si {
                    self.builder.ins().nearest(f)
                } else {
                    f
                };
                let i = self.builder.ins().fcvt_to_sint_sat(types::I64, f_adj);
                self.write_op_int(ins, 0, i, dst_w);
            }
            Cvttsd2si | Cvtsd2si => {
                let dst_w = self.op_byte_width(ins, 0);
                let f = self.read_op_f64(ins, 1);
                let f_adj = if m == Cvtsd2si {
                    self.builder.ins().nearest(f)
                } else {
                    f
                };
                let i = self.builder.ins().fcvt_to_sint_sat(types::I64, f_adj);
                self.write_op_int(ins, 0, i, dst_w);
            }
            Cvtss2sd => {
                let f32v = self.read_op_f32(ins, 1);
                let f64v = self.builder.ins().fpromote(types::F64, f32v);
                if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                    self.write_xmm_scalar_f64(dst_idx, f64v, false);
                }
            }
            Cvtsd2ss => {
                let f64v = self.read_op_f64(ins, 1);
                let f32v = self.builder.ins().fdemote(types::F32, f64v);
                if let Some(dst_idx) = Self::xmm_slot(ins.op_register(0)) {
                    self.write_xmm_scalar_f32(dst_idx, f32v, false);
                }
            }
            Cvtps2pd | Vcvtps2pd => {
                let vf = self.read_op_vec_as(ins, 1, 8, types::F32X4);
                let f0 = self.builder.ins().extractlane(vf, 0);
                let f1 = self.builder.ins().extractlane(vf, 1);
                let d0 = self.builder.ins().fpromote(types::F64, f0);
                let d1 = self.builder.ins().fpromote(types::F64, f1);
                let v = self.builder.ins().scalar_to_vector(types::F64X2, d0);
                let v = self.builder.ins().insertlane(v, d1, 1);
                self.write_op_vec(ins, 0, v, 16);
            }
            Cvtpd2ps | Vcvtpd2ps => {
                let vd = self.read_op_vec_as(ins, 1, 16, types::F64X2);
                let d0 = self.builder.ins().extractlane(vd, 0);
                let d1 = self.builder.ins().extractlane(vd, 1);
                let f0 = self.builder.ins().fdemote(types::F32, d0);
                let f1 = self.builder.ins().fdemote(types::F32, d1);
                let v = self.builder.ins().scalar_to_vector(types::F32X4, f0);
                let v = self.builder.ins().insertlane(v, f1, 1);
                self.write_op_vec(ins, 0, v, 16);
            }
            Cvtdq2ps | Vcvtdq2ps => {
                let vi = self.read_op_vec_as(ins, 1, 16, types::I32X4);
                let vf = self.builder.ins().fcvt_from_sint(types::F32X4, vi);
                self.write_op_vec(ins, 0, vf, 16);
            }
            Cvttps2dq | Cvtps2dq | Vcvttps2dq | Vcvtps2dq => {
                let vf = self.read_op_vec_as(ins, 1, 16, types::F32X4);
                let vf_adj = if matches!(m, Cvtps2dq | Vcvtps2dq) {
                    self.builder.ins().nearest(vf)
                } else {
                    vf
                };
                let vi = self.builder.ins().fcvt_to_sint_sat(types::I32X4, vf_adj);
                self.write_op_vec(ins, 0, vi, 16);
            }
            Cvttpd2dq | Cvtpd2dq | Vcvttpd2dq | Vcvtpd2dq => {
                let vd = self.read_op_vec_as(ins, 1, 16, types::F64X2);
                let d0 = self.builder.ins().extractlane(vd, 0);
                let d1 = self.builder.ins().extractlane(vd, 1);
                let (d0, d1) = if matches!(m, Cvtpd2dq | Vcvtpd2dq) {
                    (
                        self.builder.ins().nearest(d0),
                        self.builder.ins().nearest(d1),
                    )
                } else {
                    (d0, d1)
                };
                let i0 = self.builder.ins().fcvt_to_sint_sat(types::I32, d0);
                let i1 = self.builder.ins().fcvt_to_sint_sat(types::I32, d1);
                let v = self.builder.ins().scalar_to_vector(types::I32X4, i0);
                let v = self.builder.ins().insertlane(v, i1, 1);
                self.write_op_vec(ins, 0, v, 16);
            }
            Cvtdq2pd | Vcvtdq2pd => {
                let vi = self.read_op_vec_as(ins, 1, 8, types::I32X4);
                let a0 = self.builder.ins().extractlane(vi, 0);
                let a1 = self.builder.ins().extractlane(vi, 1);
                let d0 = self.builder.ins().fcvt_from_sint(types::F64, a0);
                let d1 = self.builder.ins().fcvt_from_sint(types::F64, a1);
                let v = self.builder.ins().scalar_to_vector(types::F64X2, d0);
                let v = self.builder.ins().insertlane(v, d1, 1);
                self.write_op_vec(ins, 0, v, 16);
            }
            Cmpps | Vcmpps => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let fa = self.read_op_vec_as(ins, lhs_op, 16, types::F32X4);
                let fb = self.read_op_vec_as(ins, rhs_op, 16, types::F32X4);
                let mask = self.vec_fcmp_pred(ins.immediate8() & 7, fa, fb);
                self.write_op_vec(ins, 0, mask, 16);
            }
            Cmppd | Vcmppd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let fa = self.read_op_vec_as(ins, lhs_op, 16, types::F64X2);
                let fb = self.read_op_vec_as(ins, rhs_op, 16, types::F64X2);
                let mask = self.vec_fcmp_pred(ins.immediate8() & 7, fa, fb);
                self.write_op_vec(ins, 0, mask, 16);
            }
            Cmpss | Vcmpss => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let dst_v = self.read_op_vec_as(ins, lhs_op, 16, types::I32X4);
                let dst_f = self.vec_cast(types::F32X4, dst_v);
                let fa = self.builder.ins().extractlane(dst_f, 0);
                let fb = self.read_op_f32(ins, rhs_op);
                let all1 = self.builder.ins().iconst(types::I32, -1i64);
                let zero = self.builder.ins().iconst(types::I32, 0);
                let mask32 = self.sse_fcmp_select(ins.immediate8() & 7, fa, fb, all1, zero);
                let res = self.builder.ins().insertlane(dst_v, mask32, 0);
                self.write_op_vec(ins, 0, res, 16);
            }
            Cmpsd | Vcmpsd if ins.op_count() >= 3 => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let dst_v = self.read_op_vec_as(ins, lhs_op, 16, types::I64X2);
                let dst_f = self.vec_cast(types::F64X2, dst_v);
                let fa = self.builder.ins().extractlane(dst_f, 0);
                let fb = self.read_op_f64(ins, rhs_op);
                let all1 = self.builder.ins().iconst(types::I64, -1i64);
                let zero = self.builder.ins().iconst(types::I64, 0);
                let mask64 = self.sse_fcmp_select(ins.immediate8() & 7, fa, fb, all1, zero);
                let res = self.builder.ins().insertlane(dst_v, mask64, 0);
                self.write_op_vec(ins, 0, res, 16);
            }
            Rsqrtps | Vrsqrtps | Rcpps | Vrcpps => {
                let vf = self.read_op_vec_as(ins, 1, 16, types::F32X4);
                let one_s = self.builder.ins().f32const(1.0);
                let one = self.builder.ins().splat(types::F32X4, one_s);
                let denom = if matches!(m, Rsqrtps | Vrsqrtps) {
                    self.builder.ins().sqrt(vf)
                } else {
                    vf
                };
                let res = self.builder.ins().fdiv(one, denom);
                self.write_op_vec(ins, 0, res, 16);
            }
            Rsqrtss | Vrsqrtss | Rcpss | Vrcpss => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let dst_v = self.read_op_vec_as(ins, lhs_op, 16, types::F32X4);
                let fv = self.read_op_f32(ins, rhs_op);
                let one = self.builder.ins().f32const(1.0);
                let denom = if matches!(m, Rsqrtss | Vrsqrtss) {
                    self.builder.ins().sqrt(fv)
                } else {
                    fv
                };
                let rv = self.builder.ins().fdiv(one, denom);
                let res = self.builder.ins().insertlane(dst_v, rv, 0);
                self.write_op_vec(ins, 0, res, 16);
            }
            Roundss | Roundsd | Roundps | Roundpd => {
                let imm = ins.immediate8() & 3;
                match m {
                    Roundps => {
                        let vf = self.read_op_vec_as(ins, 1, 16, types::F32X4);
                        let r = self.apply_round_mode(vf, imm);
                        self.write_op_vec(ins, 0, r, 16);
                    }
                    Roundpd => {
                        let vd = self.read_op_vec_as(ins, 1, 16, types::F64X2);
                        let r = self.apply_round_mode(vd, imm);
                        self.write_op_vec(ins, 0, r, 16);
                    }
                    Roundss => {
                        let dst = self.read_op_vec_as(ins, 0, 16, types::F32X4);
                        let f = self.read_op_f32(ins, 1);
                        let r = self.apply_round_mode(f, imm);
                        let out = self.builder.ins().insertlane(dst, r, 0);
                        self.write_op_vec(ins, 0, out, 16);
                    }
                    _ => {
                        let dst = self.read_op_vec_as(ins, 0, 16, types::F64X2);
                        let f = self.read_op_f64(ins, 1);
                        let r = self.apply_round_mode(f, imm);
                        let out = self.builder.ins().insertlane(dst, r, 0);
                        self.write_op_vec(ins, 0, out, 16);
                    }
                }
            }
            Haddps | Vhaddps | Hsubps | Vhsubps => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::F32X4);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::F32X4);
                let evens_raw = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 2, 3, 8, 9, 10, 11, 16, 17, 18, 19, 24, 25, 26, 27],
                );
                let evens = self.vec_cast(types::F32X4, evens_raw);
                let odds_raw = self.vec_shuffle(
                    a,
                    b,
                    [4, 5, 6, 7, 12, 13, 14, 15, 20, 21, 22, 23, 28, 29, 30, 31],
                );
                let odds = self.vec_cast(types::F32X4, odds_raw);
                let r = if matches!(m, Haddps | Vhaddps) {
                    self.builder.ins().fadd(evens, odds)
                } else {
                    self.builder.ins().fsub(evens, odds)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Haddpd | Vhaddpd | Hsubpd | Vhsubpd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::F64X2);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::F64X2);
                let evens_raw = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23],
                );
                let evens = self.vec_cast(types::F64X2, evens_raw);
                let odds_raw = self.vec_shuffle(
                    a,
                    b,
                    [8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29, 30, 31],
                );
                let odds = self.vec_cast(types::F64X2, odds_raw);
                let r = if matches!(m, Haddpd | Vhaddpd) {
                    self.builder.ins().fadd(evens, odds)
                } else {
                    self.builder.ins().fsub(evens, odds)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Addsubps | Vaddsubps => {
                // SSE3 ADDSUBPS (hot in FMOD DSP!): [a0-b0, a1+b1, a2-b2, a3+b3]
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::F32X4);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::F32X4);
                let sub = self.builder.ins().fsub(a, b);
                let add = self.builder.ins().fadd(a, b);
                let r = self.vec_shuffle(
                    sub,
                    add,
                    [0, 1, 2, 3, 20, 21, 22, 23, 8, 9, 10, 11, 28, 29, 30, 31],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Addsubpd | Vaddsubpd => {
                // SSE3 ADDSUBPD: [a0-b0, a1+b1]
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::F64X2);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::F64X2);
                let sub = self.builder.ins().fsub(a, b);
                let add = self.builder.ins().fadd(a, b);
                let r = self.vec_shuffle(
                    sub,
                    add,
                    [0, 1, 2, 3, 4, 5, 6, 7, 24, 25, 26, 27, 28, 29, 30, 31],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Movshdup | Vmovshdup => {
                // SSE3 MOVSHDUP: duplicate odd f32 lanes [a1, a1, a3, a3]
                let a = self.read_op_vec(ins, 1, 16);
                let r = self.vec_shuffle(
                    a,
                    a,
                    [4, 5, 6, 7, 4, 5, 6, 7, 12, 13, 14, 15, 12, 13, 14, 15],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Movsldup | Vmovsldup => {
                // SSE3 MOVSLDUP: duplicate even f32 lanes [a0, a0, a2, a2]
                let a = self.read_op_vec(ins, 1, 16);
                let r = self.vec_shuffle(
                    a,
                    a,
                    [0, 1, 2, 3, 0, 1, 2, 3, 8, 9, 10, 11, 8, 9, 10, 11],
                );
                self.write_op_vec(ins, 0, r, 16);
            }

            // Packed integer add / sub / saturating add / sub (1 NEON op each!)
            Paddq | Psubq | Vpaddq | Vpsubq => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I64X2);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I64X2);
                let r = if matches!(m, Paddq | Vpaddq) {
                    self.builder.ins().iadd(a, b)
                } else {
                    self.builder.ins().isub(a, b)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Paddd | Psubd | Vpaddd | Vpsubd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I32X4);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I32X4);
                let r = if matches!(m, Paddd | Vpaddd) {
                    self.builder.ins().iadd(a, b)
                } else {
                    self.builder.ins().isub(a, b)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Paddw | Psubw | Vpaddw | Vpsubw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I16X8);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I16X8);
                let r = if matches!(m, Paddw | Vpaddw) {
                    self.builder.ins().iadd(a, b)
                } else {
                    self.builder.ins().isub(a, b)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Paddb | Psubb | Vpaddb | Vpsubb => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = if matches!(m, Paddb | Vpaddb) {
                    self.builder.ins().iadd(a, b)
                } else {
                    self.builder.ins().isub(a, b)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Paddsb | Vpaddsb | Psubsb | Vpsubsb | Paddusb | Vpaddusb | Psubusb | Vpsubusb
            | Paddsw | Vpaddsw | Psubsw | Vpsubsw | Paddusw | Vpaddusw | Psubusw | Vpsubusw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let is_16 = matches!(
                    m,
                    Paddsw | Vpaddsw | Psubsw | Vpsubsw | Paddusw | Vpaddusw | Psubusw | Vpsubusw
                );
                let ty = if is_16 { types::I16X8 } else { types::I8X16 };
                let a = self.read_op_vec_as(ins, lhs_op, 16, ty);
                let b = self.read_op_vec_as(ins, rhs_op, 16, ty);
                let r = match m {
                    Paddsb | Vpaddsb | Paddsw | Vpaddsw => self.builder.ins().sadd_sat(a, b),
                    Psubsb | Vpsubsb | Psubsw | Vpsubsw => self.builder.ins().ssub_sat(a, b),
                    Paddusb | Vpaddusb | Paddusw | Vpaddusw => self.builder.ins().uadd_sat(a, b),
                    _ => self.builder.ins().usub_sat(a, b),
                };
                self.write_op_vec(ins, 0, r, 16);
            }

            // Packed integer comparisons (1 NEON op each!)
            Pcmpeqb | Vpcmpeqb => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.builder.ins().icmp(IntCC::Equal, a, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pcmpeqw | Vpcmpeqw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I16X8);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I16X8);
                let r = self.builder.ins().icmp(IntCC::Equal, a, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pcmpeqd | Vpcmpeqd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I32X4);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I32X4);
                let r = self.builder.ins().icmp(IntCC::Equal, a, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pcmpeqq | Vpcmpeqq => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I64X2);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I64X2);
                let r = self.builder.ins().icmp(IntCC::Equal, a, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pcmpgtb | Vpcmpgtb | Pcmpgtw | Vpcmpgtw | Pcmpgtd | Vpcmpgtd | Pcmpgtq | Vpcmpgtq => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let ty = match m {
                    Pcmpgtb | Vpcmpgtb => types::I8X16,
                    Pcmpgtw | Vpcmpgtw => types::I16X8,
                    Pcmpgtd | Vpcmpgtd => types::I32X4,
                    _ => types::I64X2,
                };
                let a = self.read_op_vec_as(ins, lhs_op, 16, ty);
                let b = self.read_op_vec_as(ins, rhs_op, 16, ty);
                let r = self.builder.ins().icmp(IntCC::SignedGreaterThan, a, b);
                self.write_op_vec(ins, 0, r, 16);
            }

            // Packed integer min/max, avg, abs, sign, horizontal add/sub & multiply (native NEON!)
            Pminub | Vpminub | Pmaxub | Vpmaxub | Pminsb | Vpminsb | Pmaxsb | Vpmaxsb | Pminsw
            | Vpminsw | Pmaxsw | Vpmaxsw | Pminuw | Vpminuw | Pmaxuw | Vpmaxuw | Pminsd | Vpminsd
            | Pmaxsd | Vpmaxsd | Pminud | Vpminud | Pmaxud | Vpmaxud => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let ty = match m {
                    Pminub | Vpminub | Pmaxub | Vpmaxub | Pminsb | Vpminsb | Pmaxsb | Vpmaxsb => {
                        types::I8X16
                    }
                    Pminsw | Vpminsw | Pmaxsw | Vpmaxsw | Pminuw | Vpminuw | Pmaxuw | Vpmaxuw => {
                        types::I16X8
                    }
                    _ => types::I32X4,
                };
                let a = self.read_op_vec_as(ins, lhs_op, 16, ty);
                let b = self.read_op_vec_as(ins, rhs_op, 16, ty);
                let r = match m {
                    Pminub | Vpminub | Pminuw | Vpminuw | Pminud | Vpminud => {
                        self.builder.ins().umin(a, b)
                    }
                    Pmaxub | Vpmaxub | Pmaxuw | Vpmaxuw | Pmaxud | Vpmaxud => {
                        self.builder.ins().umax(a, b)
                    }
                    Pminsb | Vpminsb | Pminsw | Vpminsw | Pminsd | Vpminsd => {
                        self.builder.ins().smin(a, b)
                    }
                    _ => self.builder.ins().smax(a, b),
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pavgb | Vpavgb | Pavgw | Vpavgw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let ty = if matches!(m, Pavgb | Vpavgb) {
                    types::I8X16
                } else {
                    types::I16X8
                };
                let a = self.read_op_vec_as(ins, lhs_op, 16, ty);
                let b = self.read_op_vec_as(ins, rhs_op, 16, ty);
                let r = self.builder.ins().avg_round(a, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pabsb | Vpabsb | Pabsw | Vpabsw | Pabsd | Vpabsd => {
                let ty = match m {
                    Pabsb | Vpabsb => types::I8X16,
                    Pabsw | Vpabsw => types::I16X8,
                    _ => types::I32X4,
                };
                let a = self.read_op_vec_as(ins, 1, 16, ty);
                let r = self.builder.ins().iabs(a);
                self.write_op_vec(ins, 0, r, 16);
            }
            Psignb | Vpsignb | Psignw | Vpsignw | Psignd | Vpsignd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let ty = match m {
                    Psignb | Vpsignb => types::I8X16,
                    Psignw | Vpsignw => types::I16X8,
                    _ => types::I32X4,
                };
                let a = self.read_op_vec_as(ins, lhs_op, 16, ty);
                let b = self.read_op_vec_as(ins, rhs_op, 16, ty);
                let z0 = self.vconst_bytes([0u8; 16]);
                let zero = self.vec_cast(ty, z0);
                let is_neg = self.builder.ins().icmp(IntCC::SignedLessThan, b, zero);
                let is_zero = self.builder.ins().icmp(IntCC::Equal, b, zero);
                let neg_a = self.builder.ins().ineg(a);
                let r1 = self.builder.ins().bitselect(is_neg, neg_a, a);
                let r = self.builder.ins().bitselect(is_zero, zero, r1);
                self.write_op_vec(ins, 0, r, 16);
            }
            Phaddw | Vphaddw | Phaddsw | Vphaddsw | Phsubw | Vphsubw | Phsubsw | Vphsubsw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                // Evens: a[0], a[2], a[4], a[6], b[0], b[2], b[4], b[6] (16-bit lanes)
                let ev_b = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 4, 5, 8, 9, 12, 13, 16, 17, 20, 21, 24, 25, 28, 29],
                );
                let od_b = self.vec_shuffle(
                    a,
                    b,
                    [2, 3, 6, 7, 10, 11, 14, 15, 18, 19, 22, 23, 26, 27, 30, 31],
                );
                let ev = self.vec_cast(types::I16X8, ev_b);
                let od = self.vec_cast(types::I16X8, od_b);
                let r = match m {
                    Phaddw | Vphaddw => self.builder.ins().iadd(ev, od),
                    Phaddsw | Vphaddsw => self.builder.ins().sadd_sat(ev, od),
                    Phsubw | Vphsubw => self.builder.ins().isub(ev, od),
                    _ => self.builder.ins().ssub_sat(ev, od),
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Phaddd | Vphaddd | Phsubd | Vphsubd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let ev_b = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 2, 3, 8, 9, 10, 11, 16, 17, 18, 19, 24, 25, 26, 27],
                );
                let od_b = self.vec_shuffle(
                    a,
                    b,
                    [4, 5, 6, 7, 12, 13, 14, 15, 20, 21, 22, 23, 28, 29, 30, 31],
                );
                let ev = self.vec_cast(types::I32X4, ev_b);
                let od = self.vec_cast(types::I32X4, od_b);
                let r = if matches!(m, Phaddd | Vphaddd) {
                    self.builder.ins().iadd(ev, od)
                } else {
                    self.builder.ins().isub(ev, od)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmaddwd | Vpmaddwd => {
                // 8x i16 * 8x i16 -> 4x i32 pairwise sum: dst[i] = a[2i]*b[2i] + a[2i+1]*b[2i+1]
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I16X8);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I16X8);
                let a_lo = self.builder.ins().swiden_low(a);
                let b_lo = self.builder.ins().swiden_low(b);
                let p_lo = self.builder.ins().imul(a_lo, b_lo);
                let a_hi = self.builder.ins().swiden_high(a);
                let b_hi = self.builder.ins().swiden_high(b);
                let p_hi = self.builder.ins().imul(a_hi, b_hi);
                let p_lo_b = self.vec_cast(types::I8X16, p_lo);
                let p_hi_b = self.vec_cast(types::I8X16, p_hi);
                let ev_b = self.vec_shuffle(
                    p_lo_b,
                    p_hi_b,
                    [0, 1, 2, 3, 8, 9, 10, 11, 16, 17, 18, 19, 24, 25, 26, 27],
                );
                let od_b = self.vec_shuffle(
                    p_lo_b,
                    p_hi_b,
                    [4, 5, 6, 7, 12, 13, 14, 15, 20, 21, 22, 23, 28, 29, 30, 31],
                );
                let ev = self.vec_cast(types::I32X4, ev_b);
                let od = self.vec_cast(types::I32X4, od_b);
                let r = self.builder.ins().iadd(ev, od);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmulhrsw | Vpmulhrsw => {
                // 8x i16: ((a[i] * b[i]) + 0x4000) >> 15 (low 16 bits)
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I16X8);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I16X8);
                let c_round_s = self.builder.ins().iconst(types::I32, 0x4000);
                let c_round = self.builder.ins().splat(types::I32X4, c_round_s);
                let c15 = self.builder.ins().iconst(types::I32, 15);
                let a_lo = self.builder.ins().swiden_low(a);
                let b_lo = self.builder.ins().swiden_low(b);
                let p_lo = self.builder.ins().imul(a_lo, b_lo);
                let s_lo = self.builder.ins().iadd(p_lo, c_round);
                let r_lo = self.builder.ins().sshr(s_lo, c15);
                let a_hi = self.builder.ins().swiden_high(a);
                let b_hi = self.builder.ins().swiden_high(b);
                let p_hi = self.builder.ins().imul(a_hi, b_hi);
                let s_hi = self.builder.ins().iadd(p_hi, c_round);
                let r_hi = self.builder.ins().sshr(s_hi, c15);
                let lo_b = self.vec_cast(types::I8X16, r_lo);
                let hi_b = self.vec_cast(types::I8X16, r_hi);
                let r = self.vec_shuffle(
                    lo_b,
                    hi_b,
                    [0, 1, 4, 5, 8, 9, 12, 13, 16, 17, 20, 21, 24, 25, 28, 29],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmuldq | Vpmuldq => {
                // Signed i32 lanes 0 and 2 -> 2x i64
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let a_ev_b = self.vec_shuffle(
                    a,
                    a,
                    [0, 1, 2, 3, 8, 9, 10, 11, 0, 1, 2, 3, 8, 9, 10, 11],
                );
                let b_ev_b = self.vec_shuffle(
                    b,
                    b,
                    [0, 1, 2, 3, 8, 9, 10, 11, 0, 1, 2, 3, 8, 9, 10, 11],
                );
                let a_ev = self.vec_cast(types::I32X4, a_ev_b);
                let b_ev = self.vec_cast(types::I32X4, b_ev_b);
                let a64 = self.builder.ins().swiden_low(a_ev);
                let b64 = self.builder.ins().swiden_low(b_ev);
                let r = self.builder.ins().imul(a64, b64);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmullw | Vpmullw | Pmulld | Vpmulld => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let ty = if matches!(m, Pmullw | Vpmullw) {
                    types::I16X8
                } else {
                    types::I32X4
                };
                let a = self.read_op_vec_as(ins, lhs_op, 16, ty);
                let b = self.read_op_vec_as(ins, rhs_op, 16, ty);
                let r = self.builder.ins().imul(a, b);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmuludq | Vpmuludq => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let (a0, a1) = self.read_op_xmm(ins, lhs_op, 16);
                let (b0, b1) = self.read_op_xmm(ins, rhs_op, 16);
                let a0l = self.extract_u32(a0, 0);
                let b0l = self.extract_u32(b0, 0);
                let a1l = self.extract_u32(a1, 0);
                let b1l = self.extract_u32(b1, 0);
                let r0 = self.builder.ins().imul(a0l, b0l);
                let r1 = self.builder.ins().imul(a1l, b1l);
                self.write_op_xmm(ins, 0, r0, r1, 16);
            }
            Psadbw | Vpsadbw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let (a0, a1) = self.read_op_xmm(ins, lhs_op, 16);
                let (b0, b1) = self.read_op_xmm(ins, rhs_op, 16);
                let r0 = self.packed_sad_u8_64(a0, b0);
                let r1 = self.packed_sad_u8_64(a1, b1);
                self.write_op_xmm(ins, 0, r0, r1, 16);
            }
            Pmulhw | Vpmulhw | Pmulhuw | Vpmulhuw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let (a0, a1) = self.read_op_xmm(ins, lhs_op, 16);
                let (b0, b1) = self.read_op_xmm(ins, rhs_op, 16);
                let signed = matches!(m, Pmulhw | Vpmulhw);
                let r0 = self.packed_mulhi_u16_64(a0, b0, signed);
                let r1 = self.packed_mulhi_u16_64(a1, b1, signed);
                self.write_op_xmm(ins, 0, r0, r1, 16);
            }
            Pmaddubsw | Vpmaddubsw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let (a0, a1) = self.read_op_xmm(ins, lhs_op, 16);
                let (b0, b1) = self.read_op_xmm(ins, rhs_op, 16);
                let r0 = self.packed_maddubsw_64(a0, b0);
                let r1 = self.packed_maddubsw_64(a1, b1);
                self.write_op_xmm(ins, 0, r0, r1, 16);
            }

            // Native NEON shuffles & swizzles (1–2 instructions!)
            Pshufb | Vpshufb => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                // x86 PSHUFB: bit 7 -> zero (>= 128 >= 16), else bits 0..3 index a[0..15]
                let mask_8f = self.vconst_bytes([0x8Fu8; 16]);
                let ctrl = self.builder.ins().band(b, mask_8f);
                let r = self.builder.ins().swizzle(a, ctrl);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pshufd | Vpshufd => {
                let a = self.read_op_vec(ins, 1, 16);
                let imm = ins.immediate8();
                let mut mask = [0u8; 16];
                for lane in 0..4usize {
                    let src = ((imm >> (lane * 2)) & 3) * 4;
                    for b in 0..4usize {
                        mask[lane * 4 + b] = src + b as u8;
                    }
                }
                let r = self.vec_shuffle(a, a, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Shufps | Vshufps => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let imm = ins.immediate8();
                let mut mask = [0u8; 16];
                for lane in 0..2usize {
                    let src = ((imm >> (lane * 2)) & 3) * 4;
                    for k in 0..4usize {
                        mask[lane * 4 + k] = src + k as u8;
                    }
                }
                for lane in 2..4usize {
                    let src = 16 + ((imm >> (lane * 2)) & 3) * 4;
                    for k in 0..4usize {
                        mask[lane * 4 + k] = src + k as u8;
                    }
                }
                let r = self.vec_shuffle(a, b, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pshuflw | Vpshuflw | Pshufw => {
                let a = self.read_op_vec(ins, 1, 16);
                let imm = ins.immediate8();
                let mut mask = [0u8; 16];
                for lane in 0..4usize {
                    let src = ((imm >> (lane * 2)) & 3) * 2;
                    mask[lane * 2] = src;
                    mask[lane * 2 + 1] = src + 1;
                }
                for i in 8..16usize {
                    mask[i] = i as u8;
                }
                let r = self.vec_shuffle(a, a, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pshufhw | Vpshufhw => {
                let a = self.read_op_vec(ins, 1, 16);
                let imm = ins.immediate8();
                let mut mask = [0u8; 16];
                for i in 0..8usize {
                    mask[i] = i as u8;
                }
                for lane in 0..4usize {
                    let src = 8 + ((imm >> (lane * 2)) & 3) * 2;
                    mask[8 + lane * 2] = src;
                    mask[8 + lane * 2 + 1] = src + 1;
                }
                let r = self.vec_shuffle(a, a, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Psrldq | Vpsrldq => {
                let src_op = if ins.op_count() == 3 { 1 } else { 0 };
                let a = self.read_op_vec(ins, src_op, 16);
                let sh = ins.immediate8().min(16) as usize;
                let zero = self.vconst_bytes([0u8; 16]);
                let mut mask = [16u8; 16];
                for i in 0..(16 - sh) {
                    mask[i] = (i + sh) as u8;
                }
                let r = self.vec_shuffle(a, zero, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pslldq | Vpslldq => {
                let src_op = if ins.op_count() == 3 { 1 } else { 0 };
                let a = self.read_op_vec(ins, src_op, 16);
                let sh = ins.immediate8().min(16) as usize;
                let zero = self.vconst_bytes([0u8; 16]);
                let mut mask = [16u8; 16];
                for i in sh..16 {
                    mask[i] = (i - sh) as u8;
                }
                let r = self.vec_shuffle(a, zero, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Palignr | Vpalignr => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let sh = ins.immediate8() as usize;
                if sh >= 32 {
                    let z = self.vconst_bytes([0u8; 16]);
                    self.write_op_vec(ins, 0, z, 16);
                } else if sh >= 16 {
                    let off = sh - 16;
                    let z = self.vconst_bytes([0u8; 16]);
                    let mut mask = [16u8; 16];
                    for i in 0..(16 - off) {
                        mask[i] = (i + off) as u8;
                    }
                    let r = self.vec_shuffle(a, z, mask);
                    self.write_op_vec(ins, 0, r, 16);
                } else {
                    let mut mask = [0u8; 16];
                    for i in 0..16 {
                        mask[i] = (i + sh) as u8;
                    }
                    let r = self.vec_shuffle(b, a, mask);
                    self.write_op_vec(ins, 0, r, 16);
                }
            }
            Unpcklps | Punpckldq | Vpunpckldq => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 2, 3, 16, 17, 18, 19, 4, 5, 6, 7, 20, 21, 22, 23],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Unpckhps | Punpckhdq | Vpunpckhdq => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [8, 9, 10, 11, 24, 25, 26, 27, 12, 13, 14, 15, 28, 29, 30, 31],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Punpcklbw | Vpunpcklbw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Punpckhbw | Vpunpckhbw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Punpcklwd | Vpunpcklwd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 16, 17, 2, 3, 18, 19, 4, 5, 20, 21, 6, 7, 22, 23],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Punpckhwd | Vpunpckhwd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [8, 9, 24, 25, 10, 11, 26, 27, 12, 13, 28, 29, 14, 15, 30, 31],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Punpcklqdq | Vpunpcklqdq | Unpcklpd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23],
                );
                self.write_op_vec(ins, 0, r, 16);
            }
            Punpckhqdq | Vpunpckhqdq | Unpckhpd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let r = self.vec_shuffle(
                    a,
                    b,
                    [8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29, 30, 31],
                );
                self.write_op_vec(ins, 0, r, 16);
            }

            // Native NEON bitmasks & tests (1 instruction!)
            Pmovmskb | Vpmovmskb => {
                let a = self.read_op_vec(ins, 1, 16);
                let m16 = self.builder.ins().vhigh_bits(types::I32, a);
                let m64 = self.builder.ins().uextend(types::I64, m16);
                self.write_op_int(ins, 0, m64, 4);
            }
            Movmskps => {
                let a = self.read_op_vec_as(ins, 1, 16, types::I32X4);
                let m4 = self.builder.ins().vhigh_bits(types::I32, a);
                let m64 = self.builder.ins().uextend(types::I64, m4);
                self.write_op_int(ins, 0, m64, 4);
            }
            Movmskpd => {
                let a = self.read_op_vec_as(ins, 1, 16, types::I64X2);
                let m2 = self.builder.ins().vhigh_bits(types::I32, a);
                let m64 = self.builder.ins().uextend(types::I64, m2);
                self.write_op_int(ins, 0, m64, 4);
            }
            Ptest => {
                if self.live_flags != 0 {
                    let a = self.read_op_vec(ins, 0, 16);
                    let b = self.read_op_vec(ins, 1, 16);
                    if (self.live_flags & FL_ZF) != 0 {
                        let t = self.builder.ins().band(a, b);
                        let any = self.builder.ins().vany_true(t);
                        let z = self.builder.ins().icmp_imm(IntCC::Equal, any, 0);
                        let z64 = self.bool_to_u64(z);
                        self.write_flag(1, z64);
                    }
                    if (self.live_flags & FL_CF) != 0 {
                        let na = self.builder.ins().bnot(a);
                        let c = self.builder.ins().band(na, b);
                        let any = self.builder.ins().vany_true(c);
                        let cf = self.builder.ins().icmp_imm(IntCC::Equal, any, 0);
                        let cf64 = self.bool_to_u64(cf);
                        self.write_flag(0, cf64);
                    }
                }
            }

            // Native NEON narrow / widen (1 instruction!)
            Packuswb | Vpackuswb | Packsswb | Vpacksswb => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I16X8);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I16X8);
                let r = if matches!(m, Packuswb | Vpackuswb) {
                    self.builder.ins().unarrow(a, b)
                } else {
                    self.builder.ins().snarrow(a, b)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Packssdw | Vpackssdw | Packusdw | Vpackusdw => {
                let (lhs_op, rhs_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I32X4);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I32X4);
                let r = if matches!(m, Packusdw | Vpackusdw) {
                    self.builder.ins().unarrow(a, b)
                } else {
                    self.builder.ins().snarrow(a, b)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmovzxbw | Vpmovzxbw | Pmovsxbw | Vpmovsxbw => {
                let a = self.read_op_vec(ins, 1, 8);
                let r = if matches!(m, Pmovsxbw | Vpmovsxbw) {
                    self.builder.ins().swiden_low(a)
                } else {
                    self.builder.ins().uwiden_low(a)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmovzxbd | Vpmovzxbd | Pmovsxbd | Vpmovsxbd => {
                let a = self.read_op_vec(ins, 1, 4);
                let r = if matches!(m, Pmovsxbd | Vpmovsxbd) {
                    let w16 = self.builder.ins().swiden_low(a);
                    self.builder.ins().swiden_low(w16)
                } else {
                    let w16 = self.builder.ins().uwiden_low(a);
                    self.builder.ins().uwiden_low(w16)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmovzxwd | Vpmovzxwd | Pmovsxwd | Vpmovsxwd => {
                let a = self.read_op_vec_as(ins, 1, 8, types::I16X8);
                let r = if matches!(m, Pmovsxwd | Vpmovsxwd) {
                    self.builder.ins().swiden_low(a)
                } else {
                    self.builder.ins().uwiden_low(a)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmovzxdq | Vpmovzxdq | Pmovsxdq | Vpmovsxdq => {
                let a = self.read_op_vec_as(ins, 1, 8, types::I32X4);
                let r = if matches!(m, Pmovsxdq | Vpmovsxdq) {
                    self.builder.ins().swiden_low(a)
                } else {
                    self.builder.ins().uwiden_low(a)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmovzxbq | Vpmovzxbq | Pmovsxbq | Vpmovsxbq => {
                let a = if ins.op_kind(1) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    let w16 = self.builder.ins().load(types::I16, MemFlags::new(), ea, 0);
                    let v16 = self.builder.ins().scalar_to_vector(types::I16X8, w16);
                    self.vec_cast(types::I8X16, v16)
                } else {
                    self.read_op_vec(ins, 1, 2)
                };
                let r = if matches!(m, Pmovsxbq | Vpmovsxbq) {
                    let w16 = self.builder.ins().swiden_low(a);
                    let w32 = self.builder.ins().swiden_low(w16);
                    self.builder.ins().swiden_low(w32)
                } else {
                    let w16 = self.builder.ins().uwiden_low(a);
                    let w32 = self.builder.ins().uwiden_low(w16);
                    self.builder.ins().uwiden_low(w32)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Pmovzxwq | Vpmovzxwq | Pmovsxwq | Vpmovsxwq => {
                let a = self.read_op_vec_as(ins, 1, 4, types::I16X8);
                let r = if matches!(m, Pmovsxwq | Vpmovsxwq) {
                    let w32 = self.builder.ins().swiden_low(a);
                    self.builder.ins().swiden_low(w32)
                } else {
                    let w32 = self.builder.ins().uwiden_low(a);
                    self.builder.ins().uwiden_low(w32)
                };
                self.write_op_vec(ins, 0, r, 16);
            }

            // Native NEON vector shifts (I16X8 / I32X4 / I64X2)
            Psrad | Vpsrad | Psrld | Vpsrld | Pslld | Vpslld => {
                let (src_op, cnt_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, src_op, 16, types::I32X4);
                let cnt = if matches!(ins.op_kind(cnt_op), OpKind::Immediate8) {
                    self.builder.ins().iconst(types::I64, ins.immediate8() as i64)
                } else {
                    let c = self.read_op_vec_as(ins, cnt_op, 16, types::I64X2);
                    self.builder.ins().extractlane(c, 0)
                };
                let is_arith = matches!(m, Psrad | Vpsrad);
                let is_left = matches!(m, Pslld | Vpslld);
                let c32 = self.builder.ins().ireduce(types::I32, cnt);
                let r = if is_arith {
                    let ge32 = self
                        .builder
                        .ins()
                        .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cnt, 32);
                    let c31 = self.builder.ins().iconst(types::I32, 31);
                    let eff = self.builder.ins().select(ge32, c31, c32);
                    self.builder.ins().sshr(a, eff)
                } else {
                    let shifted = if is_left {
                        self.builder.ins().ishl(a, c32)
                    } else {
                        self.builder.ins().ushr(a, c32)
                    };
                    let ge32 = self
                        .builder
                        .ins()
                        .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cnt, 32);
                    let z0 = self.vconst_bytes([0u8; 16]);
                    let z = self.vec_cast(types::I32X4, z0);
                    self.builder.ins().select(ge32, z, shifted)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Psrlw | Vpsrlw | Psllw | Vpsllw | Psraw | Vpsraw => {
                let (src_op, cnt_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, src_op, 16, types::I16X8);
                let cnt = if matches!(ins.op_kind(cnt_op), OpKind::Immediate8) {
                    self.builder.ins().iconst(types::I64, ins.immediate8() as i64)
                } else {
                    let c = self.read_op_vec_as(ins, cnt_op, 16, types::I64X2);
                    self.builder.ins().extractlane(c, 0)
                };
                let is_arith = matches!(m, Psraw | Vpsraw);
                let is_left = matches!(m, Psllw | Vpsllw);
                let c32 = self.builder.ins().ireduce(types::I32, cnt);
                let r = if is_arith {
                    let ge16 = self
                        .builder
                        .ins()
                        .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cnt, 16);
                    let c15 = self.builder.ins().iconst(types::I32, 15);
                    let eff = self.builder.ins().select(ge16, c15, c32);
                    self.builder.ins().sshr(a, eff)
                } else {
                    let shifted = if is_left {
                        self.builder.ins().ishl(a, c32)
                    } else {
                        self.builder.ins().ushr(a, c32)
                    };
                    let ge16 = self
                        .builder
                        .ins()
                        .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cnt, 16);
                    let z0 = self.vconst_bytes([0u8; 16]);
                    let z = self.vec_cast(types::I16X8, z0);
                    self.builder.ins().select(ge16, z, shifted)
                };
                self.write_op_vec(ins, 0, r, 16);
            }
            Psrlq | Vpsrlq | Psllq | Vpsllq => {
                let (src_op, cnt_op) = if ins.op_count() == 3 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, src_op, 16, types::I64X2);
                let cnt = if matches!(ins.op_kind(cnt_op), OpKind::Immediate8) {
                    self.builder.ins().iconst(types::I64, ins.immediate8() as i64)
                } else {
                    let c = self.read_op_vec_as(ins, cnt_op, 16, types::I64X2);
                    self.builder.ins().extractlane(c, 0)
                };
                let c32 = self.builder.ins().ireduce(types::I32, cnt);
                let shifted = if matches!(m, Psllq | Vpsllq) {
                    self.builder.ins().ishl(a, c32)
                } else {
                    self.builder.ins().ushr(a, c32)
                };
                let ge64 = self
                    .builder
                    .ins()
                    .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, cnt, 64);
                let z0 = self.vconst_bytes([0u8; 16]);
                let z = self.vec_cast(types::I64X2, z0);
                let r = self.builder.ins().select(ge64, z, shifted);
                self.write_op_vec(ins, 0, r, 16);
            }

            // Lane insert / extract & SSE4.1 blends (native NEON!)
            Pinsrb | Vpinsrb => {
                let (src_op, val_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, src_op, 16);
                let v = self.read_op_int(ins, val_op, 1);
                let v8 = self.builder.ins().ireduce(types::I8, v);
                let r = self.builder.ins().insertlane(a, v8, ins.immediate8() & 15);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pinsrw | Vpinsrw => {
                let (src_op, val_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, src_op, 16, types::I16X8);
                let v = self.read_op_int(ins, val_op, 2);
                let v16 = self.builder.ins().ireduce(types::I16, v);
                let r = self.builder.ins().insertlane(a, v16, ins.immediate8() & 7);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pinsrd | Vpinsrd => {
                let (src_op, val_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, src_op, 16, types::I32X4);
                let v = self.read_op_int(ins, val_op, 4);
                let v32 = self.builder.ins().ireduce(types::I32, v);
                let r = self.builder.ins().insertlane(a, v32, ins.immediate8() & 3);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pinsrq | Vpinsrq => {
                let (src_op, val_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, src_op, 16, types::I64X2);
                let v = self.read_op_int(ins, val_op, 8);
                let r = self.builder.ins().insertlane(a, v, ins.immediate8() & 1);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pextrb | Vpextrb => {
                let a = self.read_op_vec(ins, 1, 16);
                let b = self.builder.ins().extractlane(a, ins.immediate8() & 15);
                let u = self.builder.ins().uextend(types::I64, b);
                let dst_w = self.op_byte_width(ins, 0);
                self.write_op_int(ins, 0, u, dst_w);
            }
            Pextrw | Vpextrw => {
                let a = self.read_op_vec_as(ins, 1, 16, types::I16X8);
                let w16 = self.builder.ins().extractlane(a, ins.immediate8() & 7);
                let u = self.builder.ins().uextend(types::I64, w16);
                let dst_w = self.op_byte_width(ins, 0);
                self.write_op_int(ins, 0, u, dst_w);
            }
            Pextrd | Vpextrd => {
                let a = self.read_op_vec_as(ins, 1, 16, types::I32X4);
                let d32 = self.builder.ins().extractlane(a, ins.immediate8() & 3);
                let u = self.builder.ins().uextend(types::I64, d32);
                let dst_w = self.op_byte_width(ins, 0);
                self.write_op_int(ins, 0, u, dst_w);
            }
            Pextrq | Vpextrq => {
                let a = self.read_op_vec_as(ins, 1, 16, types::I64X2);
                let q = self.builder.ins().extractlane(a, ins.immediate8() & 1);
                self.write_op_int(ins, 0, q, 8);
            }
            Insertps | Vinsertps => {
                let (src_op, val_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec_as(ins, src_op, 16, types::I32X4);
                let imm = ins.immediate8();
                let src_lane = if ins.op_kind(val_op) == OpKind::Memory {
                    0
                } else {
                    (imm >> 6) & 3
                };
                let dst_lane = (imm >> 4) & 3;
                let b_val = if ins.op_kind(val_op) == OpKind::Memory {
                    let ea = self.compute_ea(ins);
                    self.builder.ins().load(types::I32, MemFlags::new(), ea, 0)
                } else {
                    let b = self.read_op_vec_as(ins, val_op, 4, types::I32X4);
                    self.builder.ins().extractlane(b, src_lane)
                };
                let mut res = self.builder.ins().insertlane(a, b_val, dst_lane);
                let zero32 = self.builder.ins().iconst(types::I32, 0);
                for k in 0..4u8 {
                    if (imm & (1 << k)) != 0 {
                        res = self.builder.ins().insertlane(res, zero32, k);
                    }
                }
                self.write_op_vec(ins, 0, res, 16);
            }
            Blendps | Vblendps => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let imm = ins.immediate8();
                let mut mask = [0u8; 16];
                for lane in 0..4usize {
                    let base = if (imm & (1 << lane)) != 0 { 16 } else { 0 } + (lane * 4) as u8;
                    for k in 0..4usize {
                        mask[lane * 4 + k] = base + k as u8;
                    }
                }
                let r = self.vec_shuffle(a, b, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Blendpd | Vblendpd => {
                let (lhs_op, rhs_op) = if ins.op_count() == 4 { (1, 2) } else { (0, 1) };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let imm = ins.immediate8();
                let mut mask = [0u8; 16];
                for lane in 0..2usize {
                    let base = if (imm & (1 << lane)) != 0 { 16 } else { 0 } + (lane * 8) as u8;
                    for k in 0..8usize {
                        mask[lane * 8 + k] = base + k as u8;
                    }
                }
                let r = self.vec_shuffle(a, b, mask);
                self.write_op_vec(ins, 0, r, 16);
            }
            Blendvps | Vblendvps => {
                let (lhs_op, rhs_op, mask_v) = if ins.op_count() == 4 {
                    (1, 2, self.read_op_vec(ins, 3, 16))
                } else {
                    (0, 1, self.read_xmm_vec(0))
                };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I32X4);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I32X4);
                let m32 = self.vec_cast(types::I32X4, mask_v);
                let c31 = self.builder.ins().iconst(types::I32, 31);
                let sel = self.builder.ins().sshr(m32, c31);
                let r = self.builder.ins().bitselect(sel, b, a);
                self.write_op_vec(ins, 0, r, 16);
            }
            Blendvpd | Vblendvpd => {
                let (lhs_op, rhs_op, mask_v) = if ins.op_count() == 4 {
                    (1, 2, self.read_op_vec(ins, 3, 16))
                } else {
                    (0, 1, self.read_xmm_vec(0))
                };
                let a = self.read_op_vec_as(ins, lhs_op, 16, types::I64X2);
                let b = self.read_op_vec_as(ins, rhs_op, 16, types::I64X2);
                let m64 = self.vec_cast(types::I64X2, mask_v);
                let c63 = self.builder.ins().iconst(types::I32, 63);
                let sel = self.builder.ins().sshr(m64, c63);
                let r = self.builder.ins().bitselect(sel, b, a);
                self.write_op_vec(ins, 0, r, 16);
            }
            Pblendvb | Vpblendvb => {
                let (lhs_op, rhs_op, mask_v) = if ins.op_count() == 4 {
                    (1, 2, self.read_op_vec(ins, 3, 16))
                } else {
                    (0, 1, self.read_xmm_vec(0))
                };
                let a = self.read_op_vec(ins, lhs_op, 16);
                let b = self.read_op_vec(ins, rhs_op, 16);
                let c7 = self.builder.ins().iconst(types::I32, 7);
                let sel = self.builder.ins().sshr(mask_v, c7);
                let r = self.builder.ins().bitselect(sel, b, a);
                self.write_op_vec(ins, 0, r, 16);
            }

            _ => {
                self.unsupported_opcodes.push(m);
                let rip = self.builder.ins().iconst(types::I64, ins.ip() as i64);
                let cbs = self.load_ctx_u64(GuestContext::OFF_CALLBACKS);
                let fn_ptr = self.builder.ins().load(
                    types::I64,
                    MemFlags::trusted(),
                    cbs,
                    GuestContext::CB_OFF_UNSUPPORTED,
                );
                let mut sig = Signature::new(self.call_conv);
                sig.params.push(AbiParam::new(types::I64));
                sig.params.push(AbiParam::new(types::I64));
                sig.params.push(AbiParam::new(types::I32));
                let sig_ref = self.builder.import_signature(sig);
                let code = self.builder.ins().iconst(types::I32, m as u32 as i64);
                self.builder
                    .ins()
                    .call_indirect(sig_ref, fn_ptr, &[self.ctx_ptr, rip, code]);
            }
        }
    }

    fn apply_round_mode(&mut self, v: Value, mode: u8) -> Value {
        match mode {
            0 => self.builder.ins().nearest(v),
            1 => self.builder.ins().floor(v),
            2 => self.builder.ins().ceil(v),
            _ => self.builder.ins().trunc(v),
        }
    }

    /// Vector IEEE-754 comparison for `CMPPS` / `CMPPD` predicates 0..7 using only
    /// `Equal`, `LessThan`, `LessThanOrEqual` (100% supported on AArch64 NEON & x86_64).
    fn vec_fcmp_pred(&mut self, pred: u8, fa: Value, fb: Value) -> Value {
        match pred {
            0 => self.builder.ins().fcmp(FloatCC::Equal, fa, fb),
            1 => self.builder.ins().fcmp(FloatCC::LessThan, fa, fb),
            2 => self.builder.ins().fcmp(FloatCC::LessThanOrEqual, fa, fb),
            3 => {
                let oa = self.builder.ins().fcmp(FloatCC::Equal, fa, fa);
                let ob = self.builder.ins().fcmp(FloatCC::Equal, fb, fb);
                let ord = self.builder.ins().band(oa, ob);
                self.builder.ins().bnot(ord)
            }
            4 => {
                let eq = self.builder.ins().fcmp(FloatCC::Equal, fa, fb);
                self.builder.ins().bnot(eq)
            }
            5 => {
                let lt = self.builder.ins().fcmp(FloatCC::LessThan, fa, fb);
                self.builder.ins().bnot(lt)
            }
            6 => {
                let le = self.builder.ins().fcmp(FloatCC::LessThanOrEqual, fa, fb);
                self.builder.ins().bnot(le)
            }
            _ => {
                let oa = self.builder.ins().fcmp(FloatCC::Equal, fa, fa);
                let ob = self.builder.ins().fcmp(FloatCC::Equal, fb, fb);
                self.builder.ins().band(oa, ob)
            }
        }
    }

    fn extract_u32(&mut self, pair: Value, lane: u32) -> Value {
        let shifted = if lane == 1 {
            self.builder.ins().ushr_imm(pair, 32)
        } else {
            pair
        };
        let d = self.builder.ins().ireduce(types::I32, shifted);
        self.builder.ins().uextend(types::I64, d)
    }

    fn extract_signed_lane(&mut self, v: Value, sh: i64, lane_bits: i64) -> Value {
        let shifted = if sh == 0 {
            v
        } else {
            self.builder.ins().ushr_imm(v, sh)
        };
        let lsh = 64 - lane_bits;
        let up = self.builder.ins().ishl_imm(shifted, lsh);
        self.builder.ins().sshr_imm(up, lsh)
    }

    fn packed_sad_u8_64(&mut self, a: Value, b: Value) -> Value {
        let mut sum = self.builder.ins().iconst(types::I64, 0);
        for i in 0..8 {
            let sh = i * 8;
            let ar = if sh == 0 {
                a
            } else {
                self.builder.ins().ushr_imm(a, sh)
            };
            let br = if sh == 0 {
                b
            } else {
                self.builder.ins().ushr_imm(b, sh)
            };
            let ab = self.builder.ins().band_imm(ar, 0xFF);
            let bb = self.builder.ins().band_imm(br, 0xFF);
            let ge = self
                .builder
                .ins()
                .icmp(IntCC::UnsignedGreaterThanOrEqual, ab, bb);
            let d1 = self.builder.ins().isub(ab, bb);
            let d2 = self.builder.ins().isub(bb, ab);
            let abs_d = self.builder.ins().select(ge, d1, d2);
            sum = self.builder.ins().iadd(sum, abs_d);
        }
        sum
    }

    fn packed_mulhi_u16_64(&mut self, a: Value, b: Value, signed: bool) -> Value {
        let mut acc = self.builder.ins().iconst(types::I64, 0);
        for i in 0..4 {
            let sh = i * 16;
            let (al, bl) = if signed {
                (
                    self.extract_signed_lane(a, sh, 16),
                    self.extract_signed_lane(b, sh, 16),
                )
            } else {
                let ar = if sh == 0 {
                    a
                } else {
                    self.builder.ins().ushr_imm(a, sh)
                };
                let br = if sh == 0 {
                    b
                } else {
                    self.builder.ins().ushr_imm(b, sh)
                };
                (
                    self.builder.ins().band_imm(ar, 0xFFFF),
                    self.builder.ins().band_imm(br, 0xFFFF),
                )
            };
            let prod = self.builder.ins().imul(al, bl);
            let hi = self.builder.ins().ushr_imm(prod, 16);
            let hm = self.builder.ins().band_imm(hi, 0xFFFF);
            let placed = if sh == 0 {
                hm
            } else {
                self.builder.ins().ishl_imm(hm, sh)
            };
            acc = self.builder.ins().bor(acc, placed);
        }
        acc
    }

    fn packed_maddubsw_64(&mut self, a: Value, b: Value) -> Value {
        let mut acc = self.builder.ins().iconst(types::I64, 0);
        for i in 0..4 {
            let sh0 = i * 16;
            let sh1 = sh0 + 8;
            let ar0 = if sh0 == 0 {
                a
            } else {
                self.builder.ins().ushr_imm(a, sh0)
            };
            let au0 = self.builder.ins().band_imm(ar0, 0xFF);
            let bs0 = self.extract_signed_lane(b, sh0, 8);
            let p0 = self.builder.ins().imul(au0, bs0);

            let ar1 = self.builder.ins().ushr_imm(a, sh1);
            let au1 = self.builder.ins().band_imm(ar1, 0xFF);
            let bs1 = self.extract_signed_lane(b, sh1, 8);
            let p1 = self.builder.ins().imul(au1, bs1);

            let sum = self.builder.ins().iadd(p0, p1);
            let clamped = self.clamp_signed_to_range(sum, -32768, 32767);
            let w = self.builder.ins().band_imm(clamped, 0xFFFF);
            let placed = if sh0 == 0 {
                w
            } else {
                self.builder.ins().ishl_imm(w, sh0)
            };
            acc = self.builder.ins().bor(acc, placed);
        }
        acc
    }

    fn clamp_signed_to_range(&mut self, v: Value, lo: i64, hi: i64) -> Value {
        let lo_v = self.builder.ins().iconst(types::I64, lo);
        let hi_v = self.builder.ins().iconst(types::I64, hi);
        let lt = self.builder.ins().icmp(IntCC::SignedLessThan, v, lo_v);
        let v1 = self.builder.ins().select(lt, lo_v, v);
        let gt = self.builder.ins().icmp(IntCC::SignedGreaterThan, v1, hi_v);
        self.builder.ins().select(gt, hi_v, v1)
    }

    fn set_fp_cmp_flags(&mut self, fa: Value, fb: Value) {
        let unord = if (self.live_flags & (FL_CF | FL_ZF | FL_PF)) != 0 {
            Some(self.builder.ins().fcmp(FloatCC::Unordered, fa, fb))
        } else {
            None
        };
        if (self.live_flags & FL_CF) != 0 {
            let lt = self.builder.ins().fcmp(FloatCC::LessThan, fa, fb);
            let cf_b = self.builder.ins().bor(lt, unord.unwrap());
            let cf64 = self.bool_to_u64(cf_b);
            self.write_flag(0, cf64);
        }
        if (self.live_flags & FL_ZF) != 0 {
            let eq = self.builder.ins().fcmp(FloatCC::Equal, fa, fb);
            let zf_b = self.builder.ins().bor(eq, unord.unwrap());
            let zf64 = self.bool_to_u64(zf_b);
            self.write_flag(1, zf64);
        }
        if (self.live_flags & FL_PF) != 0 {
            let pf64 = self.bool_to_u64(unord.unwrap());
            self.write_flag(4, pf64);
        }
        if (self.live_flags & (FL_SF | FL_OF)) != 0 {
            let zero = self.builder.ins().iconst(types::I64, 0);
            if (self.live_flags & FL_SF) != 0 {
                self.write_flag(2, zero);
            }
            if (self.live_flags & FL_OF) != 0 {
                self.write_flag(3, zero);
            }
        }
    }

    fn sse_fcmp_select(&mut self, pred: u8, fa: Value, fb: Value, all1: Value, zero: Value) -> Value {
        let (cc, invert) = match pred {
            0 => (FloatCC::Equal, false),
            1 => (FloatCC::LessThan, false),
            2 => (FloatCC::LessThanOrEqual, false),
            3 => (FloatCC::Unordered, false),
            4 => (FloatCC::NotEqual, false),
            5 => (FloatCC::LessThan, true),
            6 => (FloatCC::LessThanOrEqual, true),
            _ => (FloatCC::Ordered, false),
        };
        let cond = self.builder.ins().fcmp(cc, fa, fb);
        if invert {
            self.builder.ins().select(cond, zero, all1)
        } else {
            self.builder.ins().select(cond, all1, zero)
        }
    }
}
