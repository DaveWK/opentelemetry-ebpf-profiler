// This file contains helpers for reading Go runtime structures from eBPF programs.

#pragma once
#include "bpfdefs.h"
#include "tracemgmt.h"
#include "tsd.h"
#include "types.h"

typedef struct GoRuntimeCtx {
  u64 g;
  u64 m;
  u64 m_g0;
  u64 m_gsignal;
  u64 m_curg;
} GoRuntimeCtx;

static inline EBPF_INLINE u64 go_get_g_register(UNUSED UnwindState *state)
{
#if defined(__aarch64__)
  // On aarch64 for !iscgo programs the g is only stored in r28 register.
  // We want to retrieve g from r28 when available.
  // See https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/1455.
  return state->r28;
#elif defined(__riscv)
  // On riscv64 Go code keeps g in s11, in cgo programs as well. The thread
  // local copy of g is only read to load s11 when Go code is entered from C.
  // https://github.com/golang/go/blob/go1.26.0/src/runtime/tls_riscv64.s#L13-L24
  return state->s11;
#else
  return 0;
#endif
}

// go_get_g_ptr reads the current goroutine pointer from thread-local storage
// when the TLS offset is known. On arm64 falls back to r28 when TLS is unavailable.
static inline EBPF_INLINE u64 go_get_g_ptr(struct GoRuntimeOffsets *offs, UnwindState *state)
{
  u64 g_register = go_get_g_register(state);

  if (offs->tls_offset == 0) {
    DEBUG_PRINT("go: TLS offset for g pointer missing; using register fallback if available");
    return g_register;
  }

  u64 g_addr     = 0;
  void *tls_base = NULL;
  if (tsd_get_base(&tls_base) < 0) {
    DEBUG_PRINT("go: failed to get tsd base; using register fallback if available");
    return g_register;
  }
  DEBUG_PRINT("go: read tsd_base at 0x%lx, g offset: %d", (u64)tls_base, offs->tls_offset);

  if (bpf_probe_read_user(&g_addr, sizeof(void *), (void *)((s64)tls_base + offs->tls_offset))) {
    DEBUG_PRINT(
      "go: failed to read g_addr, tls_base(%lx); using register fallback if available",
      (u64)tls_base);
  }

  return g_addr ? g_addr : g_register;
}

// go_get_m_ptr reads the machine/OS thread pointer for the current goroutine.
// It does so by reading the goroutine pointer then following the g.m pointer.
static inline EBPF_INLINE void *go_get_m_ptr(struct GoRuntimeOffsets *offs, UnwindState *state)
{
  u64 g_addr = go_get_g_ptr(offs, state);
  if (!g_addr) {
    return NULL;
  }

  DEBUG_PRINT("go: reading m_ptr_addr at 0x%lx + 0x%x", g_addr, offs->m_offset);
  void *m_ptr_addr;
  if (bpf_probe_read_user(&m_ptr_addr, sizeof(void *), (void *)(g_addr + offs->m_offset))) {
    DEBUG_PRINT("go: failed m_ptr_addr");
    return NULL;
  }
  DEBUG_PRINT("go: m_ptr_addr 0x%lx", (u64)m_ptr_addr);
  return m_ptr_addr;
}

static inline EBPF_INLINE ErrorCode go_validate_runtime_offsets(GoRuntimeOffsets *offs)
{
  if (offs->m_offset == 0) {
    DEBUG_PRINT("go runtime: missing offsets");
    return ERR_GO_NO_OFFSETS;
  }
  return ERR_OK;
}

// go_runtime_load_ctx reads g, g.m, and the runtime.m prefix into ctx.
static inline EBPF_INLINE ErrorCode go_runtime_load_ctx(
  struct GoRuntimeOffsets *offs, UnwindState *state, u8 *scratch, GoRuntimeCtx *ctx)
{
  ctx->g = go_get_g_ptr(offs, state);
  if (!ctx->g) {
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  u64 m_ptr = 0;
  if (bpf_probe_read_user(&m_ptr, sizeof(m_ptr), (void *)(ctx->g + offs->m_offset))) {
    DEBUG_PRINT("go runtime: failed to read g.m");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  if (!m_ptr) {
    DEBUG_PRINT("go runtime: g.m is nil");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  const u64 max_off = sizeof(((GoUnwindScratchSpace *)0)->buf) - sizeof(u64);
  u64 curg          = offs->curg;
  u64 gsignal       = offs->m_gsignal;
  if (curg > max_off || gsignal > max_off) {
    DEBUG_PRINT("go runtime: m offsets exceed scratch");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  u64 prefix_size = curg + sizeof(u64);

  if (bpf_probe_read_user(scratch, (u32)prefix_size, (void *)m_ptr)) {
    DEBUG_PRINT("go runtime: failed to read m prefix");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  ctx->m         = m_ptr;
  ctx->m_g0      = *(u64 *)(scratch + 0);
  ctx->m_gsignal = *(u64 *)(scratch + gsignal);
  ctx->m_curg    = *(u64 *)(scratch + curg);
  return ERR_OK;
}

// go_unwind_morestack recovers the caller frame when the unwinder is inside
// runtime.morestack.
//
// morestack switches to g0 and zeroes the frame pointer before calling newstack,
// so the FP chain is cut. It first saves the caller's sp/pc/bp into the user
// goroutine's gobuf, which is where the caller frame is recovered from:
// https://github.com/golang/go/blob/7b60d06739/src/runtime/asm_amd64.s#L680
//
// gobuf layout (sp, pc, g, ctxt, [ret,] lr, bp):
// https://github.com/golang/go/blob/go1.25.0/src/runtime/runtime2.go#L309
// sp and pc are read at fixed offsets from the start of gobuf; bp moves between
// releases and comes from GoRuntimeOffsets.
static inline EBPF_INLINE ErrorCode go_unwind_morestack(PerCPURecord *record, UnwindState *state)
{
  GoRuntimeOffsets *offs = &record->goOffsets;
  ErrorCode err          = go_validate_runtime_offsets(offs);
  if (err != ERR_OK) {
    return err;
  }

  u8 *scratch      = (u8 *)record->goUnwindScratch.buf;
  GoRuntimeCtx ctx = {};

  err = go_runtime_load_ctx(offs, state, scratch, &ctx);
  if (err != ERR_OK) {
    return err;
  }

  if (!ctx.m_curg) {
    // This m has no user goroutine attached: it parked on g0 after handing the g
    // off (newstack -> goschedImpl -> schedule). There is no saved context to
    // unwind to, so end the stack cleanly instead of reporting a read error: a
    // zero PC makes get_next_unwinder_after_native_frame() emit
    // ERR_NATIVE_ZERO_PC.
    DEBUG_PRINT("morestack: m.curg is nil, terminal frame");
    state->pc = 0;
    return ERR_OK;
  }

  // Ensure gobuf fields are in a valid state.
  if (ctx.g == ctx.m_curg) {
    DEBUG_PRINT("morestack: pre-gosave g==curg");
    state->pc = 0;
    return ERR_OK;
  }

  // The read is anchored at curg, so one read of the g prefix covers the curg.m
  // check and the g.sched fields. bp is the last of them, so the read is sized
  // from it. max_off is the highest offset a u64 can be read from, so a bound of
  // "off > max_off" already accounts for the 8 bytes read there.
  const u32 max_off = sizeof(record->goUnwindScratch.buf) - sizeof(u64);
  u32 m_off         = offs->m_offset;
  u32 sp_off        = offs->sched_sp_off;
  u32 pc_off        = offs->sched_pc_off;
  u32 bp_off        = offs->sched_bp_off;
  if (m_off > max_off || sp_off > max_off || pc_off > max_off || bp_off > max_off) {
    DEBUG_PRINT("morestack: unusable g offsets");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  if (bpf_probe_read_user(scratch, bp_off + sizeof(u64), (void *)ctx.m_curg)) {
    DEBUG_PRINT("morestack: failed to read curg gobuf");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  u64 curg_m = *((u64 *)(scratch + m_off));
  // Safety guard to ensure m.curg still points at a g bound to this m before we
  // trust gobuf. morestack does not call dropg, so this holds for the goroutine
  // that grew its stack.
  if (curg_m != ctx.m) {
    DEBUG_PRINT("morestack: stale curg (curg.m != m)");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  state->sp = *((u64 *)(scratch + sp_off));
  state->pc = *((u64 *)(scratch + pc_off));
  state->fp = *((u64 *)(scratch + bp_off));
  // gobuf.pc is the address morestack will return to, that is the return address
  // of the call into it, so the frame is a non-leaf one.
  unwinder_mark_nonleaf_frame(state);

  DEBUG_UNWIND_STATE(state);

  // The recovered frame is stopped in the stack check that runs ahead of its
  // prologue, so it has neither pushed its return address nor set up its own
  // frame pointer: gobuf.bp is already its caller's. Unwinding it by its own
  // stack delta would therefore land in the caller's caller and drop a frame.
  // Emit it here and step straight to its caller instead.
  // resolve_unwind_mapping() describes the frame from the current state->pc, so it
  // and the push have to happen before that is moved on to the caller.
  int unwinder;
  err = resolve_unwind_mapping(record, &unwinder);
  if (err != ERR_OK) {
    return err;
  }
  if (unwinder != PROG_UNWIND_NATIVE) {
    // Go can reach other runtimes through cgo, so the caller is not guaranteed to
    // be native code. Pushing a native frame for it would mislabel the frame.
    DEBUG_PRINT("morestack: caller is not native code (unwinder %d)", unwinder);
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  err = push_native(
    state,
    &record->trace,
    state->text_section_id,
    state->text_section_offset,
    /*return_address=*/true);
  if (err != ERR_OK) {
    return err;
  }

#if defined(__aarch64__)
  // The return address never reached the stack; morestack saved it into gobuf.lr.
  // Calls do not push, so state->sp is already the caller's.
  u64 lr_off = offs->sched_lr_off;
  if (lr_off > max_off) {
    DEBUG_PRINT("morestack: unusable g offsets");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  state->pc = *((u64 *)(scratch + lr_off));
#else
  // The call pushed the return address, and gobuf.sp points at it.
  if (bpf_probe_read_user(&state->pc, sizeof(state->pc), (void *)state->sp)) {
    DEBUG_PRINT("morestack: failed to read caller return address");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  state->sp += sizeof(u64);
#endif
  // state->fp is gobuf.bp, which already is this frame's frame pointer.
  unwinder_mark_nonleaf_frame(state);
  DEBUG_PRINT("morestack: caller sp 0x%lx, pc 0x%lx", state->sp, state->pc);
  return ERR_OK;
}

#if defined(__aarch64__)

// go_asmcgocall_is_nosave mirrors the nosave tests in runtime.asmcgocall
// https://github.com/golang/go/blob/339c903a75c3fe936fb4ed6c355d15e6081d6af3/src/runtime/asm_arm64.s#L960
//
// The FP chain is valid on the nosave path.
// Returns true if the caller should unwind with a frame pointer.
static inline EBPF_INLINE bool go_asmcgocall_is_nosave(const GoRuntimeCtx *ctx)
{
  // CBZ g, nosave
  // https://github.com/golang/go/blob/cc85462b3d23193e4861813ea85e254cfe372403/src/runtime/asm_arm64.s#L939
  if (!ctx->g) {
    DEBUG_PRINT("asmcgocall: fp fallback (nosave g==nil)");
    return true;
  }

  // MOVD	m_gsignal(R8), R3
  // CMP R3, g
  // https://github.com/golang/go/blob/339c903a75c3fe936fb4ed6c355d15e6081d6af3/src/runtime/asm_arm64.s#L974
  if (ctx->g == ctx->m_gsignal) {
    DEBUG_PRINT("asmcgocall: fp fallback (nosave g==m.gsignal)");
    return true;
  }

  // MOVD	m_g0(R8), R3
  // CMP	R3, g
  // https://github.com/golang/go/blob/339c903a75c3fe936fb4ed6c355d15e6081d6af3/src/runtime/asm_arm64.s#L977
  if (ctx->g == ctx->m_g0) {
    // Post-gosave also has g==m.g0 when gosave_systemstack_switch switched tls to m.g0.
    // curg!=g distinguishes it from asm nosave.
    if (ctx->m_curg != 0 && ctx->m_curg != ctx->g) {
      DEBUG_PRINT("asmcgocall: post-gosave (g==m.g0, curg is user g)");
      return false;
    }
    DEBUG_PRINT("asmcgocall: fp fallback (nosave g==m.g0)");
    return true;
  }
  return false;
}

// go_unwind_asmcgocall recovers the caller frame when the unwinder is
// inside runtime.asmcgocall on aarch64.
static inline EBPF_INLINE ErrorCode go_unwind_asmcgocall(PerCPURecord *record, UnwindState *state)
{
  increment_metric(metricID_UnwindGoAsmcgocallAttempts);

  GoRuntimeOffsets *offs = &record->goOffsets;
  ErrorCode err          = go_validate_runtime_offsets(offs);
  if (err != ERR_OK) {
    increment_metric(metricID_UnwindGoAsmcgocallUnwindFailure);
    return err;
  }

  u8 *scratch      = (u8 *)record->goUnwindScratch.buf;
  GoRuntimeCtx ctx = {};

  err = go_runtime_load_ctx(offs, state, scratch, &ctx);
  // ctx.g == 0 is a valid nosave path handled in go_asmcgocall_is_nosave.
  if (err != ERR_OK && ctx.g) {
    goto unwind_failure_err;
  }

  if (go_asmcgocall_is_nosave(&ctx)) {
    goto unwind_fp;
  }

  if (!ctx.m_curg) {
    DEBUG_PRINT("asmcgocall: m.curg is nil");
    goto unwind_failure;
  }

  // asmcgocall does not call dropg, so m.curg keeps pointing at the user g for
  // the whole call. Only tls is switched to m.g0 after gosave_systemstack_switch.
  //
  // We are in the pre-gosave path so the fp chain is valid.
  // Safety guard to check that the running goroutine is the same as curg to avoid reading stale
  // data.
  if (ctx.g == ctx.m_curg) {
    DEBUG_PRINT("asmcgocall: fp fallback (pre-gosave g==curg)");
    goto unwind_fp;
  }

  // Post-gosave because g == m.g0 happens after gosave_systemstack_switch switched tls to m.g0.
  // The read is anchored at curg, so one read of the g prefix covers both the curg.m check
  // and g.sched.bp.
  const u32 max_off = sizeof(record->goUnwindScratch.buf) - sizeof(u64);
  u32 m_off         = offs->m_offset;
  u32 bp_off        = offs->sched_bp_off;
  if (m_off > max_off || bp_off > max_off) {
    DEBUG_PRINT("asmcgocall: unusable g offsets");
    goto unwind_failure;
  }
  if (bpf_probe_read_user(scratch, bp_off + sizeof(u64), (void *)ctx.m_curg)) {
    DEBUG_PRINT("asmcgocall: failed to read curg gobuf");
    goto unwind_failure;
  }

  u64 curg_m = *((u64 *)(scratch + m_off));
  // Safety guard to ensure m.curg still point at a g bound to this m before we trust gobuf.
  if (curg_m != ctx.m) {
    DEBUG_PRINT("asmcgocall: stale curg (curg.m != m)");
    goto unwind_failure;
  }

  u64 saved_bp = *((u64 *)(scratch + bp_off));
  if (!saved_bp) {
    DEBUG_PRINT("asmcgocall: gobuf bp not populated");
    goto unwind_failure;
  }

  state->fp  = saved_bp;
  state->lr  = 0;
  state->r28 = ctx.m_curg;
  // asmcgocall PC is a marker. unwind one frame to the caller.
unwind_fp:
  if (!unwinder_unwind_frame_pointer(state)) {
    DEBUG_PRINT("asmcgocall: fp unwind failed");
    goto unwind_failure;
  }
  increment_metric(metricID_UnwindGoAsmcgocallSuccess);
  return ERR_OK;
unwind_failure:
  err = ERR_GO_ASMCGOCALL_UNWIND_FAILURE;
unwind_failure_err:
  increment_metric(metricID_UnwindGoAsmcgocallUnwindFailure);
  return err;
}
#elif defined(__riscv)

// Go keeps no frame pointers on riscv64, so the functions of the Go runtime
// which switch stacks are unwound from what they save. The functions below
// return ERR_OK when the unwind state is that of the calling frame. With any
// other result the unwind state is unchanged, and the stack ends there.
//
// The code they unwind was compared for Go 1.19, 1.21 and 1.24 to 1.27. The
// stack deltas select them only for functions with the stack pointer changes
// of that code.

// go_unwind_systemstack_frame unwinds the frame of runtime.systemstack at sp:
// 8 bytes which hold its return address.
static inline EBPF_INLINE ErrorCode go_unwind_systemstack_frame(UnwindState *state, u64 sp)
{
  u64 pc;
  if (bpf_probe_read_user(&pc, sizeof(pc), (void *)sp) || !pc) {
    DEBUG_PRINT("go switch: failed to read the systemstack return address");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  state->pc = pc;
  state->sp = sp + sizeof(u64);
  unwinder_mark_nonleaf_frame(state);
  return ERR_OK;
}

// The encodings of addi sp, sp, -16: compressed (c.addi16sp) and of 4 bytes.
  #define INSN_C_ADDI_SP_M16 0x717d
  #define INSN_ADDI_SP_M16   0xff010113

// go_asmcgocall_frame_sp returns the address of the frame of runtime.asmcgocall in
// the part which has it, for UNWIND_COMMAND_GO_CGOFRAME without the Go runtime
// offsets. The frame is at the stack pointer, except at the last instruction of the
// part, which pushes the two words with addi sp, sp, -16: after a switch the stack
// pointer is g0.sched.sp there, and the word at it is a return address into
// runtime.mstart or runtime.cgocallback. From its fourth instruction, mv s0, sp, to
// the push, s0 is the stack pointer of the frame on every path: switched, on g0, on
// gsignal and without a g. gosave_systemstack_switch and save_g, which it calls in
// between, do not change s0. So the frame is taken at s0 at the push, if s0 is known:
// in the leaf frame and after a signal frame, where the link register is valid too.
// The push is the only instruction of the part with its encoding, which is
// compressed since Go 1.26 and of 4 bytes before. The code is read at the PC; if it
// cannot be, the frame is taken at the stack pointer.
static inline EBPF_INLINE u64 go_asmcgocall_frame_sp(const UnwindState *state)
{
  u32 insn = 0;
  if (state->lr_invalid || bpf_probe_read_user(&insn, sizeof(insn), (void *)state->pc)) {
    return state->sp;
  }
  if ((u16)insn == INSN_C_ADDI_SP_M16 || insn == INSN_ADDI_SP_M16) {
    return state->fp;
  }
  return state->sp;
}

// go_load_g_ctx reads the context of the g in s11 into ctx, as
// go_runtime_load_ctx, and checks that the g is one of its m: m.g0, m.curg or
// m.gsignal. The Go runtime keeps no other g in s11 in the code unwound here.
static inline EBPF_INLINE ErrorCode
go_load_g_ctx(GoRuntimeOffsets *offs, UnwindState *state, u8 *scratch, GoRuntimeCtx *ctx)
{
  ErrorCode err = go_runtime_load_ctx(offs, state, scratch, ctx);
  if (err != ERR_OK) {
    return err;
  }
  if (ctx->g != ctx->m_g0 && ctx->g != ctx->m_curg && ctx->g != ctx->m_gsignal) {
    DEBUG_PRINT("go switch: s11 is not a g of its m");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  return ERR_OK;
}

// go_unwind_g0_switch unwinds runtime.morestack, runtime.mcall and the parts of
// runtime.systemstack and runtime.asmcgocall which have their frame.
//
// All four switch to the g0 stack by loading g0.sched.sp, which does not change
// while the function they call there runs. morestack calls it after it pushed
// 8 bytes, mcall after it pushed 16 bytes of which the second word is the g it
// switched from, systemstack right there, and asmcgocall after it pushed 16
// bytes, which go_unwind_asmcgocall unwinds. That stack pointer tells that the
// switch was done, as nothing else on the g0 stack has it. The goroutine is
// m.curg, and its context is in g.sched: morestack saves the pc, sp and lr of
// the function which called it, mcall the pc and sp of its caller, and
// gosave_systemstack_switch the sp of systemstack and asmcgocall, whose frame
// of 8 bytes holds the return address. UNWIND_COMMAND_GO_SYSTEMSTACK is for
// that of systemstack, and UNWIND_COMMAND_GO_CGOFRAME for that of asmcgocall.
// asmcgocall of Go 1.27 runs on a thread without a g with s11 zero, and does
// not switch then.
// https://github.com/golang/go/blob/go1.26.0/src/runtime/asm_riscv64.s#L199-L246
// https://github.com/golang/go/blob/go1.26.0/src/runtime/asm_riscv64.s#L286-L324
// https://github.com/golang/go/blob/go1.26.0/src/runtime/asm_riscv64.s#L379-L401
// https://github.com/golang/go/blob/go1.26.0/src/runtime/asm_riscv64.s#L408-L418
//
// A function called by mcall or by morestack can leave the goroutine and run
// the scheduler. The stack ends then: m.curg is nil, or, for mcall, no longer
// the g which mcall switched from. morestack does not keep that g, so its
// frames are followed by those of another goroutine between the time the
// scheduler sets m.curg and the time it switches to that goroutine.
//
// mcall and morestack have no frame. They save g.sched first, and while s11
// is still the goroutine their caller is described by the link register. For
// morestack that is the caller of the function whose prologue called it, with
// the link register t0: that function is not reported then. Then they set s11
// to g0, and call save_g, which overwrites the link register with an address
// in their own code. From there on they are unwound from g.sched like after
// the switch, if its sp is the stack pointer, or for mcall the stack pointer
// is g0.sched.sp before the push.
static inline EBPF_INLINE ErrorCode
go_unwind_g0_switch(PerCPURecord *record, UnwindState *state, u32 command)
{
  GoRuntimeOffsets *offs = &record->goOffsets;
  ErrorCode err          = go_validate_runtime_offsets(offs);
  if (command == UNWIND_COMMAND_GO_CGOFRAME) {
    if (!state->s11 || err != ERR_OK) {
      // asmcgocall on a thread without a g, or in a process whose Go runtime
      // offsets are not known. Without them the switch cannot be seen.
      return go_unwind_systemstack_frame(state, go_asmcgocall_frame_sp(state));
    }
    command = UNWIND_COMMAND_GO_SYSTEMSTACK;
  }
  if (err != ERR_OK) {
    return err;
  }

  u8 *scratch      = (u8 *)record->goUnwindScratch.buf;
  GoRuntimeCtx ctx = {};

  // s11 is the goroutine before the switch and the g0 after it. Both have the same m.
  err = go_load_g_ctx(offs, state, scratch, &ctx);
  if (err != ERR_OK) {
    return err;
  }

  u64 g0_sp = 0;
  if (
    !ctx.m_g0 ||
    bpf_probe_read_user(&g0_sp, sizeof(g0_sp), (void *)(ctx.m_g0 + offs->sched_sp_off)) || !g0_sp) {
    DEBUG_PRINT("go switch: failed to read g0.sched.sp");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  u64 sp = state->sp;
  bool switched;
  switch (command) {
  case UNWIND_COMMAND_GO_MORESTACK: switched = sp == g0_sp || sp == g0_sp - 8; break;
  case UNWIND_COMMAND_GO_MCALL: switched = sp == g0_sp - 16; break;
  default: switched = sp == g0_sp; break;
  }

  if (!switched) {
    if (command == UNWIND_COMMAND_GO_SYSTEMSTACK) {
      // The frame is on the stack which the function was called on.
      return go_unwind_systemstack_frame(state, sp);
    }
    if (ctx.g != ctx.m_g0) {
      // mcall or morestack before s11 is set to g0: the link register is
      // the caller if this is the leaf frame.
      if (state->lr_invalid || !state->lr) {
        return ERR_GO_RUNTIME_LOAD_FAILURE;
      }
      state->pc = state->lr;
      unwinder_mark_nonleaf_frame(state);
      return ERR_OK;
    }
  }

  if (!ctx.m_curg) {
    DEBUG_PRINT("go switch: m.curg is nil");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  if (switched && command == UNWIND_COMMAND_GO_MCALL) {
    u64 old_g = 0;
    // mcall stores the old g after the push. Until then, which it can only be
    // in the leaf frame, the slot is stale, and m.curg is still that g.
    if (
      (bpf_probe_read_user(&old_g, sizeof(old_g), (void *)(sp + 8)) || old_g != ctx.m_curg) &&
      state->lr_invalid) {
      DEBUG_PRINT("go switch: m.curg is not the g which called mcall");
      return ERR_GO_RUNTIME_LOAD_FAILURE;
    }
  }

  // One read of the g prefix covers the curg.m check and the g.sched fields.
  // max_off is the highest offset a u64 can be read from.
  const u32 max_off = sizeof(record->goUnwindScratch.buf) - sizeof(u64);
  u32 m_off         = offs->m_offset;
  u32 sp_off        = offs->sched_sp_off;
  u32 pc_off        = offs->sched_pc_off;
  u32 lr_off        = offs->sched_lr_off;
  if (m_off > max_off || sp_off > max_off || pc_off > max_off || lr_off > max_off) {
    DEBUG_PRINT("go switch: unusable g offsets");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  if (bpf_probe_read_user(scratch, sizeof(record->goUnwindScratch.buf), (void *)ctx.m_curg)) {
    DEBUG_PRINT("go switch: failed to read curg gobuf");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  // Ensure that m.curg is still a g bound to this m before its gobuf is trusted.
  if (*((u64 *)(scratch + m_off)) != ctx.m) {
    DEBUG_PRINT("go switch: stale curg (curg.m != m)");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  u64 sched_sp = *((u64 *)(scratch + sp_off));
  u64 pc       = *((u64 *)(scratch + pc_off));
  u64 lr       = *((u64 *)(scratch + lr_off));
  if (!sched_sp || !pc) {
    DEBUG_PRINT("go switch: gobuf not populated");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  if (!switched && sp != sched_sp && sp != g0_sp) {
    // mcall or morestack after s11 was set to g0, and g.sched is not the one
    // they saved for this call.
    DEBUG_PRINT("go switch: g.sched is not that of this call");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  if (command == UNWIND_COMMAND_GO_SYSTEMSTACK) {
    // gobuf.pc is an address in runtime.systemstack_switch, and not a caller.
    err = go_unwind_systemstack_frame(state, sched_sp);
    if (err == ERR_OK) {
      state->s11 = ctx.m_curg;
    }
    return err;
  }

  state->pc  = pc;
  state->sp  = sched_sp;
  state->s11 = ctx.m_curg;
  unwinder_mark_nonleaf_frame(state);
  if (command == UNWIND_COMMAND_GO_MORESTACK) {
    // The function which called morestack is in its prologue: it has no
    // frame, and its return address is the link register morestack saved.
    state->lr         = lr;
    state->lr_invalid = false;
  }
  DEBUG_PRINT("go switch: caller sp 0x%lx, pc 0x%lx", state->sp, state->pc);
  return ERR_OK;
}

// go_unwind_asmcgocall unwinds the part of runtime.asmcgocall which runs after
// it pushed two words on the stack it calls the C function on. That is the g0
// stack, or the stack it was called on if that is the g0 or the gsignal stack
// or the thread has no g. The first word is the g it was called on. The second
// is the depth of its stack pointer below the top of the stack of that g, or
// the stack pointer itself without a g. Its frame of 8 bytes at that stack
// pointer holds its return address.
// https://github.com/golang/go/blob/go1.26.0/src/runtime/asm_riscv64.s#L433-L475
// The path without a g is new in Go 1.27.
//
// The words are stored after the push, so at first the slots hold those of an
// earlier call. They are used only if they give the frame of this call: right
// above them if the stacks were not switched, and else, as only m.curg
// switches, the stack pointer which gosave_systemstack_switch saved in its
// g.sched. If they do not, the stacks were switched if s11 is g0 and the
// stack pointer is 16 bytes below g0.sched.sp, and the frame is the one in
// g.sched of m.curg. Without a switch the stack pointer is lower on g0: the
// frame of asmcgocall is below the arguments its caller passes on the stack,
// and that caller runs below g0.sched.sp.
//
// After the C function returned, asmcgocall loads the stack pointer of its
// frame before it removes the frame. On a goroutine, which is in s11 again
// then, that stack pointer is the one in its g.sched.
//
// This differs from arm64, where the saved frame pointer of the goroutine is
// read from g.sched and the frame pointer chain is followed from there.
static inline EBPF_INLINE ErrorCode go_unwind_asmcgocall(PerCPURecord *record, UnwindState *state)
{
  increment_metric(metricID_UnwindGoAsmcgocallAttempts);

  GoRuntimeOffsets *offs = &record->goOffsets;
  u8 *scratch            = (u8 *)record->goUnwindScratch.buf;
  GoRuntimeCtx ctx       = {};
  const u64 g_register   = state->s11;
  // Without a switch of stacks the two words are right below the frame.
  const u64 frame_sp     = state->sp + 2 * sizeof(u64);
  u64 pc, sp, sched_sp;
  ErrorCode err = go_validate_runtime_offsets(offs);
  if (err != ERR_OK) {
    goto unwind_failure;
  }

  u64 saved[2];
  if (bpf_probe_read_user(saved, sizeof(saved), (void *)state->sp)) {
    DEBUG_PRINT("asmcgocall: failed to read the saved g and stack depth");
    goto unwind_failure;
  }

  if (!saved[0]) {
    // A thread without a g: the second word is the stack pointer of the frame.
    sp = saved[1];
    if (sp != frame_sp) {
      DEBUG_PRINT("asmcgocall: the saved stack pointer is not that of the frame");
      goto restored;
    }
    goto frame;
  }

  // The C code may have changed s11, and the frames above are those of the saved g.
  state->s11 = saved[0];
  if (go_load_g_ctx(offs, state, scratch, &ctx) != ERR_OK) {
    DEBUG_PRINT("asmcgocall: the saved g is not a g of its m");
    goto restored;
  }
  // g.stack is the first field of g: its lo and hi.
  u64 stack[2];
  if (bpf_probe_read_user(stack, sizeof(stack), (void *)ctx.g)) {
    goto restored;
  }
  sp = stack[1] - saved[1];
  if (sp < stack[0] || sp >= stack[1]) {
    DEBUG_PRINT("asmcgocall: the saved stack depth is not in the stack of the saved g");
    goto restored;
  }
  if (sp == frame_sp) {
    goto frame;
  }
  if (
    ctx.g != ctx.m_curg ||
    bpf_probe_read_user(&sched_sp, sizeof(sched_sp), (void *)(ctx.g + offs->sched_sp_off)) ||
    sched_sp != sp) {
    DEBUG_PRINT("asmcgocall: the saved words are not those of this call");
    goto restored;
  }
  goto frame;

restored:
  state->s11 = g_register;
  if (go_load_g_ctx(offs, state, scratch, &ctx) != ERR_OK) {
    goto unwind_failure;
  }
  if (ctx.g == ctx.m_curg) {
    // The stack pointer may be the frame again, on the stack of m.curg.
    if (
      bpf_probe_read_user(&sched_sp, sizeof(sched_sp), (void *)(ctx.g + offs->sched_sp_off)) ||
      sched_sp != state->sp) {
      goto unwind_failure;
    }
    sp = state->sp;
    goto frame;
  }
  // Switched to the g0 stack, and the words are not stored yet.
  u64 g0_sp;
  if (
    ctx.g != ctx.m_g0 || !ctx.m_curg ||
    bpf_probe_read_user(&g0_sp, sizeof(g0_sp), (void *)(ctx.g + offs->sched_sp_off)) ||
    state->sp + 2 * sizeof(u64) != g0_sp ||
    bpf_probe_read_user(&sp, sizeof(sp), (void *)(ctx.m_curg + offs->sched_sp_off)) || !sp) {
    DEBUG_PRINT("asmcgocall: not switched, or the frame is not known");
    goto unwind_failure;
  }
  state->s11 = ctx.m_curg;

frame:
  if (bpf_probe_read_user(&pc, sizeof(pc), (void *)sp) || !pc) {
    DEBUG_PRINT("asmcgocall: failed to read the return address");
    goto unwind_failure;
  }
  state->pc = pc;
  state->sp = sp + sizeof(u64);
  unwinder_mark_nonleaf_frame(state);
  increment_metric(metricID_UnwindGoAsmcgocallSuccess);
  return ERR_OK;

unwind_failure:
  state->s11 = g_register;
  increment_metric(metricID_UnwindGoAsmcgocallUnwindFailure);
  return ERR_GO_ASMCGOCALL_UNWIND_FAILURE;
}

// go_unwind_vdsocall unwinds runtime.nanotime1 and runtime.walltime from the
// setup of their frame of 48 bytes to its removal, but not the system call
// which they make without a vDSO, whose frame is at the stack pointer. They
// call the vDSO on the g0 stack if they were called on a goroutine, and on the
// stack they were called on otherwise. Before they load the g0 stack pointer
// they keep their own stack pointer in s2 until the end. Their frame holds
// their return address. They do not change g.
// https://github.com/golang/go/blob/go1.26.0/src/runtime/sys_linux_riscv64.s#L202-L271
// https://github.com/golang/go/blob/go1.26.0/src/runtime/sys_linux_riscv64.s#L274-L348
//
// UNWIND_COMMAND_GO_VDSOSETUP is for the code before the push of 24 bytes for
// the call of the vDSO. The frame is at s2 once they loaded the g0 stack
// pointer, which they do only if g is m.curg: then the stack pointer is
// g0.sched.sp. Before, and if g is another g of its m, the frame is at the
// stack pointer, also where that is out of the bounds g.stack has for g0, and
// s2 may be stale.
// UNWIND_COMMAND_GO_VDSOCALL is for the rest: the frame is at s2.
//
// s2 is not restored when the frames of the vDSO are unwound. It is used only
// if it is an address in the stack of g, which must be a g of its m.
//
// Without the Go runtime offsets of the process g is not checked against its
// m, and the load of the g0 stack pointer cannot be seen. g.stack needs no
// offset: it is the first field of g. The frame of the setup is then taken at
// the stack pointer only if that is in the stack of g.
static inline EBPF_INLINE ErrorCode
go_unwind_vdsocall(PerCPURecord *record, UnwindState *state, u32 command)
{
  GoRuntimeOffsets *offs = &record->goOffsets;
  const bool have_offs   = go_validate_runtime_offsets(offs) == ERR_OK;
  bool at_s2             = command != UNWIND_COMMAND_GO_VDSOSETUP;
  u64 g                  = state->s11;
  if (have_offs) {
    GoRuntimeCtx ctx = {};
    ErrorCode err    = go_load_g_ctx(offs, state, (u8 *)record->goUnwindScratch.buf, &ctx);
    if (err != ERR_OK) {
      return err;
    }
    g = ctx.g;
    if (!at_s2 && ctx.g == ctx.m_curg) {
      u64 g0_sp = 0;
      if (
        !ctx.m_g0 ||
        bpf_probe_read_user(&g0_sp, sizeof(g0_sp), (void *)(ctx.m_g0 + offs->sched_sp_off))) {
        DEBUG_PRINT("vdsocall: failed to read g0.sched.sp");
        return ERR_GO_RUNTIME_LOAD_FAILURE;
      }
      at_s2 = state->sp == g0_sp;
    }
  }

  // g.stack is the first field of g: its lo and hi.
  u64 stack[2];
  if (!g || bpf_probe_read_user(stack, sizeof(stack), (void *)g)) {
    DEBUG_PRINT("vdsocall: failed to read g.stack");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }

  u64 pc, sp = state->sp;
  if (at_s2) {
    sp = state->s2;
    if (sp < stack[0] || sp >= stack[1] || (sp & 7)) {
      DEBUG_PRINT("vdsocall: s2 is not in the stack of g");
      return ERR_GO_RUNTIME_LOAD_FAILURE;
    }
  } else if (!have_offs && (sp < stack[0] || sp >= stack[1])) {
    DEBUG_PRINT("vdsocall: the stack pointer is not in the stack of g");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  if (bpf_probe_read_user(&pc, sizeof(pc), (void *)sp) || !pc) {
    DEBUG_PRINT("vdsocall: failed to read the return address");
    return ERR_GO_RUNTIME_LOAD_FAILURE;
  }
  state->pc = pc;
  state->sp = sp + 48;
  unwinder_mark_nonleaf_frame(state);
  return ERR_OK;
}
#endif
