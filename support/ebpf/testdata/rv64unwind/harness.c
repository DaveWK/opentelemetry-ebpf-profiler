// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Tests of the riscv64 code of the eBPF unwinder which follows the stack switches of
// the Go runtime (go_runtime.h), and which takes the leaf frame of a task in a
// system call (tracemgmt.h). The eBPF C is built for riscv64 in the test mode of
// tools/coredump, without a C library, and run by TestRiscv64EBPFUnwinders in
// support/rv64unwind_test.go. Each case prints a line which starts with PASS or FAIL.
// With any argument the debug output of the eBPF code is printed as well.
//
// User memory is a set of mock regions laid out as the Go 1.27 runtime lays out g and
// m on riscv64. The program counters are those of the runtime functions in a Go 1.27
// program, which mostly only name the instruction a case is at. Of the code of the Go
// runtime only the start of runtime.asmcgocall is mapped: the unwinder reads the
// instruction there.

#define TESTING_COREDUMP
#include "types.h"

#include "rt.h"

struct cgo_ctx {
  u64 id, tp_base;
  int ret, debug;
};

struct cgo_ctx *__cgo_ctx;
static int verbose;

void bpf_log(const char *fmt, ...)
{
  if (!verbose) {
    return;
  }
  va_list va;
  va_start(va, fmt);
  rt_printf("    bpf: ");
  rt_vprintf(fmt, va);
  rt_printf("\n");
  va_end(va);
}

// hotspot_tracer.ebpf.c is not part of the riscv64 tracer.
#include "../../beam_tracer.ebpf.c"
#include "../../dotnet_tracer.ebpf.c"
#include "../../interpreter_dispatcher.ebpf.c"
#include "../../luajit_tracer.ebpf.c"
#include "../../native_stack_trace.ebpf.c"
#include "../../perl_tracer.ebpf.c"
#include "../../php_tracer.ebpf.c"
#include "../../python_tracer.ebpf.c"
#include "../../ruby_tracer.ebpf.c"
#include "../../system_config.ebpf.c"
#include "../../v8_tracer.ebpf.c"

// BPF helper stubs.
int bpf_tail_call(UNUSED void *ctx, UNUSED void *map, UNUSED int index)
{
  return -1;
}
u64 bpf_ktime_get_ns(void)
{
  return 0;
}
u64 bpf_ktime_get_boot_ns(void)
{
  return 0;
}
int bpf_get_current_comm(UNUSED void *buf, UNUSED int sz)
{
  return -1;
}
long bpf_perf_event_output(
  UNUSED void *ctx, UNUSED void *map, UNUSED u64 flags, UNUSED void *data, UNUSED u64 size)
{
  return -1;
}
long bpf_ringbuf_output(UNUSED void *ringbuf, UNUSED void *data, UNUSED u64 size, UNUSED u64 flags)
{
  return -1;
}

// Every map lookup finds this zeroed value: the metrics are counted there.
static u64 map_value[512];
void *__bpf_map_lookup_elem(UNUSED u64 id, UNUSED void *map, UNUSED const void *key)
{
  return map_value;
}

// Mock user memory: regions of the mock address space backed by an arena.
struct region {
  u64 addr;
  u64 size;
  u8 *buf;
};
static struct region regions[16];
static int nregions;
static u8 arena[1 << 20] __attribute__((aligned(16)));
static u64 arena_used;

static void fail_setup(const char *what, u64 addr)
{
  rt_printf("FAIL harness: %s %#lx\n", what, (unsigned long)addr);
  rt_exit(2);
}

static void region(u64 addr, u64 size)
{
  if (
    nregions == (int)(sizeof(regions) / sizeof(regions[0])) || size > sizeof(arena) - arena_used) {
    fail_setup("no room for the region at", addr);
  }
  struct region *r = &regions[nregions++];
  r->addr          = addr;
  r->size          = size;
  r->buf           = arena + arena_used;
  arena_used += (size + 15) & ~15UL;
  memset(r->buf, 0, size);
}

static void reset_memory(void)
{
  nregions   = 0;
  arena_used = 0;
}

static struct region *find_region(u64 addr, u64 sz)
{
  for (int i = 0; i < nregions; i++) {
    struct region *r = &regions[i];
    if (addr >= r->addr && addr + sz <= r->addr + r->size) {
      return r;
    }
  }
  return NULL;
}

long __bpf_probe_read_user(UNUSED u64 id, void *buf, u32 sz, const void *ptr)
{
  struct region *r = find_region((u64)ptr, sz);
  if (!r) {
    memset(buf, 0, sz);
    return -14; // -EFAULT
  }
  memcpy(buf, r->buf + ((u64)ptr - r->addr), sz);
  return 0;
}

long __bpf_probe_read_user_with_test_fault(u64 id, void *buf, u32 sz, const void *ptr)
{
  return __bpf_probe_read_user(id, buf, sz, ptr);
}

static void poke_bytes(u64 addr, const void *val, u32 sz)
{
  struct region *r = find_region(addr, sz);
  if (!r) {
    fail_setup("poke outside the regions at", addr);
  }
  memcpy(r->buf + (addr - r->addr), val, sz);
}

static void poke(u64 addr, u64 val)
{
  poke_bytes(addr, &val, sizeof(val));
}

// The layout of Go 1.27 on riscv64: g.stack at 0, g.m at 0x30, g.sched at 0x38
// (sp, pc at 0x40, lr at 0x58); m.g0 at 0, m.gsignal at 0x48, m.curg at 0xb8.
enum {
  G_M        = 0x30,
  G_SCHED_SP = 0x38,
  G_SCHED_PC = 0x40,
  G_SCHED_LR = 0x58,
  M_G0       = 0x00,
  M_GSIGNAL  = 0x48,
  M_CURG     = 0xb8,
};

#define M      0x100000UL
#define G0     0x200000UL
#define GC     0x210000UL // m.curg
#define GS     0x220000UL // m.gsignal
#define GX     0x230000UL // a g which is not one of its m
#define STK_LO 0x400000UL // the stack of GC and GX
#define STK_HI 0x410000UL
#define G0_LO  0x500000UL // the stack of g0
#define G0_HI  0x510000UL
#define G0_SP  0x50f000UL // g0.sched.sp
#define GS_LO  0x600000UL // the stack of gsignal
#define GS_HI  0x608000UL

#define ASMCGOCALL 0x6ff18UL // runtime.asmcgocall

// The code of runtime.asmcgocall of Go 1.27 up to the push of its two words, in
// halfwords.
static const u16 asmcgocall_code[] = {
  0x3c23, 0xfe11, // sd ra, -8(sp)
  0x1161,         // addi sp, sp, -8
  0xe006,         // sd ra, 0(sp): the part with the frame starts here
  0x65c2,         // ld a1, 16(sp)
  0x6562,         // ld a0, 24(sp)
  0x840a,         // mv s0, sp
  0x84ee,         // mv s1, s11
  0x8963, 0x040d, // beqz s11, ASMCGOCALL + 0x62
  0xb303, 0x030d, // ld t1, 48(s11)
  0x3383, 0x0483, // ld t2, 72(t1)
  0x8d63, 0x01b3, // beq t2, s11, ASMCGOCALL + 0x36
  0x3383, 0x0003, // ld t2, 0(t1)
  0x8963, 0x01b3, // beq t2, s11, ASMCGOCALL + 0x36
  0xf0ef, 0xc99f, // jal gosave_systemstack_switch
  0x8d9e,         // mv s11, t2
  0x20ef, 0x2920, // jal runtime.save_g
  0xb103, 0x038d, // ld sp, 56(s11)
  0x717d,         // addi sp, sp, -16: the last instruction of the part
  0xe026,         // sd s1, 0(sp)
};

static PerCPURecord record;
static struct cgo_ctx cgoctx;

static void setup(void)
{
  reset_memory();
  region(M, 0x400);
  region(G0, 0x200);
  region(GC, 0x200);
  region(GS, 0x200);
  region(GX, 0x200);
  region(STK_LO, STK_HI - STK_LO);
  region(G0_LO, G0_HI - G0_LO);
  region(GS_LO, GS_HI - GS_LO);
  region(ASMCGOCALL, sizeof(asmcgocall_code));
  poke_bytes(ASMCGOCALL, asmcgocall_code, sizeof(asmcgocall_code));
  poke(M + M_G0, G0);
  poke(M + M_GSIGNAL, GS);
  poke(M + M_CURG, GC);
  const u64 gs[][3] = {
    {G0, G0_LO, G0_HI}, {GC, STK_LO, STK_HI}, {GS, GS_LO, GS_HI}, {GX, STK_LO, STK_HI}};
  for (unsigned i = 0; i < sizeof(gs) / sizeof(gs[0]); i++) {
    poke(gs[i][0], gs[i][1]);
    poke(gs[i][0] + 8, gs[i][2]);
    poke(gs[i][0] + G_M, M);
  }
  poke(G0 + G_SCHED_SP, G0_SP);

  memset(&record, 0, sizeof(record));
  GoRuntimeOffsets *o = &record.goOffsets;
  o->m_offset         = G_M;
  o->m_gsignal        = M_GSIGNAL;
  o->curg             = M_CURG;
  o->sched_sp_off     = G_SCHED_SP;
  o->sched_pc_off     = G_SCHED_PC;
  o->sched_lr_off     = G_SCHED_LR;
  o->sched_bp_off     = 0x70;
  cgoctx.id           = 1;
  __cgo_ctx           = &cgoctx;
}

static int failures, tests;

// expect checks the result of an unwind: ok with pc, sp and s11, or not ok with the
// state unchanged.
static void expect(
  const char *name,
  ErrorCode err,
  const UnwindState *st,
  const UnwindState *before,
  int ok,
  u64 pc,
  u64 sp,
  u64 s11)
{
  tests++;
  int pass;
  if (ok) {
    pass = err == ERR_OK && st->pc == pc && st->sp == sp && st->s11 == s11;
  } else {
    pass = err != ERR_OK && st->pc == before->pc && st->sp == before->sp &&
           st->s11 == before->s11 && st->lr == before->lr;
  }
  rt_printf(
    "%s %s: err %d pc %#lx sp %#lx s11 %#lx lr %#lx",
    pass ? "PASS" : "FAIL",
    name,
    (int)err,
    (unsigned long)st->pc,
    (unsigned long)st->sp,
    (unsigned long)st->s11,
    (unsigned long)st->lr);
  if (ok) {
    rt_printf(
      " (want pc %#lx sp %#lx s11 %#lx)\n",
      (unsigned long)pc,
      (unsigned long)sp,
      (unsigned long)s11);
  } else {
    rt_printf(" (want a failure, state unchanged)\n");
  }
  failures += !pass;
}

static UnwindState leaf(u64 pc, u64 sp, u64 lr, u64 s11)
{
  UnwindState st = {};
  st.pc          = pc;
  st.sp          = sp;
  st.lr          = lr;
  st.s11         = s11;
  st.lr_invalid  = false;
  return st;
}

#define RUN_SWITCH(name, cmd, st, ok, pc, sp, s11)                                                 \
  do {                                                                                             \
    UnwindState before_ = st;                                                                      \
    ErrorCode e_        = go_unwind_g0_switch(&record, &st, cmd);                                  \
    expect(name, e_, &st, &before_, ok, pc, sp, s11);                                              \
  } while (0)

#define RUN_CGO(name, st, ok, pc, sp, s11)                                                         \
  do {                                                                                             \
    UnwindState before_ = st;                                                                      \
    ErrorCode e_        = go_unwind_asmcgocall(&record, &st);                                      \
    expect(name, e_, &st, &before_, ok, pc, sp, s11);                                              \
  } while (0)

#define RUN_VDSO(name, cmd, st, ok, pc, sp, s11)                                                   \
  do {                                                                                             \
    UnwindState before_ = st;                                                                      \
    ErrorCode e_        = go_unwind_vdsocall(&record, &st, cmd);                                   \
    expect(name, e_, &st, &before_, ok, pc, sp, s11);                                              \
  } while (0)

#define MCALL     0x6fed8UL  // runtime.mcall
#define MORESTACK 0x6fe50UL  // runtime.morestack
#define CALLER    0x123450UL // the pc mcall or morestack was called from
#define CALLER_LR 0x123990UL
#define USER_SP   0x40f100UL

// runtime.mcall and runtime.morestack.
static void test_mcall_morestack(void)
{
  UnwindState st;

  // From the return of the call of save_g to the load of the g0 stack pointer, s11
  // is g0, sp the stack pointer of the goroutine, and the link register points into
  // mcall.
  setup();
  poke(GC + G_SCHED_SP, USER_SP);
  poke(GC + G_SCHED_PC, CALLER);
  st = leaf(MCALL + 0x1c, USER_SP, MCALL + 0x1c, G0);
  RUN_SWITCH("mcall after save_g", UNWIND_COMMAND_GO_MCALL, st, 1, CALLER, USER_SP, GC);

  // The same in a frame below save_g: the link register is not valid.
  st            = leaf(MCALL + 0x1c, USER_SP, 0, G0);
  st.lr_invalid = true;
  RUN_SWITCH("mcall calling save_g", UNWIND_COMMAND_GO_MCALL, st, 1, CALLER, USER_SP, GC);

  // mcall has loaded the g0 stack pointer and not pushed yet.
  st = leaf(MCALL + 0x2c, G0_SP, MCALL + 0x1c, G0);
  RUN_SWITCH("mcall at the g0 sp", UNWIND_COMMAND_GO_MCALL, st, 1, CALLER, USER_SP, GC);

  // Before the switch of g the link register is the caller.
  st = leaf(MCALL + 0x10, USER_SP, CALLER, GC);
  RUN_SWITCH("mcall before the g switch", UNWIND_COMMAND_GO_MCALL, st, 1, CALLER, USER_SP, GC);

  // Switched: the pushed old g is m.curg.
  poke(G0_SP - 8, GC);
  st            = leaf(0x777000, G0_SP - 16, 0, G0);
  st.lr_invalid = true;
  RUN_SWITCH("mcall switched", UNWIND_COMMAND_GO_MCALL, st, 1, CALLER, USER_SP, GC);

  // s11 is g0, but curg.sched is not the one of this mcall: a stale sp.
  poke(GC + G_SCHED_SP, USER_SP + 0x100);
  st = leaf(MCALL + 0x1c, USER_SP, MCALL + 0x1c, G0);
  RUN_SWITCH("mcall with a stale g.sched", UNWIND_COMMAND_GO_MCALL, st, 0, 0, 0, 0);

  // morestack: s11 is g0 after save_g, sp is still that of the function which called
  // it in its prologue, and g.sched holds its pc, sp and lr.
  setup();
  poke(GC + G_SCHED_SP, USER_SP);
  poke(GC + G_SCHED_PC, CALLER);
  poke(GC + G_SCHED_LR, CALLER_LR);
  st = leaf(MORESTACK + 0x44, USER_SP, MORESTACK + 0x44, G0);
  RUN_SWITCH("morestack after save_g", UNWIND_COMMAND_GO_MORESTACK, st, 1, CALLER, USER_SP, GC);
  tests++;
  if (st.lr != CALLER_LR || st.lr_invalid) {
    rt_printf("FAIL morestack after save_g, lr: lr %#lx\n", (unsigned long)st.lr);
    failures++;
  } else {
    rt_printf("PASS morestack after save_g, lr: lr %#lx\n", (unsigned long)st.lr);
  }
  st = leaf(MORESTACK + 0x10, USER_SP, CALLER_LR, GC);
  RUN_SWITCH(
    "morestack before the g switch", UNWIND_COMMAND_GO_MORESTACK, st, 1, CALLER_LR, USER_SP, GC);

  // s11 is a g which its m does not know.
  setup();
  poke(GX + G_SCHED_SP, USER_SP);
  st = leaf(MCALL + 0x10, USER_SP, CALLER, GX);
  RUN_SWITCH("mcall with a stray g", UNWIND_COMMAND_GO_MCALL, st, 0, 0, 0, 0);
  poke(USER_SP, CALLER);
  st = leaf(0x777000, USER_SP, CALLER, GX);
  RUN_SWITCH("systemstack with a stray g", UNWIND_COMMAND_GO_SYSTEMSTACK, st, 0, 0, 0, 0);

  // A stale curg.sched whose sp is the stack pointer while s11 is g0, but whose pc is
  // not the caller of mcall: only possible if s11 is g0 and sp is a stale sched.sp out
  // of the code which runs with them. Accepted by design.
  setup();
  poke(GC + G_SCHED_SP, USER_SP);
  poke(GC + G_SCHED_PC, 0xdead00);
  st = leaf(MCALL + 0x28, USER_SP, MCALL + 0x1c, G0);
  RUN_SWITCH(
    "mcall with a stale g.sched of the same sp (accepted)",
    UNWIND_COMMAND_GO_MCALL,
    st,
    1,
    0xdead00,
    USER_SP,
    GC);

  // g0.sched.sp equal to curg.sched.sp, which the runtime does not do.
  setup();
  poke(G0 + G_SCHED_SP, USER_SP);
  poke(GC + G_SCHED_SP, USER_SP);
  poke(GC + G_SCHED_PC, CALLER);
  st = leaf(MCALL + 0x1c, USER_SP, MCALL + 0x1c, G0);
  RUN_SWITCH(
    "mcall with g0.sched.sp equal to curg.sched.sp",
    UNWIND_COMMAND_GO_MCALL,
    st,
    1,
    CALLER,
    USER_SP,
    GC);

  // After the push, before the old g is stored: the slot holds another g, and
  // m.curg is still the g which called mcall.
  setup();
  poke(GC + G_SCHED_SP, USER_SP);
  poke(GC + G_SCHED_PC, CALLER);
  poke(G0_SP - 8, GX);
  st = leaf(MCALL + 0x2e, G0_SP - 16, MCALL + 0x1c, G0);
  RUN_SWITCH(
    "mcall after the push, stale old g", UNWIND_COMMAND_GO_MCALL, st, 1, CALLER, USER_SP, GC);
  // Not in the leaf frame the old g is stored: the function called by mcall
  // switched m.curg to another g.
  st            = leaf(0x6ff0e, G0_SP - 16, 0, G0);
  st.lr_invalid = true;
  RUN_SWITCH("mcall switched, m.curg is another g", UNWIND_COMMAND_GO_MCALL, st, 0, 0, 0, 0);

  // zero s11.
  setup();
  st = leaf(MCALL + 0x10, USER_SP, CALLER, 0);
  RUN_SWITCH("mcall with s11 zero", UNWIND_COMMAND_GO_MCALL, st, 0, 0, 0, 0);
  st = leaf(MORESTACK + 0x10, USER_SP, CALLER, 0);
  RUN_SWITCH("morestack with s11 zero", UNWIND_COMMAND_GO_MORESTACK, st, 0, 0, 0, 0);
}

#define CGO_RA   0x765430UL // the return address of asmcgocall
#define FRAME_SP 0x40e000UL // the frame of asmcgocall on the goroutine stack

// runtime.asmcgocall after it pushed the two words.
static void test_asmcgocall(void)
{
  UnwindState st;

  // Switched to the g0 stack: the g and the depth are pushed, and curg.sched.sp is
  // the frame which gosave_systemstack_switch saved.
  setup();
  poke(FRAME_SP, CGO_RA);
  poke(GC + G_SCHED_SP, FRAME_SP);
  poke(G0_SP - 16, GC);
  poke(G0_SP - 8, STK_HI - FRAME_SP);
  st = leaf(0x6ff5a, G0_SP - 16, 0, G0);
  RUN_CGO("asmcgocall switched", st, 1, CGO_RA, FRAME_SP + 8, GC);

  // The words are not stored yet, and the slots hold those of an earlier call of the
  // same g with another depth.
  poke(G0_SP - 8, STK_HI - (FRAME_SP - 0x200));
  poke(FRAME_SP - 0x200, 0x999990);
  st = leaf(0x6ff50, G0_SP - 16, 0, G0);
  RUN_CGO("asmcgocall switched, stale slots of another depth", st, 1, CGO_RA, FRAME_SP + 8, GC);

  // The words are not stored yet, and the slots are empty.
  setup();
  poke(GC + G_SCHED_SP, FRAME_SP);
  poke(FRAME_SP, CGO_RA);
  st = leaf(0x6ff50, G0_SP - 16, 0, G0);
  RUN_CGO("asmcgocall switched, empty slots", st, 1, CGO_RA, FRAME_SP + 8, GC);
  // The same without m.curg, which the runtime does not do.
  poke(M + M_CURG, 0);
  st = leaf(0x6ff50, G0_SP - 16, 0, G0);
  RUN_CGO("asmcgocall switched, empty slots, no m.curg", st, 0, 0, 0, 0);
  // On g0 without a switch, the stack pointer below g0.sched.sp.
  poke(M + M_CURG, GC);
  st = leaf(0x6ff50, G0_SP - 0x100, 0, G0);
  RUN_CGO("asmcgocall on g0, empty slots", st, 0, 0, 0, 0);

  // Not switched, on g0: the words are right below the frame.
  setup();
  u64 sp = G0_LO + 0x800;
  poke(sp + 16, CGO_RA);
  poke(sp, G0);
  poke(sp + 8, G0_HI - (sp + 16));
  st = leaf(0x6ff5a, sp, 0, G0);
  RUN_CGO("asmcgocall on g0", st, 1, CGO_RA, sp + 24, G0);

  // Go 1.27 without a g: the second word is the stack pointer of the frame.
  setup();
  poke(sp + 16, CGO_RA);
  poke(sp, 0);
  poke(sp + 8, sp + 16);
  st = leaf(0x6ff86, sp, 0, 0);
  RUN_CGO("asmcgocall without a g", st, 1, CGO_RA, sp + 24, 0);

  // A zero g and a stack pointer far from the slots.
  poke(sp + 8, STK_LO + 0x100);
  poke(STK_LO + 0x100, 0x999990);
  st = leaf(0x6ff82, sp, 0, 0);
  RUN_CGO("asmcgocall without a g, far sp", st, 0, 0, 0, 0);

  // After the stack pointer is restored, sp is the frame.
  setup();
  poke(FRAME_SP, CGO_RA);
  poke(GC + G_SCHED_SP, FRAME_SP);
  st = leaf(0x6ff70, FRAME_SP, 0, GC);
  RUN_CGO("asmcgocall after the restore", st, 1, CGO_RA, FRAME_SP + 8, GC);

  // After the restore on g0, and without a g: the frame is not found.
  setup();
  u64 jsp = G0_LO + 0x900;
  poke(jsp, CGO_RA);
  poke(jsp + 8, 0x777770);
  st = leaf(0x6ff70, jsp, 0, G0);
  RUN_CGO("asmcgocall after the restore on g0 (stops)", st, 0, 0, 0, 0);
  st = leaf(0x6ff8c, jsp, 0, 0);
  RUN_CGO("asmcgocall without a g after the restore (stops)", st, 0, 0, 0, 0);

  // On gsignal nothing switches.
  setup();
  u64 ssp = GS_LO + 0x1000;
  poke(ssp, CGO_RA);
  poke(ssp - 16, GS);
  poke(ssp - 8, GS_HI - ssp);
  st = leaf(0x6ff5a, ssp - 16, 0, GS);
  RUN_CGO("asmcgocall pushed on gsignal", st, 1, CGO_RA, ssp + 8, GS);

  // Switched, before the words are stored, with the stale words of a call on g0
  // whose frame was at g0.sched.sp. The runtime does not do this: the frame of
  // asmcgocall on g0 is below the arguments of its caller, which are below
  // g0.sched.sp. The words are taken.
  setup();
  poke(GC + G_SCHED_SP, FRAME_SP);
  poke(FRAME_SP, CGO_RA);
  poke(G0_SP - 16, G0);
  poke(G0_SP - 8, G0_HI - G0_SP);
  poke(G0_SP, 0xbad000);
  st = leaf(0x6ff50, G0_SP - 16, 0, G0);
  RUN_CGO("asmcgocall with words of a frame at g0.sched.sp", st, 1, 0xbad000, G0_SP + 8, G0);
}

#define VDSO_RA  0x654320UL
#define VDSO_FSP 0x40d000UL // the frame of nanotime1 on the goroutine stack

// runtime.nanotime1 and runtime.walltime.
static void test_vdsocall(void)
{
  UnwindState st;

  // s2 is the frame of nanotime1 on the goroutine stack.
  setup();
  poke(VDSO_FSP, VDSO_RA);
  st    = leaf(0x71f90, G0_SP - 24, 0, GC);
  st.s2 = VDSO_FSP;
  RUN_VDSO("vdsocall switched", UNWIND_COMMAND_GO_VDSOCALL, st, 1, VDSO_RA, VDSO_FSP + 48, GC);

  // s11 is a g which its m does not know, with the same stack.
  st    = leaf(0x71f90, G0_SP - 24, 0, GX);
  st.s2 = VDSO_FSP;
  RUN_VDSO("vdsocall with a stray g", UNWIND_COMMAND_GO_VDSOCALL, st, 0, 0, 0, 0);

  // The g0 stack pointer is loaded, and the push not done yet.
  st    = leaf(0x71f84, G0_SP, 0, GC);
  st.s2 = VDSO_FSP;
  RUN_VDSO(
    "vdso setup at the g0 sp", UNWIND_COMMAND_GO_VDSOSETUP, st, 1, VDSO_RA, VDSO_FSP + 48, GC);

  // Before: the frame is at sp, and s2 is any value.
  st    = leaf(0x71f48, VDSO_FSP, 0, GC);
  st.s2 = 0x1234;
  RUN_VDSO(
    "vdso setup in the frame", UNWIND_COMMAND_GO_VDSOSETUP, st, 1, VDSO_RA, VDSO_FSP + 48, GC);

  // On g0 nothing is switched: the frame is at sp.
  poke(G0_LO + 0x400, VDSO_RA);
  st    = leaf(0x71f84, G0_LO + 0x400, 0, G0);
  st.s2 = 0x1234;
  RUN_VDSO("vdso setup on g0", UNWIND_COMMAND_GO_VDSOSETUP, st, 1, VDSO_RA, G0_LO + 0x400 + 48, G0);

  // Switched, and s2 is not in the stack of g.
  st    = leaf(0x71f84, G0_SP, 0, GC);
  st.s2 = G0_SP + 0x100;
  RUN_VDSO("vdso setup, s2 out of the stack", UNWIND_COMMAND_GO_VDSOSETUP, st, 0, 0, 0, 0);

  // On g0 with a stack pointer above g0.stack, as on a thread which the runtime did
  // not create, before s2 is set: s2 is stale and in the stack of g0.
  setup();
  region(G0_HI, 0x1000);
  u64 out_sp = G0_HI + 0x100;
  poke(out_sp, VDSO_RA);
  poke(G0_LO + 0x800, 0xbad100);
  st    = leaf(0x71f48, out_sp, 0, G0);
  st.s2 = G0_LO + 0x800;
  RUN_VDSO(
    "vdso setup on g0 out of g.stack, stale s2",
    UNWIND_COMMAND_GO_VDSOSETUP,
    st,
    1,
    VDSO_RA,
    out_sp + 48,
    G0);

  // On the goroutine before s2 is set: s2 is stale and in the stack of g.
  setup();
  poke(VDSO_FSP, VDSO_RA);
  poke(VDSO_FSP + 0x100, 0xbad200);
  st    = leaf(0x71f52, VDSO_FSP, 0, GC);
  st.s2 = VDSO_FSP + 0x100;
  RUN_VDSO(
    "vdso setup before s2 is set, stale s2",
    UNWIND_COMMAND_GO_VDSOSETUP,
    st,
    1,
    VDSO_RA,
    VDSO_FSP + 48,
    GC);

  // On gsignal nothing switches.
  setup();
  u64 ssp = GS_LO + 0x1000;
  poke(ssp, VDSO_RA);
  st    = leaf(0x71f84, ssp, 0, GS);
  st.s2 = ssp;
  RUN_VDSO("vdso setup on gsignal", UNWIND_COMMAND_GO_VDSOSETUP, st, 1, VDSO_RA, ssp + 48, GS);
  st    = leaf(0x71f90, ssp - 24, 0, GS);
  st.s2 = ssp;
  RUN_VDSO("vdsocall on gsignal", UNWIND_COMMAND_GO_VDSOCALL, st, 1, VDSO_RA, ssp + 48, GS);

  // zero s11.
  setup();
  poke(VDSO_FSP, VDSO_RA);
  st    = leaf(0x71f48, VDSO_FSP, 0, 0);
  st.s2 = VDSO_FSP;
  RUN_VDSO("vdso setup with s11 zero", UNWIND_COMMAND_GO_VDSOSETUP, st, 0, 0, 0, 0);
}

// The frame of runtime.systemstack and runtime.asmcgocall before and at the switch of
// stacks.
static void test_systemstack_frame(void)
{
  UnwindState st;

  // gosave_systemstack_switch sets g.sched.pc to systemstack_switch.
  setup();
  poke(FRAME_SP, CGO_RA);
  poke(GC + G_SCHED_SP, FRAME_SP);
  poke(GC + G_SCHED_PC, 0x6fc00);
  // At the last instruction of the part, after the switch: g0.sched.sp holds a
  // return address into runtime.mstart, and s0 is the frame. With the Go offsets
  // the frame is found by g.sched, and s11 is the goroutine.
  poke(G0_SP, 0xbad000);
  st    = leaf(0x6ff4e, G0_SP, 0, G0);
  st.fp = FRAME_SP;
  RUN_SWITCH(
    "asmcgocall at the g0 sp", UNWIND_COMMAND_GO_CGOFRAME, st, 1, CGO_RA, FRAME_SP + 8, GC);
  st = leaf(0x6ff40, FRAME_SP, 0, GC);
  RUN_SWITCH(
    "asmcgocall in its frame", UNWIND_COMMAND_GO_CGOFRAME, st, 1, CGO_RA, FRAME_SP + 8, GC);
  st = leaf(0x6ff26, FRAME_SP, 0, 0);
  RUN_SWITCH(
    "asmcgocall in its frame without a g",
    UNWIND_COMMAND_GO_CGOFRAME,
    st,
    1,
    CGO_RA,
    FRAME_SP + 8,
    0);

  // On gsignal nothing switches.
  setup();
  u64 ssp = GS_LO + 0x1000;
  poke(ssp, CGO_RA);
  st = leaf(0x6fdb0, ssp, 0, GS);
  RUN_SWITCH("systemstack on gsignal", UNWIND_COMMAND_GO_SYSTEMSTACK, st, 1, CGO_RA, ssp + 8, GS);
  st    = leaf(0x6ff4e, ssp, 0, GS);
  st.fp = ssp;
  RUN_SWITCH(
    "asmcgocall at the g0 label on gsignal",
    UNWIND_COMMAND_GO_CGOFRAME,
    st,
    1,
    CGO_RA,
    ssp + 8,
    GS);
  // mcall on gsignal: only the link register rule. The runtime does not do this.
  st = leaf(MCALL + 0x10, ssp, CALLER, GS);
  RUN_SWITCH("mcall on gsignal", UNWIND_COMMAND_GO_MCALL, st, 1, CALLER, ssp, GS);
}

// A process whose Go runtime offsets are not known: Go support is disabled, or the
// Go version is not supported.
static void test_no_offsets(void)
{
  UnwindState st;

  setup();
  memset(&record.goOffsets, 0, sizeof(record.goOffsets));
  poke(VDSO_FSP, VDSO_RA);
  st    = leaf(0x71f48, VDSO_FSP, 0, GC);
  st.s2 = 0x1234;
  RUN_VDSO(
    "vdso setup in the frame without Go offsets",
    UNWIND_COMMAND_GO_VDSOSETUP,
    st,
    1,
    VDSO_RA,
    VDSO_FSP + 48,
    GC);
  st    = leaf(0x71f90, G0_SP - 24, 0, GC);
  st.s2 = VDSO_FSP;
  RUN_VDSO(
    "vdsocall switched without Go offsets",
    UNWIND_COMMAND_GO_VDSOCALL,
    st,
    1,
    VDSO_RA,
    VDSO_FSP + 48,
    GC);
  st    = leaf(0x71f90, G0_SP - 24, 0, GC);
  st.s2 = G0_SP;
  RUN_VDSO(
    "vdsocall without Go offsets, s2 out of the stack", UNWIND_COMMAND_GO_VDSOCALL, st, 0, 0, 0, 0);
  st    = leaf(0x71f90, G0_SP - 24, 0, 0);
  st.s2 = VDSO_FSP;
  RUN_VDSO("vdsocall without Go offsets, s11 zero", UNWIND_COMMAND_GO_VDSOCALL, st, 0, 0, 0, 0);
  // The load of the g0 stack pointer cannot be seen, and s2 may be stale: the
  // frame is not found if the stack pointer is not in the stack of g.
  st    = leaf(0x71f84, G0_SP, 0, GC);
  st.s2 = VDSO_FSP;
  RUN_VDSO(
    "vdso setup at the g0 sp without Go offsets", UNWIND_COMMAND_GO_VDSOSETUP, st, 0, 0, 0, 0);
  region(G0_HI, 0x1000);
  poke(G0_HI + 0x100, VDSO_RA);
  poke(G0_LO + 0x800, 0xbad100);
  st    = leaf(0x71f48, G0_HI + 0x100, 0, G0);
  st.s2 = G0_LO + 0x800;
  RUN_VDSO(
    "vdso setup on g0 out of g.stack without Go offsets, stale s2",
    UNWIND_COMMAND_GO_VDSOSETUP,
    st,
    0,
    0,
    0,
    0);

  poke(FRAME_SP, CGO_RA);
  st = leaf(0x6ff40, FRAME_SP, 0, GC);
  RUN_SWITCH(
    "asmcgocall in its frame without Go offsets",
    UNWIND_COMMAND_GO_CGOFRAME,
    st,
    1,
    CGO_RA,
    FRAME_SP + 8,
    GC);

  // At the last instruction of the part, after the switch, the stack pointer is
  // g0.sched.sp, where a return address into runtime.mstart is. s0 is the frame.
  poke(G0_SP, 0xbad000);
  st    = leaf(0x6ff4e, G0_SP, 0, G0);
  st.fp = FRAME_SP;
  RUN_SWITCH(
    "asmcgocall at the last instruction, switched, without Go offsets",
    UNWIND_COMMAND_GO_CGOFRAME,
    st,
    1,
    CGO_RA,
    FRAME_SP + 8,
    G0);
  // Before mv s0, sp, s0 is the frame pointer of the caller: the frame is at sp.
  poke(FRAME_SP + 0x100, 0xbad100);
  st    = leaf(0x6ff20, FRAME_SP, 0, GC);
  st.fp = FRAME_SP + 0x100;
  RUN_SWITCH(
    "asmcgocall before s0 is set without Go offsets",
    UNWIND_COMMAND_GO_CGOFRAME,
    st,
    1,
    CGO_RA,
    FRAME_SP + 8,
    GC);
  // Go 1.25 and before encode the push in 4 bytes.
  const u32 addi_sp = 0xff010113; // addi sp, sp, -16
  poke_bytes(0x6ff4e, &addi_sp, sizeof(addi_sp));
  st    = leaf(0x6ff4e, G0_SP, 0, G0);
  st.fp = FRAME_SP;
  RUN_SWITCH(
    "asmcgocall at the last instruction of 4 bytes, switched, without Go offsets",
    UNWIND_COMMAND_GO_CGOFRAME,
    st,
    1,
    CGO_RA,
    FRAME_SP + 8,
    G0);

  // The switch of systemstack cannot be seen: the frame is not at the stack pointer.
  poke(G0_SP, 0xbad000);
  st = leaf(0x6fdf2, G0_SP, 0, G0);
  RUN_SWITCH(
    "systemstack switched without Go offsets", UNWIND_COMMAND_GO_SYSTEMSTACK, st, 0, 0, 0, 0);
}

#define TEXT 0x700000UL // program code

static void expect_return_address(const char *name, u64 epc, u64 cause, bool kernelmode, bool want)
{
  struct pt_regs regs = {};
  regs.epc            = epc;
  regs.sp             = USER_SP;
  regs.cause          = cause;
  UnwindState st      = {};
  ErrorCode err       = copy_state_regs(&st, &regs, kernelmode);
  bool pass           = err == ERR_OK && st.pc == epc && st.return_address == want;
  tests++;
  failures += !pass;
  rt_printf(
    "%s %s: err %d pc %#lx return address %d (want %d)\n",
    pass ? "PASS" : "FAIL",
    name,
    (int)err,
    (unsigned long)st.pc,
    st.return_address,
    want);
}

// The leaf frame of the user registers of a task in the kernel.
static void test_syscall_return_address(void)
{
  const u32 ecall = 0x00000073, add = 0x00a50533; // add a0, a0, a0

  setup();
  region(TEXT, 0x100);
  poke_bytes(TEXT + 0x10, &ecall, sizeof(ecall));
  poke_bytes(TEXT + 0x22, &ecall, sizeof(ecall));
  poke_bytes(TEXT + 0x3c, &add, sizeof(add));
  expect_return_address("syscall after ecall", TEXT + 0x14, EXC_SYSCALL, true, true);
  expect_return_address(
    "syscall after ecall at a 2-byte aligned address", TEXT + 0x26, EXC_SYSCALL, true, true);
  // rt_sigreturn has restored the interrupted context, and not yet set cause to -1.
  expect_return_address(
    "syscall which restored another context", TEXT + 0x40, EXC_SYSCALL, true, false);
  expect_return_address("syscall with no code before epc", TEXT, EXC_SYSCALL, true, false);
  expect_return_address("interrupt after ecall", TEXT + 0x14, 0x8000000000000005UL, true, false);
  expect_return_address("user mode after ecall", TEXT + 0x14, EXC_SYSCALL, false, false);
}

int main(int argc, UNUSED char **argv)
{
  verbose = argc > 1;
  test_mcall_morestack();
  test_asmcgocall();
  test_vdsocall();
  test_systemstack_frame();
  test_no_offsets();
  test_syscall_return_address();
  rt_printf("%d of %d failed\n", failures, tests);
  return failures != 0;
}
