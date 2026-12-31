# EL3 emulation strategy for MSM8953

~research #msm8953 #trustzone #emulation #unicorn #arm64 #el3

> [!abstract]
> Decides how to build a faithful off-device reconstruction of the boot chain
> through to the EL3 firmware (`tz.mbn`, AArch64, entry `0x86500000`). It answers
> four questions: is full-firmware emulation the right strategy; what is the
> SBL1→TZ handoff contract; what device models must exist before a cold-start run;
> and does Unicorn 2.x actually model EL3. The last is settled **empirically** by
> `harness/el3_probe.py`; the rest build on that result and on
> [[PBL emulation plan for MSM8953]].

> [!info]
> Evidence levels as elsewhere in this set: measured results are quoted from the
> probe; architectural facts cite the ARM ARM or the kernel DT; anything not yet
> run against the binaries is marked as inference or as a recipe to execute once
> the stock ROM and REVA are in place.

## Unicorn 2.x does not execute AArch64 EL3

> [!danger]
> **Measured, not inferred.** Unicorn 2.1.4's AArch64 backend runs guest code at
> **EL1** and gives no supported way to raise the execution exception level. The
> EL3 system registers are host-accessible *storage*, but the CPU never *executes*
> in EL3, so every EL3-privileged operation faults. Running `tz.mbn` unmodified at
> its EL3 entry under Unicorn is therefore **not viable**.

Reproduce with `.venv/bin/python harness/el3_probe.py` (deps: `unicorn==2.1.4`,
`keystone-engine`). The probe needs no firmware — it uses synthetic stubs and the
documented MSM8953 values (`vbar_el3 = 0x86504000`, `SCR_EL3 = 0xE00`) only as
realistic sentinels. Results, section by section:

### What works (register storage + faithful bits)

- **Named EL3 registers round-trip** through the host API: `VBAR_EL3`, `ELR_EL3`,
  `ESR_EL3`, `FAR_EL3`, `SP_EL3` (section B, all OK).
- **The rest reach only through the generic `CP_REG` accessor** — `SCR_EL3`,
  `SCTLR_EL3`, `TTBR0_EL3`, `TCR_EL3`, `MAIR_EL3`, `CPTR_EL3`, `SPSR_EL3` are **not**
  in this build's `UC_ARM64_REG_*` enum. The accessor wants the 5-tuple
  `(crn, crm, op0, op1, op2)` for reads and a 6-tuple with the value appended for
  writes (section C, all OK).
- **Some architectural semantics are honoured.** Writing `SCR_EL3 = 0xE00` reads
  back `0xE30`: QEMU forces the RES1 bits 4 and 5. So the backend is not a dumb
  register file — it applies at least some field rules.

### What does not work (execution)

| Facility | Probe result | Meaning |
| --- | --- | --- |
| Start / raise to EL3 | `PSTATE:=EL3h` is a **NOOP**; `CP_REG CurrentEL:=3` changes only the readback | no supported way to enter EL3 |
| Execution EL | guest `mrs x0, CurrentEL` reads **EL1**, with or without the backdoor | the core runs at EL1 regardless |
| `msr scr_el3, xN` from guest | **UC_ERR_EXCEPTION** | privileged instruction illegal at the real execution EL |
| MMU enable (`SCTLR.M`) | **UC_ERR_EXCEPTION on the next fetch**, EL1 *and* EL3, even for an identity block map | guest page-table walks are not usable |
| `eret` EL3→EL1 | **UC_ERR_FETCH_UNMAPPED**, PC lands at `0x0` not at `ELR_EL3` | exception-return across ELs not modelled |
| `smc #0` from EL1 | **traps to `UC_HOOK_INTR`** (does not vector via `VBAR_EL3+0x400`) | no in-core vectoring — but see below |

> [!warning]
> **The host-side `CurrentEL` read is unreliable.** At reset the host API reports
> `CurrentEL = 0` (EL0) while a guest `mrs` reads EL1. Do not trust host reads of
> `CurrentEL`; trust what the guest executes.

### The MMU result cross-confirms the PBL divergence

Enabling `SCTLR.M` throws `UC_ERR_EXCEPTION` on the very next fetch even with a
correct identity block map and architecturally valid `SCTLR`/`TCR`/`MAIR`. That is
the AArch64 counterpart of the AArch32 observation in
[[Divergence: branches at `0x117388` fall through]] ("a direct page-table-enable
test threw *Unhandled CPU exception*; whether Unicorn emulates the ARM system MMU
at all is unresolved"). Two independent ISAs, same symptom: **Unicorn's guest MMU
translation is not usable**. This does not by itself prove the `0x117388`
fall-through is MMU-caused, but it removes "maybe the MMU just works" from the
candidate list and supports running the PBL harness with the MMU disabled (flat
physical memory), as it already does via `--no-mmu`.

### The one usable seam: SMC traps to the interrupt hook

The `smc` does not vector in-core, but it is delivered to `UC_HOOK_INTR` with the
PC at the instruction after the `smc`. That is the hook an AArch64 harness would
use to **emulate the EL3 monitor in Python**: catch the trap, read the lower-EL
register file (the `x0..x30`, `SP_EL0/1` the entry stub would have spilled — see
[[Exception model]]), run a model of the dispatcher, and resume. This is the
"targeted lifting" strategy below, and the probe shows it is the only EL3-shaped
thing Unicorn will give us for free.

## Strategy: rank by reconstruction-per-day

> [!summary]
> Do **not** fork the PBL harness to a full AArch64 `tz.mbn` run. The probe shows
> the fork's premise — Unicorn executing EL3 — is false. Spend the time on static
> reconstruction and targeted function lifting, and reserve QEMU system emulation
> for the questions that genuinely need a real EL3 CPU.

Ranked best-first by result-per-day, with what each uniquely establishes:

1. **Static reconstruction + targeted lifting (REVA/Ghidra + Unicorn single
   functions).** Highest leverage. The `FWRE.gpr` analysis already names 2954
   functions; lifting one handler at a time into Unicorn at **EL1** (EL3 regs as
   inert storage, SMC/sysreg access emulated in the `UC_HOOK_INTR` hook) runs real
   handler logic with hand-built state and skips cold init entirely. Uniquely
   establishes: the actual computed values and loop behaviour of a specific
   handler — which static reading alone cannot give, and which the full run cannot
   reach because it dies in cold init.
2. **Pure static (REVA decompnile + capstone cross-check).** Cheapest for
   structural questions: the handoff contract (next section), dispatch tables,
   which fields feed which registers. Establishes ground truth about *shape*;
   cannot establish runtime values.
3. **QEMU system emulation with a custom MSM8953 machine.** The only path that
   models EL3 execution faithfully — `VBAR_EL3` vectoring, `eret`, the secure/
   non-secure split, real page-table walks. Cost: QEMU has **no MSM8953 device
   map** upstream (no GCC/QFPROM/SMMU/RPM models), so a machine must be built
   anyway — the same model work item 4's dependency list describes. Reserve it for
   when EL3 CPU semantics are themselves under test, not for reaching `tz.mbn`'s
   logic.
4. **Full Unicorn fork to run `tz.mbn` from `0x86500000`.** **Rejected.** Gated on
   the two things the probe just disproved (EL3 execution, guest MMU). It would run
   at EL1, fault at the first `msr`/`eret`/MMU-enable in TZ's reset path, and need
   every cold-start device model built blind first. Lowest result-per-day; the
   full-boot faithfulness it promises is exactly what Unicorn cannot deliver.

> [!tip]
> Net: the flagship is **not** a single running image. It is a static spine
> (handoff + dispatcher map) plus a library of lifted handlers, each exercised at
> EL1 with the monitor emulated around it. QEMU is the escalation path for the
> handful of questions that need a real EL3 core.

> [!important]
> **Maintainer decision (2026-12-27).** First call was QEMU *system* over the
> Unicorn EL1-lift — spec kept at [[Running tz.mbn under QEMU system]] for when
> `qemu-system-aarch64` is available (it is not installed here, and the network is
> down). Superseding note the same day: **"qemu user should do"** — i.e. the
> userspace/function-lift path is acceptable. Since the `qemu-aarch64` *user* binary
> is also absent offline (only a 32-bit `qemu-arm` apk is cached, which cannot run
> AArch64), that path is realized with **Unicorn, the library form of qemu-user's
> TCG engine** — see [[Userspace lift results]] below, which actually ran. Both
> paths are documented; the lift is what produced empirical data offline.

## Running tz.mbn under QEMU system

> [!summary]
> How to boot `tz.mbn` at EL3 under `qemu-system-aarch64`, grounded in the recovered
> entry setup. **Not yet executed here:** `qemu-system-aarch64` is not installed in
> this environment and the network is down (only a user-mode `qemu-arm` apk is
> cached), so this is the runnable spec to execute once it is installed.

### Why system, not user or Unicorn

`qemu-arm` (user mode, the only QEMU cached locally) runs Linux user binaries — no
EL3, no bare metal. Unicorn runs at EL1 and faults on every EL3 facility
(measured, top of this note). Only `qemu-system-aarch64`'s full-system CPU model
implements `SCR_EL3`, `VBAR_EL3` vectoring, `eret` across ELs, secure/non-secure
state, and real page-table walks — all of which TZ's own entry exercises
immediately (it enables the MMU at `0x865000b4` and `br`s to a virtual address).

### Machine and CPU

- **CPU:** `cortex-a53` (MSM8953 is 8×A53; the kernel DT uses PSCI-1.0/SMC). `max`
  also works and widens feature coverage.
- **Machine:** `virt,secure=on,virtualization=off,gic-version=2`. `secure=on`
  starts the boot CPU in **EL3** (how QEMU runs ATF BL1/BL31); `gic-version=2`
  matches the MSM8953 GICv2 (`@b000000`/`@b002000`).
- **RAM:** `-m 4G`. The `virt` machine's RAM base is `0x40000000`, so with 4 GiB it
  spans `0x40000000`–`0x140000000`, which **covers TZ's load span**
  `0x86500000`–`0x866ff000` (the 2 MiB `tz` region). No custom machine needed just
  to place the image — only to model MSM8953 peripherals (below).

### Loading the image and setting the EL3 entry

`tz.mbn` is an ELF; load it by program headers and set the reset PC with a loader
device (do **not** use `-kernel`, which is for Linux, or `-bios`, which forces load
at `0x0`):

```
qemu-system-aarch64 \
  -machine virt,secure=on,virtualization=off,gic-version=2 \
  -cpu cortex-a53 -m 4G -nographic \
  -device loader,file=dumps/tz.mbn,cpu-num=0 \
  -d int,mmu,unimp,guest_errors -D qemu-tz.log \
  -S -s
```

`-device loader,file=...,cpu-num=0` places each PT_LOAD at its VA (so the baked-in
EL3 page tables land at `0x86516000`) and sets CPU0's reset PC to `e_entry`
(`0x86500000`). `-S -s` halts at reset with a gdbstub on `:1234`; attach
`gdb-multiarch`, `set architecture aarch64`, `target remote :1234`, and single-step
the entry sequence already mapped above.

### Expected first divergence (a prediction to check)

The very first check (`0x86501538`) reads **GCC `0x1815008`** and **TCSR
`0x1940000`** — neither is modelled by `virt`, so QEMU logs them under `unimp` /
`guest_errors` and returns 0. Per the dependency table, that is a **silent
divergence** at the first branch: TZ takes the "status bit clear" path and may
`blr x30` into an SBL1 LR that does not exist in this setup. So the first real work
item after boot-at-EL3 is a **thin MSM8953 MMIO model** — the same models the PBL
harness already has for the clock controller (`harness/pbl/clocks.py`), re-used
here. The MMU bring-up itself (`TTBR0_EL3=0x86516000`, `SCTLR_EL3=0x81005`) needs
no model: the page tables are in-image and QEMU walks them.

### Getting the models in: two options

1. **MMIO trap-and-model in QEMU.** Add a small sysbus device over the MSM8953
   peripheral windows (GCC `0x1800000`, TCSR `0x1937000`, timer `0x0b120000`,
   APCS `0x0b011000`, QFPROM, crypto `0x0073a000`) that replays the same register
   semantics as the PBL models. This is the device-model cost option (b) carries.
2. **Hook via the gdbstub / `-d` trace first.** Before writing models, just run and
   watch where it faults; the `unimp`/`guest_errors` log enumerates the exact MMIO
   offsets TZ touches, in order — which **empirically produces the real
   dependency order** that the table below only predicts, with no model-building up
   front. Do this first; model only what it actually hits.

## Userspace lift results

> [!success]
> `harness/tz_lift.py` ran `tz.mbn` from `0x86500000` in userspace-style emulation
> (Unicorn at EL1; EL3/EL2 `msr`/`mrs` faked through a shadow sysreg file; MMU off;
> MMIO mapped-and-logged on demand). This is the qemu-user path realized offline,
> and it produced real cold-init data rather than a spec.

**EL3 register writes match the static analysis** — independent confirmation from a
*running* trace, not disassembly: `SCR_EL3 = 0xe00`, `VBAR_EL3 = 0x86504000`,
`DAIF = 0x1c0`. The run also captures `CPACR_EL1 = 0x300000` (enables FP/SIMD) and
the A53 `CPUACTLR` write, i.e. TZ's early CPU setup.

**The cold-init MMIO order, observed** (zero-model, first touches in order):

| # | Access | Address | PC | What |
| --- | --- | --- | --- | --- |
| 1 | r64 | `0x01815008` | `0x86501544` | GCC boot/reset check (`& 0x38`) |
| 2 | r64 | `0x01940000` | `0x8650155c` | TCSR boot-config |
| 3 | r32 | `0x086007ac` | `0x865001e4` | IMEM/low-RAM read |
| 4 | r32 | `0x00000000` | `0x86507364` | null read (zeroed state) |
| 5 | r32 | `0x0b010010` | `0x865017b8` | APCS block |
| 6 | r32 | `0x0b110010` | `0x865017cc` | APCS block |
| 7 | r32 | `0x0b1c0858` | `0x865017fc` | APCC handshake status |

**The first hard-stop was an APCC handshake poll**, matching the `#3` prediction for
mailbox/handshake registers (the `0x0b…` family FINDINGS flagged in the `0x02000502`
allowlist as a probable IPC/doorbell block).

### APCS handshake model (0x865017ec)

The function at `0x865017ec` is a command/acknowledge FSM around base `x8 =
0x0b1c0858`: command register at `[x8-8] = 0x0b1c0850`, two ack-status words at
`[x8] = 0x0b1c0858` and `[x8+0x58] = 0x0b1c08b0`. TZ writes a command code and polls
the ack **bit = log2(cmd)** (`1`→bit0, `2`→bit1, `4`→bit2, `8`→bit3) in both status
words; one step (`0x8650183c`) waits for a bit to **clear**, so a new command must
drop the previous ack. The faithful model is therefore a **latch**: on a write to
the command register, set both status words to the written value. `tz_lift.py`
implements exactly this (`_on_apcs_cmd`, on by default; `--no-apcs` disables it and
reproduces the original stall at `0x86501854`). No `--mmio-fill` hack is needed.

With the model in place TZ answers commands `0x1`→bit0 then `0x4`→bit2 and runs
straight past the handshake.

### Full EL3 cold init to the S-EL1 handoff

Two more faithful fakes carry TZ through the rest of cold init:

- **`CurrentEL` reads as EL3** (`3<<2`). The lift runs guest code at EL1 but *is* the
  EL3 firmware; `0x86508234` (`mrs currentel; lsr #2; and #3`) gates the EL3
  page-table setup on the result being `1` or `3`, so leaving it `0` aborted the
  mapping with `-1`.
- **SYS-class maintenance is a no-op** (`tlbi`/`ic`/`dc`/`at`, hooked via
  `UC_ARM64_INS_SYS`). `tlbi alle3` at `0x86507868` is EL3-only and faulted at EL1;
  the MMU-off lift holds no real TLB/caches, so stepping over them is sound.

With those, the lift executes TZ's **entire EL3 bring-up** — 43 system-register
writes, including the real MMU enable `SCTLR_EL3 = 0x81005` (M|C|I|WXN), `TTBR0_EL3
= 0x86516000`, `MAIR_EL3 = 0xeeffaabb440400`, `TCR_EL3 = 0x1351c` — and reaches the
cold-init **`eret` at `0x865002d8`**, where it stops cleanly (the S-EL1 body beyond
it is a separate OS). The captured EL3 → S-EL1 handoff contract:

| field | value | meaning |
| --- | --- | --- |
| `ELR_EL3` | `0x86540000` | TZ's own 667 KB segment — the secure-EL1 body (QSEE) |
| `SPSR_EL3` | `0x1c5` | target `M=0x5` (EL1h), `DAIF` masked |
| `x0` | `0x865131a8` | handoff arg (`*[0x86513198]`) |
| `x1` | `0x0` | |
| `x2` | `0x86505000` | in-image pointer passed to S-EL1 |
| `x3` | `0x86508320` | in-image pointer (the exception-table helper) |

So the `0x86500000` segment is the **EL3 monitor** (cold init + vectors + the SMC
dispatcher where the `x20` handlers live), which `eret`s to the **S-EL1 QSEE** at
`0x86540000`. This extends the [[The SBL1 → TZ handoff contract]] forward by one
stage, derived by execution rather than disassembly.

> [!warning] Correction (2026-12-31): `x0 = 0x865131a8` is the config blob, and in the
> direct `PBL_TZ_BOOT` entry it is **empty**. The monitor populator `0x86500ccc` fills
> `0x865131a8` by `memcpy(0x865131a8, [0x86513198], 0x558)`, but `[0x86513198]` (the device
> config pointer, normally set by the SBL1→TZ handoff) is **0** — static 0 in the image, only
> self-latched after the copy. So QSEE's S-EL1 cold-init (`0x865403e4`) copies this empty
> `0x558` blob into its config registry `0x866140f0` (count 0), and the first registry lookup
> (`0x865773bc(key=5)` → `0x86577800`) parks (`0x86577844`, or `0x86577330` with
> `PBL_TZ_SKIPPARK`). This is the full root of FINDINGS frontier 3: the registry QSEE needs is
> an **SBL1→TZ handoff artifact**, not something QSEE builds on its own. Fix: run SBL1 to the
> handoff (blocked at its keymaster-load halt), or harvest the real `0x558` config a full SBL1
> run assembles and seed `[0x86513198]` in `tz_reset`. See `docs/FINDINGS.md`, "Frontier 3
> root cause: the device-config blob is a missing SBL1→TZ handoff".

### Dispatcher exercise: x20 (and x28) are caller-controlled

`tz_lift.py --dispatch <idx>` jumps straight to the `x20` dispatcher
(`0x86501c20`) with `x20` pointing at a sentinel buffer, and logs every access to
it. For dispatch indices `0x19`/`0x1d`/`0x21` it reproduces, **in execution**, the
exact `[x20+N]` offsets the static `x20` audit recorded (e.g. `0x21` →
`+0x20,+0x18,+0x10,+0x8,+0x40`). That confirms TZ dereferences the caller-supplied
`x20` at the documented offsets — FINDINGS Live Test #1, answered without a device.

The dispatch selector itself is also lower-EL-controlled: the index register `w28`
is the caller's `x28`, spilled by the entry stub (`0x86504448 stp x28,x29,[sp,#0xe0]`)
and restored on the dispatch/return paths (`0x86501488`/`0x86501404 ldp x28,x29,
[sp,#0xe0]`) — the same frame-slot round-trip as `x20`.

## The SBL1 → TZ handoff contract

> [!summary]
> What `sbl1.mbn` guarantees when it branches to `tz.mbn`'s entry. Some of this is
> already evidence-backed from the `tz.mbn` side; the caller side is a
> disassembly recipe to run once the stock ROM and REVA are available.

### Known from the TZ side (evidence-backed)

From [[Exception model]] and the EL3 context save/restore work in `FINDINGS.md`:

- Entry is `0x86500000`; `VBAR_EL3 = 0x86504000` is installed by TZ itself
  (literal at `0x86500378`), so the vector base is **not** inherited from SBL1.
- `SCR_EL3 = 0xE00` is written as a constant at five sites — TZ sets its own secure
  configuration early and does not rely on SBL1's.
- TZ runs secure (`SCR_EL3.NS = 0`) and clears `HCE` before every `eret`
  ([[EL2 is architecturally unreachable]]).

So most of the EL3 CPU state is TZ's own responsibility, which means the handoff
contract that actually matters is narrow: **the entry EL, the MMU state at entry,
and whatever SBL1 leaves in registers or in TZ's RAM segments.**

### Architectural priors to confirm (ARM ARM, ARMv8-A)

- At reset the PE is in EL3 with the **MMU off** (`SCTLR_EL3.M = 0`). By the time
  SBL1 branches to TZ the MMU may be on under SBL1's own tables; the entry prologue
  decides whether TZ tears that down. This is a *confirm-at-entry* item, not an
  assumption.
- `VBAR_EL3` reset value is architecturally **UNKNOWN** — consistent with TZ
  setting it in the prologue rather than trusting a value.
- `SP_EL3` must be established by TZ (find the first `mov sp, xN` in the prologue).

### Recipe to derive the caller side (needs `sbl1.mbn` + `tz.mbn`)

> [!note]
> Steps 3 and 4 are **done** (capstone, `harness/mbn.py`) — see
> [[Derived from the images (executed)]] below. Steps 1–2 (the caller-side register
> setup) are the remaining REVA task: SBL1 has no direct branch to pursue, because
> the AArch32→AArch64 transition is indirect (see below), which needs a decompiler.

1. **Find the branch in `sbl1.mbn`.** Grep the image for the literal
   `0x86500000` and for the ELF loader that parses `tz.mbn`'s program headers. The
   jump to the entry is an indirect `blr`/`br` through the parsed entry value.
2. **Read the ~30 instructions before that branch.** Whatever is written to
   `x0..x3` there is the register contract. A pointer materialised into `x0` that
   points into SBL1 RAM or SMEM (`@86300000`, per the kernel DT) is the boot/config
   struct — confirm by checking whether TZ's prologue immediately treats `x0` as a
   pointer.
3. **Read `tz.mbn`'s entry prologue at `0x86500000`.** It states the contract from
   the receiving end: which of `x0..x3` it consumes, whether it re-installs
   `SP_EL3`/`VBAR_EL3`/`SCTLR_EL3` (→ its responsibility) or reads them (→
   inherited).
4. **Settle the two `p_type = NULL` segments at `0x866fd000`.** Two falsifiable
   tests: (a) does TZ's early code *read* that VA before writing it? A
   read-before-write is SBL1 handoff metadata. (b) Does `sbl1.mbn` contain any
   store targeting `0x866fd000`? Either hit proves SBL1 pre-fills it.

### Derived from the images (executed)

> [!success]
> Run against the verified stock images (`dumps/tz.mbn`, `dumps/sbl1.mbn`;
> SHA-256 byte-identical to the FINDINGS values) with `harness/mbn.py` (capstone).
> These are evidence-backed from the binary.

**The entry prologue treats `x0` and `x30` as live handoff inputs.** `tz.mbn` at
`0x86500000`:

```
0x86500000  msr tpidr_el1, x30      ; stash incoming LR
0x86500004  msr tpidrro_el0, x0     ; stash incoming x0
0x86500008  bl  0x86501538          ; early check (reads 0x1815008 & 0x38)
0x8650000c  cmp x0, #0
0x86500010  mrs x0, tpidrro_el0     ; restore x0
0x86500014  mrs x30, tpidr_el1      ; restore LR
0x86500018  b.ne 0x8650157c
```

The check at `0x86501538` ends in `blr x30` when a hardware status bit is clear —
TZ **calls the SBL1-provided LR as a subroutine**. That TZ preserves `x0`/`x30`
across the check and can *call* `x30` is hard evidence both are live inputs from
SBL1: `x0` is the boot/config argument (low 32 bits = SBL1's `r0`, since SBL1 is
AArch32), `x30` a callable return/callback into SBL1.

**TZ owns its EL3 setup.** The prologue installs `VBAR_EL3 = 0x86504000` (literal
at `0x86500150`, confirming the FINDINGS value via a second site), masks `DAIF`
(`0x1c0`), and derives a per-CPU index from `MPIDR_EL1` (`Aff0 + (Aff1<<2) + 1`).
A cold/warm flag at `0x8650f154` gates re-init. `SP_EL3`/`SCTLR_EL3.M` are not
touched in the first block — set later, not inherited.

**The full EL3 MMU/stack bring-up is recovered** (`0x86500068`–`0x865000c0`),
which is exactly the state a harness or QEMU machine must reproduce:

| Item | Value | How |
| --- | --- | --- |
| early per-CPU stack | `0x8650f190 + 0x100*cpu_idx` | inside the `0x86509000` LOAD (file-backed, not separate scratch) |
| `TTBR0_EL3` | `0x86516000` | helper `0x86500d60`; page tables baked into `tz.mbn`'s own `0x86516000` LOAD segment |
| `MAIR_EL3` | `0x00ee_ffaa_bb44_0400` | helper `0x86500d40` (movz/movk) |
| `TCR_EL3` | built at `0x86500d54` (`movz`/`movk`) | needs careful field decode |
| `SCTLR_EL3` | `0x81005` | literal `0x86500160`; M\|C\|I\|WXN (MMU+caches+write-xor-execute) |
| real per-CPU stack | `*0x86500380 + 0x800*cpu_idx` | helper `0x86500344`, set after MMU on |
| post-MMU entry | `br 0x865010e0` | literal `0x86500168` |

So TZ: sets a temp stack → programs `TTBR0`/`MAIR`/`TCR` → `ic iallu; tlbi alle3`
→ switches to the real stack → writes `SCTLR_EL3` to **enable the MMU** → `br`s to
`0x865010e0`. MMU-off at entry, fully TZ-owned, confirming the architectural
prior above.

**`0x866fd000` is TZ-internal metadata, not an SBL1 scratch area.** The `PT_NULL`
segment there carries a structured descriptor table from `tz.mbn`'s own file image
(not a hash/cert blob; it contains e.g. `0x00180000`, the `sbl1` partition offset).
Reference counts settle ownership: **`sbl1.mbn` references `0x866fd000` zero times**
(word-literal scan), while **`tz.mbn` holds four pointers to it in its own data
segments** (`~0x865e82f8`–`0x865fe028`; they decode as data words, not code,
i.e. a pointer table into the region) plus the two ELF `p_vaddr` fields. The
segment is **not BSS** — it has file content (`filesz=0x1ac8`), so it is
initialized TZ data, not zero-backed scratch. TZ ships and references it; nothing
shows SBL1 pre-filling it. (Caveat: a `movw/movt`-encoded address in SBL1 would not
appear as a word literal — the REVA follow-up should confirm against the decompiler.)

**The AArch32→AArch64 transition is indirect.** `sbl1.mbn` holds a boot-image
descriptor at `0x0804ebf0` giving `(load_base, entry) = (0x86500000, 0x86500000)`
with size/flag fields, but it has **no CP15 `c12` (RMR) write** anywhere in its
code segment — so SBL1 does not itself warm-reset the core into AArch64. The
switch goes through a ROM/PBL service or mailbox, and tracing the exact register
setup at the hand-off point is the remaining decompiler (REVA) task.

## Cold-start device-dependency order

> [!summary]
> Predicted order of memory/device touches in TZ's first cold-start instructions,
> classified by how a zero-filled model fails. This is what must exist **before** a
> run (Unicorn-at-EL1 lift or a QEMU machine) is meaningful. Bases marked ✓ are
> confirmed in the MSM8953 kernel DT (`../linux/arch/arm64/boot/dts/qcom/msm8953.dtsi`);
> the GCC base `0x01800000` is what the PBL clock model uses
> ([[PBL emulation plan for MSM8953]]). QFPROM and the crypto engine are **not**
> nodes in the upstream DT — those two bases come from the project's own notes and
> must be confirmed against `tz.mbn`.

> [!caution]
> The *order* is inference from the MSM8953 kernel drivers and the PBL's own
> init order, not yet traced in `tz.mbn`. The *classification* (hard-stop / silent
> / safe-zero) is the load-bearing part for model-building and is the more robust
> claim.

| Dependency | Base | Zero-fill behaviour | Class |
| --- | --- | --- | --- |
| QFPROM / security-control fuses | `0x000a4000`? (not in DT) | sense-done poll hangs; **values** silently wrong | **both** |
| GCC clock branches / PLL lock | `0x01800000` (clock model) | `CBCR.CLK_OFF` / PLL `LOCK` never clears → spin | **hard-stop** |
| Generic timer (QTIMER) | `0x0b120000` ✓ | `CNTPCT` stuck at 0 → delay loops hang or run 0 | **hard-stop** |
| APCS mailbox → RPM | `0x0b011000` ✓ | handshake ACK bit never set → spin | **hard-stop** |
| GICv2 (dist/cpu) | `0x0b000000` / `0x0b002000` ✓ | config writes harmless; readback-gated init may spin | mostly safe, some hard-stop |
| TCSR syscon / mutex | `0x01937000` / `0x01905000` ✓ | lock never acquired → spin | hard-stop |
| SMEM shared memory | `0x86300000` ✓ | wrong/zero contents → **silent** wrong branch | **silent** |
| Crypto engine | `0x0073a000` (project note, not DT) | result-ready poll hangs **once an op is submitted** | hard-stop (deferred) |
| PRNG | `0x000e3000` ✓ | returns 0 → silently weak/degenerate | silent |
| Watchdog / restart (PSHOLD) | `0x004ab000` ✓ | write-only pet; harmless unless status read | safe-zero |

> [!success]
> **Observed at the TZ entry (not just predicted).** The very first check in
> `tz.mbn` (`0x86501538`, reached from `0x86500000`) reads two boot-config MMIO
> registers before anything else: a **GCC** register at `0x1815008` (GCC base
> `0x1800000`; not a named clock, so a reset/boot register) masked with `0x38`, and
> a **TCSR** register at `0x1940000` (inside the TCSR syscon `0x1937000`+`0x30000`,
> per the DT). Both gate cold/warm behaviour, so a zero model here risks **silent
> divergence** at the first instruction — they belong in the hard-to-get-right set,
> and confirm GCC and TCSR as genuine first-touch dependencies.

Reading of the three classes:

- **Hard-stop (build first).** Anything the code *polls*: clock/PLL status, timer,
  mailbox ACK, TCSR lock, crypto result-ready. A zero model spins forever. The PBL
  clock model (`harness/pbl/clocks.py`) already encodes the CBCR/RCG semantics and
  is the template.
- **Silent divergence (the dangerous class).** QFPROM fuse *values* and SMEM
  contents: a zero reads as "nothing provisioned" / "no shared state" and sends TZ
  down a different path than a real device, with no error. A model should **log and
  flag** every QFPROM/SMEM read that returns zero, not serve it quietly.
- **Safe to read zero (for now).** Watchdog pet, most GIC config writes, version/ID
  readbacks that are not branched on — until proven otherwise.

> [!tip]
> Highest-value model to build first is the one that also unblocks the PBL run: the
> clock controller is done; QFPROM is the next, because it is both a hard-stop
> (sense-done) and the worst silent-divergence source (secure-boot / debug fuses),
> and the PBL harness already notes fuses are currently unmodelled
> ([[PBL emulation harness: first runs]]).

## Where this sits

- Parent plan: [[PBL emulation plan for MSM8953]] (AArch32 PBL/BootROM side).
- The EL3 target and its exception model: [[Target and boot chain]],
  [[Exception model]].
- Tooling note: RE steps go through REVA, not the GhidraMCP `gh` bridge.
