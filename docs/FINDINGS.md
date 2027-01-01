# MSM8953 TrustZone EL3 research

~research #android #msm8953 #trustzone #reverse-engineering #arm64

> [!abstract]
> Working notes toward code execution in the ARM **EL3 secure world** on an MSM8953
> (Snapdragon 425/625) phone, and an evaluation of EL2.
> All analysis is on the requester's own device.
> No exploit yet — see [[Central finding: TZ dereferences EL1-controlled pointers]]
> for the live lead and [[The route to EL2, and why it runs through EL3]] for why it may
> not pay off. The EL3 monitor dispatch table is now fully audited (all bounded/benign); the
> newest and richest open front is the QSEE secure-EL0 syscall surface, mapped in
> [[QSEE S-EL1 syscall dispatch (the S-EL0 trusted-app boundary)]].

> [!info]
> Everything below is evidence-backed from the binary unless marked as inference.

## Where this lives

> [!info]
> **Repository:** <https://github.com/pem120/msm8953FirmwareReversing>
>
> `master` carries the full history of this analysis, from the initial `SCR_EL3` finding
> through the `x20` audit and the Firehose `peek`/`poke` discovery. Everything here is
> reproducible: each claim cites a file offset or a virtual address in a named image, and the
> images are either tracked here or recoverable from the stock ROM.

Referenced artifacts, with the binary each address belongs to:

| Address / offset | Binary | Tracked? | Recover from |
| --- | --- | --- | --- |
| `0x86500000` entry, `0x86508350` jump table, `0x86501c20` dispatcher | `tz.mbn` | no | stock sakura ROM, SHA-256 `7f218713…` |
| `0x86500e30` context restore, `0x86501b4c` mailbox consumer | `tz.mbn` | no | same |
| `0x8650247c` mailbox producer (`ec_21_handler`) | `tz.mbn` | no | same |
| `0x3c100` Firehose command table, `peek`/`poke` | `prog_emmc_firehose_8953_ddr.mbn` | **yes** | in this repo, SHA-256 `fc3df4df…` |

> [!tip]
> **Working on this?** The `tz.mbn` addresses are the load-bearing ones. The image is not
> tracked here, but `sakura-stock/images/tz.mbn` from the stock ROM is byte-identical, so
> every address in these notes resolves without pulling anything from an untrusted source.
> Ghidra is already configured for it: 2954 functions, 48 handler bodies created at the
> exception jump-table targets.

## Documents

> [!summary]
> These are the other notes in this set.

- **[[Static attack surface map for tz.mbn]]** — `attack_surface_map.md` — dispatch tables,
  string inventory, bug candidates.
- **[[TrustZone vulnerability inventory for MSM8953]]** — `trustzone_vulnerability_inventory.md`
  — public CVE/QPSA triage for this chip family.
- **[[Flash and delivery paths for MSM8953]]** — `flash_delivery_paths.md` — EDL / Firehose /
  unlock research. Answers whether a modified image can be written at all.
- **[[aboot/appsboot fastboot attack surface]]** — `aboot_fastboot_surface.md` — the fastboot
  command→handler table in `emmc_appsboot.mbn` (unauthenticated USB input): 23 handlers mapped,
  high-value targets (`flash:` sparse parse, `boot` header parse, `oem unlock`, `oem edl`) flagged.
- **[[PBL emulation plan for MSM8953]]** — `pbl_emulation_plan.md` — running the BootROM
  off-device. Memory map, reset register contract, Sahara module map. Harness built;
  first runs diverge at `0x117388` — see [[PBL emulation harness: first runs]].
- **[[EL3 emulation strategy for MSM8953]]** — `el3_emulation_strategy.md` — whether/how
  to emulate the EL3 firmware. Settles empirically that Unicorn 2.x does **not** execute
  AArch64 EL3 (`harness/el3_probe.py`); ranks the strategies and records the maintainer's
  choice of QEMU **system** (runnable spec included); carries the derived SBL1→TZ handoff
  contract and the cold-start device-dependency order.

## Target and boot chain

| Image | Arch | Entry | Role |
| --- | --- | --- | --- |
| `sbl1.mbn` | ELF32 ARM | `0x08008010` | Stage-2 bootloader; authenticates and jumps to TZ |
| `tz.mbn` | ELF64 AArch64 | `0x86500000` | **EL3 Secure Monitor (QSEE)** |
| `emmc_appsboot.mbn` | ELF32 ARM | `0x8f600000` | App bootloader (high-level `fastboot`) |

Chain: `PBL -> sbl1 -> tz -> emmc_appsboot -> boot.img`

`tz.mbn` self-identifies as `TZ.BF.4.0.5-202044`, built **2019-05-17**.

> [!warning]
> Raw firmware images are OEM copyrighted and are gitignored. Keep them local.

## EL2 is architecturally unreachable

> [!summary]
> This was the original question ("EL2 or EL3 for KVM/hyp"). Answer: **EL2 does not exist on
> this device** and cannot be reached from Linux without changing EL3 code.

There are exactly 9 `SCR_EL3` accesses in `tz.mbn`. Three write the constant
`SCR_EL3 = 0xE00` at `0x865001a0`, `0x865010f4`, `0x8650128c`. Decoding the two bits that
decide the question:

- **bit 0 = `NS` = 0** — secure state
- **bit 1 = `HCE` = 0** — HVC traps to EL3; EL2 is bypassed

The EL3 exception handler toggles only those two bits:

```
; returning to the non-secure world (set NS):
86501c58  bl  0x86507fd0      ; read SCR_EL3
86501c5c  orr x0, x0, #0x1    ; NS = 1
86501c60  bl  0x86507fc8      ; write SCR_EL3

; common tail before ERET (clear HCE):
865026a0  bl  0x86507fd0      ; read SCR_EL3
865026a4  and x0, x0, #-0x2   ; HCE = 0
865026a8  bl  0x86507fc8      ; write SCR_EL3
```

**`HCE` is never set to 1 anywhere in the image.** TZ explicitly clears it before every
`ERET` to a lower EL. A lower-EL HVC therefore traps to EL3, never to EL2.

Corroborated independently by the kernel tree:
`arch/arm64/boot/dts/qcom/msm8953.dtsi` declares `compatible = "arm,psci-1.0"` with
`method = "smc"` — PSCI owned by an EL3 monitor, with no EL2 stage in the chain.

> [!warning]
> Bits 9–11 of `0xE00` are also set. These are the hypervisor-restriction bits
> (`HVD`/`HVI` on my reading) and would lock EL2 down further, but I could **not** confirm
> the bit names from tooling — `search_data_types` for `SCR_EL3` returns nothing, so Ghidra
> is not carrying named bit-fields. Bits 0 and 1 are the ones that matter and are certain.

A research subagent pushed back that an HVC handler alone does not prove a hypervisor is or
isn't present. That is fair in general, but the `SCR_EL3.HCE` evidence above is direct and
does not depend on which files ship. Cheap cross-check if desired: see whether the device has
a `hyp` partition.

> [!tip]
> **Consequence:** to get EL2 you must modify TZ (set `HCE=1` and boot the kernel at EL2) or
> exploit TZ. There is no Linux-side or kernel-config route.

## Exception model

- `vbar_el3 = 0x86504000` (literal at `0x86500378`).
- 16 vector stubs, `0x80` bytes apart. `VBAR_EL3` points at **code**, not a pointer table.
- SMC from AArch64 EL1 enters at `+0x400` → `0x86504400`.
- Generic entry stub (`0x86504400`) saves all GP registers plus `SP_EL0`/`SP_EL1` to stack,
  then `br`s via a literal at `0x86504468` → **`0x865012d0`** (the common handler).
- `EC = (ESR_EL3 >> 26) & 0x3f`.
- Jump table at VA `0x86508350` (file offset `0xb350`), entries `0x00`–`0x38`, entry `0x39`
  is a `0xdeaddead` sentinel. **49 unique handler targets.**

## EC decoding correction

> [!warning]
> The static-analysis report labelled index `0x17` as "SMC from AArch64 lower EL" and `0x2a`
> as "HVC". **That is wrong.** Using the AArch64 ESR encoding:

| EC | Actual meaning | Jump-table target |
| --- | --- | --- |
| `0x11` | SMC from AArch32 lower EL | `0x86502310` |
| `0x12` | **SMC from AArch64 lower EL** | `0x86502324` |
| `0x17` | Permission fault from lower EL, AArch64 | `0x86502368` |
| `0x18` | Instruction Abort from lower EL, other (translation) | `0x86502388` |
| `0x2a` | System register access from EL2, AArch64 | `0x8650257c` |
| `0x2c` | Data Abort from EL1, AArch64 (translation) | `0x86501c50` |

This also corrects my own earlier assumption: I had read `0x2c` as the SMC path because it
sets `SCR_EL3.NS` before returning. It is actually a **data abort from EL1** — and that is
exactly consistent with the observed behaviour, since a fault taken from EL1 must return to
EL1 in the non-secure state. The EL2 conclusion is unaffected.

## Central finding: TZ dereferences EL1-controlled pointers

> [!success]
> This is the most important result so far.

Every handler in the dispatch table indexes through **`x20`**:

```
86501c94  ldr x8, [x20]
86501c6c  ldr x10, [x20, #0x8]
86501d0c  ldr w0, [x20, #0x10]
86501d10  ldr w1, [x20, #0x18]
86501d1c  str x13, [x20]
```

**No handler body ever assigns `x20`.** Across all 19 writes to `x20` in the image, the only
one inside the handler range `0x86501c20`–`0x86502680` is a stack restore at `0x86502060`.
The relevant restores are:

```
8650138c  ldp x20, x21, [sp, #0xa0]
865013f4  ldp x20, x21, [sp, #0xa0]
86501478  ldp x20, x21, [sp, #0xa0]
```

Offset `0xa0` is exactly where the generic entry stub stored `x20`/`x21`:

```
86504438  stp x20, x21, [sp, #0xa0]
```

**Therefore `x20` holds the EL1 value of register `x20` at the moment of the trap** — i.e. a
fully attacker-chosen pointer — and EL3 dereferences it with no ownership or range check.

Concrete example, `ec_19_handler` (`0x86502398`), decompiled:

```c
uVar1 = *(uint *)(x20 + 1) & 0x3fffffff;   // read from [x20+8] — attacker address
uVar3 = 1;
if (uVar1 == 0x2000102 || uVar1 == 0x2000109 || uVar1 == 0x2000305) goto ok;
if (uVar1 + 0xfdfffaff < 2) goto ok;
if (uVar1 == 0x2000902) goto ok;
uVar3 = 0;
ok:
  *x20 = uVar3;                            // write 0 or 1 to [x20] — attacker address
```

> [!caution]
> **This particular path is not an arbitrary write of a controlled value.** It writes only
> `0` or `1`, and that is the documented SMC return-value ABI — Linux passes a result-buffer
> pointer in a register and TZ fills it in.

The masked FID values sit in the `0x02000xxx` SMCCC range; the mask `0x3fffffff` strips
bits 30/31, so the original SMC32/SMC64 and standard/vendor encoding is not recoverable from
the comparison alone.

> [!tip]
> Consequence: searching the binary for a literal `0xC200xxxx` finds nothing *by
> construction*. Do not read that as "there is no vendor SMC ABI".

> [!question]
> **The actual hunt is therefore:** find any handler that does *more* with an `x20`-derived
> pointer than compare-then-write-a-constant — a copy, an index, a length, a nested
> dereference. The FID whitelist is currently the only thing standing between an
> attacker-controlled address and an EL3 read/write.

## False positive killed: FUN_86503304

The attack-surface report ranked this first, at "High/medium" — handler `0x02000502` loads
`x0=[x20+0x10]`, `w1=[x20+0x18]` and writes through the caller-derived pointer. Ghidra
rendered it as:

```c
cVar1 = FUN_8650335c();          // no argument visible  -> looks unchecked
if (cVar1 == 1) { lock(); *param_1 = param_2; unlock(); }
```

The instructions show otherwise:

```
86503314  mov x20, x0      ; pointer kept, NOT dereferenced
86503318  mov w19, w1      ; the value to write
8650331c  bl  0x8650335c   ; x0 = pointer value passed straight through
86503340  str w19, [x20]   ; write only if the gate allowed it
```

And the gate compares that pointer against 18 entries at `0x86508520` which are **physical
IPC handle addresses**, not magic numbers:

```
0x0b1880b0  0x0b1880b8   0x0b1980b0  0x0b1980b8
0x0b1a80b0  0x0b1a80b8   0x0b1b80b0  0x0b1b80b8
0x0b0880b0  0x0b0880b8   0x0b0980b0  0x0b0980b8
0x0b0a80b0  0x0b0a80b8   0x0b0b80b0  0x0b0b80b8
0x0193d100                  0x01c46000
```

> [!success]
> That is a correct allowlist of known-safe write targets. **Candidate #1 is a false
> positive** — killed early rather than three days in.

## EL3 context save and restore

`FUN_86500d70` (save) / `FUN_86500e30` (restore) handle the full EL1+EL3 context:

```c
spsr_el1  = p[0];    elr_el1   = p[1];
ttbr0_el1 = p[6];    ttbr1_el1 = p[5];
tcr_el1   = p[7];    sctlr_el1 = p[0xb];
elr_el3   = p[0x17]; scr_el3   = p[0x18];
spsr_el3  = p[0x19]; cptr_el3  = p[0x1a];
```

Taken at face value this would hand an attacker the `ERET` target and `SCR_EL3`. I checked
the caller chain rather than assuming — it is **not** directly EL1-reachable:

```
FUN_86502f50:
  lVar1 = FUN_86502c2c(0);        // per-CPU saved-context block (TZ-owned)
  FUN_86502cac(lVar1 + 0x108);    // restore from TZ's OWN save area
  FUN_86502cac() also null-guards: param==0 -> infinite loop
```

The struct comes from TZ's own per-CPU save area, written at exception entry by the save side.
So this is the normal exception-return path.

> [!tip]
> The bug hunt target is anything that lets EL1 influence that save block, or reach
> `FUN_86500e30` with attacker data.

## Target confirmed: sakura (Redmi 6 Pro)

The firmware being analysed is now positively identified. `sakura-stock/images` is a stock
Xiaomi fastboot ROM, build `d1s-sakura-india-p-stable-symbols-20200508`, and all three images
hash **byte-identical** to the ones in this repo:

| Image | Size | SHA-256 (first 16) | Match |
| --- | --- | --- | --- |
| `tz.mbn` | 1,531,776 | `7f21871366071836` | identical |
| `sbl1.mbn` | 401,492 | `e463227e8c345e47` | identical |
| `emmc_appsboot.mbn` | 689,564 | `fc57d7097087e0c1` | identical |

> [!success]
> This validates the whole static analysis: the `tz.mbn` under Ghidra is genuine, unmodified,
> stock sakura firmware, not a dump from some other device.

## The Firehose programmer exposes peek and poke

> [!danger]
> **This overturns the earlier conclusion that delivery was blocked.**

`sakura-stock/images/prog_emmc_firehose_8953_ddr.mbn` (399,552 bytes, ELF32 ARM, entry
`0x8009330`) is a device-specific, factory-signed programmer for this exact handset. Its
Firehose command table sits at file offset `0x3c100` and contains:

```
configure, program, firmwarewrite, patch, setbootablestoragedrive, emmc, power,
benchmark, read, getstorageinfo, getcrc16digest, getsha256digest, erase, peek, poke
```

`peek` and `poke` are **both recognised commands**. In a Firehose programmer these are
arbitrary physical memory read and write, driven from the host over the XML interface, with no
fuse or signing check behind them. The dispatcher has a `WARNING: Ignoring unreco[gnised
command]` fallback, so the table is the full accepted set.

Build identity strings confirm the lineage: `OEM_IMAGE_VERSION_STRING=c3-miui-ota-bd116.bj`,
`OEM_IMAGE_UUID_STRING=Q_SENTINEL_{7702A6B6-2304-4FA9-96CB-2485B8B12FA8}_20200508_1626`, build
id `8953A-JAADANAZA-40000000`, with DDR init paths for `pm8953_pmi8950`, `pm8953_pmi8940` and
`pm8953_pmi8937`.

### Why this matters

Public research by Aleph Security on Qualcomm EDL programmers covers **this exact SoC
generation**: they obtained and reverse-engineered PBLs for MSM8917, MSM8937 and MSM8953, and
tested Xiaomi MSM8953 programmers from the Note 4, Mi 5X, Mi A1 and Mi Max 2. Their results
differed by device — on MSM8937 (Nokia 6) they demonstrated a **complete secure-boot bypass**,
and on MSM8953 they demonstrated programmer-level access and a working memory-execution path.

The technique is not an unauthenticated Sahara flaw. It is a **post-authentication compromise
of an accepted programmer**: obtain privileged execution inside the Firehose image, then remap
the PBL's page tables, copy the PBL into writable memory, remap the PBL virtual address onto
the clone, patch the verification, and continue booting. No physical ROM is touched and no
unsigned image is ever presented to the real PBL.

> [!success]
> **Verified in this programmer: both are unrestricted, and neither is behind the
> authentication gate.** See [[The sakura Firehose programmer is an arbitrary memory primitive]].

## The sakura Firehose programmer is an arbitrary memory primitive

> [!danger]
> `peek` and `poke` in `prog_emmc_firehose_8953_ddr.mbn` perform **unauthenticated arbitrary
> physical memory read and write at any 32-bit address**, with no range check. This is the
> precondition for the Aleph PBL-remapping secure-boot bypass, and it is present in the loader
> that ships with the device.

### The command dispatch has an auth gate, and peek/poke are outside it

`FUN_0803ee58` is the Firehose command dispatcher. It has an authentication concept — there is
a literal string *"ERROR: Only nop and sig tag can be recevied before authentication."* (sic)
and an auth flag at `DAT_08060618`. That flag gates an early, specific command set only. After
that, commands fall through a flat sequence of `FUN_0804eae2(&DAT_08071778, <name>)` string
comparisons with **no flag check at all**:

| Command | Handler | Auth-gated? |
| --- | --- | --- |
| `configure` | `FUN_0802c990` | no |
| `program` | `FUN_0802e720` | no |
| `firmwarewrite` | `FUN_0802d140` | no |
| `patch` | `FUN_0802db50` | no |
| `setbootablestoragedrive` | `FUN_0802f2e8` | no |
| `power` | `FUN_0802e5e4` | no |
| `benchmark` | `FUN_0802c59c` | no |
| `getstorageinfo` | `FUN_0802da18` | no |
| `getcrc16digest` / `getsha256digest` | `FUN_0802d4f4(1/0)` | no |
| `erase` | `FUN_0802ce98` | no |
| **`peek`** | **`FUN_0802e194`** | **no** |
| **`poke`** | **`FUN_0802e38c`** | **no** |
| (unrecognised) | warn + `FUN_0804c564(1)` | — |

### peek — arbitrary read

`FUN_0802e194` parses `SizeInBytes` and `address64` from the Firehose XML, then:

```c
FUN_0803239c("Using address %p", local_440);
...
FUN_080064b0(auStack_428, 0x200, "0x%02X ", *(undefined1 *)(local_440 + uVar5));
```

The only rejections are a string-parse failure (`"Failed to get address"`) and
`local_440 == 0 || size == 0` (`"Invalid parameters"`). **There is no range, alignment or
permission check on the address whatsoever** — any non-zero 32-bit value is dereferenced.

### poke — arbitrary write

`FUN_0802e38c` parses `address64`, `SizeInBytes` and `value`, then:

```c
else if (size <= 8) {
    FUN_0803239c("Using address %p", puVar8);
    do {
        *puVar8 = (char)uVar11;     // write at an arbitrary address
        puVar8 = puVar8 + 1;
        uVar11 = uVar11 >> 8;       // little-endian, up to 8 bytes
    } while (...);
}
else {
    FUN_0803239c("Cannot handle size in bytes greater than %llu", 8);
}
```

Same story: the only guards are a parse failure, a null/zero parameter, and the 8-byte size
cap. **No address validation.**

### What follows from this

If this programmer is accepted by the device's PBL — which is untested — then the chain is:

1. Enter EDL 9008.
2. Upload this factory-signed programmer (it is signed for exactly this SoC and OEM).
3. `peek`/`poke` give arbitrary physical memory read/write from the host.
4. Per the Aleph technique, use that to copy the PBL into writable memory, remap the PBL
   virtual address onto the copy, and patch its verification.
5. Boot an attacker-supplied `tz.mbn`, which the patched PBL now accepts.

No unsigned image is ever presented to the unmodified PBL, and no physical fuse is touched.

> [!question]
> **What is still unverified.** Three things, and only the first needs hardware:
>
> 1. Whether this device's PBL actually accepts this programmer, and whether it applies any
>    post-Sahara check of its own. This is the gating question for the whole approach.
> 2. Whether any address range is W^X or otherwise protected at the point `poke` writes. The
>    handlers do not check, but hardware may.
> 3. Whether the remap approach needs `peek`/`poke` to reach a specific physical window.
>
> Items 2 and 3 are answerable only at runtime. Item 1 is answerable with `adb reboot edl` or
> a test-point entry and one Sahara handshake.

## The x20 surface: no bounds check, read and written in one call

> [!danger]
> This is the concrete counterpart to CVE-2019-2318 and CVE-2020-3619 in this specific
> `tz.mbn`. Both are read straight out of the binary.

> [!info]
> **Re-verified against the live Ghidra program** (2987 functions, 11 annotations intact after
> the instance was reopened). All three load-bearing claims check out:
>
> ```
> ; claim 1 - x20 save/restore at [sp,#0xa0]
> 0x86504438  stp x20, x21, [sp, #0xa0]     ; entry stub spills EL1's x20
> 0x8650138c  ldp x20, x21, [sp, #0xa0]     ; handler restores it (also at +0x68, +0xdc)
>
> ; claim 3 - EC extraction
> 0x865012d4  mrs  x4, esr_el3
> 0x865012d8  ubfx x4, x4, #0x1a, #0x6      ; EC = ESR >> 26 & 0x3f
> ```
>
> **Claim 2 is stronger than recorded.** `SCR_EL3 = 0xe00` appears at **five** sites, not three:
>
> | VA | Function |
> | --- | --- |
> | `0x8650019c` | `FUN_86500180` |
> | `0x865010f0` | (no function) |
> | `0x86501288` | `FUN_86501208` |
> | `0x865013ac` | `el3_exception_common` |
> | `0x865016f0` | `FUN_86501574` |
>
> That strengthens rather than weakens the EL2 conclusion — more of the EL3 code paths are
> writing a `SCR_EL3` with `HCE` clear.

> [!success]
> **Independently re-confirmed with capstone against the verified stock image**
> (`dumps/tz.mbn`, SHA-256 byte-identical) via `harness/mbn.py` — no Ghidra in the loop,
> which matters because the decompiler has misled before. All four load-bearing
> instructions decode exactly as recorded: `0x86504438 stp x20,x21,[sp,#0xa0]`,
> `0x8650138c ldp x20,x21,[sp,#0xa0]` (then `add sp,sp,#0x108; eret` at `0x865013a4`),
> `0x865012d4 mrs x4,esr_el3; ubfx x4,x4,#0x1a,#6`, and the dispatcher
> `0x86501c94 ldr x8,[x20]; and w9,w8,#0x3f00ffff`. One detail to add: the entry stub
> opens with `stp x29,x30,[sp,#-0x10]!; bl 0x86508320; ldp x29,x30,[sp],#0x10` *before*
> the `sub sp,sp,#0x108` and the register spill — a short leading call, not previously
> noted, that runs ahead of the frame save.

> [!note]
> One method caveat worth recording: the exception entry stub at `0x86504400` has **no function
> boundary** in Ghidra, so operand searches and `/disassemble_function` both miss it entirely.
> The `stp x20, x21, [sp, #0xa0]` save is only visible via `/disassemble_bytes` on an explicit
> range. That is easy to mistake for "the save doesn't exist" — it does, and it is load-bearing.

The generic exception entry at `0x86504400` spills the whole lower-EL register file onto EL3's
stack:

```
0x86504410  stp x0,  x1,  [sp]
0x86504414  stp x2,  x3,  [sp, #0x10]
   ... through ...
0x86504438  stp x20, x21, [sp, #0xa0]      <- EL1's x20 preserved here
0x8650443c  stp x22, x23, [sp, #0xb0]
0x86504440  stp x24, x25, [sp, #0xc0]
0x86504444  stp x26, x27, [sp, #0xd0]
0x86504448  stp x28, x29, [sp, #0xe0]
0x8650444c  mrs  x0,  sp_el0
0x86504450  stp x30, x0, [sp, #0xf0]
0x86504454  mrs  x0,  sp_el1
0x86504458  str  x0,  [sp, #0x100]
0x8650445c  ldr  x16, 0x86504468           ; -> 0x865012d0, the common handler
```

and the common handler restores it before returning:

```
0x8650138c  ldp  x20, x21, [sp, #0xa0]      <- restored here
0x86501390  ldp  x22, x23, [sp, #0xb0]
0x865013a0  add  sp, sp, #0x108
0x865013a4  eret
```

**`[sp,#0xa0]` is a symmetric round-trip.** The stub writes EL1's `x20` there and the handler
reads it back from the same slot. Nothing between the `SMC` trap and the `x20` dereference at
`0x86501c94` assigns `x20` — the only write in the entire handler region is the stack restore
itself. Therefore `x20` at the point of use is EL1's `x20`, fully under lower-EL control.

> [!tip]
> This closes the last gap. `tzprobe` existed only to check this empirically, so it is no longer
> load-bearing. Combined with the two findings below, the `x20` surface is fully characterised:
> the caller chooses the pointer, TZ dereferences it unvalidated to `0x198`, and the buffer is
> both read and written within a single dispatch.

> [!warning]
> **Correction to an earlier claim in this document.** The `[x20,#0x198]` and `[x20,#0x100]`
> accesses are **not** EL1-controlled. A third pass established that in the two functions using
> them, `x20` is rebuilt from TZ constants *before* the access:
>
> ```
> 0x86500cdc  mov  x20, #0 ... add x20, x20, #0x13000   ; x20 = TZ static base
> 0x86500ce8  ldr  w1, [x20, #0x198]                    ; a TZ global, not a caller pointer
>
> 0x865019e4  adrp x20, 0x86514000
> 0x865019e8  add  x20, x20, #0                         ; x20 = TZ global base
> ```
>
> My earlier "no bounds check on `x20`, dereferenced to 0x198" overstated it: those two
> particular offsets are register reuse, not the caller's pointer. The defect is confined to the
> SMC-handler region where `x20` genuinely is the saved EL1 register. The list of 11 offsets is
> accurate as a list of `[x20+N]` accesses, but only those on the restored-frame path are
> attacker-influenced. The `0x02000502` allowlist bug below is unaffected and stands on its own.

### x20 is dereferenced at 11 offsets, up to 408 bytes, and never validated

Every `[x20 + N]` access in the image was enumerated. The offsets touched are:

```
0x000  0x004  0x008  0x010  0x018  0x020  0x030  0x048  0x0f8  0x100  0x198
```

The highest is **`[x20,#0x198]`** — 408 bytes past a pointer the lower EL supplied.

Searching for any validation of `x20` returns essentially nothing:

- `cmp x22, x20` at `0x86501aec` — a register-to-register compare, not a range check
- `cmp w9/w8, #0x200, LSL #12` at `0x86501938` / `0x865018d0` — compares against `0x200000`,
  nothing to do with `x20`

**There is no length argument, no range check and no masking on `x20` anywhere.** TZ
dereferences a lower-EL pointer at up to 408 bytes past its start with no idea how big it is.
That is the CVE-2019-2318 shape — a TrustZone arbitrary read driven by a non-secure caller.

> [!danger]
> **A caller-controlled pointer now lands in TZ-owned state.** Found by a parallel pass over
> `0x86501a00`–`0x86501c00`. This is the write direction that was missing.

### `tz_copy_caller_struct` puts 72 bytes of EL1 data into TZ context

An exception handler reachable from a lower-EL SMC copies a caller-supplied structure into a
TZ-owned per-CPU context block:

```asm
0x86501a74  mov  x20, x0              ; x0 = saved EL1 x1, an arbitrary caller pointer
0x86501a7c  bl   0x86502c2c           ; -> TZ-owned per-CPU context (dest in x22)
0x86501ac8  ldr  x12, [x20, #0x48]    ; EL1 value
0x86501acc  stp  x12, x13, [x22, #0x1c0]   ; -> context[0x38], a controlled pointer
0x86501b00  mov  w8, #0x9
0x86501b04  ldr  x17, [x20], #0x8      ; 9 quadwords from EL1
0x86501b0c  str  x17, [x22], #0x8      ; into TZ context offsets 0x00..0x40
0x86501b10  b.ne 0x86501b04
```

So **EL1 words 0–7 land at `context[0x00..0x38]` and word 8 at `context[0x40]`**, with
`context[0x38]` additionally taken from `source+0x48`.

> [!success]
> **`context[0x40]` is subsequently dereferenced as a pointer** — case `0x11` in the same
> handler uses it as a load address. EL1 therefore chooses the address TZ reads from. That is an
> attacker-controlled read, and it is the first genuinely EL1-influenced pointer in TZ-owned
> state this analysis has produced.

### The attribute routine is a page-table walker, and it is bounded

> [!danger]
> `FUN_8650532c` is not a general attribute setter. It is a **page-table walk that writes PTL
> descriptors**, and the caller controls the range it operates on.

The dispatcher `FUN_86505de0` masks all address arguments to 33 bits (`local_68 = 0x1ffffffff`),
and the gate before the walk is explicit:

```
(uVar17 & 0xfffffffffffff000) != uVar17   -> reject   // must be page-aligned
(uVar28 & 3) != 0                          -> reject   // size must be 4-aligned
uVar17 >> 0x21 != 0                        -> reject   // address must be < 2^33
0x800000 < uVar28                          -> reject   // size must be < 8 MiB
0x200000000 < uVar24 + uVar28*0x400        -> reject   // end must stay < 2^37
(uVar17 & 0x3fffffff) == 0 && (uVar28 & 0xfffff) == 0   // 1 GiB-aligned, 1 MiB multiple
```

and then the walk itself:

```
*puVar31 = uVar26 | uVar17;               // <-- writes a page-table entry
    ... per-page: flag test (uVar29 & 3) == 3, then (uVar29 & 1) -> FUN_86506d7c
    ... and FUN_86506b30(param_1, uVar28, 2, lVar23) per iteration
FUN_86506dc4(param_1);                     // TLB/cache maintenance to match
```

> [!success]
> So `tz_copy_caller_struct` is not merely copying a struct: an EL1-chosen pointer selects a
> **1 GiB-aligned region below 8 GiB**, and TZ walks and rewrites the page-table entries covering
> it, then does the TLB maintenance to make the new attributes live. The attacker chooses the
> region; the flags (`0x8065`, `0x800`) choose the attributes.

> [!caution]
> **What that gives is not yet EL3, and the limit matters.** The alignment and size constraints
> are real: the region must be 1 GiB-aligned and the size a 1 MiB multiple, so this is coarse —
> it is not a way to remap an arbitrary single page. What it *is* is host-driven control of
> memory attributes over a large attacker-chosen range, which on its own is a serious primitive
> (making a secure page non-secure, or a data page executable, depending on what `0x8065`/`0x800`
> decode to). Resolving those two flag values is the single highest-value remaining analysis.

### Two other things in the same range

**Chosen-page memory attributes.** The caller pointer is page-aligned and a length derived from
`align(param_1 + 0x1050) - align(param_1)`, then handed to an attribute-management routine with
flags `0x8065`, then again with `0x800`:

```asm
0x86501a94  and  x19, x20, #0x1000        ; page-align the caller pointer
0x86501aa8  mov  w3, #0x8065
0x86501ab8  bl   0x8650532c                ; first transition
0x86501b34  mov  w3, #0x800
0x86501b44  b    0x8650532c                ; second transition
```

The caller influences the start and the page count. **The semantics of `0x8065`/`0x800` are not
yet resolved** — that is the highest-value unknown now. If those flags carry no-execute or
secure-attribute bits, this is a chosen-page attribute primitive.

**The architectural address-translation instruction is reachable.** For cases `0x2c`/`0x2d`,
`[x20+8]` is used as the operand of `AT S12E1R` / `AT S12E1W` — the caller supplies the
translation-table address that EL3 then reads.

> [!caution]
> **Not yet a write primitive.** The copied context fields are EL1-controlled, but whether any
> of them later reaches a control register, a function pointer, or a secure write outside this
> range is unproven. That is the next question.

### CORRECTION: the vendor command IDs were wrong throughout this document

> [!danger]
> I repeatedly stated the five-entry vendor table at `0x86508328` is reached by IDs
> `0x340105ff`–`0x34010603`. **That is wrong — those IDs are not reachable.**

The index is built by subtracting a constant assembled at `0x86501d64`:

```asm
0x86501d64  mov  w15, #0xcbff0000
0x86501d68  movk w15, #0x5ff         ; w15 = 0x05ffcbff = -0x3400fa01
0x86501d6c  add  w13, w28, w15        ; w13 = w28 - 0x3400fa01  (mod 2^32)
0x86501d70  cmp  w13, #0x4
0x86501d74  b.hi 0x86501dc0           ; bounds check -> default
0x86501d80  ldr  x15, [x15, x13, LSL #3]
0x86501d84  br  x15
```

The five reachable IDs are **`0x3400fa01`–`0x3400fa05`**:

| Entry | Index | Handler |
| --- | --- | --- |
| 0 | 0 | `0x86501d88` |
| 1 | 1 | `0x86501dc0` (the shared default handler) |
| 2 | 2 | `0x865027c4` |
| 3 | 3 | `0x86501eb0` |
| 4 | 4 | `0x86501ecc` |

Checked directly: `0x340105ff` yields index `0xbfe` and `0x34010603` yields `0xc02` — both far
above `#4`, both rejected by the `b.hi`.

> [!caution]
> The error came from my own earlier reading of the jump table and then propagated into **two
> subagent briefs**, so their handler attributions for `0x8650208c`, `0x865020d0` and
> `0x865020f0` should be treated as **unverified** — those are table entries at indices ≥ 5 that
> the guard cannot reach. Any finding attributed to those three addresses needs re-checking.

## Data flow is TZ → EL1, not a TOCTOU (and that is better)

> [!success]
> **The one open question is settled, and not in the way CVE-2020-3619 describes.** There is no
> time-of-check/time-of-use window here — and that removes the need for one.

The most promising-looking block was re-examined instruction by instruction:

```
0x86501f50  ldr  x9, [x20, #0x30]      ; read from the EL1 buffer
0x86501f58  b.ne 0x86502040            ; ... and branch on it
0x86501f88  ldr  x4, [x24]             ; value comes from a TZ-owned object
0x86501f9c  str  x4, [x20]             ; ... and is written to the EL1 buffer
0x86501fa0  ldr  x5, [x24, #0x8]
0x86501fa8  str  x5, [x20, #0x8]       ; second word, same direction
```

**The written value is loaded from `x24`, never from `x20`.** And `x24` is never itself derived
from `x20` — across the whole handler region it appears only as a frame restore
(`0x86501b54` / `0x86502068`, `stp`/`ldp x24, x23, [sp, #0x20]`) and as an operand of TZ-owned
accesses.

So the flow is strictly one-directional: **TZ-owned memory → EL1 buffer**. TZ never re-reads
the EL1 buffer between validating something in it and writing through it. **CVE-2020-3619's
TOCTOU shape does not apply to this code.**

> [!tip]
> **Why that is a better result, not a worse one.** Without a TOCTOU, an attacker does not need
> to win a race. The EL1-supplied values — `[x20,#0x10]`, `#0x18`, `#0x20` as arguments, and
> `[x20,#0x30]` as a path selector — **steer** the dispatch, and the offsets are attacker-chosen
> and unvalidated out to `0x198`. That is a controlled read primitive into TZ state with no
> timing requirement at all, which is a far more reliable thing to build on than a race that has
> to be won against a concurrent mapper.

> [!caution]
> What this does **not** give is the direction we actually want. The write into EL1 memory is
> fed from TZ-owned state, so it is a *read* of secure data rather than a write of chosen data.
> Turning that into arbitrary write needs either a different handler where an EL1-supplied value
> flows *into* the stored word, or a TZ-owned object whose contents the caller can influence.
> That is now a well-defined search rather than an open question.

> [!danger]
> **A real bug, verified — but two of my descriptions of it were wrong.** The type confusion is
> genuine; the details below correct what I previously wrote.

### The type confusion, instruction by instruction

The FID `0x02000502` path loads a **full 64-bit pointer** and passes it to a validator that only
looks at the low half:

```asm
0x86501e88  ldr  x0, [x20, #0x10]     ; 64-bit pointer from EL1
0x86501e8c  ldr  w1, [x20, #0x18]     ; 32-bit value to write
0x86501e90  bl   0x86503304
```

Inside the validator, the comparison is 32-bit:

```asm
0x86503360  mov   w8, wzr
0x86503364  add   x9, x9, #0x520        ; table at 0x86508520
0x86503368  ldr   w11, [x9]             ; 32-bit allowlist entry
0x8650336c  cmp   w11, w0               ; only the low 32 bits of the pointer
0x86503370  beq   0x8650338c            ; -> returns 1 (allowed)
0x8650337c  cmp   w8, #0x11             ; 18 entries
0x86503380  bls   0x86503368
```

and the store uses the **full pointer**, but is a **32-bit** store:

```asm
0x86503314  mov  x20, x0                ; 64-bit pointer preserved
0x8650331c  bl   0x8650335c             ; 32-bit check
0x86503340  str  w19, [x20]             ; 32-bit write through the 64-bit pointer
```

**So the check is `low32(A2) == allowlisted`, and the write is `*(uint32_t *)A2 = low32(A3)`** —
a 32-bit check guarding a 64-bit pointer. I previously called this "a 64-bit write", which was
wrong: the write *width* is 32 bits; it is the *pointer* that is 64-bit and only half-validated.
A pointer of `0x000000010b1880b0` compares equal to `0x0b1880b0` yet refers elsewhere, and 4
bytes land there.

> [!caution]
> **Exploitability looks unlikely — a dedicated pass came back negative.** The allowlisted
> addresses are *not* TZ image addresses. `readelf -l` gives TZ mappings as `0x86500000–0x86508567`,
> `0x86509000–0x86515f6b`, `0x86516000–0x86520fff`, `0x86540000–0x865e30db`, `0x865e4000–0x865f750f`,
> `0x865f8000–0x8665047f`, `0x86651000–0x8665af57`, `0x86666000–0x8669dfff`, `0x8669e000–0x8669ffff`,
> `0x866fb000–0x866fcfff`. **None of the 18 fall inside any of them.**

> The only references to the sixteen `0x0b...` values in the entire image are the allowlist table
> itself; same for `0x01c46000`. The apparent second occurrence of `0x0193d100` at `0x865ced3e` is a
> byte pattern straddling an instruction boundary, with no xref. String searches for `ipc`, `smsm`,
> `rproc`, `pdh`, `glink`, `qrtr`, `rpmi`, `aoss` found nothing identifying them. RPM/SSC strings
> exist (`RPM_WDOG`, `RPM_ERR`, `smem_boot_init: ...`) but tie to nothing here.

> So they are opaque externally-supplied constants, plausibly an MMIO or shared-memory window,
> and **the image contains no evidence a +4 GiB alias is mapped**. The EL3 MMU is configured at
> runtime (`TTBR0_EL3`/`MAIR_EL3`/`TCR_EL3` written by helpers such as `0x865077d8`), so page
> tables are not recoverable statically — but absent supporting evidence, and a 4 GiB alias being
> an unusual thing to map deliberately, this is **a real but probably unexploitable** defect.

> [!tip]
> **Net assessment.** The type confusion is genuine: the check truncates to `w0` while the store
> uses the full `x20`. What changed is the expected payoff. It is a hardening bug — a 32-bit
> allowlist guarding a 64-bit pointer — not a path to EL3 on its own. The write is bracketed by
> lock calls on a TZ global at `0x86514300`, so the intent was plainly to restrict writes to a
> small fixed set, and it mostly does. I would not spend more time weaponising the alias; the
> other two primitives are the better use of effort.

> [!note]
> The 16 `0x0b...` values are still worth identifying from outside the image. A regular 8-byte
> stride across four regions is characteristic of a hardware register block or IPC doorbell array,
> and knowing what they address would say what a legitimate `poke` there was for.

### The `0xb` caller-pointer copy is a read, not a write

> [!caution]
> Flagged by a subagent as an "arbitrary-pointer write". Checked directly: **it is a read**, and
> it is length-bounded. Recording the disproof so nobody chases it again.

Case `0xb` at `0x865021c4` takes a caller pointer and passes it to `FUN_86505000`:

```asm
0x865021c4  ldr  x25, [x20, #8]        ; caller-controlled pointer
0x865021e0  bl   0x86502c2c            ; per-CPU block, selector 3
0x865021f0  ldr  x8, [x26, #0x200]
0x865021fc  bl   0x865057c0            ; gate
0x86502200  and  w11, w0, #0xff
0x86502204  cbz  w11, 0x86502714       ; skip if the gate fails
0x86502208  ldr  x2, [sp, #0x8]        ; TZ block, selector 2
0x8650220c  mov  w1, #0x210            ; length
0x86502214  mov  x0, x25               ; source = caller pointer
0x86502218  bl   0x86505000
```

`FUN_86505000` is a bounded copy:

```c
ulong FUN_86505000(void *param_1, ulong param_2, void *param_3, ulong param_4)
{
    if (param_4 < param_2) param_2 = param_4;   // clamp to destination size
    FUN_86507268(param_1, param_3, param_2);    // memcpy(TZ_block, caller_ptr, 0x210)
    return param_2;
}
```

> [!info]
> Direction matters: `FUN_86507268(param_1, param_3, param_2)` is `memcpy(dst=param_3, src=param_1,
> n=param_2)`, so this is `memcpy(TZ_block, caller_ptr, 0x210)` — **data flows from EL1 into TZ
> memory**, which is state injection of the kind already catalogued, not an arbitrary write. The
> length is fixed `0x210` and additionally clamped against `param_4`, so there is no
> length-controlled overflow. Reading `0x210` bytes from a caller pointer is no more powerful
> than the four injection paths already recorded.

The gate `FUN_865057c0` is a per-CPU ownership check, not a memory-safety check:

```asm
0x865057d0  bl   0x86508220          ; current CPU id
0x865057d4  cbz  x19, 0x865057ec      ; null -> return 0
0x865057d8  ldr  x8, [x19]           ; a count
0x865057dc  add  w9, w0, #0x1        ; cpu + 1
0x865057e0  cmp  w9, w8
0x865057e4  cset w0, eq              ; 1 if cpu+1 == *ptr
```

### Where the EL1-injected state actually ends up

> [!summary]
> A dedicated pass traced every consumer. **None of the three injection points reaches a control
> register, a function pointer, or a dispatch index.** The one real sink — the EL3 control-register
> restore — is fed from fields the callers do not write.

The per-CPU allocator `FUN_86502c2c` indexes a table at `DAT_8650d0b0 / 0xd4d0 / 0xd2c0 / 0xd700`
(0x210 bytes each, index 3 pooled per CPU). Mapping the three injections against it:

| Injection | Destination | What it writes | Verdict |
| --- | --- | --- | --- |
| `smc_copy_caller_0x48` (`0x86501a64`) | **index 2** | fixed 0x48 bytes at offsets `0x00..0x40`, plus `+0x48` → `ctx[0x38]` | Read sink only |
| vendor family `0x340105ff`–`0x34010603` | index 1 / index 3 | five words into offsets `0x00..0x20` | No readers found |
| `0x04000020` → `FUN_86502e9c` | **index 3** | `caller[0]`, `caller[1]`, `caller+0x48` → `idx3+0x1c0`, constants at `+0x1d0`/`+0x208` | Data only |
| **separate path at `0x865024d8`** | object in `x25` | `caller[0x40]` → `obj+0x1c0` | Data only — see below |

> [!warning]
> **A fourth injection path exists, and I missed it in the commit message.** Verified directly:
> ```
> 0x865024d8  ldr  x12, [x20, #0x40]   ; caller-controlled 64-bit value
> 0x865024dc  cbz  x12, 0x865024ec     ; only a null check
> 0x865024e4  str  x12, [x25, #0x1c0]   ; -> object+0x1c0
> ```
> So the vendor family is not strictly bounded to offsets `0x00..0x20` as I wrote. The only
> validation is a non-zero test. This does **not** change the conclusion below, because `+0x1c0`
> is still nowhere near `0x17`–`0x1a`, but the earlier "offsets 0x00–0x20" summary was wrong.

> [!caution]
> **Do not conflate `+0x1c0` with `+0x200`.** Handlers at `0x8650208c` / `0x865020d0` load
> `[x26,#0x200]` and pass it to `FUN_865057c0`. That is a *different* object field reached through
> a different path. Whether the object written at `+0x1c0` is the same object later read at
> `+0x200` — i.e. whether an object transition connects them — was not traced, and is the
> natural next question.

> [!danger]
> **The sink is real but out of reach of these injections.** `tz_ctx_restore_el1` writes
> EL3 control registers from a context struct:
> ```
> 0x86500ebc  msr elr_el3,  x2      <- ctx[0x17]
> 0x86500ec4  msr scr_el3,  x1      <- ctx[0x18]
> 0x86500ec8  msr spsr_el3, x2      <- ctx[0x19]
> 0x86500ed0  msr cptr_el3, ...     <- ctx[0x1a]
> ```
> But the injections write **offsets 0x00–0x40** (index 2) or 0x00–0x20 (index 1/3). **None of
> them reaches `0x17`–`0x1a`.** That is the single most important negative result in the project:
> the obvious EL3-control-flow primitive is real, and our injections cannot reach it.

Other consumers checked and cleared:

- **Case `0x11`** dereferences `idx3[0x40]` — an **EL1-selected read address**, the best of the lot, but a read.
- `FUN_86502efc` stores the EL1 argument at offset 0 and it is later returned to EL1 as a result value — not a pointer, not called.
- `FUN_865033e8` only acts on the fixed pair (1, 0); `FUN_86503470` decompiles as a no-op; `FUN_8650320c` ignores its argument apart from per-CPU counters; `FUN_86507268` is a memcpy-like helper always called with fixed lengths.
- `FUN_86502b20` restores EL1 registers from offsets ≥ 0x118 — not injected.
- **No `blr` fed by EL1 data was found anywhere in the reachable set.**

> [!tip]
> This is a clean, well-bounded result rather than a failure. The next question is precise: is
> there an injection path that reaches offsets `0x17`–`0x1a` of an index-2 or index-3 context —
> i.e. anything that writes past `0x40` in the same object, or a call to the restore helper with a
> context the caller can shape. That is a tractable xref question, not a search from scratch.

### Other paths in the same dispatch

Worth recording alongside it, in descending value:

- **Vendor family `0x340105ff`–`0x34010603`** copies caller words `A0..A4` into TZ-owned objects
  at offsets 0, 8, 0x10, 0x18, 0x20. Direct EL1→TZ state injection. The table index *is*
  properly bounded (`cmp w13, #4; b.hi default`, then `ldr x15, [x15, x13, LSL #3]; br x15`), so
  there is no arbitrary function pointer here.
- **`0x04000020`** passes the caller frame to a helper that copies `A0`/`A1` into a TZ object.
  State injection, but the destination is TZ-selected rather than caller-selected.
- **`[x20,#0x30]`** selects between two fixed internal paths (write `-13` and exit, or the
  normal update), gated on a TZ global byte at `0x8650d0a8` being 1. An EL1-influenced branch,
  but not a hijack.
- **`0x02000501`** reads 32 bits *from* the caller pointer under the same 32-bit allowlist — a
  read primitive with the same truncation weakness.

## The same buffer is read and written within a single dispatch

In the SMC ID-dispatch window (`0x86501c94`–`0x86502050`) the caller's buffer is both sourced
and written, with values flowing between offsets:

```
; arguments read from the caller's buffer
0x86501d94  ldr  x18, [x20]
0x86501d9c  ldr  x3,  [x20, #0x8]
0x86501da4  ldr  x4,  [x20, #0x10]
0x86501dac  ldr  x5,  [x20, #0x18]
0x86501db4  ldr  x6,  [x20, #0x20]

; ... and later, results written back into it
0x86501e88  ldr  x0,  [x20, #0x10]      ; re-read
0x86501e8c  ldr  w1,  [x20, #0x18]      ; re-read
0x86501e94  str  xzr, [x20]             ; write

; and the most interesting block:
0x86501f50  ldr  x9,  [x20, #0x30]      ; read a further offset
0x86501f9c  str  x4,  [x20]             ; x4 came from [x20,#0x10]
0x86501fa8  str  x5,  [x20, #0x8]        ; x5 came from [x20,#0x18]
```

Values read from one offset are written to another, and the same offsets are re-read later in
the same call. **That is the CVE-2020-3619 shape** — non-secure memory touched more than once
during one TrustZone operation, which is what turns a read primitive into a write.

> [!caution]
> **What is and is not established.** Established statically: EL1 controls `x20` at the trap
> (save/restore pair, above); TZ dereferences it at 11 offsets up to `0x198` with no validation;
> and there is no TOCTOU, because the written value comes from TZ-owned state rather than being
> re-read from the EL1 buffer. **Not** established: a *write of caller-chosen data*. The EL3
> into-EL1 direction is a read of secure state, not a write primitive. Closing that gap means
> finding a handler where an EL1-supplied value flows into the stored word.

## The route to EL2, and why it runs through EL3

> [!danger]
> **EL2 is downstream of EL3 on this device.** There is no shortcut. The chain is fixed:

```
1. Arbitrary physical memory R/W   <- HAVE IT: Firehose peek/poke, verified live
2. Code execution in the programmer
3. Remap / patch the PBL
4. Boot a modified tz.mbn          <- EL3 achieved
5. Patch SCR_EL3 so HCE = 1
6. HVC now routes to EL2           <- EL2, finally
```

Steps 5 and 6 are the actual EL2 enablement, and they are trivial *once* step 4 lands —
`SCR_EL3` is written as a constant in three places (`0x865001a0`, `0x865010f4`,
`0x8650128c`) and the handler explicitly clears `HCE` before every `ERET`, so both would need
patching in a modified `tz.mbn`. All the difficulty is upstream of that.

> [!warning]
> **Honest expectation-setting.** Aleph Security completed this chain on MSM8937 (Nokia 6). On
> MSM8953 they demonstrated code execution and PBL extraction on `mido` but **did not complete
> the secure-boot bypass** — that is the published high-water mark for this SoC. On MSM8917 their
> PBL route failed at flash initialisation. So this is a genuine research effort, not a
> known-good recipe, and it may not land on sakura.

### What blocks each step right now

| Step | Blocker | Needs |
| --- | --- | --- |
| 2 | Programmer's EL and page-table layout unknown; WX pages not located | Device in EDL, Firehose memory analysis |
| 3 | PBL page set and MMU init behaviour unknown | Steps 1-2 done |
| 4 | Whether a patched PBL is enough, or SBL1 also resists | Step 3 done |
| 5-6 | — | Nothing, once EL3 exists |

### Ruled out as routes to EL2

- **`/dev/mem`** — `CONFIG_STRICT_DEVMEM=y`; reads of the secure region EFAULT.
- **In-kernel inspection** — the secure world is not a System RAM region, and `/proc/iomem` is
  redacted by `kptr_restrict`.
- **SMC from a kernel module** — attempted twice; both attempts faulted at
  `0xffffffffffffffff` (EC `0x25` DABT, FSC `0x06` level-2 translation fault). Cause not yet
  established; the first version's fault was self-inflicted (wrote `SP_EL0` to a kernel
  `vzalloc` address), the second did not touch `SP_EL0` and faulted identically.
- **Replacing `tz.mbn` on flash** — write gate is open (`devinfo+0x18 == 1`) but PBL/SBL
  signature verification still rejects the image at boot.
- **Bootloader unlock** — locally token-gated, and unlock does not lift the critical-partition
  restriction.

## Live result: the gate is open

> [!success]
> Tested on the device in authenticated EDL. **The PBL accepts the stock sakura programmer with
> no authentication, and `peek` works as an arbitrary physical memory read.**

```
$ lsusb | grep 05c6
05c6:9008 Qualcomm, Inc. Gobi Wireless Modem (QDL mode)

$ edl --loader=.../prog_emmc_firehose_8953_ddr.mbn
main - Device detected :)
main - Mode detected: firehose
```

No account, no token, no post-Sahara challenge. The stock programmer is accepted as-is, so
every concern raised in [[Flash and delivery paths for MSM8953]] about PK hashes and OEM
authorisation turned out not to apply to this device.

### The decompilation predicted the device's behaviour

Peeking address `0x0` was refused by the programmer itself:

```
firehose - [LIB]: Error: ... <data><log value="Invalid parameters" /></data>
```

That is exactly the guard in the decompiled `peek` handler — *"Invalid parameters"* is emitted
when `local_440 == 0 || size == 0`. The static analysis and the live device agree.

### Arbitrary physical read confirmed

```
$ edl --loader=... peekhex 0x1000 32
b'2c008de528108de54400000a010053e30190a0e32d9084052c608de22d008415'
```

Little-endian, that decodes as plausible ARM code (`e58d002c` = `str r2,[sp,#44]`,
`e58d1028` = `str r8,[sp,#40]`). An arbitrary 32-bit address was read with no range check,
exactly as `FUN_0802e194` shows.

### Write path accepted, not yet proven to change a value

`pokehex 0x1000 2c008de528108de5` — writing the eight bytes **already present** — completed
with exit 0, no *"Invalid parameters"*, and the follow-up read showed the bytes unchanged. That
proves the programmer accepts and executes the write path, but it is a semantic no-op.

> [!question]
> **Still to do:** a *value-changing* write, to prove a value actually lands. That genuinely
> modifies device memory, so it wants a deliberate choice of address. A read-modify-write
> (peek, poke a different pattern, read back, restore) on an address that is known to be data
> rather than executing code would close it.

### Partition layout (from Firehose `printgpt`)

| Partition | Offset | Length |
| --- | --- | --- |
| `sbl1` | `0x00180000` | `0x80000` (512 KiB) |
| `sbl1bak` | `0x00200000` | `0x80000` |
| `aboot` | `0x00c00000` | `0x100000` (1 MiB) |
| `dip` | `0x00e00000` | `0x100000` |
| **`tz`** | **`0x01000000`** | **`0x200000` (2 MiB)** |
| `tzbak` | `0x01200000` | `0x200000` |
| `devinfo` | `0x01800000` | `0x80000` |

There are also four custom partitions `bk1`–`bk4` of type `EFI_LINUX_DAYA`, which is not a
standard GUID and is worth identifying.

The `tz` partition is 2 MiB and `tz.mbn` is 1.46 MiB, so a modified secure-world image would fit
without resizing.

> [!warning]
> This does not remove the need for [[A read-then-write primitive via a cross-CPU mailbox]]. The
> two are independent: a TZ bug gives code execution *inside* the secure world, while the
> Firehose angle gives host-driven memory access *outside* it. A Firehose win would make the TZ
> bug unnecessary for most practical purposes — which is worth weighing before investing more
> in the bug hunt.

## SBL1 has a second surface: the ramdump path (off on this device)

> [!danger]
> SBL1 contains a **RAM-dump subsystem** — the surface CVE-2019-14071 describes ("reset handler
> bypasses access control when the debug path is enabled for RAM dumps"). It is present in this
> build. **But the enabling device-tree property is absent from both device trees this device
> actually uses**, so the path is off here.

`sbl1.mbn` is loaded in Ghidra (`ARM:LE:32:v8`, 2295 functions). The auth routine at
`0x08022088` decompiles exactly as the earlier static pass described — no keys, all crypto
behind vtables:

```c
iVar2 = FUN_08022e48();                                     // obtain a security object
(**(code **)(*(int *)(iVar2 + 4) + 0x28))(&DAT_0805ecc5); // vtable + 0x28
```

That confirms rather than contradicts "SBL1 is a dead end" for *image authentication*: the trust
anchor is below SBL1, so there is nothing to patch there.

### But there is another surface: RAM dumps

```
/mmc1/ram_dump/          VA 0x08024914  -> referenced by FUN_08024518
boot_sd_ramdump.c
boot_raw_partition_ramdump.c
useDebugChan             VA 0x08018de4  -> referenced by FUN_08018dc0
LOGDUMP.bin              VA 0x0802216c
```

and the enabling property is read straight from the device tree:

```c
undefined * FUN_08018dc0(void)
{
    iVar1 = FUN_08018c30("useDebugChan", auStack_10);   // DT property lookup
    if ((iVar1 == 0) && (local_8 != 0)) return &DAT_0805f2b8;
    return 0;
}
```

> [!success]
> **Checked against both device trees this device uses, and neither enables it.** Decompiled
> with `dtc` rather than trusting `strings`:
>
> | Property | daisy dtb | sakura kernel dtb |
> | --- | --- | --- |
> | `useDebugChan` | absent | absent |
> | `ram_dump` / `minidump` / `ramoops` | absent | absent |
> | `qcom,complete-ramdump` | absent | absent |
>
> The sakura stock `boot.img` has `second_size = 0`, so its DTB is appended to the kernel image
> rather than carried in the header. Both that appended DTB and the
> `msm8953-xiaomi-daisy.dtb` the project boots were checked. Ramdump *capability* nodes do exist
> (`qcom,complete-ramdump`, `qcom,dump-node`, `mem_dump_table`, `qcom,force-reg-dump`), so the
> subsystem is compiled in — it is the `useDebugChan` gate that is off.

> [!caution]
> A negative for this device, not for the image. **The code is present and reachable in
> principle**; only the DT property is absent. Since `useDebugChan` is a plain DT property it is
> settable by whoever controls the DTB — on this device, whoever controls `boot.img`, the same
> constraint that applies to everything else. Worth remembering that this path is closed here
> *only because this DT does not enable it*.

## SBL1 image authentication is a dead end

> [!summary]
> A full pass over `sbl1.mbn` found **no authentication bypass**, and discovered why:
> SBL1 does not hold the keys. This closes the "attack the boot chain directly" option and
> concentrates the remaining effort on the Firehose route.

`sbl1.mbn` (401,492 bytes, ARM32, entry `0x08008010`, code at VA `0x08005000` + file offset
minus `0x3000`) contains **no RSA, no ECDSA, no SHA implementation, no public-key modulus, no
certificate chain and no root hash**. The only `SHA1`/`SHA256` strings are diagnostic labels at
file offsets `0x514e2` and `0x514fa`.

Authentication is delegated through indirect objects and function tables:

```asm
080220bc: bl   0x08022e48      ; obtain a security object
080220c0: ldr  r0, [r0, #4]
080220c2: ldr  r1, [r0, #0x28]  ; vtable entry
080220c6: blx  r1               ; invoke it
```

The same shape appears on the per-segment path at `0x0802242e`. The actual crypto lives below
SBL1 — most consistently, in a PBL-backed secure-boot service with its root trust in ROM or
fuses.

> [!danger]
> **This is the important consequence:** there is nothing to patch. The usual "find the
> signature check and NOP it" approach is unavailable, because the check is not in this image.
> Rewriting `sbl1.mbn` on disk does not weaken authentication, and there is no embedded key to
> replace or disable.

### What SBL1 *does* do defensively

It validates extensively before loading, which argues against a malformed-header attack:

- Range registration with addition-overflow checking at `0x0802138c`
- Per-segment containment and wraparound rejection at `0x08024f6e` (via `MVN`/`CMP`/`BHS`)
- Interval overlap detection at `0x08021400`
- 64-bit-style paired arithmetic with `SUBS`/`SBCS`/`BHS` before the copy at `0x080226d4`
- Authenticate-then-continue structure at `0x08022430`–`0x08022446`, where a null return
  aborts the load

### The one candidate worth a fuzzing slot

```asm
08022400: ldrh r0, [r6, #4]      ; 16-bit count
08022402: ldr  r1, [r6, #0x2c]   ; record size
08022404: mul  r0, r0, r1        ; 32-bit product
08022408: uxth r7, r0            ; TRUNCATED to 16 bits
08022412: bl   0x0802138c        ; span registered for range validation
```

The **truncated** span is what gets registered as a validated range. If a crafted image can
make `count × record_size` wrap such that the low 16 bits are small while the real span is
large, and a later copy uses the untruncated value, that is a classic truncation bug. However
the copy path independently re-checks with 64-bit paired arithmetic, so this is a fuzzing
target, not a demonstrated bypass.

Separately, **no explicit small cap** on the segment count was found before the walk begins;
it is bounded only indirectly by the downstream validators.

> [!question]
> **Anti-rollback is the softer spot.** At `0x08024f14` SBL1 compares an incoming version
> against a stored value at `[record + 0x34]` and writes it back if newer. The backing store
> was not resolved — it is *not* visibly a fuse read. If that record lives in a partition rather
> than hardware, a downgrade attack becomes plausible: reflash an older but **correctly signed**
> component. That is not an unsigned-image bypass, but it can surface a component that predates
> a later fix. Worth resolving before writing SBL1 off entirely.

## ABOOT fastboot: what unlock actually buys

> [!summary]
> `emmc_appsboot.mbn` (689,564 bytes, ARM32, entry `0x8f600000`) implements legacy RSA boot
> verification, **not** AVB, and its unlock path is gated on a token plus the device serial
> rather than a plain mutable bit.

### The command table

Name/handler pairs alternate from VA `0x8f672190`:

| Command | Handler | | Command | Handler |
| --- | --- | --- | --- | --- |
| `flash:` | `0x8f633c70` | | `oem unlock` | `0x8f631c20` |
| `erase:` | `0x8f634030` | | `oem lock` | `0x8f631bc0` |
| `continue` | `0x8f631554` | | `oem device-info` | `0x8f62d90c` |
| `reboot` | `0x8f62da50` | | `oem edl` | `0x8f62df08` |
| `reboot-bootloader` | `0x8f62da98` | | `set_active` | `0x8f62dd2c` |

> [!tip]
> **`oem edl` exists at `0x8f62df08`.** That is the clean way into the Firehose path for
> [[The sakura Firehose programmer is an arbitrary memory primitive]] — no test points, no
> key-combo guesswork. It also means live test 1 does not need the device to be rebooted by
> hand.

### Unlocked mode skips boot verification

There is a literal string at VA `0x8f672ff8`:

```
Device is unlocked! Skipping verification...
```

Combined with legacy verifier strings — `platform/msm_shared/boot_verifier.c`,
`OEM_KEYSTORE/VERIFIED_BOOT_SIG`, and `RSA_KEY` / `PUB_KEY` / VB signature errors — this is a
**pre-AVB signature scheme**, and unlocked mode bypasses it. There are no `vbmeta`, `vbmota` or
`flashing` literals, so the "flash a `vbmota` with verification disabled" trick that works on
some devices is **not** indicated here. Unlock would give unsigned `boot.img`, which is the
lk2nd/pocketboot capability already in hand — not new ground on its own.

### The protected-partition list, and the answer

> [!danger]
> **Settled: unlocking does NOT permit flashing `tz`.** Read out of the code, no device
> required.

`FUN_8f62d67c` is the protected-name check. Its real loop bound was mis-rendered by the
decompiler; the instructions give it away:

```asm
8f62d69c  ldr  r4, [0x8f62d6e8]     ; table base
8f62d6a0  add  r6, r4, #0x30        ; end = base + 48 = 12 entries
8f62d6a8  ldr  r1, [r4, #4]!        ; load, post-increment
8f62d6ac  bl   0x8f642364           ; strcmp(name, entry)
8f62d6b4  beq  <match>              ; return 1 on match
8f62d6b8  cmp  r4, r6
8f62d6bc  bne  0x8f62d6a4
```

> [!warning]
> **Correction.** The twelve protected names, read from the table at VA `0x8f672218`, are:
>
> ```
> aboot, rpm, tz, sbl, sdi, sbl1, xbl, hyp, pmic, bootloader, devinfo, partition
> ```
>
> `sbl1` **is** present (entry 6, VA `0x8f66a4dc`). An earlier pass reported it missing and that
> claim is wrong — the table starts one slot later than assumed, which is why the first entry
> resolved to a code address. Every boot-chain partition is protected.

### Why unlock does not lift the restriction

The flash path in `FUN_8f633310` reads two separate fields from a struct at `0x8f68b920`:

```asm
8f633400  ldr  r3, [r6,#0x10]     ; unlock flag
8f633404  cmp  r3, #0x0
8f633408  bne  0x8f63341c         ; unlocked -> skip the first protected check
8f63340c  bl   0x8f62d67c         ; locked  -> check the list
8f633418  beq  0x8f633754         ; not protected -> allow
...
8f63341c  bl   0x8f62ae48
8f633420  cmp  r0, #0x1
8f633424  ble  0x8f633434         ; refuse
8f633428  ldr  r3, [r6,#0x18]     ; the OTHER flag: "critical"
8f63342c  cmp  r3, #0x0
8f633430  beq  0x8f63361c
...
8f63361c  bl   0x8f62d67c         ; protected list checked AGAIN
8f63362c  movw r0, 0x400c         ; "Critical partition flashing is not allowed"
```

The decisive point is what `oem unlock` actually writes. At `0x8f631c88`:

```asm
8f631c80  mov  r0, #0x0           ; selector 0
8f631c84  mov  r1, #0x1           ; value 1
8f631c88  bl   0x8f631a3c
```

`FUN_8f631a3c` dispatches on the selector: `0` writes the field at `+0x10`, `1` writes the field
at `+0x18`. `oem lock` calls it as `(0, 0)`. **Neither ever writes `+0x18`.**

So the unlocked path skips the *first* protected check, but the `critical` flag at `+0x18`
remains zero, control reaches `0x8f63361c`, and the list is consulted again — where `tz` is
found and refused with *"Critical partition flashing is not allowed"* (VA `0x8f67400c`).

> [!success]
> **Consequence:** the cheap route is closed. Unlocking still skips boot-image verification
> (unsigned `boot.img`, which lk2nd already does) but buys nothing on `tz`, `sbl1` or `aboot`.
> Reaching EL3 still requires either the Firehose arbitrary memory primitive or a genuine
> secure-boot bypass. That is a genuinely useful negative — it was the cheapest remaining path,
> and it is not there.

## CORRECTION: this device is not protected, and I misread the branch

> [!danger]
> **The conclusion above is wrong.** I misidentified `0x8f633434` as a refusal path. It is not.
> Re-derived against the live `devinfo`, the actual state of this device is that critical
> partitions are **not** blocked.

### What I got wrong

`0x8f633434` loads a pointer and calls `FUN_8f642610`, which I assumed printed an error. It is
plain `strlen` — it walks a string counting bytes to NUL. The following instruction pair is a
**partition-name comparison**, not a message:

```asm
8f633434  movw r0, 0x396c        ; VA 0x8f67396c = "avb_custom_key"
8f63. .  bl  0x8f642610          ; r0 = strlen("avb_custom_key") = 13
8f633440  movw r1, 0x396c
8f633448  cpy  r2, r0
8f63344c  cpy  r0, r5            ; r0 = the partition being flashed
8f633450  bl  0x8f6426c8         ; compare(name, "avb_custom_key", 13)
8f633458  beq  0x8f6335f8
```

`"avb_custom_key"` is a *partition name*. Both the `beq 0x8f633434` branches and the
`critical != 0` fall-through land on a dispatcher, not on a refusal.

### The live `devinfo` state

Read over Firehose (`edl r devinfo devinfo.bin`, 8 MiB). The magic is `ANDROID-BOOT!` — hyphen,
not underscore, which is why a string search for the underscore form finds nothing.

```
+0x00  ANDROID-BOOT!...
+0x10  01 00 00 00   -> 1     the unlock/"tested" flag
+0x18  01 00 00 00   -> 1     the "critical" flag
+0x60  msm8953-MSM8953_DAISY2.0_20200508...
```

**`+0x18` is already 1.** The refusal string *"Critical partition flashing is not allowed"*
lives at `0x8f63361c`, which is only reachable via `beq 0x8f63361c` — i.e. **only when the
critical flag is zero**. On this device it is one, so that branch is dead.

### Corrected control flow

```asm
8f63341c  bl   0x8f62ae48        ; keymaster TZ-app probe
8f633420  cmp  r0, #0x1
8f633424  ble  0x8f633434        ; ==1 -> "avb_custom_key" dispatcher (not a block)
8f633428  ldr  r3, [r6,#0x18]    ; critical flag
8f633430  beq  0x8f63361c        ; only here -> "Critical partition flashing is not allowed"
                                  ; else fall through to 0x8f633434
```

`FUN_8f62ae48` probes the string `"keymaster"` (VA `0x8f66bcc8`) via `FUN_8f607270`, memoising
1 or 2 at `0x8f68b910`. The surrounding strings — `generate_Token_failed`, `verify`,
`compare_ok`, `compare_fail`, `sn_ok`, `sn_fail`, `Failure to load TZ app: lksecapp` — confirm
this is the secure-token verification path, the same one `oem unlock` uses.

> [!success]
> **Net effect:** on a device where `devinfo+0x18 == 1`, the protected-partition refusal is
> unreachable. Aleph reported the same `0x10`/`0x18` fields on the Xiaomi Note 5A as the lock
> bits that gate critical bootloader state — and on this device they are already set, so that
> particular unlock step is moot rather than blocked.

> [!question]
> **Two things to confirm before acting on this.**
>
> 1. Whether fastboot `flash:` to `tz` is in fact accepted. The cheapest safe test is to flash
>    the **stock** `tz.mbn` back to the `tz` partition — writing identical content, semantically
>    a no-op like the poke test. A refusal proves the restriction is live; success means the
>    write path is open.
> 2. The `devinfo` build string reads `msm8953-MSM8953_DAISY2.0_20200508...`. That is a
>    **shared platform identifier for the MSM8953** in that ROM, not a per-handset marker — it
>    appears on the sakura. The target is a Xiaomi Redmi 6 Pro (`sakura`); `daisy` is the
>    Redmi 6A / Mi A2 Lite, the Android Go A/B variant of the same platform. A previous note
>    here read `DAISY2.0` as evidence the handset was a daisy; that was wrong, and nothing
>    depends on it.

## Device identity: sakura

> [!success]
> The target is a **Xiaomi Redmi 6 Pro, codename `sakura`**. The stock ROM used throughout is
> `d1s-sakura-india-p-stable-symbols-20200508`, and the images in this repo are **byte-identical**
> to it, so every result in these notes is on-target:

| File | Size | SHA-256 (first 32 hex) | Match to stock |
| --- | --- | --- | --- |
| `tz.mbn` | 1,531,776 | `7f21871366071836a2fcbda0969621c6` | identical |
| `sbl1.mbn` | 401,492 | `e463227e8c345e47f4f0a64aac75a081` | identical |
| `emmc_appsboot.mbn` | 689,564 | `fc57d7097087e0c12ef83117f2e75313` | identical |
| `prog_emmc_firehose_8953_ddr.mbn` | 399,552 | `fc3df4df9472cfec21ecba444cf324df` | — |
| `rpm.mbn` | 174,468 | `4f1a0bc6616f9e16b22a5dddcaf721ad` | — |
| `devcfg.mbn` | 40,028 | `2fe876124f8912b51203eb522d7b6b17` | — |
| `keymaster64.mbn` | 271,480 | `4c34aa326931d0ca32e1af46dfdfe819` | — |
| `lksecapp.mbn` | 57,352 | `7909ee8d443b7161f46f3276063cc5fe` | — |

A side observation worth keeping: the Firehose programmer that the PBL accepted is the
`sakura` one, and it was accepted without authentication. Since `daisy` is the same MSM8953
platform, that also suggests programmer authentication is platform-level rather than
per-handset — which is why a cross-device loader is worth keeping in mind.

### Unlock is not a mutable bit

`oem unlock` at `0x8f631c20` calls the token verifier at `0x8f631c44`:

```asm
0800...: bl  0x8f60a7f4          ; verify token
        cbnz r?, <abort>         ; nonzero -> "Token verification failed"
        bl  0x8f631a3c          ; success -> set unlock state
```

The failure string is *"Token verification failed"* at VA `0x8f673810`, printed at
`0x8f631c50`. The verifier `0x8f60a7f4` allocates and zeroes 128-byte buffers, derives and
compares token material, and calls `0x8f60a1cc` and `0x8f6426c8`. That is substantive
cryptographic work, not an unconditional state write.

State is then persisted through `0x8f631a3c` and `0x8f63174c`.

> [!danger]
> **The critical detail: no server call is visible.** The token is verified **entirely locally**,
> against the device serial number and a secret. That changes the shape of the problem. Unlock
> is not gated on a Xiaomi cloud entitlement at the moment it executes — it is a local
> cryptographic check, which means the question becomes whether the secret and the token
> derivation can be recovered from the image, and whether a valid token can be minted locally.
>
> That is a well-trodden area of Android device research, and it is the cheapest remaining
> route to an unlocked device. It does not by itself grant EL3, but it feeds the
> "does unlocked permit `flash tz`" question above, which is the one that would.

> [!info]
> Related globals: a struct at VA `0x8f68b920` carries a "tested" flag at `+16`
> (`0x8f633400`) and a "critical" flag at `+24` (`0x8f633428`). Whether the "critical" flag
> gates the protected list was not resolved and is worth checking.

> [!caution]
> `fastboot boot` is present but gated — the string *"fastboot boot command is not available"*
> exists, so it is refused in at least some states. GPT-update code and strings are present but
> reachability was not confirmed.

## EDL reconnaissance, first pass

> [!success]
> The Firehose route is confirmed live again from lk2nd. A dedicated static pass then
> established the programmer's real layout — and corrected two of my assumptions.

Entering EDL from lk2nd requires `fastboot reboot edl` (not `reboot-edl`, which lk2nd rejects).
The Sahara handshake then reports:

```
CPU detected:      "MSM8953"
HWID:              0x000460e100000000 (MSM_ID:0x000460e1, OEM_ID:0x0000, MODEL_ID:0x0000)
PK_HASH:           0x57158eaf1814d78fd2b3105ece4db18a817a08ac664a5782a925f3ff8403d39a
Mode detected:     firehose
```

The `PK_HASH` is the boot ROM's trust anchor — the value a Firehose programmer is checked
against, and the reason a random loader is rejected. Captured here for the record.

Readings taken while the programmer was live:

| Address | Result |
| --- | --- |
| `0x08000000` | `9f7f9eff 0ed4cef0 56bfb6ff 6f374524 ...` — programmer image present |
| `0x40000000` | `e057803d ffb700f9 ...` — different region, also mapped |
| `0x10000000` | `00000000 00000000 01000000 00000000 ...` — sparse |

> [!caution]
> **Correction to my own sweep.** I listed `0x8000000` and `0x08000000` as separate probes and
> they returned identical data — because `0x8000000` *is* `0x08000000`. That was a duplicate row,
> not a second finding. And `0x00800000` (8 MiB) returned no response, i.e. unmapped.

> [!danger]
> **Correction: `0x08000000` is not the programmer.** The bytes read there
> (`9f7f9eff 0ed4cef0 ...`) match neither the ELF header (`7f454c46`), nor the programmer's
> code at `0x08006000`, nor the reset handler, and they do not decode as plausible ARM or Thumb.
> Something else is resident there — PBL/Sahara state, a loader buffer, or stale RAM. My earlier
> "programmer is live and readable at 0x08000000" was inferred merely from *something* being
> readable, which was too weak.

> [!success]
> **The real layout, which is better news than I had.** The ELF entry `0x8009330` is numerically
> identical to `0x08009330` — an omitted leading zero, not a different address. It sits in the
> R+E segment at `0x08006000` at file offset
> `0x3000 + (0x08009330 - 0x08006000) = 0x6330`. So the programmer executes at physical
> **`0x08009330`** with code at **`0x08006000`** — both readable.

### Initial stacks, recovered from the literal pool

The reset handler loads literals from `0x08009520`, which is file-backed at offset `0x6520`:

| VA | Value | Use |
| --- | --- | --- |
| `0x08009520` | `0x08006000` | initial SVC SP, **and** the value written to `c12` |
| `0x08009524` | `0x08059000` | IRQ mode SP |
| `0x08009528` | `0x0805c000` | ABT mode SP |
| `0x0800952c` | `0x0805f000` | SYS mode SP |

> [!tip]
> **`c12` is VBAR, not SCTLR.** I had assumed the first CP15 write configured the MMU; it
> installs the exception-vector base. MMU setup happens later, at `0x08008938`:
> `TTBR1=0`, `TTBR0=<arg>`, `CONTEXTIDR=0`, `DACR=1`, then `SCTLR.M` is set.

### The programmer is ARMv7, not ARMv8 — and that fixes the Aleph mapping

> [!warning]
> The image uses **ARMv7 short-descriptor** MMU (`mrc/mcr p15`, ops `c1`/`c2`/`c3`/`c12`).
> There is no `TTBR0_EL1`/`MAIR_EL1`/`TCR` and no stage-2 setup, because those are ARMv8
> constructs that do not apply here. Aleph's `APX=0, AP=3, NX=0` test is an **ARMv7
> short-descriptor** condition, so it is directly the right test for this programmer — my
> framing of it as ARMv8 was wrong.

Program headers, which do **not** settle runtime permissions:

```
0x00224000  R E
0x00226000  RW
0x08006000  R E      <- main code
0x08056000  RW, zero-filled
0x0805f000  RW
0x80000000  RW, zero-filled
0x86700000  RW, zero-filled
```

No segment is flagged `RWX`, and `0x08006000` is explicitly R+E only. But **ELF flags do not
prove runtime AP/APX/XN** — those live in page tables constructed at runtime, and the
zero-file-size RW regions are initialised by code not recoverable statically. So RWX is neither
proven nor excluded, which is exactly what a runtime `peek` of the page tables would settle.

### What Aleph's route needs, and what we have

Aleph's redirect requires, in order: the programmer's load address (**have it: `0x08000000`**),
a writable+executable page to stage code, and the reset handler's saved return address to
overwrite. The middle and last are still unknown.

Their published values were for a different programmer: stack at `0x0805D000` on the Nokia 6
programmer, with the saved LR pointing into the XML-parse return. Those are **Nokia 6 constants,
not generic** — they must be measured on this programmer. The probes at `0x0805d000` and
`0x0805e000` in this pass returned nothing, so the stack is not simply there, or the device had
already begun tearing down.

> [!danger]
> **CVE-2020-11289 — an OOB write in the TZ command handler, and MSM8953 is named.** This is a
> better match to what we can actually see in the binary than the previous two.

> [!info]
> **CVE-2020-11289** (CWE-119, Qualcomm **May 2021** bulletin, published 2021-05-07):
>
> *"Out of bound write can occur in **TZ command handler** due to **lack of validation of
> command ID**"* — and the NVD description names **MSM8953** explicitly, as do CVE-2019-2318,
> CVE-2020-3619 and CVE-2019-14040.

| | Published | Our `tz.mbn` | Expected |
| --- | --- | --- | --- |
| CVE-2020-11289 | May 2021 bulletin | 2020-05-08 | **a year before the fix — unpatched** |

> [!success]
> **Why this one is the most useful of the four.** The mechanism is a *command-ID validation*
> failure producing an out-of-bounds **write** — and that is precisely the structure of the SMC
> dispatch we have already mapped. The FID is masked, range-compared, and used to index
> dispatch tables:
>
> ```
> 0x86501c94  ldr  x8, [x20]          ; the caller's command
> 0x86501ca4  and  w9, w8, w26        ; w26 = 0x3f00ffff
> 0x86501d64  add  w13, w28, w15
> 0x86501d70  cmp  w13, #4
> 0x86501d74  b.hi 0x86501dc0          ; bounds check -> default
> 0x86501d80  ldr  x15, [x15, x13, LSL #3]
> 0x86501d84  br  x15
> ```
>
> The `0x340105ff`–`0x34010603` family has a proven bounds check. **The question this CVE
> raises is whether some other command path lacks one** — an under-validated ID reaching a table
> or a buffer without the same discipline.

> [!caution]
> **What is established and what is not.** Established: MSM8953 is named; the bug class is an
> OOB write from an unvalidated command ID in the TZ command handler; our build predates the fix
> by a year; and the dispatch structure in our binary is exactly the kind of code such a fix
> would harden. **Not** established: that this specific bug exists in this build, and where. The
> NVD entry gives no offsets, and no public PoC or write-up surfaced in a GitHub search — the
> only hits were CVE-metadata mirrors. So this is a lead to *search* with, not a bug we have
> located.

| | Problem | Status |
| --- | --- | --- |
| A | Memory-corruption bug in `tz.mbn` → EL3 code execution | In progress. Read primitive and a mailbox read-then-write found; gate unproven. |
| B | Get that code to survive boot past PBL/SBL | **No longer blocked.** Device-specific signed Firehose programmer is present and exposes `peek`/`poke`. |

> [!info]
> **Correction.** I previously recorded Problem B as blocked, on the grounds that Firehose can
> write eMMC but not bypass PBL/SLB authentication, and that no public route existed. That was
> half right: Firehose alone indeed does not bypass verification, but I had not checked whether
> *this* programmer exposes memory primitives, and I was researching Xiaomi codenames
> generically rather than looking at the loader actually sitting in the project directory. The
> loader was there the whole time.

## Corrected: the CVE count was badly wrong, and so was my patch reasoning

> [!warning]
> Two corrections, both material. One is to a published figure, the other to reasoning that
> appears throughout this document.

### The search method missed 151 CVEs

An initial pass searched NVD with `keywordSearch=MSM8953`, which matches **description text
only**. It does not index the structured affected-versions field where Qualcomm actually lists
part numbers. A CPE-aware query —
`cpe:2.3:o:qualcomm:msm8953_firmware:*:*:*:*:*:*:*` — gives the real number:

| Query | Count |
| --- | --- |
| `msm8953_firmware` (CPE-aware) | **332** |
| MSM8953 in description text | 181 |
| **Missed by the text search** | **151** |

Proof this was a real gap and not a harmless one: **CVE-2020-11289** — the command-handler OOB
write — is **not** named in its description text. It exists only in the affected-versions field,
so the original search would have missed the single most relevant CVE in the set.

### Publication date is not a proxy for patch status

> [!caution]
> **I got this wrong earlier in this document.** I repeatedly reasoned "published after the
> 2020-05-08 ROM, therefore unpatched". That does not hold. CVE-2020-3619 was **reserved**
> 2019-12-17 and customers were **notified 2020-03-02** — two months *before* the ROM build —
> with public publication only in the August 2020 bulletin. A fix ships well before the CVE
> becomes public.

> [!danger]
> So the timing argument I used for CVE-2019-2318, CVE-2020-3619, CVE-2019-14040,
> CVE-2019-10615, CVE-2020-11123 and **CVE-2020-11289** does not hold. Patch status for this
> build is **unknown for all of them**. Notification dates live only in Qualcomm's portal, not
> NVD or CVE.org. The reliable route is checking whether the fix is present in `tz.mbn`, which
> is pure binary analysis.

### The EL3-relevant set is 18, not 7

| CVE | Date | CVSS | Mechanism |
| --- | --- | --- | --- |
| CVE-2019-2315 | 2019-11 | 7.8 | API copies fd/local buffer to secure buffer, **parameters from the non-secure environment** |
| CVE-2019-2318 | 2019-11 | 5.5 | Non-secure kernel causes TrustZone arbitrary memory read |
| **CVE-2019-2288** | 2019-12 | 7.8 | **OOB write in TZ copying a secure dump structure on an HLOS-provided buffer** |
| CVE-2019-2321 | 2019-12 | 7.8 | qsee log buffer length validation |
| CVE-2019-10513 | 2019-12 | 5.5 | SPDM null pointer |
| CVE-2019-2274 | 2019-12 | 7.8 | Improper access control for RPU write from secure processor |
| CVE-2019-14040 | 2020-02 | 7.8 | qsee use-after-free -> execution of unknown code |
| **CVE-2019-14071** | 2020-03 | 7.8 | **Reset handler bypasses access control when the debug path is enabled for RAM dumps** |
| CVE-2019-10615 | 2020-09 | 7.8 | keymaster 4 integer overflow |
| CVE-2019-14115 | 2020-09 | 5.5 | secure touch released without check |
| CVE-2020-3619 | 2020-09 | 7.0 | TOCTOU, non-secure memory touched multiple times |
| CVE-2020-3643 | 2020-09 | 5.5 | secure display-touch session teardown |
| CVE-2020-11123 | 2020-11 | 5.5 | gatekeeper throttle bypass |
| **CVE-2020-11199** | 2021-03 | 5.5 | **HLOS can read the EL3 stack canary** by mapping the imem region |
| CVE-2020-11221 | 2021-03 | 5.5 | non-secure syscall leaks QTEE diagnostics in clear text |
| CVE-2020-11246 | 2021-04 | 8.4 | double free on suspend during secure playback |
| **CVE-2020-11289** | 2021-05 | 7.8 | **OOB write in TZ command handler, lack of command-ID validation** |

> [!success]
> **CVE-2020-11199 changes how to work.** HLOS can read the **EL3 stack canary** by mapping the
> imem region. Scored only 5.5 and unremarkable from a CVE list, but it is an **enabler**: it
> removes the brute-force problem from *any* stack-corruption bug in EL3. From the CVE list
> alone it is exactly the entry that gets skipped.

> [!danger]
> **CVE-2019-2288 is the closest to a usable primitive in the set** — an OOB *write* where EL3
> copies a secure dump structure using an **HLOS-provided buffer and length**. That is
> lower-EL-supplied data steering a write, which is precisely the direction this whole TZ
> analysis has been failing to find.

> [!tip]
> **CVE-2019-14071** belongs to the Firehose thread, not the TZ thread: a reset handler that
> bypasses access control when a debug path is enabled for RAM dumps.

## Public vulnerability research

See [[TrustZone vulnerability inventory for MSM8953]].

> [!summary]
> No verified AArch64 MSM8937/8953 EL3 exploit PoC exists. This is original RE, not exploit
> reuse.

Notable correction: CVE-2014-9711 is a Websense TRITON XSS and is unrelated to Android;
Towelroot is CVE-2014-3153, a Linux futex bug — neither is an EL3 issue. Closest public work
is CVE-2015-6639 (PRDiag/QSEECOM) and an IPQ40xx QSEE PoC that is explicitly ARMv7-only.

## Ghidra state

- `tz.mbn` imported and analysed; 2954 functions.
- 48 function bodies created at the 49 exception jump-table targets (1 already existed),
  named `ec_<idx>_handler` / `default_handler`; plus `el3_exception_common` at `0x865012d0`.
- Program saved.
- Tooling: `gh` is a dispatcher at `~/.local/bin/gh` routing the five GhidraMCP bridge verbs
  to the skill client and everything else to the GitHub CLI at `/usr/bin/gh`.

## A read-then-write primitive via a cross-CPU mailbox

> [!success]
> This is the strongest result so far. It comes from chasing a single global,
> `DAT_8650ebb8`, that two different exception handlers touch.

### The two halves

**Producer — `ec_21_handler` (`0x8650247c`)** stores an attacker-controlled 32-bit value:

```c
if (FUN_865000d4() + 1 == (ulong)DAT_8650d0a9) {     // doorbell: "CPU+1 is asking"
    DAT_8650d0a9 = 0;                                 // acknowledge
    DAT_8650ebb8 = (uint32_t)*(x20 + 8);               // read from an EL1-chosen address
}
```

`x20` is EL1's `x20` at trap time, so `*(x20 + 8)` is a 32-bit read at an address the caller
picks. `DAT_8650d0a9` is a doorbell naming the requesting CPU.

**Consumer — `FUN_86501b4c` (`0x86501b4c`)** writes that value back out:

```c
uVar3 = (uint32_t)*param_1 & 0x3f00ffff;              // read the FID from the return slot
...
if (uVar3 == 0x04000000) {
    if (DAT_8650ebb8 != 0xdeadbeef) {                 // slot already filled
        *param_1 = (ulong)DAT_8650ebb8;               // <-- 64-bit write
        goto done;
    }
    DAT_8650d0a9 = FUN_865000d4() + 1;                 // otherwise arm the doorbell
}
```

`param_1` is **also** EL1-controlled. `FUN_86501b4c` is called from `el3_exception_common` at
`0x865013b8`, and `x0` is set two instructions earlier by the frame restore:

```
8650135c  ldp x30, x0, [sp, #0xf0]     ; x0 = saved SP_EL0
865013b8  bl  0x86501b4c                ; param_1 = SP_EL0 at trap time
```

So `param_1` is the EL1 stack pointer at the moment of the trap — caller-chosen.

### Why this is more than the SMC return ABI

Everywhere else in this dispatcher, `*x20 = 0` or `*x20 = 1` writes a *constant* into the
caller's return slot. That is the SMC return-value ABI and is harmless. Here the value being
written is **whatever the caller previously asked TZ to read**, and the destination is a
**different, also caller-chosen** address:

- call 1: `x20` -> address A, so TZ reads 32 bits from `A + 8` into the mailbox
- call 2: `SP_EL0` -> address B, so TZ writes those 32 bits (zero-extended to 64) to `[B]`

A and B are independent. That is a 32-bit arbitrary read followed by a 64-bit arbitrary write
of the result.

> [!question]
> The gate is a cross-CPU doorbell: the producer only fires when the trapping CPU's id plus
> one equals the value in `DAT_8650d0a9`. The intended flow is that one CPU arms the doorbell
> and a *peer* CPU fills the slot. Whether a caller can satisfy that gate unilaterally —
> by choosing which CPU traps and what `x20` holds — needs runtime validation. That is the
> open question, and it decides whether this is a usable primitive or an intra-service
> mailbox that happens to be reachable.

> [!success]
> Statically resolved: the doorbell index `FUN_865000d4` is an MPIDR-derived **per-core
> constant**, so arm and fire happen on the **same core** — no peer CPU is needed, and a single
> pinned EL1 thread can sequence consumer → producer → consumer. The "intended flow is a peer
> fills the slot" reading above is therefore wrong. Full analysis, and the remaining consumer
> preconditions, in [[2. Mailbox doorbell gate — is the primitive usable?]].

> [!caution]
> **Not yet an exploit.** It requires EL1 code execution to set `x20` and `SP_EL0` before the
> SMC. The doorbell gate is now *statically* shown same-core (above), but the full consumer
> branch conditions and the runtime sequencing have not been demonstrated. What is
> verified is the data flow and the absence of any ownership check on either endpoint.

## x20 audit: first pass

Systematic decompilation of the handlers that touch `[x20 + N]`. Result so far: **the data
flow is one-directional — EL3 *reads* through attacker-controlled pointers into TZ-owned
memory.** No write back through an `x20`-derived address was found, other than the `0`/`1` SMC
return value already covered above.

| Handler | Address | What it does with `x20` |
| --- | --- | --- |
| `ec_1d` | `0x86502420` | Reads `[x20+0xf8]`, `[x20+0x100]`, `[x20+8]`; stores into a TZ per-CPU block from `FUN_86502c2c(3)` |
| `ec_21` | `0x8650247c` | Reads `[x20+8]`, `+0x10`, `+0x18`, `+0x20`, `+0x40`; copies into a TZ object. Also `DAT_8650ebb8 = (uint)[x20+8]` — an attacker-controlled 32-bit value stored in a global |
| `ec_2a` | `0x8650257c` | Passes `x20[1]` and `x20[2]` (i.e. `[x20+8]`, `[x20+0x10]`) into `FUN_86505478` as two fully attacker-controlled 64-bit values |

Representative, `ec_1d`:

```c
lVar1 = FUN_86502c2c(3);                             // TZ-owned per-CPU block
*(lVar1 + 0xf8)   = *(x20 + 0xf8);                   // attacker addr -> TZ state
*(lVar1 + 0x100)  = *(x20 + 0x100);                  // attacker addr -> TZ state
if (*(long *)(x20 + 8) != 0) { ... }                 // attacker addr, branch
```

> [!tip]
> This is an **arbitrary 64-bit read primitive feeding TZ state** rather than an arbitrary
> write. That is still a genuine finding — EL3 will dereference any address an EL1 caller
> supplies, with no ownership check. The escalation path is whether any of the receiving TZ
> fields is later *used* as a pointer or length. That is the thing to trace next.

### The `ec_2a` chain

`ec_2a` is the most interesting lead, but it is also the deepest:

```
ec_2a (0x8650257c)
  -> FUN_86505478(x20[1], x20[2])        stores both at obj+0x60 / obj+0x68
    -> FUN_86506a1c(obj)                 state-machine setup, steps 1/2/3
      -> FUN_86506a68(obj, step)         walks a linked list at obj+0x28/+0x30/+0x40
        -> FUN_86506b30(obj, node, ...)  512-iteration page-table walker
```

`FUN_86506b30` steps `param_4 += 0x1000` for 0x200 iterations and tests `(uVar2 & 3) == 3`,
which is the ARM PTE-validity test — so it is a page-table/TLB maintenance routine. The two
attacker-controlled values at `obj+0x60`/`obj+0x68` are not visibly consumed within this
window; they are reached later through `param_1` offsets.

> [!caution]
> `ec_2a` is EC `0x2a` = "System register access from EL2, AArch64". If that decode is right,
> TZ contains a handler for traps originating *at EL2* — which is odd given `SCR_EL3.HCE` is
> never set. Either the path is vestigial, or my EC assignment for `0x2a` is wrong. Worth
> resolving, because it bears on the [[EL2 is architecturally unreachable]] conclusion.

### The memory-attribute helper

`FUN_8650532c` is an `SCmMemProtect`-style call: it masks with `0x1ffffffff` (33-bit physical
address space) and forwards start/end/page-count/flags to the memory-subsystem service object.
Its caller at `0x86502548` computes `x2 = (x9 + 0xfff) >> 10` — a page count derived from
caller data. Changing memory attributes on attacker-chosen pages would be a meaningful
primitive on its own.

> [!danger]
> **Net status: no arbitrary write through `x20` has been demonstrated.** What is established
> is that EL3 performs unchecked reads at EL1-supplied addresses and copies the results into
> secure-world state. Turning that into code execution requires finding a receiving field that
> is subsequently dereferenced or used as a length — which is not yet found.

## PBL emulation harness: first runs

> [!summary]
> `harness/pbl_harness.py` (uv venv: unicorn 2.1.4 + capstone 5.0.9) boots the dump
> through reset and into hardware init. Spec in [[PBL emulation plan for MSM8953]];
> the raw dump now lives in `dumps/msm8953.bootrom.bin`.

### What works

- The reset contract (`--bootmode`, `--index`, `--bit5-clear`, `--warm`) reaches the
  milestones in order: `0x100094` reset → `0x105910` bit5 full-init → `0x1100a4` stage-2
  → `0x110004` MMU/cache disable → `0x1059e0` `pbl_ram_init` (step 6549), then continues.
- Two read-side stubs were required to get past fatal hangs. Both are harness-side device
  models, not PBL bugs:
  - `STUB_AND {0x01816004: ~1}` — the PLL/clock busy bit never clears in emulation, so
    the 1000-iteration poll at `0x116538` times out and raises the fatal event at
    `pbl_hw_init.c:0x116` (caller `lr=0x103a20`, event code `r2=0x00078100`). With the
    stub the loop clears normally at step 29247; milestones and stub writes stay
    consistent across boot modes.
  - `STUB_OR {0x0B12102C: 4}` — status bit polled by the `0x105910` path.
- All 8 boot-mode values behaved identically before the stub fix — boot mode is not the
  discriminator for that hang.
- `get_ctx` = `0x105260` (literal `*0x105268 = 0x0021863c`). At the divergence the ctx is
  mostly zeros; `+0x38` (the gate the fatal-event path checks at `0x103f80`) is 0 — it is
  set only by `0x1107bc` (`mov r0,#1; str r0,[r4,#0x38]`), which is the `lr` that never
  gets returned to (next section).
- `pbl_ram_init` (`0x1059e0`) does **not** copy the `0x10d608` template into ctx: it calls
  `0x10f000(ctx, template, 0)` (zero length) then `0x10f068(ctx, 0x78)`, which **zeros
  the ctx** (writes observed at `0x10f0ac`).

### Corrected: ctx+0x38 is an MMU-active guard, not a fatal flag

> [!warning]
> **This retires the `+0x38` bullet above and the same claim in `AGENTS.md`.**
> `ctx+0x38` is not a fatal flag: it records **whether the MMU is enabled**. The retired
> claim — "the next `0x103e8c` call wipes RAM and hangs at `0x100258`" — is wrong about
> the wipe: the hang path is real, but the RAM wipe never happened in any observed run
> (reproduced below).

What the flag actually does:

- **Set/cleared around the MMU enable/disable pair.** `0x1107c0` stores 1 immediately
  after `bl 0x110478` (MMU/cache enable: FCSEIDR, TTBR, DACR, TLB inv, SCTLR) inside the
  ctx-init function `0x11059c`; `0x110840` stores 0 right after `bl 0x11044c`
  (MMU/cache disable) in `0x110830`.
- **Gates MMU-enable re-entry.** `0x1105b0` (`ldr r0,[r4,#0x38]; cmp r0,#1;
  beq 0x1107c4`) is the only read of `ctx+0x38` that gates any CP15 work: when the MMU is
  already on it skips the whole enable sequence (including the TLB invalidations at
  `0x110494`/`0x1104d8`). Every `mcr p15` in the dump lives in `0x110000–0x1104ec` plus
  the reset block `0x100094–0x1002e4`; the crash-arm read `0x103f88` precedes none of
  them, so nothing MMU-related consults the flag except `0x1105b0`.
- **Only adds a scrub inside the crash arm — it never triggers the hang.** In `0x103e8c`
  the crash arm at `0x103f80` is entered on `code & 0xff00 > 0x7f00` (`0x103f70`, e.g.
  fatal code `0x78100`) or `0xa601c` bit0 set (`0x1053b8` test at `0x103f74`; when the
  bit is *clear* the call diverts to the dispatcher `0x1035bc` instead). Only once inside
  does `0x103f88` read the flag: 1 → run the scrub `0x103f94..0x1040d0`, 0 → skip it —
  and **both outcomes converge on `0x1040d4 → 0x100258`** (the hang). The flag decides
  nothing about whether the hang happens.

Census — every `[reg,#0x38]` in the dump: **52 sites → 22 literal/stack-based (pc/sp) →
30 struct-shaped → exactly 5 are the ctx**: `0x1105b0`, `0x1107c0`, `0x110840`
(ctx-init), `0x103f88` (base from `get_ctx` at `0x103f80`), `0x10f0ac` (the
`0x10f068(ctx, 0x78)` zeroing loop). The other 25 resolve to other bases — literal
addresses (`0x80034b0`, `0x8003154`, `0x183f000`, `0x1832000`, `0x1830000`), `arg+0x24`
heap descriptors (real offset `+0x5c`), table elements, pointer-field derefs, structs
larger than the 0x78-byte ctx — or were walked back and found to have **no ctx evidence
at all**: `0x101510`, `0x10aa3c`, `0x1115b0`/`0x1115cc`. Those three are checked and
closed, not open leads; nothing else in the image reads or writes `ctx+0x38`.

Runtime confirmation (400k steps): the flag tracks MMU state through three full cycles —
zeroed with the ctx at step 6593 (`0x10f0ac`) → read 0 at 6928 → set 1 at 28290 →
cleared at 339343 → read 0 at 339376 → set 1 at 360738 → cleared at 362631 → read 0 at
362664 → set 1 at 384026 (final value 1). The only PCs that ever touched `0x00218674`
were those four. Both log calls (steps 339233, 362524) diverted to the dispatcher with
execution continuing afterwards; crash arm, flag read, epilogue and `0x100258`: **0 hits
each**.

The originally observed hang, reproduced: running the harness **without** the clock model
(the pre-stub configuration) gives the documented fatal end-to-end — `0x01816004`
(crypto_clk_src CMD_RCGR) receives UPDATE=1 at step 6867 and never self-clears, the
1000-iteration poll at `0x116538` spins (6892…24874) and times out at 24892, the fatal
event `0x78100` fires at `pbl_hw_init.c:0x116` (caller `lr=0x103a20`), the log call
(`file=0x103a2c line=0x116 code=0x78100 arg=0`) enters the crash arm at 24954, reads
**`ctx+0x38 == 0`** at 24958 (the setter `0x1107c0` was never reached — 0 hits), skips
the scrub, and hangs: `0x1040d4` at 24961 → harness stop "reached hang loop at
`0x100258`" at 24963. So the original hang was exactly this poll timeout, and **no RAM
wipe occurred** — the "wipes RAM" wording was a static reading added to `AGENTS.md` in
`08180b7` (Dec 26); the original FINDINGS entry (`d7bdfcf`, Dec 25) said only that `+0x38`
is "the gate the fatal-event path checks at `0x103f80`", and no run record of a wipe
exists. With the clock model in place the same poll clears normally and the crash arm is
never entered (0 hits over 400k steps).

### USB/IP export: three-phase control transfer

> [!warning] USB/IP validation successful: three-phase control transfer (setup → data → status) completed with proper XferNotReady signaling via USB/IP on TCP 3240. SETSTALL on ep0 correctly signaled unsupported string descriptor, and PBL continued execution normally without hanging or crashing.

- The harness exports the emulated dwc3 gadget over USB/IP (`--usbip [PORT]`, default
  3240); the client is `vhci-hcd` on the host (`usbip attach -r <host> -b 1-1`), so real
  tools see a real `05c6:9008` device. Modelled in `harness/pbl/usbip.py` (server +
  `HostBridge`) and `harness/pbl/dwc3.py` (URB handling, control-transfer state machine).
- The three phases were observed end-to-end: SETUP delivered as an XFERCOMPLETE on ep0
  while `ep0state == EP0_SETUP_PHASE` (PBL `ctx+0xa1 == 1`), the DATA stage, then STATUS,
  with XferNotReady signalling between phases.
- `SETSTALL` on ep0 correctly signals an unsupported string descriptor; the PBL keeps
  running afterwards (no hang — the crash arm is never entered; `ctx+0x38` is not a gate,
  see [[Corrected: ctx+0x38 is an MMU-active guard, not a fatal flag]]).

### Divergence: branches at `0x117388` fall through

> [!warning]
> Observed repeatedly in the harness; cause unresolved. Treat as a harness/Unicorn
> artifact until explained — this is **not** established as PBL behaviour.

Execution runs `0x1172ec … 0x117388` as an uninterrupted fall-through, then at `0x117388`:

- bytes `1eff2fe1` = `0xE12FFF1E` = **unconditional `bx lr`** (dumped via `--break`, so
  "predicated branch not taken" is ruled out);
- `lr = 0x001107bc`, `cpsr = 0x600000d3` (T=0, ARM state);
- the next executed PC is `0x0011738c` — fall-through, branch not taken.

Execution then walks `0x117f60 → 0x117ffc` into SRAM/RAM, and every newly fetched
unmapped page is auto-mapped and executed as `andeq r0,r0,r0` until the `--max-map 256`
ceiling stops the run ("wild access").

Two eliminations already done:

- `--fix-bxlr` rewrites the site to `b 0x1107bc` (opcode `0xEAFFE50B`, confirmed in
  memory at the break) — **still falls through to `0x11738c`**. So it is not `bx`-specific:
  even a plain unconditional `b` fails at that site in harness context.
- A fresh isolated Unicorn instance (no hooks, no MMU state) executes `bx lr` at the same
  address to `0x1107bc` correctly.

> [!question]
> Open — why the site fails only in harness context. Candidates: the PBL's own page tables
> at `0x200000` + `SCTLR.M` (but `--no-mmu`, which NOPs all 8 SCTLR writes, also falls
> through), or stale translation-block caching. Unicorn's `SCTLR` cannot arbitrate: an
> isolated `mcr`/`mrc` round-trip returned `0xc0000008` for a written `0x123`, and a
> direct page-table-enable test threw `Unhandled CPU exception`. Whether Unicorn emulates
> the ARM system MMU at all is unresolved.

> [!tip]
> **Cross-ISA data point (new).** The AArch64 probe in
> [[EL3 emulation strategy for MSM8953]] shows the same symptom: enabling `SCTLR.M`
> throws `UC_ERR_EXCEPTION` on the next fetch even for a correct identity map, at both
> EL1 and EL3. Two ISAs, one symptom — Unicorn's guest page-table translation is not
> usable, which is why `--no-mmu` (flat physical memory) is the right default here.

### Harness quirks (confirmed this session)

- Unicorn 2 hands the raw `uc_mem_type` enum to unmapped hooks: **19 = read, 20 = write,
  21 = fetch** (not 1/2/3). The wild march proves `21` = fetch: one fault per page with
  exactly 1024 instructions between faults (one page of zero-word NOPs = `0x1000/4`),
  fault address locked to the marching PC. An earlier label mapping tested `0..3` and
  mislabeled every fault as "write"; fixed.
- `--max-map N` (default 256) caps auto-mapped pages so a wild pointer cannot map the
  address space forever. `--no-mmu`, `--fix-bxlr`, `--break`, `--watch`, `--full-trace`
  are debug flags; `emu_start(entry, until)` requires `until != entry`.
- A scan of page-aligned dword constants `0x400000–0x2000000` finds **no `0x00780000`**
  (the QFPROM/eFuse base used on related SoCs), so fuses are not yet a modelled input —
  any fuse read currently returns zeros. Caveat: a `movw`/`movt`-encoded base would not
  appear as a dword literal.

### PBL authenticates SBL1 and jumps to it (2026-12-27)

> [!success]
> With the crypto engine modelled, the harness now runs the **real** SBL1
> authentication to success: the PBL verifies the signed-image hash and jumps to the
> SBL1 entry `0x08008010` instead of dropping to Sahara. Run it with
> `.venv/bin/python harness/pbl_harness.py --dump msm8953.bootrom.bin
> --emmc-part dumps/sbl1.mbn:0x8000` — the trace reports
> `FIRST EXEC IN ROM TAIL at 0x08008010` and `crypto: SHA-256 served 7 GO operations`,
> with no `pbl_auth.c` code `0x97` and no `0x105fb8` Sahara entry.

The blocker was the hash path, not the fuses. `pbl_auth.c` logs code `0x97`
(`0x103490`) because `verify` (`0x10a5c0`) → sig-verify (`0x10a934`) → hash
(`0x10b3d0`) → crypto-init (`0x100f40`) reads `CRYPTO_VERSION` (`[0x0073a000] >> 24`)
as 0 and fails its `major == 5` check, so the hash never runs and the final memcmp
(`0x10aaf0`, 32 bytes, computed vs. the image's stored SHA-256) never passes.

The crypto engine (`harness/pbl/crypto.py`, register block `0x0073a000`, Qualcomm
"qce v5" layout per `../linux/drivers/crypto/qce/regs-v5.h`) is a faithful SHA-256
model, driven exactly as the ROM drives the hardware:

- `CRYPTO_VERSION` (+0x000) reports major 5.
- Per segment the driver writes `AUTH_IV0..7` (+0x310, the running state as
  **big-endian** words), `AUTH_SEG_CFG` (+0x300: `AUTH_ALG=SHA`, `AUTH_SIZE=SHA256`,
  `AUTH_LAST`=bit16), `AUTH_SEG_SIZE` (+0x304), then `GOPROC` (+0x120). **GO comes
  first; the segment's bytes are streamed afterwards** word-by-word through the FIFO at
  `CRYPTO_DATA_IN` (+0x010), the feed loop (`0x100488`) polling `CRYPTO_STATUS`
  (+0x100) bit 2 for space. Observed sequence for the first hash: GO (seg `0x40`, IV =
  SHA-256 constants) → 16 words → GO (seg `0x100`, IV = chained state `0x7b79786f...`) →
  64 words → GO (seg `0x14`, cfg `0x10201` = `AUTH_LAST`) → tail + padding.
- The model compresses each segment into the IV registers, **chains the state across
  GOs**, and appends the SHA-256 length padding on `AUTH_LAST`. `AUTH_BYTECNT` (+0x390)
  stays 0, so the total length for the padding is tracked in the model.
- `CRYPTO_STATUS` reports `0x3C06`: bit0 error clear, bit1 op-done (`0x100508`), bit2
  FIFO-ready (`0x100488`), bits 13:10 GO-done (`0x10060c`) — every crypto poll clears.

The digest the driver reads back then equals the image's stored hash and the memcmp
passes. Confirmed by the error-code progression as the model was built: `0xa0006`
(crypto-init `major != 5`) → `0xa0104` (hash computed but mismatched, before the
GO-then-feed order and cross-GO chaining were correct) → clean jump to `0x08008010`.

> [!note]
> **QFPROM fuses were not needed.** The task framed two missing devices (fuses + crypto
> engine); the crypto engine alone makes authentication succeed. The `0x79xxx` reads
> near `0x113774` go through `0x113740`, which is a **generic register-array writer**
> (byte-copy helper, codes `0xa5/0xa6/0xa7` via `0x114910`), not a secure-boot-disable
> gate — so secure boot is enforced unconditionally here, and the harness reaches SBL1
> by producing a correct hash, not by skipping the check. This retires the earlier
> open question of whether a fuse gates enforcement.

After the jump, execution runs into SBL1's own code and settles in a 3-instruction
poll at `0x080181ea` (an SBL1-era peripheral the PBL harness does not model) — see the
next section. `0x0073a000` is shared with early init (which reads +0x104
and +0x310+ before any crypto); the model touches only the specific crypto registers,
so early init is unaffected.

### SBL1 boots through early bring-up into eMMC image loading (2026-12-27)

> [!note]
> Continuing past the PBL→SBL1 jump, SBL1 now runs its own early bring-up and reaches
> the point where it reads boot images from eMMC. This needed three small, faithful
> device additions; it does **not** yet reach the AArch64 handoff to TZ.

What SBL1 does after entry (`0x08008010`), and what each wall needed:

1. **0xe1000 command/response mailbox** (sbl1 `0x080181e0` / `0x08018196`). SBL1 waits
   for a status-ready bit (`+0x140` bit25; `+0x004` bit0 = RX-ready), sends a command
   (`0xdddd` to `+0x100`, `2` to `+0x104`) and reads a 4-byte reply from `+0x000`. The
   peer is a co-processor/mailbox with no CPU-side model; a *ready, no-error, zero-reply*
   stub (`devices.py` `STUB_OR` `0x000E1140`/`0x000E1004`) lets SBL1 proceed. 0x000e0000
   is the crypto/PRNG region (`rng@e3000` in `../linux/.../msm8953.dtsi`).
2. **Clocks/UART/SDCC** — SBL1 drives the real GCC/PLL branches (UART1, crypto, GPLL0,
   SDCC1/2) through the existing clock model, then sends SDC commands. SBL1 **has a UART**
   (unlike the PBL).
3. **Free-running timer at 0x0b021000** (`timer.py`). SBL1's µs delays busy-wait on a
   monotonic counter read directly from `0x0b021000` (loop at `0x0802738e`; the delay
   converts µs→ticks with freq `0x4b00` = 19200 ticks/ms = 19.2 MHz). Nothing advanced it,
   so every delay spun forever. The model advances the counter with guest execution. The
   PBL's own timer frame was `0x0b120000`; this is a different frame.

With those, SBL1 reads its image over SDC — observed CMD17/18 reads at LBAs
`0x8000`/`0x8008`/`0x8018`/`0x8295`/`0x82f3`/`0x8302`, **all within `sbl1.mbn`** (401492
bytes = 784 sectors, served at LBA `0x8000` by `--emmc-part`; `0x8302` = `0x8000`+770 is
inside it), so these reads return real data. Many of SBL1's device polls are bounded
"retry N times then continue" loops (e.g. the 20-retry status poll at sbl1 `0x08026f40`
→ `0x08019f4c`, which reads a handle's bit8), so their timeouts do not wedge the boot.

> [!caution]
> **The real wall is a zero-progress transfer loop, rooted in an unmodeled device reply.**
> SBL1 ends in the chunked-transfer loop at sbl1 `0x08041f3e`: it computes a chunk size
> `r6 = count * sector_size` (`0x08041f48 mul r6, r0, sb`), does a transfer
> (`bl 0x08019b74`), subtracts it from the remaining byte count `r4`, and polls a device
> status bit0 (`bl 0x08016ea6`) before the next chunk. The size resolves to **0**, so `r4`
> never decreases and the loop spins forever (even with the delay timer sped up so every
> busy-wait clears instantly — confirmed at 18M instructions still in this loop). The zero
> size traces back to device state the harness does not model — principally the `0xe1000`
> command/response mailbox, whose peer is a co-processor and whose reply is stubbed to 0.
> Getting past this needs the `0xe1000` peer protocol (and the `0x08016ea6` device)
> reverse-engineered well enough to return the real reply/size, which is a substantial and
> partly speculative effort, not another one-register stub.

> [!danger]
> **The ARM32 harness can never *execute* TZ.** SBL1 switches to AArch64 EL3 to enter TZ,
> and Unicorn cannot run AArch64 EL3 (settled in [[EL3 emulation strategy for MSM8953]]).
> So the most this harness can show is SBL1 **authenticating** `tz.mbn` (same crypto
> engine, already modelled) and reaching the handoff; TZ itself executes only in the
> separate `tz_lift` AArch64 track, which a bridge would start from the handoff state.

### Corrected: the SBL1 zero-size loop is an uninitialised device-geometry field (2026-12-27)

> [!warning]
> **The zero-size transfer loop is not rooted in the `0xe1000` mailbox.** The caution block
> above (and the earlier "zero-size transfer loop from an unmodeled mailbox reply" commit)
> supposed the stalled chunk size traced back to the `0xe1000` co-processor reply stubbed to
> `0`. Tracing the loop to ground with live register captures shows a different, exact root:
> a device-geometry field in the block-device handle that the boot never initialises.

The chain, each step confirmed against the instructions and the live register values at the
loop (handle at `0x078af000`, remaining bytes `r4 = 0x5d84`):

1. Inner loop `0x08041f3e` (function `0x08041ecc`): `r6 = min(r5, r8) * sb`, transfer `r6`
   bytes, `r4 -= r6`. Live: `r5 = 0x85` (sectors left), **`r8 = 0`**, `sb = 0x5a`. So
   `r6 = min(0x85,0) * sb = 0`, `r4` never decreases → infinite loop.
2. `r8 = 0x08016eba(handle) = handle[0x44] & ~3`. Live `handle[0x44] = 0`.
3. `handle[0x44]` is written exactly once (by the setter `0x08017002`, `handle[0x44] = r1 & ~3`)
   with `r1 = 0`, from the caller `0x08046108`.
4. That caller computes the value in soft-float: `r1 = int( ldexp( (double)r6, -1 ) )` via
   `0x0804e77a` (uint→double), `0x0804ea04` (`ldexp`/`scalbn`: exponent += `r2`, here `-1`),
   `0x0804e720` (double→int, truncating). And `r6 = 0x08016e96(handle) = 1 << (handle[0xdc] & 0xf)`.
5. Live **`handle[0xdc] = 0`** → `r6 = 1<<0 = 1` → `(double)1 = 1.0` → `ldexp(1.0, -1) = 0.5`
   (high word `0x3FE00000`, captured) → `int(0.5) = 0`. So `handle[0x44] = 0`, hence `r8 = 0`.

So the device's **max-transfer-size exponent `handle[0xdc]` is 0**, which halves to `int(0.5)=0`
blocks per transfer. The harness never writes `handle[0xdc]` — a full-boot write-watch over the
handle struct caught writes to 11 other fields (`+0,+4,+0x18,+0x1c,+0x20,+0x34,+0x3c,+0x44,
+0xa0,+0xa8,+0xb8`) but never `+0xdc`, and a whole-image scan finds **no store to `+0xd8`/`+0xdc`
of any form** (immediate, `strd`, or the matched register-offset shapes). The field is populated
only by a block-device *detection* path that is not present/reached in this boot, so it stays `0`
from zero-fill.

> [!caution]
> **A faithful fix needs the block-device detection modelled one layer down, not a guessed
> value.** Injecting a plausible non-zero `handle[0xdc]` (e.g. `0xd` → 4096 blocks) would
> unstick the loop but is exactly the kind of value-guess the project forbids. The real work
> is to reverse the device-detection that sets `handle[0xdc]` and find which device state the
> harness leaves unmodelled on that path. That remains open; the loop's root cause, however,
> is now exact rather than supposed.

> [!warning]
> **Corrected (2026-12-27): the hang is UART console output, and it is now fixed.** The device
> is not a block device — `arg0` carries the descriptor string `/core/buses/uart/1`, and the
> "handle" (`arg0[8] = 0x78af000`) is the **UART MMIO** register block (`serial@78af000`,
> `reg = <0x078af000 0x200>` in the MSM8953 DT, BLSP1_UART1), which the harness auto-mapped to
> zero RAM. So `handle[0xdc]` is not a struct field set by block-device detection — it is the
> UART's read-only **TX-FIFO-geometry register**, read as `1 << (reg & 0xf)` by `0x08016e96`.
> The device-open `0x08046108` reads it (0), programs `reg[0x44] = (1<<0)/2 = 0` (TX capacity),
> and the chunked writer `0x0801703a` (which pushes bytes to the TX data register `+0x100`,
> bounded by `reg[0x44] - level(reg[0x4c])`) moves 0 bytes, so the drain loop spins. The earlier
> "block-device detection / `handle[0xdc]` never written" framing was right that nothing writes
> `+0xdc` (confirmed dynamically: no PC writes a heap `*+0xdc` in the whole boot) — because it is
> read-only MMIO, not RAM. The fix is a faithful peripheral model, not a modelled block-device
> probe — see [[UART model: SBL1's console write no longer hangs]].

### UART model: SBL1's console write no longer hangs

~research #sbl1 #uart #harness

`harness/pbl/uart.py` models the BLSP1_UART1 TX path at `0x078af000`: the page is pre-mapped
(`MMIO_PAGES`) and the read-only registers are seeded so the TX behaves like a real,
instantly-draining UART — `+0xdc` reports a nonzero FIFO geometry (the documented UARTDM 64-byte
TX FIFO; `reg[0x44]` then programs to 64; overridable via `PBL_UART_FIFO_CODE`), `+0x4c` reads
empty, `+0xb4` reads ready. TX bytes are discarded (`PBL_UART_TRACE=1` logs them).

> [!success]
> With the model the `0x08041f3e` spin executes **0** times and SBL1 runs ~530 K instructions
> on (with `--max-map 0`; its memory init legitimately touches >256 pages), emitting its genuine
> Qualcomm boot console over UART1 — captured with `PBL_UART_TRACE=1`:
>
> ```
> S - QC_IMAGE_VERSION_STRING=BOOT.BF.3.3-00228
> S - IMAGE_VARIANT_STRING=JAASANAZA
> S - OEM_IMAGE_VERSION_STRING=c3-miui-ota-bd116.bj
> S - Boot Config, 0x000000e1
> B - 0 - PBL, Start ... PBL, End
> B - 0 - SBL1, Start
> B - 0 - pm_device_init, Start
> B - 0 - SPMI Fatal: SPMI bus busy      (x8)
> B - 0 - Error code 8 at boot_error_handler.c Line 555
> ```
>
> So the real boot image runs end-to-end through PBL→SBL1 in the harness, and the `0x002244dc`
> self-loop is SBL1's **`boot_error_handler`** halt, not a mysterious RAM wait. The next frontier
> is now exact: **`pm_device_init` faults because the SPMI bus (PMIC arbiter) reads busy**
> (`spmi@200f000` in the DT; SBL1 looks up `pmic_arb_base_addr` from config). `pbl_smoke.py`
> still reaches the SBL1 entry on both boot paths — no regression.

### SPMI PMIC-arbiter investigation

~research #sbl1 #spmi #pmic #harness

Tracing the `SPMI bus busy` fatal from the UART boot log, over a `--max-map 0` run to the
`0x002244dc` park. Scratchpad probes: `spmi_probe2.py` (access histogram), `spmi_pin.py`
(decision-point reads), `spmi_stack.py` / `spmi_caller.py` (call stacks), `spmi_tryfn.py`,
`spmi_ramdump.py`.

**Register map (SBL1 arbiter base = `0x02000000`, a unified base; cf. DT `spmi@200f000`
core `0x0200f000` / cnfg `0x0200a000` / chnls `0x02400000` / obsrvr `0x02c00000`):**

| What | Addr / offset | Code | Meaning |
|---|---|---|---|
| channel-busy poll | `0x02c0_8008` + ch, stride `0x8000` | `0x08017c6c` `and #1; cbz` | bit0 **clear** = idle (zero-backed passes) |
| transaction STATUS | per-ch/ee, obsrvr/chnls + `0x8` | `0x0804e55c` | bit0 DONE, 1 FAILURE, 2 DENIED, 3 DROPPED |
| arbiter status | `0x0200a028` | `0x0804e5da` `tst #1` | bit0: set→code 2, clear→code 8 (busy) |
| diag capture | `0x0200b000`,`0x0200a02c`,`0x0200a028` | `0x08017db4` | logged with the error (8× = one per retry) |

**Flow:** `pm_device_init` issues PMIC-arbiter transactions; the busy decision returns **error
code 8** ("bus busy"), is reported by the SPMI error reporter `0x08018a40` (adjacent to the
`SPMI Fatal:` strings) via a thunk at `0x0802de00`, retried 8× (each retry captures the diag
registers via `0x08017db4`), then aborts into `boot_error_handler.c:555`.

**Model built (`harness/pbl/spmi.py`) — the bus-busy wall is cleared.** The transaction chain
is fully static after all: transaction wrapper → `0x08017bd8` → the wait `0x0804e55c`, which reads
STATUS at `base + ch*0x1000 + {obsrvr 0xc00008 | chnls 0x400008} + ee*0x8000` (i.e. channel block
`+0x8`; offsets are the literals at `0x0804e5f8`/`0x0804e5fc`, base pointer `*(0x0805f2dc)` =
`0x02000000` at runtime). Both readers require bit0 **set**: the pre-issue check `0x08017c6c`
(`and r0,#1; cbz r0, <return error 1>`) and the completion poll `0x0804e55c` (bit0 DONE). Zero-backed
memory gives bit0 = 0, so every transaction reports "bus busy". `spmi.py` pre-maps the chnls
(`0x02400000`) and obsrvr (`0x02c00000`) regions and seeds every block's STATUS (`+0x8`) to `0x1`
(DONE, no error) — a faithful instant-completion arbiter. Result (16 STATUS reads → DONE): the 8×
`SPMI bus busy` retries are **gone**, and `pbl_smoke.py` still reaches the SBL1 entry on both boot
paths (no regression). Inference marked in the file: transactions never FAILURE/DENIED/DROPPED
(bits 1..3 clear); overridable via `PBL_SPMI_STATUS`.

**Next wall — the PM8953 PMIC read data.** With the arbiter satisfied, `pm_device_init` still
aborts into `boot_error_handler.c:555` with a bare `Error code 8` (no `SPMI bus busy` prefix now).
SBL1's read transactions fetch the PMIC register value from the **obsrvr channel block `+0x18`
(RDATA)** via the copy primitive `0x08046044` (`ldr r0,[block+0x18]` at `0x0804605c`, then copies
up to 4 bytes to the caller), all returning `0` because the model zero-backs RDATA.

Decoding the command words SBL1 writes to the chnls block `+0` (`scratchpad/ppid.py`) shows this is
**PMIC peripheral enumeration**, not a single chip-id check:

```
W +0x10 = 0x51                         (config)
W +0    = 0x00000040  opcode 0 WRITE  reg 0x40
W +0    = 0x08000003  opcode 1 READ   reg 0x03   (PERPH_TYPE) ch 0x2c08 -> 0
W +0    = 0x08000023  opcode 1 READ   reg 0x23                ch 0x2c08 -> 0
  ... reg 0x23 READ repeated across channels 0x2c10/18/20/28/30 -> all 0
```

So SBL1 reads each SPMI peripheral's **PERPH_TYPE (reg 0x03)** / revision (reg 0x23); with the
model returning 0 every peripheral looks absent, enumeration finds no PMIC, and `pm_device_init`
aborts with `Error code 8`. Progressing requires returning the **PM8953 peripheral-type/subtype
map** — real hardware descriptors SBL1 reads *from* the chip (they are not embedded in the image,
so they cannot be derived from the firmware and must come from the PM8953 register map /
downstream sources, not a guess). That is a large device-specific model (many peripherals), and is
the next frontier; `spmi.py` deliberately stops at the arbiter. The read primitive is
`0x08046044` (RDATA at obsrvr block `+0x18`); the caller that dispatches on the type is reached
indirectly (function pointer).

> [!warning]
> The command decode above is wrong (the register nibble was conflated with the byte-count
> field). The MSM8953 arbiter uses the kernel's **v2** format
> (`../linux/drivers/spmi/spmi-pmic-arb.c:1632`): `cmd = (opc<<27) | ((addr&0xff)<<4) | (bc&7)`.
> Re-decoding:
> - `0x08000003` → opc 1, **addr 0x00**, bc 3 → **read 4 bytes** at peripheral reg 0x00
> - `0x08000023` → opc 1, **addr 0x02**, bc 3 → **read 4 bytes** at peripheral reg 0x02
>
> So SBL1 does not read "reg 0x03 / 0x23"; it does two 4-byte reads of each peripheral's **ID
> block** — reg 0x02 returns bytes `[0x02, 0x03, PERPH_TYPE 0x04, PERPH_SUBTYPE 0x05]` as a LE
> word, via `RDATA0` at obsrvr block `+0x18` (= the kernel's `PMIC_ARB_RDATA0`). With the model
> returning 0 the TYPE/SUBTYPE read 0, so every peripheral looks absent. The PM8953 model must
> return each peripheral's real TYPE/SUBTYPE at reg 0x04/0x05; the conclusion (device-specific
> peripheral map needed) is unchanged.

> [!danger]
> **The ID-block framing is disproven — the error is not gated on RDATA0 content.** An A/B test
> (`scratchpad/enum_semantics.py`) pre-seeded every obsrvr `RDATA0` to a nonzero ID block
> (`0x00011063`) and re-booted: *identical* outcome — still exactly **7** `RDATA0` reads, still
> reaches the `boot_error` park at `0x002244dc`. A nonzero TYPE/SUBTYPE neither changes the read
> count nor advances SBL1, so `pm_device_init` does **not** branch on the peripheral ID block to
> produce `Error code 8`. The 7 reads are a fixed probe list, not a content-driven enumeration.
>
> Tracing the last PMIC-region PCs before the park (`scratchpad/err8_trace.py`) shows SBL1
> spinning in a **resource-table lookup** — `0x0803c760` is `table[r1 + r0*12]` (12-byte stride,
> `add r0,r0,r0,lsl#1; ldr r0,[r1,r0,lsl#2]`), returning `0xffffffff` (not-found), driven from
> `0x0803e46c` / `0x08041802`. So the real wall is a **failed PMIC resource-table lookup** after
> the SPMI reads: the table SBL1 consults is empty in the harness. Pinning what populates that
> table (static config vs a read path the model zeroes) is the actual next step — the PM8953
> TYPE/SUBTYPE map is necessary but **not sufficient**, and was not the trigger. Device is not
> attached (`lsusb`: no `05c6:9008`), so the on-device cross-check is unavailable.
>
> The translate helper is `0x0803c774(r0=id, r1=base, r2=out)`: it reads a gate flag byte at
> **`0x0805f1f8`** (ok if nonzero), rejects `r1>1` or `id>7`, returns `base+0xe` for `id==7`,
> else `out = table[id] + base` and errors `0x16` if that is `>= 0xe`. `0x0803e46c` turns `0x16`
> into `0xe`, cascading to `Error code 8`.
>
> Instrumenting the actual values at `0x0803c774` (`scratchpad/translate_why.py`,
> `scratchpad/flag_trace.py`) corrects two guesses:
> - the gate flag `0x0805f1f8` **is set to 1** at `0x08041aaa` (not zero); it is fine.
> - the translate table at **`0x0806cf28`** (8 entries) is initialised to **all `0xffffffff`**
>   at `0x08005c8c` (empty sentinels) and never populated. The helper is called for `id=0` and
>   `id=1` with `base=0`, so `table[id] = 0xffffffff`, `0xffffffff >= 0xe` → error `0x16`.
>
> (An earlier draft said "both zero"; the flag read-back of 0 came from misreading Unicorn's
> `MEM_READ` hook `value` arg, which is not the data read. Corrected here.)
>
> So the wall is an **unpopulated resource-ID translation table**: nothing registers resources
> (ids 0/1) into `0x0806cf28`, which is the job of the **PMIC peripheral driver probe** — and
> that probe only runs for peripherals the SPMI enumeration finds present. This reconnects to the
> PM8953 type/subtype map: it **is** needed, but *indirectly* (a valid descriptor makes a driver
> probe and register its resource id), which is why the crude single-constant A/B above did not
> move the needle. Next-session target: trace what writes real small values (`< 0xe`) into
> `0x0806cf28[0..1]` on a device that enumerates, i.e. model the PM8953 peripheral(s) whose probe
> registers those resources. A localized reversing task, not a guess.

> [!note]
> **Resolved — the registration gate is `PERPH_TYPE == 0x51`, and seeding it populates the
> table.** The registration function (`0x080419c0`) loops `id=0..6`, SPMI-reads each peripheral's
> ID block (`0x0803baa8`, 4 bytes at addr `0x102` = periph 1 reg 2), and at `0x08041a10` does
> `cmp r0, #0x51` on the **TYPE byte (reg 0x04)** — it registers the resource into `0x0806cf28`
> (12-byte stride: SUBTYPE at `+0`, rev at `+4`) **only if TYPE == 0x51**; otherwise it skips. So
> `0x51` is not a guess — it is the literal the firmware compares against. The earlier crude A/B
> failed because its word `0x00011063` put `0x01` (not `0x51`) in the TYPE byte. Re-running with
> an ID block whose TYPE byte is `0x51` (`scratchpad/type51.py`, RDATA0 = `0x01510000`) makes the
> registration fire: `0x0806cf28[0..5]` becomes `{0,2,4,6,8,0xa}` (valid `< 0xe` ids), the
> translate `0x0803c774` now succeeds, and SBL1 **advances past this wall**.
>
> It then hits the **next** resource lookup — `0x0803e3b8` returns error `0x16` (→ `0x2c`) — so
> PMIC init is a **cascade of resource tables**, each gated on its own PMIC read/registration.
> A faithful fix is a stateful PM8953 model that returns the right register value. **Built** as
> `harness/pbl/pm8953.py`. SBL1 reads PMIC registers through two helpers that carry the full
> `periph:reg` address (`0x0803baa8(sid,addr,len,outbuf)`, `0x0803ba68(sid,addr,outbuf)`); the v2
> arbiter CMD holds only the register byte, so the model intercepts the *helpers* instead of the
> arbiter: it records the output pointer at each helper's entry and, at the helper's return
> epilogue (`0x0803ba82`/`0x0803bac2`), overwrites that buffer with the mapped value and forces
> `r0=0` (no PC redirection — unreliable under this Unicorn build; it broke the boot after one
> read). `REGS` is keyed by addr, each entry from SBL1's own compare: `0x0102` (periph1 ID block)
> → PERPH_TYPE `0x51`, `0x0804` (periph8 reg4) → `1`. With these, SBL1 clears the resource-table
> wall and the periph8 `cmp r0,#1` wall, reading on through periph8 regs `0x01`/`0x0a`; `pbl_smoke`
> still passes both paths. PMIC init is a long cascade — each further wall surfaces as an unmapped
> read returning 0, resolved by finding SBL1's compare and adding one `REGS` entry. That
> incremental extension is the ongoing frontier toward a full SBL1 boot.

How the status register was found (the trail that resolved it): a range-limited PC-ring trace
(hook on `0x08017000..0x0804f000`, dumped at the first `0x08017db4`) showed the busy path runs the
**static diagnostics collector `0x0802dd2a`** (copies SPMI state into a report struct, then
`bl 0x08017db0` to append the arbiter diag registers), reached from the transaction wrapper
`0x0802dc??` whose `bl 0x08017bd8` is the SPMI command primitive; `0x08017bd8` flows into the
command-issue path and `bl 0x0804e55c`, the STATUS poll. (Two earlier dead-ends: the `0x0806cxxx`
addresses were **stale stack data**, not executed code — hooks there never fired and the region is
scrubbed to `0x0000` by the park; and an initial pin-probe used slightly-off PCs, so `0x0804e55c`'s
read looked absent when it is in fact the poll.)

#### Corrected: `Error code 8` is not an SPMI bus timeout — it is a missing resource-id (`2026-12-28`)

~research #sbl1 #spmi #pmic #harness

> [!warning]
> **The "SPMI completion-poll timeout → `Error code 8`" framing above is disproven for the
> current (16-PMIC-read) boot state.** With the PM8953 read model answering all 16 reads, the
> boot still parks at `0x002244dc` logging `Error code 8 at boot_error_handler.c Line 555` — but
> the SPMI transactions now *complete*. A full-run trace of the completion poll `0x0804e55c`
> (`--trace-range 0x0804e5aa:0x0804e5ea`) shows **every** poll reads STATUS `= 0x1` (DONE) and
> returns code `0`; the timeout/`0x0200a028`-bit0 path that yields code 8 is never taken. The
> APID map `0x0806d98c` is populated (enumeration ran); the `0x1b` ("not enumerated") returns
> from the APID lookup `0x08017d54` are non-fatal first-tries, each immediately followed by a
> successful lookup (the driver's multi-region retry). The base global `[0x0805f2dc] = 0x02000000`
> and chan byte `[0x0806d98c] = 0` are both correct. So the SPMI write path works end to end;
> `boot_error_handler.c:555` is the **generic top-level check of `pm_device_init`'s return value**,
> and code 8 is that return, not a bus error.

**The real wall is a single missing PMIC resource-id translation entry.** `pm_device_init`'s
resource-group setup (`0x08041804`) calls the translate-and-apply wrapper `0x0803e46c` exactly
twice — once for resource `id=0`, once for `id=1` — and sums the two return codes. The wrapper
runs the resource-id translate `0x0803c774(id, base=0, out)`, which reads `table[id]` from the
**resource-id table `0x0806cf28`** (4-byte stride, ids `0..6`) and errors `0x16` if
`table[id] + base >= 0xe`. A `--peek 0x0806cf28:0x30` at the park shows:

```
0x0806cf28:  ff ff ff ff  02 00 00 00  04 00 00 00  06 00 00 00   [0]=0xffffffff [1]=2 [2]=4 [3]=6
0x0806cf38:  08 00 00 00  0a 00 00 00  0c 00 00 00  00 00 00 00   [4]=8 [5]=0xa  [6]=0xc
```

So ids `1..6` are registered (`table[id] = 2*id`) but **`table[0]` is left `0xffffffff`**.
`--trace-range 0x0803e47c:0x0803e482` confirms the consequence: `0x0803e46c(id=0)` reads
`0xffffffff`, translate returns `0x16`, the wrapper returns `0xe`; `0x0803e46c(id=1)` succeeds.
The `0xe` propagates to the top-level check and parks as code 8.

> [!note]
> This also **corrects the earlier scratchpad claim** (in the resolved-registration note above)
> that a TYPE-`0x51` ID block makes `0x0806cf28[0..5]` become `{0,2,4,6,8,0xa}`. In the integrated
> boot the table is `{0xffffffff,2,4,6,8,0xa,0xc}` for ids `0..6` — id 0 is **not** filled, and the
> values are shifted up by one slot. The `type51.py` scratchpad test observed a different
> condition than the live boot produces.

Who fills the table (ground truth from `--watch 0x0806cf28 --watch 0x0806cf2c`):

| Event | PC | Write |
|---|---|---|
| memset init (`0x08005c14`, a word-fill memset) | `0x08005c8c` | both slots `<= 0xffffffff` |
| registration write (id=1 slot) | `0x08041a80` | `0x0806cf2c <= 0x00000002` |

The resource-id table and the descriptor table are **two different tables** (a past note conflated
them): the registration loop `0x080419c0` writes the **descriptor** table `0x0806ceb8` at
`0x08041a7a` (`str r2, [0x0806ceb8 + r5*4]`) and the **resource-id** table `0x0806cf28` at
`0x08041a80` (`str r6, [0x0806cf28 + r5*4]`, where `r6 = 2*r5` is the resource value). It registers
an entry only when the peripheral's ID-block read returns TYPE `== 0x51` (`0x08041a10 cmp r0,#0x51`).
The loop ran six registering iterations landing in slots `1..6`; the `r5=0` iteration did **not**
register (its ID-block read did not present TYPE `0x51` to the loop), so slot 0 keeps the memset
`0xffffffff`. The gate flag `0x0805f1f8 = 1` (fine; not the cause).

**Why `r5=0` is skipped — pinned (`--trace-range 0x080419fa:0x08041a14`).** Per registration
iteration the loop reads an ID block and checks the TYPE byte against `0x51` at `0x08041a10`:

| `r5` | ID-block addr read (`r1`) | TYPE byte (`r0` @ `0x08041a10`) | registered? |
|---|---|---|---|
| 0 | **`0x0000`** | **`0x00`** | no → slot 0 stays `0xffffffff` |
| 1..6 | `0x0102` | `0x51` | yes → slots 1..6 = `{2,4,6,8,0xa,0xc}` |

So the `r5=0` iteration reads peripheral address **`0x0000`** (periph 0, reg 0), which the PM8953
model answers with `0` (no `REGS` entry — it keys reads by the 16-bit addr and holds `0x0102`,
`0x0804` only). TYPE `0x00 != 0x51`, so id 0 is not registered. The six later iterations all read
`0x0102` (the model returns TYPE `0x51` regardless of SID), so they register into slots 1..6.

**A/B test — registering id 0 does NOT fix code 8 (the wall is deeper).** A reversible A/B
(temporary `REGS[0x0000] = TYPE 0x51`, reverted) was run to test whether the id-0 gap is the whole
story. Result: `0x0806cf28` filled completely to `{0,2,4,6,8,0xa,0xc}` (id 0 now registered,
`table[0]=0`), **yet the boot still parks with `Error code 8` right after `pm_device_init, Start`,
on the identical PC path.** So the id-0 translate failure (`0x16`→`0xe`) is real but is **not** the
fatal event. The last-40 PCs at the park run through the SPMI write transaction's **error**-diag
collector `0x0802dd96` (reached inside `0x0802dbd8` when the command primitive `0x08017bd8` returns
nonzero) before the park — i.e. a PMIC register **write** is failing. The APID lookup `0x08017d54`
returns `0x1b` ("not enumerated") for peripherals the SPMI enumeration didn't map, and the write
path (unlike the patched reads) runs the real transaction, so a write to such a peripheral aborts.
That failure is independent of the id-0 resource entry, which is why seeding it changed nothing.

> [!caution]
> **Open — the real wall is a failing PMIC register write, not the resource table.** Two threads:
> - **Correct my own earlier lean:** "add a `REGS[0x0000]` entry and the boot advances" is
>   **disproven** by the A/B above. Do not expect a one-line PMIC-read fix to clear code 8.
> - **Next concrete step (off-device):** identify which PMIC *write* fatally fails — trace the
>   `0x08017bd8` call that returns `0x1b` (or whichever nonzero) during `pm_device_init`, and the
>   `periph:sid` it targets, then check whether that peripheral is in the APID enumeration table
>   `0x0806d98c`. If the enumeration itself is short in the harness, that is the thing to model;
>   if the write targets a genuinely-present peripheral, the model must answer its registers.
>
> The device data in `../for-maintainer.md` (items 1–2) still bounds this: the real SBL1 UART log
> says whether `pm_device_init` completes on hardware at all, and the live PMIC/SPMI map gives the
> true peripheral/APID set so any model addition is evidence-backed. **No model change made** — per
> the no-ducktaping rule, register/enumeration values must come from the device, not a guess.

#### code 8 is SBL1's generic abort code; the failing check is still in the PMIC-init cluster (`2026-12-28`)

~research #sbl1 #pmic #harness

**Solid: `code 8` is SBL1's generic abort code, not a PMIC error enum.** `boot_error_handler`
(`0x08022ce8`, args `r0=file, r1=line, r2=code`) is reached from a hardcoded stub at `0x0801b3f0`
(`movs r2,#8; movw r1,#0x22b(=555)`), itself the target of an **unconditional abort trap**
`0x08006a94` (`movs r0,#1; b.w 0x0801b3f0`) sitting in SBL1's `svc #0xab` syscall-wrapper table,
entered through an abort thunk at `0x08006364` (`movs r0,#0; bl 0x08006a94`). Every failed boot
module funnels here, so "`Error code 8 at boot_error_handler.c Line 555`" says nothing about *what*
failed. (Confirmed by break at `0x08022ce8`: `r1=0x22b`, `r2=0x08`.)

**The abort path (reliable, from the harness's unfiltered last-40 PCs at a run capped one
instruction past the abort):**

```
... 0x08007216 0x08007218(pop{pc}) -> 0x08005842 -> 0x08006364(abort thunk) -> 0x08006a94 -> 0x0801b3f0
```

So a **check function in the `0x08007xxx` PMIC cluster returns `0`** (its `0x08007216 movs r0,#0;
0x08007218 pop`) to its caller near `0x08005842`, which then jumps to the abort thunk. The failing
decision is that returned-0, inside the `pm_device_init` cluster (orchestrator `0x0803bcc0` calls
`0x080417c8`, `0x0803b9b8`, `0x080419b0`, `0x080414d8`, `0x0803ba10`). The exact check and its
condition are **not yet pinned** — the backtrace-based `0x0803ba10` lead below is superseded by this
reliable trace.

> [!warning]
> **Retraction of two earlier leads in this note set.** Both were disproven by direct tracing:
> - **"missing resource-id (`0x0806cf28[0]`)"** — real observation, but an A/B that fills the table
>   completely still aborts at code 8 (see the A/B block above). Not the cause.
> - **"config-property handle retrieval fails"** — **wrong.** A `--trace-range 0x080414d8:0x080414f8`
>   shows the `/boot/pmic` open (`0x0800ec40` at `0x080414de`) returns handle `0xffffffff`, a
>   **valid** handle: `cmp r0,#0` is false, `0x080414d8` does **not** take its error arm, and it
>   returns normally. The DALConfig store is embedded in the image (root global `0x080519c4 =
>   0x080501c8`, intact at the abort; the store even contains the `pm8953_pmi8940` node at
>   `0x08007b16`). The "PMIC: Initialization failed hProp_target handle retrieval!" string is a
>   branch that is **not taken**. So `devcfg` is **not** the issue, and `dumps/devcfg.mbn` is not
>   needed.
>
> Lesson: the per-frame stack backtrace was unreliable here (stack held stale words); the harness's
> own last-40-PCs at a capped run is the trustworthy instrument for the abort path.

**The failing check is pinned: `0x080071e4`.** From confirmed-PC disassembly, `0x08005842` is an
unconditional abort trampoline (`bl 0x08006364`, followed by data), and the check that drives it is:

```
0x080071e4  push {r4,r5,r6,lr}
0x080071e6  mov  r4, r0            ; r4 = arg struct
0x080071e8  ldr  r0, [r4, #0xc]    ; flag word at struct+0xc
0x080071ea  lsls r1, r0, #0x1e     ; keep low 2 bits
0x080071ec  beq  0x08007216        ; if (flag & 3)==0 -> return 0 (FAILURE)
...
0x08007216  movs r0, #0 ; pop      ; the failure return
```

So `0x080071e4(struct)` returns **0 when `[struct+0xc] & 3 == 0`** (low 2 bits of a flag field
clear), and that 0 is what reaches the abort. The field is almost certainly a "present/valid" flag
on a PMIC/boot object that the harness leaves zero.

**The object and flag are pinned (trace at the failing call).** The `struct` is the runtime global
**`0x08070b70`** (BSS — not in a loaded segment, so built at runtime; literal refs at `0x08006a30`,
`0x080071e0`), and at the abort `[0x08070b70 + 0xc] = 0x00400080`. `0x00400080 & 3 == 0`, so the
check fails. The same object is tested from three call sites (`lr = 0x08005811`, `0x08005817`,
`0x08005843`); only the third (`0x08005842`) treats the `0` as fatal, so bits 0/1 read like an
access-permission pair (e.g. read/write) that the fatal site requires and the harness leaves clear.

**Who writes the flag (`--watch 0x08070b7c`, write-watch not a per-insn trace).** Exactly three
writers touch `[0x08070b70 + 0xc]` before the abort:

| PC | writes | what it manages |
|----|--------|-----------------|
| `0x0010f6f8` | `0x00000000` | PBL zeroing BSS (initial) |
| `0x08006c86` | `…0x00400000` | writer A: `ldr; bic #0x280000; orr #0x400000; str` — state bits 19/21/22 |
| `0x080070e6` | `…0x00400080` | writer B: sets bit 7 (`0x80`) |

The field settles at `0x00400080` (bits 7 and 22) and toggles between `0x00400000`/`0x00400080`.
**No writer ever sets bits 0/1** — the exact bits `0x080071e4` requires (`(flag & 3) != 0`). So the
flag is a runtime **state word** whose low 2 bits a normal init path would set, and that path never
runs in emulation.

> [!caution]
> **Inference (not yet proven):** the low 2 bits are most likely gated on a PMIC register read the
> harness does not yet map (`pbl/pm8953.py` returns `0` for unmapped reads — the same pattern that
> surfaced every earlier PMIC wall), so the branch that would set them is skipped. Next step to
> confirm: break where bits 0/1 *would* be set (find the `orr …,#3`/`orr …,#1`/`orr …,#2` on a
> value later stored to `+0xc`, or trace back from writer A/B's callers) and see which register
> read it depends on. No device data needed.

### Real QFPROM fuses boot the PBL to SBL1 (`--qfprom`, 2026-12-27)

> [!success]
> The maintainer's fuse dump (`dumps/qfprom.bin`, base `0x000A0000`) now loads as a
> real input: `pbl_harness.py --qfprom dumps/qfprom.bin --emmc-part dumps/sbl1.mbn:0x8000`
> boots the PBL through its **full** hardware-init path and jumps to SBL1 at `0x08008010`
> (15 SHA-256 GO operations), exactly as the seeded baseline does (7 GOs). `machine.py`
> overlays the dump at `0x000A0000` after the reset contract, so the real fuse words win.

Why it needed work, and what the fix was. The seeded boot-config picked a **short**
init path; the real fuses (`0xa6010`; `0xa601c` bit3 **clear**; boot-mode selector
`0xa602c`) select the device's **full** hardware init, which
brings up a sequence of NoC/CPU bus clocks the simplified path skipped and that the
harness did not model — so a `wait_for_bit` / `0x11643c` poll timed out and `pbl_hw_init.c`
logged the fatal `code=0x106 arg=0x78100`. Wholesale-loading the dump therefore crashed
early (`0x103f80` hang arm) until these were modelled:

- **Six RCGs** the mainline `gcc-msm8953` driver does not list, brought up via the PBL's
  generic "set CMD_RCGR UPDATE (bit0), poll it clear" routine `0x11643c`, now registered
  with the clock model so UPDATE self-clears (`cli.py`): `0x26004` system_noc, `0x27000`
  pcnoc, `0x46000` apss_ahb, `0x38048` apss_axi, `0x32024` bimc_ddr (names from the sibling
  `gcc-msm8916/8939/8976/ipq6018` drivers), and `0x2d010` (8953-specific, unidentified).
- **Three self-clearing "apply/busy" bits** the full path sets then polls clear, added to
  `devices.py` `STUB_AND` (a new "let this bit clear on read" stub, the mirror of
  `STUB_OR`): APCS `0x0b111050` bit0 and `0x0b1d1050` bit0 (two CPU-cluster frames,
  `wait_for_bit` lr `0x11697c`/`0x116b20`), and the GCC clock-config register `0x01831018`
  bit7 (programmed `0x100`→`0x500`→`0xc500`→`0xc580`, lr `0x1167e8`).

The CLK_OFF (bit31) branch polls in the same path pass on their own (the PBL writes the
enable bit, leaving CLK_OFF clear). With `--qfprom` the `--bootmode`/`--index` reset args
are overridden by the real fuses. The baseline (no `--qfprom`) is unchanged — it still
reaches SBL1 with 7 GOs, and the `STUB_AND`/extra-RCG additions do not perturb it.

**Fuse dump** lives at `dumps/qfprom.bin` (gitignored — device-unique, potential
keys/serials; never committed).

### QEMU-system bring-up: PBL boots under a custom MSM8953 machine (`2026-12-28`)

~research #qemu #pbl #harness

> [!summary]
> The emulation is being moved from Unicorn to **qemu-system** (branch `qemu-system`).
> `qemu-system-aarch64`/`-arm` model real EL3/secure state, cross-EL `eret` and page-table
> walks that Unicorn cannot; the goal is one backend for PBL, SBL1 and the EL3 TZ firmware.
> **PBL first** (TZ needs much more MMIO modelling). See [[qemu-system-local-install]] for the
> no-root install.

**Custom machine `qemu/msm8953.c`** (built by `qemu/build.sh` into a local QEMU v8.2.2 tree,
run via `harness/qemu_pbl.sh`): a `qemu-system-arm` board (`cortex-a7`) mirroring the Unicorn
harness memory map — BootROM as ROM at `0x00100000` aliased at `0x0`, OCIMEM/SRAM/RAM, the SBL1
arena at `0x08000000`. A catch-all IO region under the RAM/ROM replays the harness register
stubs (`devices.py` `STUB_OR`/`STUB_AND`, `plls.py` GPLL0 lock), backing all other writes so
reads return what was written (0 otherwise) — the same RAM-backed-MMIO behaviour the Unicorn
lazy mapper gives.

**GCC clocks are a real model, not stubs** (`qemu/gcc_regs.h`, generated by `qemu/gen_gcc_regs.py`
from the kernel driver + the PBL's unlisted RCGs/branches — the same tables `clocks.py`/`plls.py`
use). The MMIO read applies the kernel's own settle rules: a `CMD_RCGR` reads back with UPDATE
(bit0) cleared and ROOT_OFF (bit31) derived from ROOT_EN (bit1); a CBCR branch's CLK_OFF (bit31)
reflects its enable source's mask bit; an alpha-PLL status word (offset 0) reads ACTIVE|LOCK once
brought up. This clears the clock/PLL wall the PBL hit in its full hardware-init path (the
`0x116xxx` RCG programmer `0x11643c`, which sets UPDATE and polls it clear, 1000-iteration timeout).

**FCSE workaround** (same as `harness/pbl/image.py`): the MMU-enable function at `0x110478` opens
with `mcr p15,0,r0,c13,c0,0` (FCSEIDR) at file offset `0x1047c`, carrying a stale `r0=0x00204801`.
QEMU (v8.2) adds the FCSEIDR to every fetch VA `< 0x02000000` **without masking to the PID field
(bits 31:25)**, so from that instruction on every ROM fetch reads garbage and execution sleds up
through zero memory off the end of the ROM. On real ARMv7/v8 only bits 31:25 count and they are
zero, so the write is an identity — `qemu/msm8953.c` loads the ROM itself (not `load_image_mr`,
which fills the region at reset, after `machine_init`) and NOPs that word to `mov r0,r0`.

**SDC/eMMC + crypto are real models, not stubs** (`qemu/sdc.h`, `qemu/crypto.h`, ported from
`sdc.py`/`crypto.py`). The SDC controller (SDCC1 `0x07824000`, SDCC2 `0x07864000`) answers the
PBL's eMMC command/data driver (`0x108d74`/`0x1099ec`) from a card backed by a **synthesised GPT
disk** — primary + backup headers with correct CRC-32s, an `xbl` partition entry (type GUID
`2cbaa0de…`) at LBA `0x8000` — and serves `dumps/sbl1.mbn` from that LBA (`PBL_SBL1` overrides;
absent → the PBL drops to Sahara, as real silicon does with no boot media). The crypto engine
(`0x0073a000`, qce v5) runs a real SHA-256 per segment into the `AUTH_IV` registers, chaining
across GOs and padding on `AUTH_LAST`, so SBL1's signature hash matches and the auth passes.

**Status: the PBL fully boots to SBL1 under QEMU.** Verified via `-d exec` (~9M instructions PBL,
then SBL1 running):

| milestone | PC | reached |
|-----------|----|---------|
| reset entry | `0x00100094` | ✓ |
| bit5 full-init path | `0x00105910` | ✓ |
| stage-2 entry / MMU-cache disable | `0x001100a4` / `0x00110004` | ✓ |
| clock/PLL bring-up (`0x11643c` RCG programmer) | `0x00116xxx` | ✓ |
| FCSE `mcr` (NOPed) | `0x0011047c` | ✓ (no sled) |
| eMMC command / data driver | `0x00108d74` / `0x001099ec` | ✓ (21 cmds, GPT read, SBL1 loaded) |
| crypto init / hash (`major==5`, 11 SHA ops) | `0x00100f40` / `0x0010b3d0` | ✓ (auth passes) |
| **SBL1 entry** | **`0x08008010`** | **✓** |

It does **not** drop to Sahara (`0x00105fb8` / DWC3 loop `0x001137bc` never run).

#### SBL1 bring-up under QEMU: parity with the Unicorn harness at `0x002244dc` (`2026-12-29`)

With the PBL handing off to SBL1, the SBL1-side peripheral models were ported next, each clearing
the wall the harness predicted:

- **Timer** (`qemu/sbl_timer.h`, from `timer.py`): a free-running counter at `0x0b021000` served
  from the virtual clock at the real 19.2 MHz GPT rate (monotonic floor). SBL1's delay helper
  `0x08027370` spins at `0x0802738e` on this counter; without it every delay was infinite. Cleared
  → SBL1 advances to its console writer.
- **UART** (`qemu/uart.h`, from `uart.py`): BLSP1_UART1 `0x078af000`. `+0xDC` reports a nonzero FIFO
  geometry, `+0x4C` empty, `+0xB4` ready, so the chunked console writer drains (~1110 bytes) instead
  of spinning on a zero-length chunk. Cleared → SBL1 reaches the RAM park `0x002244dc`.
- **SPMI** (`qemu/spmi.h`, from `spmi.py`): the PMIC-arbiter channel blocks at `0x02400000` /
  `0x02c00000`, STATUS `+0x8` = DONE, so `pm_device_init`'s pre-issue check (`0x08017c6c`) and
  completion poll (`0x0804e55c`) pass instead of reporting "SPMI bus busy" (code 8). Cleared → SBL1
  runs further into the PMIC transactions (helpers `0x0803ba68`/`0x0803baa8` now execute).

**`0x002244dc` is the shared endpoint of both emulators.** Running the Unicorn harness to completion
(`--dump msm8953.bootrom.bin --qfprom … --emmc-part dumps/sbl1.mbn:0x8000 --max-map 0 --break
0x002244dc`), it parks at the **identical** PC via the identical sequence
(`… 0x804180c → 0x2244e4 → 0x2244c6 … → 0x2244dc`), **with** its SPMI *and* PM8953 models active.
So the QEMU boot chain has reached **full parity with the Unicorn harness**.

`0x2244dc` is `boot_error_handler`'s terminal deadloop (it clears PLL `0x01814000`'s mode bits, zeros
a second register, then `b .`): **SBL1 aborts in `pm_device_init`** because the PMIC is not fully
modelled — the code-8 abort chain from the SPMI investigation above. Crucially, the harness's
PM8953 model (two `REGS` entries, explicitly an incremental "frontier") answers a couple of PMIC
reads but **does not** move SBL1 past `0x2244dc` either. So porting PM8953 to QEMU would reproduce
the harness exactly but **not advance SBL1**: the real blocker — full PMIC resource enumeration in
`pm_device_init` — is unsolved on *both* branches.

> [!caution]
> The QEMU `0x2244dc` park is reached with SPMI modelled but **without** a PM8953 port; the harness
> reaches the same park **with** PM8953. The last-40-PCs match, so this is genuine parity, not a
> coincidence — PM8953's partial answers do not change the abort. Inference: fully clearing this
> needs the arbiter's channel/APID→periph map and the PMIC register responder that `pm_device_init`
> enumerates, which neither branch has yet.

**Decision point (Track B):** the real research target is the **EL3/TZ firmware**. A true
SBL1→TZ handoff needs SBL1 to complete `pm_device_init`, i.e. the unsolved PMIC cascade. The
alternative is to drive TZ research on the standalone EL3 path (`harness/qemu_tz.sh`, which already
boots `tz.mbn` at EL3) fed by the derived handoff contract, rather than through a full boot. See
the EL3 strategy note.

#### Native SPMI arbiter transaction model + the exact code-8 gate (`2026-12-29`)

To attack `pm_device_init` (chosen direction: fix it, then the TZ handoff), `qemu/spmi.h` was
upgraded from a STATUS-only stub to a **full arbiter transaction model**, derived empirically
(`PBL_SPMI_TRACE=1`) and matched against the kernel `spmi-pmic-arb` v5 layout. Observed facts:

- Core arbiter at `0x0200a000`; the APID→PPID map is at `0x0200f800 + 4·apid` and **SBL1 programs
  it itself** (it is not read from hardware here).
- Read (observer) channels at `0x02c00000 + 0x8000·apid`, write channels at `0x02400000 + …`; per
  channel CMD `+0x00`, STATUS `+0x08`, WDATA0 `+0x10`, RDATA0 `+0x18`.
- `CMD = (opc<<27) | ((reg&0xff)<<4) | (bc&7)` (`fmt_cmd_v2`), `bc = bytes−1`.
- `pm_device_init` **enumerates peripherals**: for apid 0…6 it sets `CHNL[apid] = periph<<17 | 0x100`
  then issues an `EXT_READL` of reg `0x02`, 4 bytes (the ID block; `PERPH_TYPE` is reg `0x04` =
  byte 2 of that read). RDATA = 0 ⇒ "no peripheral" ⇒ the enumeration aborts.

The model now captures the map writes, decodes each CMD's register byte, serves STATUS = DONE, and
dispatches RDATA0 through `pm8953_value(periph, reg)` — so PMIC reads can be answered natively in
QEMU (no ROM-helper patching, which a QEMU machine cannot do). **Infrastructure is complete; the
`(periph,reg)→value` table is the open research.**

> [!caution]
> **Verified negative:** answering every reg-2 read with a uniform `PERPH_TYPE=0x51` makes SBL1
> "see" seven peripherals but does **not** clear the abort — it still logs
> `Error code 8 at boot_error_handler.c Line 555` (captured on the real UART console via
> `PBL_UART_TRACE=1`). So the abort is gated on a **specific** PMIC read, not mere peripheral
> presence. This matches the master-branch chain: flag object `0x08070b70`, flag `[+0xc]`, check
> `0x080071e4` (returns 0 when `flag & 3 == 0`); bits 0/1 of that flag are never set by the three
> known writers. `pm8953_value` therefore returns 0 (honest) pending identification of the read
> that must set those bits.

**The UART console is now a clean oracle** for this work (it prints `pm_device_init, Start` then the
error). **Concrete next lead:** find the PMIC register read whose value feeds flag `0x08070b70+0xc`
bits 0/1 — most tractable with a write-watchpoint on `0x08070b7c` (a gdbstub session, `qemu … -s -S`,
is the QEMU equivalent of the Unicorn harness's per-PC hooks). Then add that `(periph,reg)→value`
entry and let the console confirm the boot advances.

### pm_device_init fully cleared; SBL1 reaches DDR init (2026-12-29)

~research #spmi #charger #sbl1

The `Error code 8` abort (above) is **solved**. Keying the PMIC read responder by
`(sid, register)` with the device's real revid topology — **SID 0 = PM8953, SUBTYPE `0x16`;
SID 2 = PMI8940, SUBTYPE `0x11`; SID ≥ 4 absent** (subtypes read from the upstream
`el3-emulation-strategy` harness, not guessed) — lets SBL1's peripheral enumeration
`0x080419c0` find both PMICs and run the full `pm_device_init` body (PON FSM dump, PMI8950 WA2,
reset, PON reason). The master-branch "flag `0x08070b70+0xc` bits 0/1" lead above is superseded:
the gate was the enumeration's `PERPH_TYPE==0x51` / `SUBTYPE` match per real SID, nothing more.

`pm_device_init` now returns `0x22000009` at `sbl1_hw.c:724` — a **different, later** error. The
`9` was traced (QEMU gdbstub, hardware breakpoints on the arbiter helper epilogues) to its exact
origin:

- `pm_device_init` (`0x0803bbd4`) OR-accumulates sub-init returns; the `9` comes from the SMBCHG
  charger init `0x0803fc64` (confirmed `r0=9` at `0x0803bbfc`, every other sub-init returns 0).
- Inside the charger, the `9` is `0x0803bb00`'s write helper setting `r4=9` at `0x0803bb2e`
  because the arbiter write `0x08018a44` → batched-write ring `0x0802dbd8` → transaction
  `0x08017bd8` returns **`0x1b`**.
- `0x1b` is the **periph→apid software-map miss** (`0x08017d54`): the charger addresses a
  `(sid, periph)` that SBL1 never allocated a channel for.

**Precise gap.** SBL1 programs 83 APID→PPID map entries (writes to `0x0200f800+4·apid`,
captured via `PBL_SPMI_TRACE`). For PMI8940 (SID 2) it allocates periphs
`01 05 08 11 13 16 1c 40 70 71 75 76 77 78`. The SMBCHG charger wants CHGR `0x10`,
USB_CHGPTH `0x12` and MISC `0x14` on SID 2 — **not in the allocated set** → `0x1b` → `9`.

> [!caution]
> **Root is a status-driven path, not a missing model.** SBL1's allocation comes from a config
> DB (via `0x08018c30`, pointer `0x0805f2b8`), not from arbiter MMIO — so a RAM-backed core
> region (`0x0200a000`) was tried and **made no difference** (reverted; kept the model minimal).
> On real hardware the charger does not probe `0x10/0x12/0x14`; it is driven there because a
> charger **status** register (battery-present / charger-type) reads 0 in the model, selecting a
> code path that touches the unallocated periphs. Closing this means modelling that specific
> charger status read — the open lead, continuing [[SPMI PMIC-arbiter investigation]]. No new
> model was committed for the status read because the exact register is not yet identified; the
> committed progress is the `(sid,register)` responder, the register writeback store, and the
> periph-`0x70` FIFO (verify `0x26` mismatch: `0x2f`→`0x09`).

> [!warning]
> **Corrected (and solved).** The two claims above — that `0x8017bd8` returns `0x1b` and that the
> charger probes *unallocated* periphs `0x10/0x12/0x14` — are **wrong**. Using real gdb
> (`gdb-multiarch`, set up this session) instead of the raw RSP client gave backtraces and a
> hardware watchpoint that corrected the chain:
>
> 1. The 83 map-lookup "misses" are the benign **registration first-touch** of each allocated
>    periph (lookup miss → caller adds it), not errors. The charger never looks up
>    `0x10/0x12/0x14`.
> 2. The write-ready flag `0x0805f08c` **is** set to `1` (watchpoint caught the write at
>    `0x0803b9d8`); the earlier HW-breakpoint run that "proved" it was never set was a Thumb
>    breakpoint-placement artifact. So the charger passes the flag gate and fails at the real
>    transaction `0x08018a44`, which returns **`1` (bus-busy)**, not `0x1b`.
> 3. The failing write is **sid 2 (PMI8940), periph `0x78`, reg `0x46`**, which maps to **apid 64**
>    (max allocated apid is 82). The arbiter chnls/obsrvr `MemoryRegion`s only spanned 64 channels
>    (`0x200000`), so the pre-issue STATUS read for apid ≥ 64 fell past the region end onto the
>    catch-all MMIO returning 0 → bit0 clear → bus-busy → `9`.
>
> **Fix:** enlarge each region and the per-channel state arrays to 128 channels (`ARB_REGION_SIZE`
> `0x400000`, `ARB_MAX_APID` 128), still clear of the obsrvr base `0x02c00000`. Zero bus-busy;
> `pm_device_init` completes (`Delta`). The config-DB / status-register theory in the `[!caution]`
> above is void. SBL1 now advances through `pm_led_default_led_enable`, `usb hs_phy`
> (`PLL lock failed`, not yet investigated), `boot_flash_init`, `boot_config_data_table_init`
> (CDT v3, Platform ID 11), and halts in **DDR init: `Error code 1000001 at sbl1_mc.c Line 1346`**
> (`sbl1_ddr_set_params`) — the next wall.

### DDR-init wall: sbl1_ddr_set_params needs resource 0x1b (2026-12-29)

~research #sbl1 #ddr

With `pm_device_init` cleared, SBL1 halts at `Error code 1000001 at sbl1_mc.c Line 1346`
(`sbl1_ddr_set_params`). Traced with `gdb-multiarch` (break at the error-park `0x002244dc`,
stack scan gave filename `0x08046f30` = "sbl1_mc.c", line `0x542` = 1346):

- The error site is `0x08046f0a` (`movw r1,#0x542; blx boot_error_handler; b .`), reached by
  `cbz r0, 0x8046f0a` at `0x08046eba` — i.e. a lookup returned **NULL**.
- The lookup is `0x0802e048(0x1b)` → `0x08035288(0x1b)` → classifies via `0x0802407c` and
  searches a resource table (`0x08023630`, data at `0x0805ea6c` / `0x0805eb4c`). It returns
  `-1` ("not found"), so `0x0802e048` returns 0 → error 1346.
- So **DDR init asks the SBL1 DAL/resource framework for resource/handle id `0x1b` (27) and it
  is not registered.** Confirmed NULL at `0x08046eb8` via gdb.

Context: the boot log shows `boot_config_data_table_init, Delta - (0 Bytes)` then
`CDT version:3,Platform ID:11,Major ID:1,Minor ID:0,Subtype:0` just before the DDR call — the
CDT header parses but carries no body. Whether resource `0x1b` comes from the (empty) CDT or
from a separate DAL registration is the open question. **Strategic note:** QEMU already backs
DRAM with host memory, so DDR PHY training is physically moot here; the practical goal is to get
*past* DDR init to the TZ handoff, which may argue for satisfying this resolver rather than
modelling real DDR. Next step: disassemble `0x0802407c`/`0x08023630` to learn what class of
resource `0x1b` is, and where the table at `0x0805ea6c` is populated.

### PMI8950 SMBCHG charger modelled: "usb:No PMI" cleared, SBL1 reaches usb:init (2026-12-29)

~research #sbl1 #pmic #pmi8950 #smbchg #usb

The `usb:No PMI` loop and the "charger module absent" decision are both cleared by modelling
**one** PMI8950 SMBCHG peripheral. Full chain (gdb-traced, `gdb-multiarch`):

- The loop `0x08044618: bl 0x08043ea4; cmp r0,#0; beq` spins while `0x08040e2c(type=1,…)` finds
  USB/charger resource `table[1]` (BSS `0x0806fd64`) NULL.
- `table[1]` is written only by the resource registration `0x08040a1c` (`0x08040a96`, which also
  sets the detected-charger global `0x0806078c`). No direct caller: it is a **`b.w` tail-branch**
  from the SMBCHG peripheral-type dispatch (`0x0803eafe`), which is why bl/blx/movw scans missed it.
- The charger probe `0x08041740` sweeps PMI8950 peripherals, reads 7 bytes from reg 0 of each,
  requires PERPH_TYPE (reg `0x04`) != 0 and PERPH_SUBTYPE (reg `0x05`) != reg `0x06`, then
  dispatches on PERPH_TYPE via `tbb` at `0x0803ea78`. **PERPH_TYPE `0x02`** with SUBTYPE not in
  `{0x20,0x60}` is the branch that reaches the registration.
- The SMBCHG probe's SPMI reads hit apid 128..153 — the reason the [256-channel widening]
  (previous section) was a prerequisite: before it those reads were "SPMI bus busy".

Model (`qemu/spmi.h`, `pm_reg`): PMI8950 (SID 2/3) peripheral `0x10` reports PERPH_TYPE `0x02`,
SUBTYPE `0x01`. That is the **only** peripheral needed — empirically, registration fires with
type `1` (registering `table[1]`), the global is set, and SBL1 prints `NO Battery Detected` /
`Charger source: Unknown` / `Booting up to HLOS: Charger is Connected and NO battery`, completes
`pm_driver_init`, runs `clock_init` (logs `Error code 1000052 at sbl1_hw.c:861`, continues) and
reaches `usb:init` with **no `usb:No PMI` loop**. The other SMBCHG blocks can stay absent.

> [!note]
> The PMI8950 SMBCHG peripheral TYPE/SUBTYPE map is not in mainline (`qpnp-smbcharger` is
> downstream-only; `qcom_smbx.c`/`qcom_smbb.c` cover other PMICs), so PERPH_TYPE `0x02` was derived
> from SBL1's own dispatch table rather than a kernel header. It is validated behaviourally:
> it registers `table[1]` and produces the correct charger-connected boot messages.

**usb:init USB-present poll (cleared).** After the charger is found, `usb:init` spun hammering
**USB_CHGPTH (PMI8950 periph 0x13) reg 0x0d** 1.3M times via apid 68. That read feeds the *same*
detect `0x08040e2c` as the old No-PMI path: now that `table[1]` exists it reads the register,
decodes **bits[5:3]** into a USB state, and its loop `0x08044618` waits for state **1**. Model
`pm_reg(sid 2/3, periph 0x13, reg 0x0d) = 0x08` (bits[5:3]=001, USB present); the loop exits.

**USB enumeration is the charger/dload branch, not the HLOS path (routed around).** The
`usb:init` enumeration is only reached on the *charger-boot* branch. SBL1's boot-mode decision
`0x08022db6` calls "charger connected?" `0x08027350` (returns 1 for charger states {2,4,5,8},
read from a cached state at `*(*(0x806a484+0x2c))`) and, if set, `blx` into the charger/dload path
that brings up USB and blocks forever enumerating to an absent host; if clear it falls to the
normal HLOS boot `0x080082ce`. The modelled charger made that check report connected. On a real
power-on with a battery and no cable it returns 0, so the faithful fix is the arena stub
`0x08027350 -> movs r0,#0; bx lr` (`msm8953.c`, off with `PBL_NO_USB_STUB`): SBL1 now takes the
HLOS path and the USB enumeration is never entered. Full USB (chipidea device controller + QUSB2
PHY at `0x07000000`, or the ported `harness/pbl/dwc3.py` model) is only needed if lk2nd's own
fastboot is later in scope.

> [!warning] Superseded (2026-12-30): the `0x08027350 -> ret 0` stub was removed — it also gated the
> image loader, where ret 0 forces the `sbl1_sahara.c:811` error. Replaced by two site overrides
> (`PBL_NO_HLOS_STUB`). See "USB PHY PLL lock + the charger-stub conflict" below.

**clock_init cleared; SBL1 reaches Image Load.** On the HLOS path SBL1 ran `clock_init`, which
programs a clock tree and then self-verifies every clock is locked/running (`0x0800d8c0`, result
checked at `0x08046c8c`); on failure it logged **`Error 1000052 at sbl1_hw.c:861`** and parked at
the error-handler halt `b . @ 0x002244dc` (the exact park the Unicorn harness documented). The
verify polls PLL-lock (`0x0800d4e4`: `[pll+0x24]` bit17, or type-4 `[pll+0]` bit30) and RCG
UPDATE-self-clear (`0x0800cf98`) across many clocks, several SBL1-specific RCGs mainline does not
list (`0x38000/0x38030/0x3d000`, added to `gen_gcc_regs.py`; `0x1831018` apply bit8 added to
`stub_and`). Completing the whole tree by hand is a long tail with no bearing on the next stage and
the clocks are idealised (faked locked via `PLL_LOCK_BITS`), so the self-check is made non-fatal by
an arena stub (`0x08046c8e beq -> b`, off with `PBL_NO_CLKVERIFY_STUB`); the clock *setup* still
runs. clock_init then completes (`clock_init, Delta`).

**Image Load reached; a real eMMC image is now built and mounted.** SBL1 advances to `Image Load,
Start` and loads a sequence from flash — **QSEE (tz) → DEVCFG → APPSBL (aboot) → RPM → APDP**
(strings at `0x0805734c`+) — then fails at `0x08047b6c` with **`Error 1000064 at sbl1_sahara.c:811`**.
`0x08047b6c` is a shared *report-image-load-failure* stub (logs line 811, parks); the real loader
is the `boot_config.c`-driven flow at `0x08021c98`, reached from `0x08021c6c`.

> [!note] How SBL1 resolves an image partition (settled 2026-12-30)
> The image descriptor's `[+0x38]` points at a **partition *type* GUID**; the first image SBL1 loads
> wants `A053AA7F-40B8-4B1C-BA08-2F68AC71A4F4` (= QSEE/tz). SBL1 holds an 11-entry GUID array in its
> DATA segment at `0x0805ec75`; `gdisk`'s type database names them (QSEE/tz, RPM, DDR, CDT, RAM-dump,
> SEC, DPO, APDP, misc1, + two gdisk-unknown = devcfg/keymaster guesses). The `xbl` (SBL1) type GUID
> `DEA0BA2C-CBDD-4805-B4F9-F428251C3E98` and aboot's `400FFDCD-22E0-47E7-9A23-F16ED9382388` are
> separate (aboot is **not** in SBL1's array — SBL1 loads it later/differently).

`qemu/build_emmc.py` builds a compact **real GPT disk** (`dumps/emmc.img`, ~4 MiB, gitignored) from
the stock `.mbn` files: `xbl`=sbl1, `tz`=tz, `rpm`=rpm, `devcfg`/`km`/`aboot` placed by GUID, rest
empty. `qemu/sdc.h` gained a **file-backed mode** (serves the image block-for-block, no synthesis;
falls back to the synthesised xbl-only GPT when `dumps/emmc.img` is absent, override `PBL_EMMC`);
`EXT_CSD` SEC_COUNT follows the file size. **Verified:** the PBL now reads the real GPT (LBA 1/2/34)
and boots SBL1's ELF segments straight out of the image (`PBL_SDC_TRACE=1`).

> [!caution] New wall = SBL1 does **zero** eMMC I/O during Image Load — it falls to Sahara
> With the image mounted, SBL1 *still* errors identically. The `PBL_SDC_TRACE` shows every SDC read
> is the PBL's SBL1 load at power-on; after `Image Load, Start` there is **no SDC activity at all**.
> So SBL1 never reads the GPT itself — its image loader goes straight down the **Sahara (USB/EDL)**
> path (`sbl1_sahara.c`), which fails with no USB host. The image being present does not help until
> SBL1's boot-device selection/`boot_flash_init` is made to actually probe the eMMC. **Next step:**
> find where SBL1 chooses boot device = eMMC vs Sahara (it already logs `Booting up to HLOS` and
> `boot_flash_init, Delta` with 0 I/O), and why `boot_flash_init` never issues a single eMMC command
> — likely a missing CDT/shared-data input that leaves flash marked unavailable. Once SBL1 reads
> `tz` from eMMC, the next wall is the SBL1→TZ handoff (A7 cannot run the 64-bit QSEE), bypassed to
> jump to the 32-bit abl at `0x8f600000`, which chainloads lk2nd. (goal: SBL1 → load tz + aboot from
> eMMC → jump to stock abl → lk2nd.)

> [!warning] Corrected (2026-12-30): the "falls to Sahara" diagnosis was wrong — **our own
> charger stub** forced it. See the next section; SBL1 is now on the eMMC path.

### USB PHY PLL lock + the charger-stub conflict: SBL1 now loads images from eMMC (2026-12-30)

Two fixes moved SBL1 off the Sahara dead-end and onto the real eMMC image.

**QUSB2 HS PHY PLL lock.** SBL1's `hs_phy_nondrive` writes the PHY tune sequence at the QUSB2 PHY
(`phy@79000`, base `0x00079000`) then polls `QUSB2PHY_PLL_STATUS` (+0x38) for `PLL_LOCKED` = BIT(5)
= `0x20` (confirmed in `../linux/drivers/phy/qualcomm/phy-qcom-qusb2.c`). Zero-backed MMIO never set
it → ~20k-iteration poll and "usb: PLL lock failed". Modelled by a `stub_or` entry
(`0x00079038 |= 0x20`), the same idealised-lock idea as the GCC PLLs. (`PBL_USB_TRACE=1` logs the
`0x07000000`/`0x00079000` USB ranges.)

**The charger predicate conflict (the real Image-Load blocker).** The image loader does reach the
eMMC path — the "Sahara" error was a red herring caused by our own `PBL_NO_USB_STUB`. SBL1's charger
predicate `0x08027350` returns 1 iff the boot reason `0x0802407c` (= `**(0x806a484+0x2c)`) ∈
{2,4,5,8}. It gates two sites with **opposite** needs:
> - **Image load** `0x08021ba2` (for images whose `desc[+0xc]==1`, e.g. QSEE/tz): `beq 0x8021c4e` →
>   a **zero** return jumps to the error reporter `0x08047b6c` = `sbl1_sahara.c:811` (the file name
>   misled the earlier note; it is the shared report stub, reached from `boot_config.c`, not a USB
>   transfer).
> - **Boot-mode** `0x08022db6`: `cbz r0` → a **nonzero** return takes the charger/dload branch
>   (`blx r0; b .`, a hang); zero takes HLOS.

A single return cannot satisfy both, so the old `0x08027350 → ret 0` stub (chosen for HLOS) is what
forced the image-load error. Replaced by two in-place site overrides gated by `PBL_NO_HLOS_STUB`:
`0x08021ba6` `beq err → nop` (image load always proceeds) and `0x08022dba` `cbz → b` (boot-mode
always HLOS). The predicate and charger detection are left untouched.

**Result:** SBL1 now advances `sbl1_sahara.c:811` → `boot_elf_loader.c:1041`. It enters the real
eMMC driver — `boot_elf_loader.c` (`0x080223a8`) → `boot_flash_dev_sdcc.c` open (`0x0802e048`) →
`boot_sdcc_hotplug.c` (`0x08035288`, which calls the SDCC init `0x08023630` → `0x08037f54`). So the
image load is on the **eMMC path**, about to read the mounted `dumps/emmc.img` — not Sahara.

> [!caution] New wall = SBL1's flash-device *framework* has no eMMC device registered
> `open(id=0x1b)` resolves the partition (id→slot table `0x0804ef64[0x1b]=12`, valid), inits the
> SDCC (`0x08023630`→`0x08037f54`→`0x08037eb4`), then **probes** for the device
> (`0x08037c7e`→`0x080379ec`→`0x08037754`→`0x080378b0`): it walks the bus/device list
> (`0x080379a4`/`0x08037928` over the 5-entry hotplug table at `0x0806e408`, count `0x0805f718`=5)
> and finds no registered **type-2** (SDCC) device with subtype `[+0x2a]`∈{3,4,5} → null handle →
> `boot_elf_loader.c:1041`, code `0x1000001`.

> [!note] The SDCC model works — the failure is *above* it (corrected 2026-12-30)
> An earlier caution here ("bails before any SD command, no SDC I/O") was a trace-target mistake:
> `PBL_SDC_TRACE` was set on gdb, not QEMU. With the trace on QEMU, the SDC CMD log (now carrying
> guest `pc`/`lr`) shows the **full** eMMC init works: the PBL runs CMD0/1/2/3/13/9/7/16/6 and reads
> the GPT + SBL1 segments via CMD17/18 at power-on, and after `SBL1, Start` SBL1 itself issues
> CMD6(SWITCH, arg `0x03b70000`)/CMD0/CMD13/CMD0 — all answered by `qemu/sdc.h`. So the controller
> and card model are fine; `qemu/sdc.h` is a faithful port of the Unicorn `harness/pbl/sdc.py`
> (same CMD6→R1b-busy, CMD13→R1, EXT_CSD SEC_COUNT, `IDLE_MASK`/`PARTITION_ACCESS` semantics). The
> Unicorn harness never reached SBL1's image load (it stalled earlier at the UART transfer loop and
> the SPMI wall), so it offers no model for this framework layer — QEMU is further along.
>
> **Next step:** SBL1's image-load `open` fails because no eMMC *device object* is registered in the
> hotplug device list, even though the SDCC controller works. The CMD6/CMD0/CMD13/CMD0 sequence SBL1
> runs before `clock_init` (callers `0x08049fd0`/`0x08047ff0`, both via the low-level issuer
> `0x08016750`) is the card re-init that should scan and register the card as a type-2 device; it
> does not complete the registration. Reverse that path to find why the bus→device scan never adds
> the eMMC to `[bus+0x2c]`, or inject a registered device object. Then `open` succeeds, SBL1 reads
> the GPT and loads `tz`; the next wall is the SBL1→TZ handoff (A7 cannot run the 64-bit QSEE),
> bypassed to jump to the 32-bit abl at `0x8f600000` → lk2nd.

### Image-load traced to an unpopulated boot-device config `0x805f720` (2026-12-30)

~research #sbl1 #emmc #boot-device

Full dynamic trace (gdb on the QEMU gdbstub) of the `boot_elf_loader.c:1041` failure, from
the enumerator down to the leaf. Each step confirmed against instructions and live registers.

1. **Enumerator gate.** `open(tz)` → hotplug probe → bus enumerator `0x08037928` walks the
   5-entry hotplug table (`0x0806e408`, stride `0x38`, count `0x0805f718`=5) and only accepts an
   entry whose device handle **`[entry+0x24]` is nonzero**. A write-watchpoint on
   `[entry0+0x24]`/`[entry1+0x24]` over a whole boot **never fires** — the handle is never
   written, so the enumerator finds nothing and the finder `0x080378b0` returns a null handle.
2. **Where `[+0x24]` comes from.** It is written only on the poll's success path
   (`0x08037f68` → `0x08037ff4` → finalize `0x0803713c`), reached only if the bus probe
   (dispatcher `0x08020a98` → bus vtable[0]) succeeds.
3. **State-0 init is fine.** `0x08038030` sets each entry's bus object `[entry+0x1c]` to a valid
   object (magic `[+0x14]==0xd00cafe` confirmed) and advances entries 0/1 (the SDCC buses,
   type=2 subtype=1) to state 2. The poll then runs and **card-detect `0x08020a60` returns 1 for
   entry0** (card present) — the SDC model answers correctly.
4. **The probe fails.** entry0's bus vtable[0] is `0x08020e70` (`fs_blockdev_sd.c`). It reads a
   16-bit id from `[[bus+0x10]]` and calls **devcreate `0x080493b0(id=0)`, which returns 0**, so
   the probe returns -1 (confirmed at `0x08020ea6`: `devcreate returned 0`), the poll takes its
   fail path `0x08037ffc` (which clears `[entry+0x20]`), and no device is registered.
5. **Root: the boot-device config `0x805f720` is empty.** devcreate routes on this config:
   `0x080498b0(id)` returns 1 (take the success path `0x0804943c` → `0x080494f0`) **only if
   `config.id==id` and `config.type∈{2,6}`** (`[0x805f720]`=id16, `[+4]`=type). The config is
   **statically zero** and, at full speed, never populated — so `0x080498b0` returns 0, devcreate
   takes the other path and returns 0.
6. **The config writer never produces it.** `0x805f720` is written only by `0x08047d28`, from a
   device descriptor (`[+0]`=id16, `[+2]`=type must be ∈{1,2,5,6}, `[+4]`=hw halfword). At boot
   SBL1 logs **`boot_config_data_table_init, Delta - (0 Bytes)`** — the Configuration Data Table
   it reads is empty, so the boot-device descriptor is never built and the config stays zero.

> [!caution] The real wall is the empty boot-device configuration, not the SDC model.
> The eMMC controller + card model work (card-detect returns 1; the PBL does a full
> CMD0..6 init and GPT reads). What is missing is the **boot-device config** at `0x805f720`
> `{id, type∈{2,6}}` that SBL1's `fs_blockdev_sd` enumeration consults. It is normally
> produced from a device/config descriptor consumed by `0x08047d28`; `boot_config_data_table_init`
> yields 0 bytes here. **Next step:** find where SBL1 expects the boot-device descriptor to come
> from (the PBL→SBL1 handoff shared-data block, a config/CDT partition, or an SDCC-config struct),
> and provide it so `config{id=0,type∈{2,6}}` is set before Image Load. Then devcreate's success
> path registers the device, `[entry+0x24]` is written, the enumerator finds it, and `open(tz)`
> succeeds.

> [!note] A wall-clock-timer red herring (2026-12-30)
> Under gdb, breakpoint stalls let the `0x0b021000` virtual-clock timer (`qemu/sbl_timer.h`,
> `qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)`) jump, which made some `0x080494f0` calls appear to
> succeed. This looked like a delay race, but at full speed the boot fails **deterministically**
> (3/3 runs), `-icount shift=auto|2` does not change it, and forcing the timer to advance in large
> per-read steps does not either. The gdb "successes" were unrelated `0x080494f0` calls; the
> failure is the empty config above, not timer pacing.

> [!warning] Corrected: the config is NOT empty — the timer is now deterministic (2026-12-30)
> The "empty boot-device config" conclusion above was itself a wall-clock artifact. `qemu/sbl_timer.h`
> was reworked to advance a **purely per-read monotonic counter** (fixed step, `PBL_TIMER_STEP`,
> default `0x100`) instead of reading `QEMU_CLOCK_VIRTUAL`, so the boot is now fully deterministic
> and independent of gdb timing. Under that determinism, at devcreate the config `0x805f720` **is**
> populated: `{id=0, type=6}`, and `0x080498b0` returns 1 so devcreate takes the **config path**
> `0x0804943c` → `0x080494f0`. devcreate still returns 0, so the real failure is inside `0x080494f0`,
> not an unset config. `boot_config_data_table_init`'s "0 Bytes" is a separate CDT read, not this
> config.
>
> Static read of `0x080494f0` (single return `r5` at `0x08049588`): its main path creates the card
> handle (`0x8049cd8`), sets the card type `[dev+8]=config.type`, runs `0x8049a74`, stores the handle
> at `[dev+0x10]`, then at `0x0804954e` **frees `r5` and returns 0**. It returns the handle (nonzero)
> **only** via `0x08049522`, i.e. when the card type `[dev+8]` is *already* ∈{1,2,5,6} on entry — a
> second+ call. So the first call initialises and returns 0; a later call returns the handle.
>
> **Confirmed dynamically** (deterministic timer + a breakpoint armed only after devcreate, so it
> catches the image-load call and not the many early ones): entry0's devcreate enters `0x080494f0`
> with `config.type=6` and **returns `r5=0`**, and the call **zeroes the config** (`type` 6→0, the
> `str 0,[r6]`/`str 0,[r6+4]` at `0x08049580`). So it took the init-and-return-0 path — the card
> type `[dev+8]` was not pre-set — and no handle reaches devcreate, so the probe reports -1. The
> card is initialised as a side effect, but the single call never yields a handle. **Open: why the
> two-phase init is unsatisfied** — whether `boot_flash_init` is meant to pre-init controller id 0
> before Image Load (so devcreate's call is the second, handle-returning one), whether the open is
> meant to retry, or whether `config.type` should not be 6 (routing devcreate to its normal,
> first-call-returns-handle path instead of `0x080494f0`).

### Image-load error site and boot-flash init pinned down (2026-12-30)

~research #sbl1 #emmc #boot-device

Pinned the exact `boot_elf_loader.c:1041` site and ruled out several hypotheses, using the
now-deterministic timer so traces match full speed.

- **Error site `0x080229c0` (line 1041, code `0x1000001`).** The tz-load function caches the
  device handle at `[0x805ed28+0xc]`: if already set it reuses it, else it opens partition id
  `0x1b` (tz) via `blx vtable[0]` of the flash-dev container (`0x0802e048`) and caches the result.
  The error is `0x08022944 beq 0x080229c0` — **the open returned a null handle** (`[0x805ed28+0xc]`
  stays 0). On success it reads the ELF header into the fixed DDR buffer `0x86738838` and continues.
- **The boot reason is correct.** `boot_flash_init`'s work (`0x08023040`) gates the SDCC device
  init (`0x08022f84`) on the boot reason (`0x0802407c` = `*[0x806a484+0x2c] → [ptr]`); it runs only
  for reason ∈ {4,5,8}. Our reason is **5**, and the boot-context `ctx[4]=0x07824000` (SDCC1 base),
  so the gate passes and the SDCC path runs — this is **not** the blocker.
- **`boot_flash_init` only registers the driver, it does not init the card.** The device callback
  `0x08023168` (the `blx r5` inside `0x08022f84`) just installs the driver vtable at `0x0806d704`
  and marks a done-flag; it issues no card commands. So the card init is lazy, at the Image-Load
  open, where devcreate's first call returns 0.
- **Ruled out: forcing the two-call shortcut.** Pre-setting the card type `[dev+8]=6` at
  `0x08049522` (so `0x080494f0` would take its handle-returning branch) did **not** get past Image
  Load, so the "needs a second call" reading is insufficient on its own — either the handle `r5`
  from `0x8049cd8` is itself 0 on this path, or the null handle originates above devcreate in
  `0x0802e048`. **Next step:** trace `0x0802e048(0x1b)` top-down under the deterministic timer (it
  is reached once, late, so arm its breakpoint only after Image Load starts) to find where inside
  the open the handle becomes null, rather than guessing from the devcreate leaf.

Top-down trace of the open (done, deterministic timer):

- `0x0802e048(0x1b)` → `0x08035288(0x1b)`; if that returns -1 the open returns 0 (the null handle).
- `0x08035288` reads the boot reason (5 → type `r5=1`, mode `r8=0`), inits the hotplug framework
  once (`0x08023630`, i.e. the loop `0x08037eb4(type=1, mode=0)` — the exact poll context traced
  earlier), looks up the slot `0x0804ef64[0x1b]=12` (valid, <13), then uses the **registered**
  device for that slot; it returns -1 when no device is registered.
- So the whole chain reduces to: the hotplug poll must register an eMMC device. The probe
  (`0x08020a98` → `0x08020e70` → devcreate) is only the **first** gate of the poll's success path.

> [!warning] Ruled out: the devcreate/two-call path is not the whole story (2026-12-30)
> `0x08049cd8` **does** return a valid handle (`0x08070288`) under the deterministic timer, and
> patching **every** `0x08049522` so `0x080494f0` returns that handle (forcing the probe to
> succeed) **still does not get past Image Load**. So registration fails at a **later gate** in the
> poll success path, after the probe: `0x08037fcc` calls `0x08020a7c` (bus vtable+0x24, with the
> handle `[entry+0x20]`) which must return 1, then (mode 0) card-detect again, then finalize
> `0x0803713c` — and only finalize writes `[entry+0x24]`. The real wall is this multi-gate card
> *registration*, not the devcreate leaf. **Next step:** with devcreate forced to succeed, trace
> which later gate (`0x08020a7c` / `0x0803713c`) fails, since that is the one doing the card I/O
> the model must satisfy.

> [!caution] The real wall is the finalize `0x0803713c` — a multi-step device registration (2026-12-30)
> With the probe forced to succeed (patch `0x08049522` so `0x080494f0` returns its handle), the poll
> now passes the probe (`0x08020a98`→0) and `0x08020a7c`→1, **reaches finalize `0x0803713c`, which
> returns nonzero → the poll still takes its FAIL path** (`0x08037ffa cbz r0` wants 0). So `0x0803713c`
> is the gate that actually blocks registration. It: re-runs card-detect and writes `[entry+0x24]`
> (=1 when the card is present — this is the handle field the enumerator needs), then registers the
> device (`0x080369d0` → `[0x080632b8]`, -1 if that is 0), re-scans (`0x08020a98`), and **parses the
> card's partition table** (`0x08036bb4`, then `0x08038080`/`0x080381a4`/`0x080381f0`). One of these
> returns an error, so finalize returns nonzero.
>
> **Assessment.** The image-load wall is not a single missing register but SBL1's whole `fs_blockdev`
> eMMC device-registration state machine: probe/devcreate (gate 1, fails naturally), `0x08020a7c`
> (gate 2, passes), finalize `0x0803713c` (gate 3, fails — device register + partition parse). Each
> gate does real card I/O our model must satisfy the way SBL1's framework expects (not just the way
> the PBL's simpler path did). **Next step:** trace `0x0803713c`'s sub-calls (`0x080369d0` register,
> `0x08036bb4` partition parse) to see which returns the error and what card I/O it issues — but note
> this is a multi-gate bring-up, so expect several more model gaps before `open(tz)` returns a handle.

> [!danger] The enumeration is a multi-gate subsystem; per-gate patching does not converge (2026-12-30)
> Resolving the gates in order confirms this is SBL1's whole `fs_blockdev`/SDCC card-bring-up
> subsystem, not a short list:
> - **Gate 1 — probe `0x080494f0`:** fails (first-call frees the handle, returns 0). A single arena
>   patch fixes it faithfully: `0x0804954e` `2846` (`mov r0,r5`) → `1ae0` (`b 0x08049586`), so
>   `0x080494f0` returns the live handle (`0x08070288`) instead of freeing it. **Verified**: with the
>   patch, devcreate returns the handle and the probe succeeds — but the boot still stops at Image
>   Load, because the next gate fails.
> - **Gate 2 — register `0x080369d0` (inside finalize `0x0803713c`):** returns 0 → finalize returns
>   -1. It allocates the device object (`0x08037d1c`) only when the probe **and** two more bus-vtable
>   calls return 0. With gate 1 patched the probe returns 0, but `0x080209bc` (bus **vtable+0x28**)
>   returns -1, so no object is allocated and registration fails.
> - These dispatchers (`0x080209bc`=+0x28, `0x08020a60`=+0x38 card-detect, `0x08020a7c`=+0x24,
>   `0x08020a98`=vtable[0], `0x080209e4`=+0x30) are the SDCC bus driver's methods; several do card
>   I/O our model does not satisfy the way the framework expects. Each one fixed reveals the next.
>
> **Conclusion / strategy.** Arena-patching gate by gate is not a fast path. The realistic routes
> to lk2nd are either (a) a proper eMMC **card-model** overhaul in `qemu/sdc.h` so the bus-driver
> vtable methods pass naturally (faithful, but needs reversing what each method reads), or (b) a
> **higher-level bypass**: have the emulator place `aboot` (and, if needed, `tz`) in DDR directly
> and patch SBL1 to jump past the whole image-load/enumeration to the 32-bit abl entry
> `0x8f600000` → lk2nd (fastest, since the SBL1→TZ 64-bit handoff must be bypassed anyway). The
> gate-1 patch above is kept here as a verified building block, not committed to the machine.

> [!caution] Higher-level bypass probed: SBL1→aboot direct jump faults early (2026-12-30)
> Tested route (b) empirically. `emmc_appsboot.mbn` is a 32-bit ELF, one LOAD segment
> va=`0x8f600000` (entry there), filesz `0xa059c`, memsz `0xd75d0`. Its LOAD bytes were extracted
> (`dumps/aboot_seg.bin`, gitignored) and placed in DDR with a second QEMU `-device loader,
> file=…,addr=0x8f600000`; DDR is real 256 MiB RAM (`DDR_BASE 0x80000000`), so `0x8f600000` is
> valid executable memory and `x/6xw` shows aboot's ARM vector table there
> (`0xea000006` = `b 0x8f600020`, then undef/swi/abort/irq/fiq vectors — a normal lk image).
> At the Image-Load site `0x080229c0`, gdb redirected `pc→0x8f600000` in **ARM SVC** mode
> (cleared CPSR T-bit; `cpsr 0x600000f3`→`0x600000d3`, mode 0x13). Result: aboot does **not**
> reach its own `0x8f600020`; `continue` ends in SBL1's `boot_error_handler.c:497 Error code 3`.
> So a bare SBL1→aboot jump is not enough — lk's reset code faults before its first branch
> completes, because the entry environment it expects (normally established by TZ: CPU
> security/exception state, boot-arg/shared-memory handoff, MMU/cache baseline) is absent.
>
> **Net.** Neither route is a quick win. (a) card-model overhaul must satisfy a cascade of SDCC
> bus-driver vtable methods; (b) aboot bypass must reconstruct aboot's TZ-provided entry
> environment. The aboot entry-state contract (what lk's reset reads/assumes) is the next thing
> to reverse for route (b); for route (a) it is bus-vtable+0x28 (`0x080209bc`'s target) and the
> methods behind it.

> [!warning] Resolved: the enumeration was card-init SDC-model gaps, not an unwinnable gate maze (2026-12-30)
> The "per-gate patching does not converge" framing above is **superseded**. The gates all fail
> for one reason: SBL1's card-init `0x08049a74` never completes, so no eMMC device registers. The
> card-init is a 5-step sequence (`0x08049a44` CMD6 bus-width switch, `0x08049edc` deselect,
> `0x08048eda` CSD/standby, `0x08048e2c` CID, `0x08048184` re-select + EXT_CSD); each step bails
> the moment an SDC command behaves wrongly. Four faithful `qemu/sdc.h` fixes (all committed, PBL
> path unaffected) made all five steps pass and the device register:
> 1. **MCI_CPSM_ENABLE gate.** `0x08047f7c` writes a trailing zero-descriptor (`cmdreg=0`,
>    bit10 clear) to the CMD register after every real command; the model issued a command on any
>    CMD-register write, so that ran as a bogus GO_IDLE and knocked the card out of TRAN. Now only
>    writes with bit10 (0x400) set issue a command. Every real command (PBL and SBL1) sets bit10.
> 2. **CMD7 select/deselect by RCA.** CMD7 always set TRAN; the card-init's deselect (CMD7 arg=0,
>    RCA mismatch) must move the card to STBY. Now TRAN only when arg's RCA matches the card RCA,
>    else STBY; response reflects the new state.
> 3. **CMD10 (SEND_CID)** was unhandled (fell to command-timeout). Added, returns CID as R2.
> 4. **FIFO at 0x80.** SBL1's PIO reader `0x08049c2c` reads data words from the PL180 MCIFIFO at
>    `base+0x80` (polling STATUS bit21 = RX-FIFO-half-full, which already matched); the model only
>    served the FIFO at 0x400 (the PBL's window), so the EXT_CSD read got garbage. Now served at
>    both 0x80-0xbc and 0x400.
> SBL1's eMMC now enumerates and reads end-to-end. The Image-Load `boot_elf_loader.c:1041` error is
> gone. The devcreate "two-call" and the `0x80494f0` handle-return patch were a **dead end** — the
> poll's probe wants devcreate to return 0 (the first-call behaviour), and the real wall was always
> the card-init, not the gate logic. Do not pursue the handle-return patch.
>
> **New wall (next task): CDT.** With eMMC working, `boot_config_data_table_init` now actually reads
> the config-data table from eMMC (it previously saw no device and returned "(0 Bytes)"). It fails:
> `Error: CDT is not programmed` / `Error code 71 at boot_config_emmc.c:157`, then the boot hangs at
> the error `b .` loop `0x002244dc`. The failing read is in boot_config_emmc, caller context around
> `0x0802dce0`-`0x0802dd5e` (the error handler is invoked from `0x0802dd4e`). The synthesized GPT
> disk (`qemu/sdc.h`, one xbl partition) has no programmed CDT; the next step is to understand what
> boot_config reads (partition/LBA and the CDT magic/validation) and either synthesize a minimal
> valid CDT or make the read return "absent" the way it tolerated before.

### CDT wall resolved; Image Load fails at TZ hash-verify (CE-BAM unmodelled) (2026-12-30)

~research #sbl1 #cdt #imageload #crypto #bam

**CDT resolved — synthesised a valid CDT partition.** `boot_config_data_table_init`
(`0x08026fb4`) reads `0x36` (54) bytes from offset 0 of the `cdt` partition into RAM
`0x0806c3ee` and gates on exactly two things, both pinned statically:

- A `"CDT\0"` magic: `0x08005d58` reads the first 4 bytes as a LE32 and the caller compares it
  to `0x00544443` (`0x08027070`); mismatch → `Error: CDT is not programmed`
  (`boot_config_emmc.c:157`, code 71) at `0x08027076`.
- A LE16 field at offset `0xe` (the error string calls it the Platform ID): must be **nonzero**
  (else the same error path at `0x0802709e`, line `0xa8`) and **`< 0x400`**. When it is `<= 0xe`
  the per-block parse loop (`0x080270b8`) is **skipped entirely**, so a header-only CDT is
  accepted cleanly.

`qemu/build_emmc.py` now emits a 54-byte header-only CDT (magic, version 3 @`0x4`, platform id
11 @`0xe`) into the `cdt` partition. SBL1 parses it and prints the historical
`CDT version:3,Platform ID:11,Major ID:1,Minor ID:0,Subtype:0`, skips the block loop, and
advances past `boot_config_data_table_init` (`Delta - (54 Bytes)`). DDR init is already stubbed,
so the boot reaches **`Image Load, Start`**.

**New wall — `Error code 37000006 at boot_config.c Line 227`.** The whole chain was traced with
`gdb-multiarch` over the QEMU gdbstub (hardware breakpoints are mandatory — the PBL copies the
SBL1 image into the arena at runtime, so any **software** breakpoint set at reset is overwritten
by the image load and never fires; `hbreak` survives). The error is the first image load
(**image id 7**, passed as `[descriptor+0x10]`), the ELF/sec-image loader:

- `boot_config.c:227` (`0x08021c02`): `orr r2, r0, #0x37000000; movs r1, #0xe3` — error class
  `0x37000000 | (r0 & 0xffff)`, here `r0 = 6` from the loader `0x08021228` → `0x0802657c` →
  `0x0804b168`.
- `0x0804b168` (ELF loader) → `0x0804b2d8` (open/verify) → `0x0804a368` → `0x0801eee0` →
  vtable call `[[param+0x14]+8]` = **`0x0804b5c4`** (the hash+cert segment parser) returns 6.
- Inside `0x0804b5c4` the phdr it was handed validates fine (ELF header @DDR `0x8672c5a0`,
  prog-headers `0x1a0` B, hash segment `0x1800` B, sig `0x100` B — all read correctly from the
  tz partition). It then enters the per-entry **hash-table verify** loop; `0x0804ba7c` returns 6
  (line `0x2dc` = 732) because its per-segment hash driver **`0x0804b96c`** returns 6.
- `0x0804b96c` drives a crypto/hash vtable held in the loader context (magic `0x50425342` at
  `0x08057bb0`, then 7 function pointers). It is called with `type=2` (SHA-256), `data=0x8672c86c`,
  `len=0x393`. The **very first** vtable call `blx [ctx+4]` = **`0x0800c4a8`** (init-check)
  returns **1**, so no data is ever hashed — `0x0804b96c` returns 6 immediately.
- `0x0800c4a8` calls `0x0800b2d6` (→`0x0800a9a4`, returns 0, OK) then `0x0800b308`
  (→**`0x0800afc0`**), which returns nonzero.

> [!danger] The wall is the **unmodelled CE-BAM DMA engine** (MMIO `0x00704000`).
> `0x0800afc0` is SBL1's crypto-engine init. It builds a device-config struct {base `0x00704000`,
> size `0x2000`, flags 6} and calls `0x0801f1bc` to open a **BAM** (Bus Access Manager / DMA)
> instance at `0x00704000`, then `0x0800edbc` / `0x0800ed90` to configure its pipes (descriptor
> ring, buffer `0x867198b8` in DDR). Each step returns 1 (fail) because the BAM status registers
> at `0x00704000` read back 0 in the QEMU machine. A whole-image scan of the SBL1 crypto driver
> confirms it references **`0x0073a000`** (the CE we already model, ×11), plus BAM/DMA pages
> `0x00704000` (×2), `0x00720000` (×4) and `0x00730000` (×6). So SBL1 streams the image bytes to
> the SHA-256 engine over **BAM DMA**, not the PIO `CRYPTO_DATA_IN` FIFO the PBL used — our
> `qemu/crypto.h` (FIFO-fed) never sees the data. **Next sub-project: model the CE-BAM** (pipe
> registers at `0x00704000`, descriptor fetch/consume, and the hand-off into the existing CE SHA
> model at `0x0073a000`) so SBL1's TZ segment-hash verification runs and passes with the real
> signed `tz.mbn`. This is the SBL1 analogue of the PBL crypto model and is a multi-step effort,
> not a quick fix. Faithfulness: the data *is* present and the hashes in `tz.mbn` are genuine, so
> a correct BAM+SHA model makes verification pass without any bypass.

### PMI8950 revid modelled; "usb:No PMI" traced to skipped SMBCHG init (2026-12-29)

~research #sbl1 #pmic #pmi8950 #usb

The device's secondary PMIC is **PMI8950** (SBL1 strings `PMI8950` at `0x80086e5`+, SUBTYPE
`0x11`; the main PMIC is PM8953, SUBTYPE `0x16`). The model's old `pm_revid` answered only the
4-byte ID-block word at reg `0x02`. Fixed (`qemu/spmi.h`, `pm_reg`): model the full revid
peripheral (periph `0x01`, bytes `{DIG_MINOR, DIG_MAJOR, ANA_MINOR, ANA_MAJOR, TYPE=0x51,
SUBTYPE}` at regs `0x00..0x05`, per kernel `qcom-spmi-pmic` `PMIC_TYPE=0x104`/`PMIC_SUBTYPE=0x105`)
so a word read at any reg R returns bytes `[R..R+3]`. Covers both SIDs of each PMIC (0/1 = PM8953,
2/3 = PMI8950). This serves the single-byte TYPE (`0x104`) / SUBTYPE (`0x105`) reads the USB
PMI-detect path makes, not just the enum's 4-byte read.

**But that alone does not clear `usb:No PMI`.** gdb traced the loop precisely:

- The loop is `0x08044618: bl 0x08043ea4; cmp r0,#0; beq 0x08044618` — spins while the check
  returns 0.
- `0x08043ea4` calls `0x08040e2c(type=1, 0, &out)`: look up **USB/charger resource `table[1]`**
  (7-entry table at BSS `0x0806fd64`, indexer `0x08040ae4`), read a PMI8950 reg via the arbiter
  helper `0x0803ba68`, and require bits`[5:3]==1`. It prints `usb:No PMI` (string `0x08043ecc`,
  reached by `adr r0,#0x14` at `0x08043eb4`) and returns 0 whenever the lookup is NULL.
- gdb shows the lookup **returns NULL every iteration** (`resource=0x0`): `table[1]` was never
  populated. Its only writer is `0x08040a96` inside the SMBCHG resource-registration
  `0x08040a1c` (references `pm_smbchg_driver.c`), and a breakpoint there is **never hit** before
  the loop — SMBCHG driver init never ran.
- Upstream of that is SBL1's early log **"charger module absent, it's by design if using external
  charger"** (string `0x080241b0`): `pm_driver_init` decided the PMI8950 charger module is absent,
  so it skipped SMBCHG init, so `table[1]` is NULL, so USB PMI-detect loops forever.

> [!caution]
> Clearing the loop "properly" means modelling the **PMI8950 SMBCHG** (switch-mode battery
> charger) peripheral block so SBL1 detects the charger present, runs the SMBCHG driver init
> (registers `table[1]`), and reads USB VBUS state = connected (bits`[5:3]==1`). That is a deep
> multi-register model whose payoff toward the SBL1→TZ handoff is unproven — the charger/USB
> enumeration may be a detour off the boot-to-TZ path. The "charger absent" decision's exact
> register gate was not located statically (the `0x080241b0` fmt pointer is formed by an
> arithmetic the scanners could not resolve, and it is not passed to loggers `0x08023b50`/
> `0x08023d44` in `r0`/`r1`). Open question before investing: is USB/charger on the path to the TZ
> handoff, or skippable like DDR?

### DDR stubbed: SBL1 clears DDR and reaches USB init (2026-12-29)

~research #sbl1 #ddr #qemu

Per the decision to **push past DDR** (training is physically moot — QEMU backs DRAM with host
memory), DDR is now stubbed in the QEMU machine and SBL1 runs past it. Two findings drove it:

1. **The machine mapped no DRAM.** Regions covered the low SBL1 arena (`0x08000000`, 1 MiB) but
   nothing at the DDR base `0x80000000`; SBL1's post-DDR memory ops (e.g. a copy/test loop on a
   DDR address like `0x86768000`) spun on the catch-all MMIO. Fix: `msm8953.c` now maps a
   `msm8953.ddr` RAM region at `DDR_BASE 0x80000000`, `DDR_SIZE 0x10000000` (256 MiB; covers TZ at
   `0x86500000`).
2. **Two SBL1 patches skip the DDR work that can't run here** (applied to the arena *after* the
   PBL's SHA-256 auth — patching the eMMC image fails auth; see the arena-patch note below):
   - `0x080467a0` `sbl1_ddr_set_params` phase → `movs r0,#0; bx lr`. It otherwise dies at
     `sbl1_mc.c:1346` needing DAL resource `0x1b` the empty CDT never registers.
   - `0x08021f58` "skip DDR training?" predicate (reads a config word, tests bit `0x10`) →
     `movs r0,#1; bx lr`, so SBL1's own gates skip both the DDR sanity test and DDR training
     (`railway_aggregator.c`, DDR PHY — unmodelled).

**Arena-patch mechanism (`msm8953.c`).** A `QEMU_CLOCK_VIRTUAL` timer polls every 1 ms; once the
CPU PC is in the arena (SBL1 executing = auth already passed) and the `set_params` prologue reads
back unmodified, it writes both patches once and stops. Patching on the "bytes present" signature
alone fired too early (before the PBL hashed the arena copy) and failed auth — the PC-in-arena
gate is the fix. Disable with `PBL_NO_DDR_STUB` to see the raw DDR walls. The earlier
misdiagnoses (resource `0x1b` as the fatal point; a `0x1b`/"unallocated periph" chain) are
void — real gdb (`gdb-multiarch`) backtraces and a watchpoint corrected them.

**Result.** `sbl1_ddr_set_params` error gone; SBL1 runs `pm_driver_init` ("charger module absent,
it's by design if using external charger"), `clock_init` (logs `Error code 1000052 at
sbl1_hw.c:861` but continues), then `usb:init` and spins logging **`usb:No PMI`** — the next wall,
a USB/charger-detection loop, unrelated to DDR.

### What the PBL actually reads from the fuses (consumption trace, 2026-12-27)

With the real fuses loaded, a read-hook over the whole fuse region `0x000A0000`–`0x000A6FFF`
records every distinct fuse word the boot consumes and the PC that reads it. Result: **17
distinct words, all read by the PBL** (none by SBL1 in this window). This maps the device
fuses onto the boot's trust decisions — the point of loading real fuses.

> [!danger]
> The fuse **values** are device-unique secrets (this is the maintainer's own device). Only
> the offsets, widths, reader PCs and inferred roles are recorded here — **never the values**.
> Reproduce locally with the read-hook; do not paste fuse contents into committed notes.

Boot-config words (already understood, see
[[Real QFPROM fuses boot the PBL to SBL1 (`--qfprom`, 2026-12-27)]]): `0xa2090` (the
"bit0 must be 0" gate, read at `0x1000f4`),
`0xa601c` (bit3 selects the boot-mode register, `0x1052a8`), `0xa602c` (boot mode / index,
`0x10018c`), `0xa606c`, plus `0xa6034`/`0xa607c`/`0xa6080`/`0xa60b0` config words read in the
hw-init region `0x109e10`–`0x10b924`.

The notable structure is a **gated 256-bit device-unique block**:

- Eight consecutive 32-bit fuse words `0xa60c8`–`0xa60e4` (256 bits of high-entropy data) are
  read one pair at a time by the loader at bootrom `0x0010b7b8`–`0x0010b874`, and each 64-bit
  pair is handed to the 8-byte copy helper `0x0010f450` (`r0 = r4 + idx*8` destination,
  `r2 = 8` length) — i.e. the PBL copies a 256-bit secret from fuses into a RAM buffer `r4`,
  four 64-bit stores.
- The load is **gated**: `0x0010b7c0`–`0x0010b7d0` reads the per-index fuse config word at
  `[0xa6000 + idx*4 + 0x30]` and tests **bit 4** (`ubfx r1,r1,#4,#1`); if clear it skips the
  256-bit copy (`beq 0x10b878`). So a fuse bit controls whether this secret is provisioned.
- A single 32-bit word `0xa60a8` is read separately at `0x0010b8c8`.

> [!caution]
> **Lead, not a vulnerability — and now downgraded.** A 256-bit device-unique secret copied
> into RAM at boot is attack-surface-relevant *if* that buffer persists and lies within a later
> read primitive's reach (cf. [[peek — arbitrary read]] in the Firehose programmer). The
> destination is now pinned: the loader copies the eight words to **`0x08002c38`–`0x08002c58`**
> (`r4 = 0x08002c38`, four 8-byte stores), at step ~341k during PBL hw-init. That address is in
> the **on-chip boot SRAM** (`0x08000000` region, below SBL1's `0x08008010` load address) — a
> scratch area every later boot stage reuses. So the secret almost certainly does **not**
> survive to a Firehose/EDL session, which runs many stages later; disclosure via peek is
> therefore unlikely. This is not *proven* (it would need the region's contents checked at
> Firehose time on the device), but the lead is downgraded rather than open. What the PBL does
> with the secret in between — e.g. feeding it to the crypto engine as a boot key — is the only
> part still worth a look.

### x20 audit: dynamic whole-table cross-check (`--audit-dispatch`, 2026-12-27)

This is the dynamic complement to [[x20 audit: first pass]] and
[[Central finding: TZ dereferences EL1-controlled pointers]]: instead of reading each
handler's decompilation,
drive every one of the 49 dispatch-table handlers in the `tz_lift` AArch64 lift and watch
what it actually does with the caller buffer. `harness/tz_lift.py --audit-dispatch` enters
each handler (`w28 = index`, `0x00..0x38`) on a cold machine with `x20` pointing at a buffer
whose every 8-byte slot holds a distinctive value that is *also* a mappable pointer, so a
nested dereference of an `x20`-derived value is caught and tagged **R** (read-from) or
**W** (write-to).

> [!success]
> Result, across all 49 handlers: **only three follow the caller pointer, and all three
> are reads.** No handler wrote through an `x20`-derived pointer.
>
> | idx | handler | nested reads | nested writes |
> | --- | --- | --- | --- |
> | `0x06` | `0x8650213c` | 25 | 0 |
> | `0x07` | `0x86502144` | 25 | 0 |
> | `0x0b` | `0x865021c4` | 537 | 0 |
>
> `0x06`/`0x07` parse a structure at `[x20+8]` via the helper at `0x86507270`–`0x86507318`
> (byte+word reads). `0x0b` is the caller-pointer copy of
> [[The `0xb` caller-pointer copy is a read, not a write]]: a byte-wise scan/copy loop
> (`0x8650720c`–`0x8650725c`) reading
> from `[x20+8]`/`[x20+0xa]` — 537 byte reads here, i.e. a copy *from* the attacker address
> into TZ memory, never the reverse.

So the dynamic sweep independently reproduces the standing conclusion — the EL1→EL3 data
flow is read-only through controlled pointers; the FID whitelist and the write allowlist
(see [[False positive killed: FUN_86503304]]) are what stand between a caller and an EL3
write. **Still no exploit.**

> [!caution]
> **Cold-machine caveat.** Each handler is entered without the QSEE cold-init having run,
> so branches that depend on registers other than `x20` take the zero-filled path. The set
> of offsets a handler is seen to touch is therefore a **floor**, not a proof of the whole
> structure, and the "no write-through" result holds *within this probe* — handler write
> paths that are gated behind state only established after cold-init are not exercised here.
> The lead worth a closer look is `0x0b`'s 537-byte read loop: confirm statically whether
> its length is caller-controlled and bounded (a potential over-read), which this probe
> cannot settle on its own.

> [!success]
> **Cold-probe caveat closed: the warm (post-cold-init) sweep agrees.**
> `tz_lift.py --audit-dispatch-warm` runs EL3 cold-init to the S-EL1 handoff before each
> handler, so the context-save areas and globals cold-init builds are in place and the
> state-dependent (gated) paths the cold probe could not reach are now exercised. The result
> is the same: the identical three handlers (`0x06`/`0x07`/`0x0b`) read the caller pointer,
> and **no handler writes through it** — now confirmed with the gated paths reachable. The
> only difference from the cold sweep is `0x2b` reading one extra offset (`+0x10`). So the
> "data flow is TZ→EL1, read-only through caller pointers" conclusion holds both cold and
> warm — still no arbitrary EL3 write via `x20`.

#### Static follow-up on the flagged handlers (2026-12-27)

The handlers the audit flagged for a closer static read all turn out bounded or benign; the
caller values they take are clamped, stored for deferred use, or used only as small selectors.

- **The generic caller-struct copy `0x86505000` is bounded.** It does
  `csel x19, x1, x3, ls` — the copy length is `min(requested, cap)` — then
  `memcpy(0x86507268)`. So every handler that routes a caller pointer through it (incl. `0x0b`,
  `x1 = x3 = 0x210`) gets a capped read. No caller-controlled length reaches the copy unclamped.
- **Handlers `0x21` (`0x8650247c`) and `0x2a` (`0x8650257c`) store caller values into a
  TZ-owned object, not a caller address.** `0x21` writes `[x20+8/0x10/0x18/0x20]` into an
  allocator result `x25` (fields `+0,+8,+0x10,+0x18`) and tags `[x25+0x208]=5`; `0x2a` stores
  `[x20+8]`/`[x20+0x10]` into a global at `+0x60` and makes an **indirect call through a
  function pointer read from that global (`[x19+0x10]`), not from caller data**. These are a
  *deferred-use* surface — the stored values' later use is the thing to check — not an
  immediate dereference.
- **The two 64→32 "truncation" getters `0x2f`/`0x30` are harmless.** `0x2f` (`0x865025d0` →
  `0x86505b1c`) is a **cache-size getter**: it reads `CCSIDR_EL1`/`CSSELR_EL1` and returns
  `sets × assoc × linesize`; the caller's 32-bit arg is coerced to a cache-level 0/1 selector
  (`cmp w0,#0; cset w9; msr csselr_el1`), never an index. `0x30` (`0x865025e8` → `0x86505860`)
  returns the **constant `0x3000`**. The `ubfx …,#0,#0x20` only zero-extends that small value
  into the `[x20]` return slot — no pointer truncation, nothing feeding a later range check.
- **The mapping/attribute path (`0x31`/`0x32` → `0x86503480` → `0x8650532c`)** page-rounds a
  caller size and operates on a caller pointer, consistent with the already-bounded
  [[The attribute routine is a page-table walker, and it is bounded]].

Net: no new primitive. The remaining open sub-question is narrow — what the deferred-stored
caller values in `0x21`/`0x2a` are used for on a *later* call.

**Where the deferred data lives — the per-core SMC staging buffer.** The allocator
`0x86502c2c(type)` is not a fresh allocation: for `type==3` it returns
`0x8650d700 + cpu_index*0x210` (`madd x0, idx, #0x210, 0x8650d700`, `cpu_index` from
`0x86508220`), and for `type 0..2` a pointer from the table at `0x8650d6e0`. So it hands back a
**persistent per-core buffer** (stride `0x210`). Handler `0x0b` fills that whole `0x210` buffer
from the caller pointer (its copy length `0x210` is exactly the stride), and `0x21` writes four
caller words into it at `+0/+8/+0x10/+0x18` with a type tag `+0x208=5`. So caller-supplied SMC
data persists at a fixed per-core address across calls.

> [!caution]
> **This was the cross-call surface worth the next look — recorded as a lead, not a finding.**
> A "stage then commit" SMC pattern is only dangerous if a *later* handler reads one of the
> staged words from `0x8650d700+cpu*0x210` and uses it as a pointer/length/index without
> re-validating. The direct-deref audit (above) found no handler that does so in a single call;
> the deferred consumer is now traced below.

**Consumer trace — the deferred surface is benign.** A whole-segment scan of every `bl
0x86502c2c` site (36 of them) separates the *stagers* (store `[x20+…]` caller data into the
buffer) from the *consumers* (read `[buf+off]` back out). Every consumer found either returns a
staged word straight to the caller or branches on the `+0x208` type tag:

- `0x865022f4` reads the tag `[buf+0x208]`, sets `w13 = (tag==1)`, and writes that **boolean**
  back to `[x20]`. A query, nothing dereferenced.
- `0x86502340`/`0x8650234c` read `[buf+0x1c0]` (a word staged from caller `[x20+8]` by
  `0x86502628`) and store it to `[x20]` — a **read-back** of the caller's own value.
- The large copiers (`0x86502424`, `0x86502594`) move caller words into fixed buffer fields
  (`+0xf8`, `+0x100`, `+0x1f8`) or run the already-bounded `0x86507200`/`0x86501a40` helpers.

None of them takes a staged caller **value** and dereferences it as an address.

> [!tip]
> **The one high-privilege consumer draws only from EL3's own saved context — not from caller
> data.** `0x86502b28` is a CPU context-restore: it reads `[obj+0x118]`→`DACR32_EL2`,
> `[obj+0x130/0x138]`→`TTBR1_EL1`/`TTBR0_EL1`, `[obj+0x140]`→`TCR_EL1`, `[obj+0x160]`→
> `SCTLR_EL1`, `[obj+0x1b0]`→`ACTLR_EL1`. Those offsets are *within* the `0x210` object, so a
> caller-staged page-table base would be a full S-EL1 MMU hijack — **if** caller data could
> reach them. It cannot: a scan of every writer of offsets `0x118/0x130/0x138/0x140/0x160` in
> the EL3 monitor segment finds only the register-bank context-**save** (`str q3..q30` at
> `0x86500fc0`–`0x8650102c`), i.e. EL3 saving genuine CPU/FP state across a world switch. **No
> handler writes `[x20]`-derived (caller) data to any of those offsets.** The staging buffer's
> caller-writable fields (`+0..+0x20`, `+0xf8`, `+0x100`, `+0x1c0`, `+0x208`) are disjoint from
> the context-restore source fields (`+0x118..+0x1e0`). The TTBR restore is the standard EL3
> world-switch path, not a caller-controlled primitive. Cross-call surface closed — no primitive.

> [!tip]
> **`0x0b` lead resolved — fixed length, and gated.** Static read of the handler
> (`0x865021c4`): it takes `x25 = [x20+8]` (the caller pointer), and only if the check at
> `0x865057c0` passes (`cbz w11, 0x86502714` skips otherwise) calls the copy `0x86505000`
> with `x0 = x25` (source), `x1 = w3 = 0x210` — a **constant** `0x210` (528) byte length, not
> a caller value. So the 537 nested reads are a fixed-length, gated copy *from* the caller
> address into a TZ buffer; there is no caller-controlled length and so no length-driven
> over-read. This is the [[`tz_copy_caller_struct` puts 72 bytes of EL1 data into TZ context]]
> shape at a larger fixed size. Still a read, still bounded — no new primitive.

## abl direct-boot under QEMU, and the SMEM RAM-ptable wall (2026-12-30)
~research #qemu #abl #smem

> [!important]
> **TZ is unreachable on this machine, so reaching abl requires bypassing TZ.** The custom
> `-M msm8953` machine (`qemu/msm8953.c`) runs a **32-bit cortex-a7**; TZ/QSEE is an
> **AArch64 EL3** image (loads at `0x86500000`) and cannot be executed by a 32-bit QEMU
> guest CPU at all. The real chain is PBL → SBL1 → **TZ** → abl, so the SBL1 image-load /
> hash-verify path (which needs the unmodelled CE-BAM crypto) only ever leads to a TZ
> handoff that can never run here. abl itself is a **32-bit ARM** image (entry `0x8f600000`)
> that runs fine on cortex-a7. Conclusion: to get abl booting, load abl directly and
> bypass TZ; fake TZ's services (SMC) as they surface.

### `PBL_ABL_BOOT`: load abl and reset straight to it

New machine mode (`qemu/msm8953.c`, env `PBL_ABL_BOOT=1`, image via `PBL_ABL`, default
`dumps/emmc_appsboot.mbn`). `abl_reset` (a `qemu_register_reset` handler) parses the abl ELF
(4 program headers; PH3 code `0x8f600000` filesz `0xa059c`/memsz `0xd75d0`, PH1 data
`0x8f688000`) and `cpu_physical_memory_write`s each PT_LOAD into DDR, then `cpu_set_pc` to the
entry. The cortex-a7 reset default (ARM state, SVC, MMU off) is exactly what lk `_start`
expects, so only PC is overridden. abl's `_start` runs correctly: disables MMU, skips
relocation (loaded at link base), sets per-mode stacks (`0x8f6a5000`), clears BSS, calls
C init.

### Secure-monitor SMC stub

abl runs in **Secure** state and issues `scm_call`s (lk's SMCCC wrapper at `0x8f616fd8`:
`smc #0`, retry if `r0==1`, else read `r1..r3`). With no TZ an SMC traps to **Monitor mode**
at `MVBAR+0x08` and spun in the ROM (`0x100290 b .`). `abl_reset` installs a minimal monitor
handler (`MONITOR_BASE 0x8e000000`; stub at `+0x08`: `mov r0..r3,#0; movs pc,lr`) and sets
`env->cp15.mvbar`. The two boot-time SMCs seen are `IS_CALL_AVAIL` probes (`r0=0x02000601`,
querying FNIDs `0x02000110` then `0x02000601`); returning `r0=0` lets them complete.

### The wall: `smem_ram_ptable_init_v1()` ASSERT → HALT (no SMEM)

abl then halts. Evidence chain (gdb hardware breakpoints over the QEMU gdbstub):

- PC pinned in lk **miniheap** `free()`/`malloc()` walking an **empty** free-list
  (head `@0x8f6c02ac` all-zero) into the ROM vector table — the first `malloc(0x40)` runs
  before any heap-insert, i.e. **`heap_init` never ran**.
- That `malloc` is lk's secure-boot-fuse check in `platform/msm_shared/scm.c` (~line 1273),
  reached from a **panic/assert** path.
- The assert is `ASSERT FAILED at (platform/msm_shared/smem_ptable.c:306): smem_ram_ptable_init_v1()`,
  followed by `HALT: spinning forever...` (`0x8f604390 b .`). So abl's real stop is the
  **RAM partition table init failing because there is no SMEM**.

### SMEM format abl expects (fully reversed — the fix spec)

- `smem_get_base` (`0x8f602d44`): reads a pointer at **IMEM `0x0193d000`** (struct with magic
  `0x49494953` "SIII" at +0, SMEM base at +8). Our machine returns 0 there, so abl takes the
  **fallback base `0x86300000`** — which is inside DDR (already RAM-mapped), so SMEM can be
  synthesised directly.
- `smem_read_alloc_entry` (`0x8f604394`/`0x8f60450c`): heap-entry table at `base + (id+0xd)*0x10`;
  each 16-byte entry is `{allocated@+0, offset@+4, size@+8, aux@+0xc}`; item data at
  `base + offset`. Item id = **`0x192` (402)** = `SMEM_USABLE_RAM_PARTITION_TABLE`
  (so heap[402] at `0x86300000 + 0x19F0`).
- `smem_ram_ptable_init` (`0x8f604868`): reads 4-byte **version** first (v0/v1/v2 → table size
  `0x718`/`0x818`/`0x918`), then the full table; validates **magic1 `0x9DA5E0A8` @+0x00** and
  **magic2 `0xAF9EC4E2` @+0x04**. On success `0x8f604680` copies the header
  `{magic1,magic2,version,resv,nparts}` to `0x8f6a511c` (+0..+0x14) and the per-partition
  entries from +0x18 (0x48-byte stride in the processed struct). The entry walk
  (`0x8f604a70`) selects partitions with **category (`+0x2c`) == 1** and **type (`+0x24`) ==
  `0xe` (SYS_MEMORY) or `5`**, reading base/size from them — this is what feeds lk's memory
  map and hence `heap_init`.

### SMEM wall cleared; next wall is the console UART (device base NULL)

Done: `abl_reset` now writes an SMEM heap entry for item `0x192` at `0x86300000 + 0xd0 +
0x192*0x10` pointing at a synthesised ram-ptable (magics `0x9DA5E0A8`/`0xAF9EC4E2`,
version 1) at `0x86300000 + 0x2000`. `smem_ram_ptable_init` returns success on the magic
match alone, so the assert passes and abl advances well past it. (The partition entries are
left empty for now — not needed to clear the assert; populate them when lk's memory map
needs real SYS_MEMORY ranges.)

Post-SMEM progress and the new wall, traced with gdb + a `PBL_TIMER_TRACE` counter in the
timer model:

- abl runs its busy-wait **delay** (`0x8f611f24`: read QTIMER `0x0b021000`, wait until
  `now >= now0 + ticks`). The QTIMER model (`qemu/sbl_timer.h`) advances a fixed step per
  read; a delay completes in `ticks/step` reads. Works for the delays seen (e.g. `0x775`).
- The real stall is an **outer poll loop** (`0x8f6131a8`): `delay(1); while (([r6+0xb4] &
  0x80) == 0);`. This is lk's **console puts** (the function at `0x8f612fb4` counts `\n` in
  the string, writes the byte at `r6+0xa4`, polls the TX-ready bit 7 at `r6+0xb4`), but
  **`r6` (the console device base) is passed in as NULL** — so it polls `[0x000000b4]`
  (ROM) forever. abl got far enough to attempt console output, but lk's UART console was
  never registered with a valid base.

> [!note]
> This is real forward motion: abl now executes a long stretch of lk init (past SMEM, through
> the delay path) and only stalls at console bring-up. The register offsets it uses
> (`+0xa4` TX data, `+0xb4` bit7 TX-ready) do **not** match the modelled BLSP UART
> (`0x078af000`, TX at `+0x100`), so abl's console is a different UART path/base. Next:
> find where `r6` (console device) should come from and make lk's UART console init succeed
> (likely a UART-DM probe reading a status/geometry register our model must serve), so the
> base is non-NULL and console output appears. After that: the remaining peripheral cascade
> and finally USB/fastboot for "usb booting".

## Full-TZ QEMU bring-up: abl under real EL3+QSEE, and the heap-init wall (2026-12-31)

> [!abstract]
> The `-M msm8953` machine now defaults to **cortex-a53/AArch64** (`qemu-system-aarch64`,
> `qemu/build.sh` → `build-msm8953-a64`), which resets into EL3 and runs the **real TZ**
> instead of bypassing it. This supersedes [[abl direct-boot under QEMU, and the SMEM RAM-ptable wall (2026-12-30)]] (that note's "TZ is unrunnable on cortex-a7" is obsolete for the
> system emulator). Goal: abl booting + USB/fastboot **with full TZ executing**.
> All facts below are gdb-verified (`gdb-multiarch` on the QEMU `-s` gdbstub; REA's own
> gdb is x86-only, so drive gdb-multiarch via a batch script). `.venv/bin/python
> ~/.local/bin/tzdis.py 0xVA N` disassembles tz.mbn with **segment-correct** VA→offset
> mapping — the old `0x3000`-linear mapping is wrong above ~`0x8653xxxx` (13 LOAD segs).

### What boots (verified)

- `PBL_TZ_BOOT=1` boots `tz.mbn` at EL3. The EL3 monitor cold-inits (VBAR_EL3=0x86504000,
  SCR_EL3=0xe00, MMU on) and `eret`s to the Secure-EL1 QSEE body, which cold-inits.
- `PBL_TZ_ABL=1` additionally hands off to non-secure abl. Mechanism (`tz_reset` /
  `tz_handoff_tick` / `tz_do_handoff`): a timer watches QSEE's pc; at `0x86544b94` it
  patches the EL3 SMC vector `0x86504400` with a small AArch64 trampoline and rewrites
  that pc to `smc #0`. QSEE traps to EL3; the trampoline resets the NS EL1 context (the
  `msr ..._el1, xzr` block the monitor runs at `0x865002dc`) and `eret`s to **non-secure
  AArch32 EL1** at abl's entry `0x8f600000`. The vector is then restored for QSEE's own
  SMCs. A plain env-poke handoff (writing CPU regs directly) instead left abl's own
  MMU-enable faulting — the real `eret` is required.
- Under that handoff **abl boots far**: through its cache-maintenance + MMU-enable asm
  (`0x8f62a0xx`), into its SCM layer, and issues **real SMCs to the live EL3 monitor**
  (first: `x0=0x02000601`, `ELR_EL3`=abl return `0x8f616fdc`, `SPSR=0x800001d3` NS-EL1
  AArch32, `SCR=0x31` NS=1). `el3_exception_common` (`0x865012d0`) and the SMC service
  (`0x86501b4c`) run for real.

### The wall: abl's yielding SMC resumes a zeroed secure context → secure EL0 pc 0

abl's SMC `0x02000601` is a **yielding** call (bit31=0). The monitor world-switches to
the secure world: the context-restore routine at `0x86500e80` loads `ELR_EL3` from
`[ctx+0xb8]`, `SCR_EL3` from `[ctx+0xc0]`, `SPSR_EL3` from `[ctx+0xc8]` — all **zero** —
so the `eret` lands at **secure EL0, pc 0** (gdb: `ELR_EL3` 0x8f616fdc→0 at pc
`0x86500ec0`; final `PSTATE=S EL0t`, `SCR=0x30`). The secure world-context
(`0x86502c2c` returns world0=`0x8650d0b0`/world1=`0x8650d4d0`; both allocated, not null)
has a zero saved ELR because QSEE never reached a steady state that would save a real
secure resume point.

### Root cause: QSEE cold-init panics "Can't initialize heap info"

Left to run free, QSEE does **one** monitor SMC (`x0=0xb`) then hard-stops at a `b .`
park `0x86544b94` (confirmed: runtime word `0x14000000`; `stepi` never advances; 3
samples 4 s apart identical). The park is the tail of a **panic/halt routine**
(`0x86544b08`: log → delay → mask IRQs on 8 lines → `b .`). Breaking there, the caller
chain (`x30`) is `0x865c9838 bl 0x865ca6c8`; the failing site `0x865c97a0` logs severity
3 with the string **"Can't initialize heap info"** (`0x865f4449`) and error code 8.

The heap-info struct is at `0x86601c90`: `+0x10` → an (id,size) region table at
`0x865ed648` (TZ-internal, **populated** OK: (0,0x40)(3,0x80)(1,0x10)(2,0x2000)…
terminated by id `0x1e1`), `+0x18`=heap base `0x86300000`, `+0x28`=size `0x100000`,
`+0x38`=state (wants 3, is 0). The failing check (`0x865c9800`): `w9 = *(u32*)*(u64*)
0x86601c90`; field+0 = `0x863000c0` (= **SMEM base 0x86300000 + 0xc0**); `cmp w9,#1` — it
reads **0, wants 1** → panic. So QSEE's allocator validates a header word in the SMEM
region that our minimal machine never provisions (SMEM is zero-backed; `synth_smem`
writes only the abl RAM-ptable items, not this heap header).

> [!caution]
> This is why the secure resume-context is zero: QSEE panics during cold-init, so it
> never does the "yield to / boot non-secure" SMC that would save world0's ELR. The
> `PBL_TZ_SKIPPARK` NOP of the registry abort at `0x86577844` only moves the failure
> downstream to this heap panic.

### Progress: SMEM provisioning unblocks the cascade, stage by stage

`synth_smem` (called for every TZ boot now) writes the SMEM global header — `struct
smem_header`: `proc_comm[4]`(0x40)+`version[32]`(0x80) put `smem_heap_info` at **+0xc0** =
`{initialized=1, free_offset, heap_remaining, reserved}`. Heap-init (`0x865c9790`) runs
**lazily from the first `smem_get` (`0x865c9ef4`)**, so `initialized==1` is what clears
the "Can't initialize heap info" panic. With it, QSEE advances to its first real item
fetch, **item 0x89** (`0x865b3184`: item present, byte[+1]==0, reads a config word at
[+4]); a TOC entry (`SMEM+0xd0+id*0x10` = `{allocated,offset,size,aux}`) + data blob for
it advances QSEE again, to the next gated sub-init **`0x8654026c`** (→ `0x8654088c`).

> [!caution]
> QSEE cold init is a **long gated cascade**: each sub-init returns 0 or QSEE logs
> (`0x86549428`) and parks at a `b .` (the string is often just `"(%x)"`). Completing it
> means reconstructing the SMEM/config state SBL1/RPM build. We have **no ground-truth
> SMEM dump**, so item contents are inferences (item 0x89 = zeros, header
> free_offset/heap_remaining guessed) and carry the "silent divergence" risk flagged in
> [[Cold-start device-dependency order]]. This is plausibly a multi-session effort; an
> SMEM dump from the device, or running SBL1 to populate SMEM, would de-risk it. QSEE's
> first boot-config reads are GCC `0x1815008 & 0x38` and TCSR `0x1940000` (`0x86501538`).

Because QSEE now parks *before* `0x86544b94`, the `PBL_TZ_ABL` handoff no longer triggers;
it was always a bridge, to be removed once the real TZ completes init and boots abl
itself (saving a valid secure re-entry context), after which abl's yielding SMCs return
cleanly and work can move on to USB/fastboot.

## Authentic PBL→SBL1 boot on the a53, and the SBL1 clock-path halt (2026-12-31)

~research #sbl1 #pbl #qemu

To set up TZ's state authentically (instead of hand-synthesising SMEM/config, see
[[Progress: SMEM provisioning unblocks the cascade, stage by stage]]), the real
boot chain now runs in QEMU: **PBL (BootROM) → SBL1**, both AArch32, on the single
cortex-a53 machine.

### Running AArch32 firmware on the a53 (eret trampoline)

The a53 resets into **AArch64 EL3**, and its EL3 is **AArch64-only** — the AArch32
PBL/SBL1 cannot run at EL3. A reset-time env-poke to drop to AArch32 lands in an
illegal mode (observed pc=0x200, invalid CPSR). The fix is a real `eret`:
`install_a32_secure_trampoline` writes an 8-word AArch64 EL3 stub (at 0x08004000)
that sets `SCR_EL3` (NS=0 secure, RW=0 AArch32 lower EL), `ELR_EL3`=entry,
`SPSR_EL3`=0x1d3 (AArch32 SVC), and `eret`s. QEMU logs
`Exception return from AArch64 EL3 to AArch32 EL1 PC <entry>` and SBL1's per-mode
stack setup runs. The CPU runs SBL1 at **secure EL1 AArch32** (not EL3). gdb's
`$pc` over the aarch64 gdbstub is a stale/garbage view once in AArch32 — read
`$r15`, or trace with `-d in_asm`.

### Real QFPROM fuses pick the boot path

The BootROM is back as `dumps/msm8953.bootrom.bin` (git-blob-sha1
`b323768a…`, from Zenofex/SoC-BootROMs `qualcomm/msm/msm8953.bootrom.bin`,
gitignored). Loading the real fuses matters: at **ROM 0x1001a0** the PBL reads
QFPROM **0xa602c** and tests **bit5** — set → stay on the ROM path (`bx 0x105910`),
clear → `ldr pc,[0x100334]` = **jump to 0x210000** (unmapped → NOP-walk through
zero memory, the "4.4M-instruction linear climb"). On this device bit5 is set, so
the real fuses keep the PBL on the ROM path; a zero-filled QFPROM region cleared it
and sent the PBL off the rails. `msm8953_ram_file` now preloads `dumps/qfprom.bin`
(env `PBL_QFPROM`; values stay local, never in notes). With it the PBL authenticates
SBL1 and hands off the genuine entry state (verified: PBL loads SBL1, `eret`-free
in-EL1 branch to SBL1 entry 0x08008010).

### The wall: SBL1 halts at 0x2244dc without setting up state

SBL1 runs ~107–139k instructions (cache setup, an init table, the clock tree) and
parks at **`0x002244dc: b .`** — an SRAM-resident handoff/halt stub (the 0x224000
region is a PT_LOAD segment). The stub at `0x2244bc` calls back into SBL1
(`0x224464` veneer → `0x08024184` → `0x8041d2c`) with r0=1/0, clears GCC
`0x01814000` bits (`0x3e400000|0xc0000000`), zeroes SRAM `0x004ab000`, and halts.

> [!caution]
> After the halt, **`0x86500000` (TZ), `0x86540000` (QSEE), `0x863000c0` (SMEM) and
> DDR `0x80000000` are all zero** (verified via `xp` on the QEMU monitor). SBL1 did
> **not** load TZ or build SMEM — this is an early exit, not the full SBL1 boot. So
> the authentic path does not yet set up the state TZ needs.

**Root cause (traced): the authentic path reaches TZ Image Load and hits the known
CE-BAM wall.** `0x08022ce8` is SBL1's **crash/panic handler** (it bumps a counter at
`[err_state+8]`, `>3` → infinite `b .` at `0x08022dc2`, logs on first crash via
`snprintf 0x08005478` + print `0x08023b50`, runs crash handlers, then resets via the
`0x2244bc` stub — clear GCC `0x01814000`, halt). So reaching `0x2244dc` means **SBL1
panicked**, and the panic is the **same `Error code 37000006 at boot_config.c Line
227`** documented in
[[CDT wall resolved; Image Load fails at TZ hash-verify (CE-BAM unmodelled) (2026-12-30)]]
— code `6` from the image loader, not a boot-config bug.

The chain was verified present in the authentic QEMU trace: `0x08021bf8`
(`boot_config.c:227`) → image loader **`0x0804b168`** → `0x0804b2d8` (open/verify) →
`0x0804b5c4` (hash+cert parser) → `0x0804ba7c` (hash-table verify) → `0x0804b96c`
(hash driver) → `0x0800c4a8` (init-check, returns 1) → **`0x0800afc0`** (crypto-engine
init) → **`0x0801f1bc`** (BAM open) — all hit. So the authentic QEMU PBL→SBL1 boot
reaches the **TZ image hash-verify** and fails exactly where the Unicorn harness did:
the **CE-BAM DMA engine at `0x00704000` is unmodelled in the QEMU machine**, so
`0x0800afc0` returns fail, no bytes are hashed, verify returns 6, and SBL1 panics and
resets. (`qemu/crypto.h` models only the PIO/FIFO-fed CE at `0x0073a000`; SBL1 streams
the image to SHA-256 over BAM DMA.)

> [!note]
> This is a **much better position than an early crash**: the authentic path is at the
> same milestone as the prior best work — loading and verifying the real signed
> `tz.mbn`. Why `0x86500000`/SMEM read zero at the halt: TZ is loaded to DDR
> `0x8672c5a0` for verification, which fails, so it is never committed to its final
> address, and SBL1 panics before building SMEM. No UART console output appears on this
> path (unlike the Unicorn harness which taps its own console) — a separate minor gap.

**Next (the gate to everything downstream): model the CE-BAM** (BAM pipe registers at
`0x00704000`, descriptor-ring fetch/consume, hand-off into the existing CE SHA model
at `0x0073a000`) in the QEMU machine — the SBL1 analogue of the PBL crypto model, a
multi-step sub-project. With it, TZ segment-hash verify passes (the data and the hashes
in `tz.mbn` are genuine, so no bypass), SBL1 commits TZ to `0x86500000`, continues into
SMEM setup + the remaining image loads, and finally hands off to TZ. Status also in
[[Next steps]]; code on branch `qemu-system`.

### CE-BAM init sequence captured (the model spec, `PBL_BAM_TRACE`)

`PBL_BAM_TRACE=1` logs every access to `0x00700000–0x00740000`. On the authentic
boot SBL1's BAM bring-up does **11 accesses then bails** — it never reaches pipe /
descriptor setup, so the failure is in the top-level BAM init, not the DMA itself:

```
rd 0x704000 -> 0          read CTRL
wr 0x704000 <- 0x00000001 set bit0  (SW reset assert)
rd 0x704000 -> 0x00000001
wr 0x704000 <- 0x00000000 clear     (SW reset deassert)
rd 0x704000 -> 0x00000000
wr 0x704000 <- 0x00020000 set bit17
rd 0x704000 -> 0x00020000
wr 0x704000 <- 0x00020002 set bit17|bit1 (enable)
wr 0x704008 <- 0x00002000  (+0x08 config)
wr 0x70407c <- 0xfffff004  (+0x7c config)
rd 0x705000 -> 0x00000000  (+0x1000) <-- reads 0, then BAM init returns fail
```

SBL1 uses an **older BAM register layout** than mainline `drivers/dma/qcom/bam_dma.c`
(control at offset 0, not `0x0F80`), so the kernel offset table is only a rough guide.
The immediate fix point is the final read at **`0x704000+0x1000` (`0x00705000`)**: it
returns 0 (zero-backed MMIO) and the BAM-open path (`0x0801f1bc`, under crypto init
`0x0800afc0`) treats that as a failure. A faithful model must report whatever SBL1
polls there (a revision / num-pipes / ready field — decode the check in `0x0801f1bc`),
then service the pipe/descriptor setup and run the descriptor-pointed DDR bytes through
the existing CE SHA model at `0x0073a000`. `PBL_BAM_TRACE` stays in the tree for that
work.

#### `0x00705000` decoded = `BAM_REVISION`; seeding it reaches the pipe/DMA frontier

`0x704000+0x1000` is **`BAM_REVISION`** and `+0x1008` is **`BAM_NUM_PIPES`** — the
MSM8953 CE-BAM is `qcom,bam-v1.7.0` (DT), whose register map in
`drivers/dma/qcom/bam_dma.c` (the variant with `BAM_REVISION` at `0x1000`,
`BAM_NUM_PIPES` at `0x1008`) decodes `REVISION` in bits[7:0] and `NUM_EES` in
bits[11:8]. SBL1 reads both through the field-reader `0x80202b0`
(`(reg & mask) >> shift`): the version check `0x0801fbf4` accepts a revision in
~`[6,11]`, `[0x13,0x19]` or `[0x20,0x27]` and rejects `0`.

The machine now reports these as read-only ID registers (`stub_or` in `msm8953.c`):
`BAM_REVISION = 0x413` (revision `0x13`, `num_ees` 4 — `0x13` is accepted *and* takes
SBL1's simple default capability path, not the per-EE table path) and
`BAM_NUM_PIPES = 0x10`. With that, SBL1 passes the version gate and runs the **full BAM
pipe bring-up**: it resets/enables pipe 0 at `0x719000` and pipe 1 at `0x71a000` (pipe
stride `0x1000`, pipe base `BAM+0x15000`), programs a **descriptor FIFO** at
`P+0x81c = 0x8673bfc0` (DDR) of size `P+0x820 = 0x100`, rings `P+0x828`, and then
**polls `P+0x800` (`0x00719800`) forever** waiting for the pipe read-pointer to reach
its write-pointer — which never happens, because the BAM never executes the descriptor
ring (see the full contract below).

**The full pipe/DMA contract (decoded — the model spec).** Per pipe (pipe 0 at
`BAM+0x15000 = 0x719000`, pipe 1 at `0x71a000`, stride `0x1000`):

| reg | offset | role |
|-----|--------|------|
| `P_CTRL`        | `+0x000` | enable bits (pipe0 `0x22`, pipe1 `0x2a`; bit1 EN, bit5, bit3 dir) |
| `P_RST`         | `+0x004` | pipe reset (1 then 0) |
| `P_?cfg`        | `+0x018` | written `0xe1` |
| **`P_SW_OFSTS`**| `+0x800` | **read-pointer**: HW's consumed-descriptor byte offset. Read 16-bit via `0x801feac` at `[dev+8]+0x13800+pipe*0x1000`. SBL1 waits for it to reach the write-pointer. |
| **`P_DESC_WP`** | `+0x818` | **write-pointer**: SBL1 writes `n_desc*8` to kick (saw `8` = one descriptor) |
| **`P_DESC_FIFO_ADDR`** | `+0x81c` | descriptor-FIFO base in DDR (pipe0 `0x8673bfc0`, pipe1 `0x8673c800`) |
| `P_DESC_FIFO_SIZE` | `+0x820` | FIFO size (`0x100`) |
| `P_?`           | `+0x828` | written `1` |

The completion poll `0x0801f726` tests a cached IRQ word at `dev+0x60`, then calls the
event reader `0x0801feac` which reads `P_SW_OFSTS`; it spins forever because the
read-pointer never advances. BAM descriptors are the standard 8 bytes
`{u32 buf_addr, u16 size, u16 flags}`. Pipe 0 is the CE **input** (data→engine), pipe 1
the CE **output** (hash←engine).

The first pipe-0 descriptor was dumped from DDR (QEMU monitor `xp`) and confirms this is
the **real TZ verification hash**, not a self-test: `addr=0x8673d040, size=0x3c0`
(960 B), `flags=0xc000` (EOT+INT). The buffer at `0x8673d040` begins `30 82 03 8f …` —
a DER ASN.1 `SEQUENCE` of length `0x038f`, i.e. the image's cert/signature segment
(the `0x393`-byte hash segment, padded). Pipe 1's output descriptor is still zero when
the poll begins. So the DMA model must hash genuine bytes; this is cryptographic
verification of the real signed `tz.mbn`.

> [!note]
> **Remaining work = the BAM DMA engine** (a new `qemu/bam.h`): on a write to `P_DESC_WP`,
> walk the descriptors from `P_DESC_FIFO_ADDR` between read- and write-pointer, read each
> buffer from DDR, stream the input-pipe bytes into the CE SHA model at `0x0073a000`, write
> the output-pipe result back, then advance `P_SW_OFSTS` to the write-pointer and raise the
> pipe's completion IRQ (the source of `dev+0x60`). Merely advancing `P_SW_OFSTS` is **not**
> acceptable — the hash would be wrong and TZ verify would still fail; the data must flow
> through SHA. Architecture note: the CE at `0x0073a000` is a **separate QEMU device**
> (`crypto_create`, its own `MemoryRegion`+SHA state in `crypto.h`), while the BAM/pipes live
> in the generic MMIO store — so the BAM engine must call into the CE device's hash path, not
> the store, and the CE's own MMIO does **not** appear in `PBL_BAM_TRACE`. Still to trace
> first: how SBL1 programs the CE for BAM mode (AUTH config, which pipe carries what) — needs a
> CE-specific trace. The `BAM_REVISION`/`NUM_PIPES` seed is faithful
> (real read-only HW ID registers), the opposite of a bypass: it lets the genuine
> pipe/descriptor code run. No regression — `PBL_TZ_BOOT` still reaches the QSEE park
> `0x86577844`.

#### RESOLVED: the CE-BAM engine is built; SBL1 verifies and loads the real TZ image

`qemu/bam.h` now models the crypto BAM. On a pipe doorbell (`P+0x818`) it walks the
8-byte descriptor ring from `P+0x81c` between read/write pointers; for the producer
pipe it streams each DDR buffer into the CE SHA via `crypto_feed_bam()` (crypto.h),
then advances `P+0x800` so the completion poll `0x0801f726` exits. Pipe reset
(`P+0x004=1`) clears the ring pointer so each segment re-arms. The CE is still
programmed by SBL1 via MMIO exactly as traced (`AUTH_SEG_CFG=0x300`, `AUTH_SEG_SIZE`,
`AUTH_IV`, `GOPROC`) — only the data path moves from the `DATA_IN` FIFO to BAM DMA, so
the genuine signed `tz.mbn` is hashed with **no bypass**.

Result: the authentic boot runs **63 BAM hash ops** across the whole TZ hash-table,
verification passes, and SBL1 commits the image — **`0x86500000` now holds the AArch64
EL3 monitor (`d518d09e msr …`) and `0x86540000` the QSEE body**, both previously zero
(verified by monitor `xp`). The `boot_config.c:227` crash is gone.

**New cascade past TZ load** (each a hardware subsystem moot for reaching the next boot
stage, stubbed in the same spirit as the clock-verify/DDR skips — DRAM is mapped, there
are no real voltage rails — and each individually toggleable):
- `sbl1_mc.c:1462` (Error `0x01000015`): a later DDR/DAL alloc (`0x080470b0`) whose heap
  the empty CDT never provisions. Stubbed (`PBL_NO_MC_STUB`).
- `cpr_smem.c:555` (Error `0x3060`): CPR (voltage / Core Power Reduction) rail init, its
  config table unpopulated. Top-level `cpr_init` (`0x08045fe4`) stubbed (`PBL_NO_CPR_STUB`).
- **Error `0x3700000d` at `boot_config.c:227`** — current frontier. After TZ, SBL1 loads
  the next image and the loader `0x804b168` (via wrapper `0x08026580`) returns **13**
  (`R0=0xd`, confirmed by `-d cpu`). The value is produced in the **hash+cert segment
  parser `0x0804b5c4`** at the segment-**count check** `0x0804b720`→`0x0804b74a` (SBL1
  `sbl1_auth.c`-style lines `0x666`=1638 / `0x671`=1649, recorded into the image ctx by
  `0x0804c008`): it compares an expected count `[sp+0x60]` against a hash-segment field
  `r3`. Register trace in the crash window gives **expected `= 0xc` (12)** vs **got `r3 = 5`**.
  It fails here **before** any BAM hashing (hash-op count stays 63 = TZ only).
  - **Mechanism (static, from `0x0804b5c4`):** `[sp+0x60]` is an **output of the signed
    hash-table/cert parser `0x803a3b4`** (called at `0x804b6fe` with `r3=&[sp+0x58]`, the
    zeroed output block) — the entry count declared in the image's **signed hash segment**.
    `[r4+0x20]` is the **segment count of the loaded ELF**, filled in the image ctx `r4` by
    the loader. The check demands they agree.
  - **Image-2 is `keymaster64` (confirmed).** Its hash segment (2nd phdr, flags
    `0x2200000`) is at **va `0x78000`, fsz `0x1a08`**, matching the MBN hash header left in
    TZ's reused DDR load slot `0x8672c5a0` at the crash (dest `0x78028`, size `0x19e0`, cert
    `0x1800`). `[r4+0x20]=5` = keymaster's `PT_LOAD` count (5).
  - **`[sp+0x60]=12` is TZ's STALE count, not keymaster's.** `12` = TZ's hashable-segment
    count (`tz.mbn` `e_phnum=13`); keymaster's own hash table has ~7 entries
    (`code_size 0xe0`/`0x20`), not 12. So the signed-hash-table parser `0x803a3b4` yielded
    **TZ's count** even though keymaster is the image being loaded — the parse read TZ's
    metadata, not keymaster's (the hash/cert buffer `[r4+0x10]`/`[r4+0x14]` still pointed at,
    or still held, TZ's table). The ELF loader got keymaster's segments right (`5`).
    (The SDC trace below shows keymaster's hash segment *is* read from eMMC, so the stale
    table is a buffer-pointer/parse issue, not an eMMC-delivery failure.)
  - **SDC trace (`PBL_SDC_TRACE=1`) confirms the sequence and the read.** After TZ's
    segments (tz spans LBA 819–3810, all 11 `PT_LOAD` read), SBL1 peeks LBA 3810 then jumps
    **straight to keymaster** (`km` partition at LBA 4237): it reads keymaster's ELF header
    (LBA 4237, 512 B) and its **hash+cert segment** (LBA 4245, **6656 B** = `0x1a00` ≈
    keymaster's hash-seg `fsz 0x1a08`), then **crashes before any keymaster `PT_LOAD`
    read**. So keymaster is the intended next image (this SBL1 loads TZ→keymaster, not
    TZ→rpm — rpm LBA 3811 and devcfg LBA 4155 are skipped), and its hash segment *is*
    delivered. **The `12` anomaly stands:** keymaster's hash header has `code_size 0xe0` → 7
    hashes, and `e_phnum=7` — neither is 12. `12` is still TZ's count. So after reading
    keymaster's hash segment, the parser `0x803a3b4` nonetheless yields `[sp+0x60]=12`.
  - **Open:** why `0x803a3b4` returns 12 for keymaster right after its hash segment is read
    (stale buffer pointer `[r4+0x10]`/`[r4+0x14]` still → TZ's table, a parse offset that
    reads the wrong field, or the hash-seg read lands at the wrong buffer address). Live
    register inspection is blocked: gdb connects in **aarch64 mode** (no g-packet error, cf.
    the arm-mode mismatch) but a hardware breakpoint on the AArch32 Thumb address `0x804b71e`
    fires spuriously at `0x800401c` under this QEMU — AArch32 breakpoints in an aarch64
    target are unreliable here. Next: add a temporary instruction-level trap in `msm8953.c`
    that, on `PC==0x804b71e`, logs `r4`, `[r4+0x10]`, `[r4+0x20]`, `[sp+0x60]` via
    `cpu_physical_memory_read` — the only reliable way to read the live state.

> [!warning] Superseded — the `12 vs 5` count-mismatch theory above is WRONG (stale data).
> The `12`/`5` values came from a `cpu.log` captured **before** the `dumps/emmc.img`
> rebuild; the register extraction from that 128M-line log was also misaligned. The
> reliable way to read live AArch32 state was found: a temporary **arena-patch spin stub**
> (an `arena_stubs[]` entry patching the target to Thumb `b .` = `fe e7`; it applies
> post-SHA like the other stubs, so it does not break auth) lets the QEMU monitor read
> `info registers` (AArch32 shows `R00..R15`) and `xp` memory while SBL1 is halted there.
> Live results with the **current** image:
> - At the count check `0x804b71e` (its **first** hit is keymaster — TZ validates via the
>   BAM hash driver, not this parser): `[sp+0x60]=7`, `[r4+0x20]=7` — **equal, the check
>   PASSES**. `[r4+0x10]=0x8672c868` points at keymaster's real DER cert (`30 82 04 a7…`),
>   len `0x1800` = keymaster's `cert_size`. So the parser reads keymaster's own metadata
>   correctly (7 = keymaster's `e_phnum`), not TZ's.
> - At the parser's common exit `0x804b8ce` (`mov r0,ip`), first hit is keymaster with
>   **`ip=0` — the hash+cert parser `0x804b5c4` RETURNS SUCCESS for keymaster.**
>
> So keymaster's hash+cert validates fine. The real halt is **after** the parser returns,
> in the loader's segment-loading step (consistent with the SDC trace: keymaster header +
> hash seg read, then halt **before** any keymaster `PT_LOAD` read). At the park the regs
> are `R06=0x3700000d`, `R10=0x01000001` (two error-shaped values; the `0x37` class is
> computed, not a literal — none of the three literal `movs r0,#0xd` sites `0x8049098` /
> `0x8049c6a` / `0x804a1de` fire, confirmed by spin stubs). **Next:** trace the loader
> `0x804b168` past its call to the parser to the segment-load loop; to isolate keymaster
> (not the first-through image) a spin stub needs an **nth-hit / conditional** form (the
> current `arena_stubs` patch is unconditional, so a spin at a shared site catches the
> first image through it).

> [!danger] Root cause of the keymaster halt: **its load destination is not writable RAM.**
> keymaster64's `PT_LOAD` segments target **paddr `0x0` (fsz `0x35ad9`), `0x36000`,
> `0x75000`, `0x76000`, `0x77000`** (va==pa in the ELF). In the machine memory map
> (`msm8953.c`) that span is the **read-only ROM alias** `0x0`–`0x18000` (`ROM_ALIAS`,
> `ROM_SIZE 0x18000`) plus **unmapped / MMIO catch-all** `0x18000`–`0x200000`; the only
> writable DRAM is `SRAM 0x118000`+`0x18000`, `RAM 0x200000`+`0x200000`, `ARENA 0x8000000`
> and `DDR 0x80000000`. So there is **nowhere valid to place keymaster at paddr 0x0**. This
> matches the park `R10=0x01000001` (class `0x01000000` = the same bad-allocation/region
> class as the stubbed DDR/DAL error `0x01000015`) and the SDC trace halting **before** any
> `PT_LOAD` read — SBL1 validates the destination region first and aborts.
>
> Interpretation: on real hardware keymaster (a 64-bit QSEE secapp) is **relocated to a
> base QSEE/SMEM provides**; the ELF's `pa=0` is relative. Because QSEE has not executed
> (TZ is loaded but not run) and SMEM is not provisioned, SBL1 has no base → it uses `0`
> → the region check fails. This ties the keymaster wall to the **same unprovisioned
> QSEE/SMEM state** as the CPR/DDR stubs (cf.
> [[Progress: SMEM provisioning unblocks the cascade, stage by stage]]), and also raises
> whether this SBL1 should load keymaster directly after TZ at all (the SDC trace skips
> `devcfg` LBA 4155 and `rpm` LBA 3811). **Next:** confirm by spin-trapping the segment
> write site to read the actual dest address SBL1 computes (0 vs a relocated base), and
> find where the load base/region comes from (descriptor field vs SMEM).

Progress is verified past TZ load to ~175k SBL1 instructions.
Code on branch `qemu-system`; `PBL_CE_TRACE`/`PBL_BAM_TRACE` log the engine.

#### Ground-truth SMEM harvested from the real SBL1 run (2026-12-31)

A key by-product of the authentic boot: **SBL1 populates SMEM at `0x86300000` *before*
it halts on keymaster**, so the real device SMEM can be read straight out of the running
machine — the dump the [[Progress: SMEM provisioning unblocks the cascade, stage by
stage]] note said would de-risk QSEE cold-init. At the keymaster halt the SMEM heap header
(`+0xc0`) reads `initialized=1, free_offset=0x5d18, heap_remaining=0x282e8` (a `0x2e000`
heap — **not** synth_smem's `{0x3000, 0xfd000}`), and the TOC (`+0xd0`, `0x10`-byte entries
`{allocated, offset, size, aux}`) holds **18 real allocated items**:

| id | off | size | note |
|----|-----|------|------|
| 0x000 | 0x0 | 0x40 | proc_comm |
| 0x001 | 0xc0 | 0x10 | heap_info |
| 0x002 | 0xd0 | 0x2000 | allocation TOC |
| 0x003 | 0x40 | 0x80 | version |
| 0x004–0x008 | … | small | boot info |
| 0x087/0x088 | … | 0x8/0x18 | |
| 0x089 | 0x5478 | 0x68 | **socinfo** — real bytes `0a 00 00 00 25 01 00 00 00 00 01 00` + ASCII `"8953A-JAASANAZA-4000"` (synth_smem had zeros) |
| 0x192 | 0x5500 | 0x818 | **RAM partition table** — real magics `0x9DA5E0A8`/`0xAF9EC4E2`, 3 parts (synth_smem faked it) |
| 0x193/0x194 | … | 0x8/0x2000 | |
| 0x1a3/0x1a4 | … | 0x10/0x298 | |
| 0x1d5 | 0x2470 | 0x1000 | |

Harvested to **`dumps/sbl1_smem.bin`** (24 KiB, device-derived → gitignored) via
`harness/dump_sbl1_smem.py` (reads `0x86300000..+0x6000` with monitor `xp`; `pmemsave`
mangles the file-path arg in this QEMU build). `qemu/msm8953.c` `synth_smem()` now **loads
that file at `SMEM_BASE` when present** (env `PBL_SMEM` to override the path,
`PBL_NO_REAL_SMEM` to force the synthesis), so the `PBL_TZ_BOOT` path feeds QSEE real SMEM.

**A/B result (`PBL_TZ_BOOT PBL_TZ_SKIPPARK`, real vs `PBL_NO_REAL_SMEM`):** QSEE cold-init
parks at the **same** VA `0x86577820` either way (load verified live: item 0x89 shows the
real `0xa/0x125/0x10000` header). So this park is **not** gated on the SMEM items the real
dump improves — it is the earlier **registry** park (`0x86577814`→`0x86577844` region;
the lookup over `0x866140fc`). The real SMEM is now correct infrastructure for *after* that
park; the immediate QSEE blocker is the registry, a separate provisioning step.

**Registry park decoded (tz `0x86577800`, AArch64).** It is a lookup over a table at
`0x866140f0`:
```
0x86577800  adrp x10,0x86614000; add x10,#0xf0   ; x10 = 0x866140f0
0x86577808  ldr  w9,[x10,#0xc]                    ; w9 = entry count @0x866140fc
0x8657780c  cmp  w9,#0xb ; ccmp w9,#0,#4,ls
0x86577814  b.eq 0x86577844                        ; count==0 -> PARK (b . at 0x86577844)
0x8657781c  add  x10,x10,#0x18                      ; first entry @0x86614108
0x86577820  ldr  w12,[x10] ; cmp w12,w0 ; b.eq found ; x8++; x10+=0x78; cmp w8,w9; b.lo loop
```
Live, `[0x866140fc]` reads **`0xea000078`** (garbage — fresh DDR would be 0, so this is
stale TZ-image data at `0x86614000` that QSEE is meant to overwrite in an earlier cold-init
step that has not run). With a garbage count the loop at `0x86577820` walks `~0xea000078`
entries of stride `0x78` off into unmapped memory — the effective hang seen as
`PC=0x86577820`. `PBL_TZ_SKIPPARK` (NOP the `b.eq` at `0x86577814`) is irrelevant here: the
count is non-zero so that `b.eq` is not taken anyway. **Real next step:** find which QSEE
cold-init step builds the `0x86614000` registry (count `+0xfc`, `0x78`-stride entries from
`+0x108`) and why it is skipped — a QSEE-internal cold-init ordering dependency, now that
real SMEM is in place.

**Registry builder + the `0x86614000` global block mapped.** A per-word `adrp` scan of the
QSEE body (0x86540000+) finds **126** references to page `0x86614000` — it is QSEE's main
global-data block. The `+0xf0` lookup registry (entries `0x78` wide, max `0xb`=11, count at
`+0xfc`) is **initialized at `0x86577248`**: `adrp x0,0x86614000; add x0,x0,#0xf0; mov
w2,#0x558; mov x1,x8; bl 0x8658a994` — i.e. `init(dst=0x866140f0, src=x8, len=0x558)`. So
the registry is built by the function containing `0x86577248` via `0x8658a994`; the park at
`0x86577800` means that builder has **not run before** the lookup (cold-init ordering).
Other sub-structures in the block (for later): `+0x80` (another `0x78`/`0x10`-stride table),
`+0xc0`/`+0xc8` (object ptr + flag byte), `+0xd0`/`+0xd8`/`+0xe0`/`+0xe8` (range bounds +
an object with a `[+0x20]` count), flags at `+0x648`–`+0x651`, lists at `+0x658`/`+0x660`,
`+0x680`–`+0x6f8` (objects freed via `0x865a64d4`), dispatch table at `+0x708` (`br`
through `[+0x78/0x88/0x98]`), `+0x718` (`0x60`-stride table), `+0xd18`/`+0xd28`.
**Next:** disasm the function around `0x86577248` to see its guard (why the builder is
skipped) and find its caller in the QSEE cold-init chain; `0x8658a994` is the init/copy
primitive.

**Registry dependency chain traced to QSEE's config parser.** Full chain:
- Lookup park `0x86577800` hangs because the `+0xf0` registry count is garbage (unbuilt).
- The registry is built by **`registry_init` at `0x86577238`**:
  `mov x8,x0; cbz x8,ret; memcpy(0x866140f0, x0, 0x558)` via `0x8658a994` — i.e. it copies
  a **`0x558`-byte config blob** from its arg into the registry, and **does nothing if the
  arg is 0**.
- Its sole caller is the QSEE init function entered at **`0x865403e0`**: it takes the
  config blob as **its own first arg `x0`** (`x24=x0` at `0x8654041c`), bails immediately if
  `x0==0` (`cbz x24,0x86540488` at `0x86540428`), else runs `0x86577180` then
  `registry_init` then more setup (`0x865773bc`, …). So the registry is only built when this
  function is handed a non-null `0x558`-byte config blob.
- `0x865403e0` has **no direct `bl` callers** — it is an **indirect-dispatch target** (a
  QSEE config-section handler the config parser invokes with the section data in `x0`).

So the real dependency is QSEE's **config/devcfg parse**: if it never dispatches
`0x865403e0`, or dispatches it with `x0=0`, the registry stays garbage and cold-init later
hangs in the lookup. The machine already loads `devcfg.mbn` at `0x866e6000` (TZ-boot path);
the open question is whether QSEE's parser consumes it and produces this `0x558` blob.
**Next (needs dynamic QSEE tracing):** patch a spin at DDR `0x865403e0` after TZ loads (a
`cpu_physical_memory_write` like `tz_skip_registry_park`, since the AArch32 arena spin-stub
does not reach AArch64 QSEE code) and read `x0` — is the config-setup handler called at
all, and with what blob — then walk up the config parser from there.

> [!warning] Correction (2026-12-31): dynamic gdb trace — the real QSEE park is
> `0x86540530`, not the registry lookup; the config handler is never called.
> Ran the `PBL_TZ_BOOT` path under the QEMU gdbstub (`-S -s`, `gdb-multiarch` in AArch64
> mode — reliable for AArch64 QSEE code, unlike the AArch32 hw-breakpoints) and sampled the
> stable PC from the HMP monitor. Findings that **supersede** the "registry park at
> `0x86577820`" framing above:
> - **`0x86577820` was a breakpoint artifact.** It is the lookup's loop body; a breakpoint
>   there fires as execution *passes through*. Free-run PC never settles on it.
> - **The config-registry handler `0x865403e0` is never reached** — a hw breakpoint on it
>   never fires before the park. So the registry is never built (confirmed: `0x866140f0`
>   reads all-zero at the park, count `+0xfc` = 0, not the earlier `0xea000078`).
> - **Two real, sequential parks**, both rooted in QSEE's unparsed config/devcfg:
>   1. **No `PBL_TZ_SKIPPARK`:** stable park at **`0x86577844`** — the registry-empty park
>      (`b.eq` at `0x86577814` taken because count==0). The registry was never built.
>   2. **With `PBL_TZ_SKIPPARK`:** the empty lookup returns 0, cold-init continues, and hits
>      a **fatal error park at `0x86540530`** (`b .`). That is reached because
>      **`0x8654026c` returns non-zero**, which happens because its first call
>      **`0x8654088c` returns `-1`**, which is **`0x865bb890(name="/dev/icbcfg/boot",
>      out)`** failing — a **DevCfg node lookup**. `0x865bb890` resolves the node path via
>      `0x865baaf0` then fetches via `0x865bb74c`; one of those fails for `/dev/icbcfg/boot`.
> - **Unified root:** QSEE's **DevCfg/config subsystem is not initialised** in the emulation.
>   The config-section handler that builds the `0x866140f0` registry is never dispatched, and
>   the `/dev/icbcfg/boot` node lookup fails — both are the same missing step. `devcfg.mbn`
>   is loaded at `0x866e6000`, but QSEE is not consuming it: either it expects the DevCfg
>   blob base registered somewhere (a pointer/handle QSEE normally gets from SBL1/SMEM), or
>   at a different location/format. **Next:** find how QSEE locates the DevCfg blob — trace
>   `0x865baaf0` (the node-path resolver) to the global it reads for the blob base, and check
>   whether that base points at `0x866e6000`; if not, provision it. This is the true QSEE
>   cold-init frontier (the registry and the handoff both sit behind it).

#### Root cause + verified fix: the DevCfg config-id register `0x0194d000` (2026-12-31)

Tracing `0x865baaf0 → 0x8655ad18 → 0x8655a960(1) → 0x8655b264 → 0x8655b130` by gdb and
capstone found the exact gate. `0x8655b130` registers the DevCfg blob handle at
`[0x86612988]` **only if** the static descriptor entry's version (`[0x865fdd38]` = `0x200b`,
handle `0x865e5160`) equals a **variant-selector halfword at `[0x866129a2]`**. That selector
is (re)loaded at the start of `0x8655b264` by `0x8655b23c`, which is
`memcpy(0x866129a0, 0x0194d000, 4)` (`0x86505000` is a bounded memcpy) — so QSEE reads its
DevCfg config-id from **physical `0x0194d000`**, and `[0x866129a2]` is that word's high
halfword. SBL1 normally stashes the id there; the TZ-boot path has no SBL1, so `0x0194d000`
reads 0 → selector 0 ≠ `0x200b` → blob never registers → `/dev/icbcfg/boot` absent → the
fatal `0x86540530`.

Confirmed live: at the park `[0x866129a2]=0`, `[0x86612988]=0`, descriptor `[0x865fdd38]=
0x200b handle 0x865e5160`. Setting `[0x866129a2]=0x200b` just after the memcpy makes
`0x8655b130` store `handle1=0x865e5160` — the blob registers.

**Fix (verified A/B):** `msm8953.c` `tz_reset` now seeds `0x0194d000 = 0x200b0000`
(high halfword `0x200b`, the firmware's own DevCfg version, matching the static descriptor
and the blob magic at `0x866e6000`) after loading `devcfg.mbn`; `PBL_NO_DEVCFG_ID` leaves it
0. Free-run `PBL_TZ_BOOT PBL_TZ_SKIPPARK`: **with the seed QSEE advances past `0x86540530`
to `~0x86547128`**; with `PBL_NO_DEVCFG_ID=1` it still dies at `0x86540530`. `0x0194d000`
sits in the MMIO catch-all (hash-backed store in `Msm8953Mmio`), so the seed persists for
QSEE's read.

**Frontier 2 (fixed) — the prng clock vote.** `~0x86547128` is a bounded poll (`0x86547114`)
whose caller (`0x86547158`) spins **while** it returns 0; it returns 0 while bit31 (CLK_OFF)
of `0x01813004` is set. `0x01813004` is `gcc_prng_ahb_clk` (`gcc-msm8953.c`, halt `0x13004`),
a `BRANCH_HALT_VOTED` branch voted via APCS_CLOCK_BRANCH_ENA_VOTE `0x01845004` bit8 — already
in the machine's `gcc_branch[]` model. Live, `[0x01845004]=0`: the vote was never cast,
because it is normally set by the pre-TZ apps boot (SBL1), which the TZ-boot path does not
run. **Fix (verified A/B):** `tz_reset` seeds `0x01845004 = 0x100` (bit8); the existing model
then reports `0x13004` CLK_OFF clear and the poll exits. `PBL_NO_CLKVOTE` leaves it unset.
With the seed QSEE advances from `0x86547134` to `0x86577330`; without it, still `0x86547134`.

**Frontier 3 (open) — the `0x866140f0` registry is still empty.** `0x86577330` (`b .`) is a
fatal assert in `0x865772e0`: it calls the registry lookup `0x86577800(key)` and parks if
the key is not found (`lookup == count`, or `-1`). Live at the first call: `key=0`,
**registry count `[0x866140fc]=0`** — the registry is still unbuilt, so lookup(0) over an
empty table "not found" → park. So the DevCfg blob registration (frontier 1) did **not**
populate this registry; they are separate. The registry is built by `registry_init`
(`0x86577238`, `memcpy(0x866140f0, blob, 0x558)`) called from `0x86540440`.

> [!note] Refinement (2026-12-31, after the clock-vote fix): `registry_init` **does run**
> now (gdb: `0x86540440` → `0x86577238` fire before the `0x86577330` park), but it copies a
> **zero-count template**: its blob `x0 = 0x865131a8` has `[blob+0xc] = 0`, so the registry
> count stays 0. So `registry_init` only clears/templates the table; the real entries are
> added by a **separate per-entry registration** — right after the memcpy, `0x86540444` does
> `mov w0,#5; bl 0x865773bc` (and `0x865773d0` reads the registry count, i.e. an add/lookup
> path keyed by `w0`). That per-entry population is what is not happening — count is still 0
> at the park. Note `0x865403e0` (the handler whose body contains `0x86540440`) is reached
> here **without** its `0x865403e0` prologue firing, so execution enters the function below
> that label; the "never dispatched" wording above refers to a breakpoint set before the
> DevCfg/clock fixes. **Next:** trace `0x865773bc` — does it add a registry entry (store to
> `0x86614108+`, increment `[0x866140fc]`) or only look one up? If it adds, why does the add
> not happen / not stick; if it looks up, find the real entry-adder and the DevCfg nodes it
> should enumerate. The static template source is `0x865131a8`.
>
> Checked: `0x865773bc` is a **lookup** (get-by-key — `0x86577800(key)`, bounds-check index
> `< 0xb`, return entry `[+0x20]`), not an adder; so `0x86540444`'s `0x865773bc(5)` reads,
> it does not populate. A capstone scan for a count-writer (`str w,[x,#0xc]` near an
> `adrp 0x86614000`) found none on the init path — the entry-adder uses another store
> pattern. **Use the Ghidra `FWRE.gpr` project (xrefs to the `0x866140fc` count / the
> `0x866140f0+index*0x78` entry slots) to find the adder** — linear capstone scans stop on
> data and miss computed-offset stores. That adder, and the DevCfg-node enumeration that
> feeds it, is the core of frontier 3.
>
> More (2026-12-31, tooling limits reached): REA opened `tz.mbn` under **Hopper**, whose
> `xrefs` to `0x866140f0` / `0x865131a8` return empty — it does not resolve the `adrp`+`add`
> computed data refs. QEMU gdbstub **hardware watchpoints do not fire** on this target, and
> the registry is in **DDR** (not the MMIO catch-all), so the `msm8953_mmio_*` trace hooks do
> not see its writes either. A raw-image search finds **no stored 8-byte function pointer** to
> the handlers (`0x865403e0`, `0x8654026c`, `0x8657751c`), so they are reached by direct
> `bl`/computed branches, not a dispatch table. Confirmed **without `PBL_TZ_SKIPPARK`** the
> run parks at `0x86577844` — the empty-registry park *inside* the lookup — i.e. the registry
> is empty at the **very first** lookup (key 0, from `0x8657751c`), so the populator never
> runs before it is needed, even with DevCfg registered. `SKIPPARK` only moves the symptom to
> `0x86577330`.
>
> **Strategic read.** The DevCfg config-id and clock-vote seeds provision *hardware/boot*
> state SBL1 would have left. But the `0x866140f0` registry is **QSEE-internal** config that
> QSEE itself builds during cold-init by parsing DevCfg nodes; that parse is not being reached
> in the direct `PBL_TZ_BOOT` entry. Two ways forward, in order of fidelity: (a) **the
> authentic path** — the user's "get SBL1 to set up state" directive: run real SBL1 so it
> drives QSEE init through its normal SMC/boot sequence (the stage that builds this registry),
> rather than entering QSEE cold cold; blocked today at the SBL1 keymaster-load halt
> [[Authentic PBL→SBL1 boot]]. (b) **instrument to find the populator** — add an env-gated
> QEMU hook that logs writes into `0x86614108..+0x558` (needs a TCG mem-write watch or a
> temporary IO overlay of the page, since it is RAM), run cold-init, and read the writer PC;
> that names the parse routine and the DevCfg nodes it enumerates. Until the registry is
> populated, QSEE cold-init cannot complete and abl/USB/fastboot stay behind it.

#### Frontier 3 root cause: the device-config blob is a missing SBL1→TZ handoff (2026-12-31)

Traced the whole chain by gdb (x29 unwind at the park) and capstone, and it bottoms out at
a **null boot-handoff pointer**:

```
QSEE registry 0x866140f0 empty  ->  park 0x86577844 (no SKIPPARK) / 0x86577330 (SKIPPARK)
  <- QSEE S-EL1 cold-init 0x865403e4 (called from the S-EL1 entry 0x86540000 with x0=blob):
       registry_init 0x86577238 = memcpy(0x866140f0, x0=0x865131a8, 0x558)
  <- 0x865131a8 is a zero buffer, filled by the EL3-monitor populator 0x86500ccc
       (called at 0x86500210 during monitor cold-init): memcpy(0x865131a8, [0x86513198], 0x558)
  <- [0x86513198] = 0  (32-bit config-blob pointer; static 0 in the image, and the only code
       writer is 0x86500d0c, the post-copy self-latch) -> the source is never provided
```

So the device-config blob (the `0x558`-byte, ≤11-entry table the registry needs, keyed 0/5/9/
0x15/0x21…) is handed to TZ by **SBL1 at the TZ handoff**; its pointer lands at `[0x86513198]`.
The direct `PBL_TZ_BOOT` entry sets only PC (x0=0, no handoff), so `[0x86513198]` stays 0 and
every downstream copy is empty. Verified live: the populator `0x86500ccc` **runs**, but
`[0x86513198]=0` at that point; `0x865131a8` is all-zero in the image and at runtime.

This is the precise, evidence-backed root of frontier 3, and it is exactly the state the
"get SBL1 to set up state properly" pivot is about — the config is an SBL1→TZ handoff, not
something QSEE builds from DevCfg on its own. **Two fixes, by fidelity:**
- **(a) Authentic:** run SBL1 far enough to build the config and perform the TZ handoff that
  sets `[0x86513198]`. Blocked today at the SBL1 keymaster-load halt [[Authentic PBL→SBL1 boot]].
- **(b) Provision:** obtain the real `0x558`-byte config (from a full SBL1 run, or by
  deriving it from the DevCfg blob the way SBL1 does) and, in `tz_reset`, place it in RAM and
  seed `[0x86513198]` with its pointer — the same spirit as the SMEM/DevCfg-id/clock-vote
  seeds, but it needs the real config bytes, which are not yet in hand. The next concrete
  move is to capture the config a real SBL1 builds (it is assembled before the keymaster
  halt, like the harvested SMEM), or to find SBL1's config-assembly routine and what DevCfg
  nodes it reads.

### The authentic path is the full PBL→SBL1 chain, not the direct SBL1 entry (2027-01-01)

> [!success]
> **Run the full PBL→SBL1 chain (`pbl_reset`), not the `PBL_SBL1_BOOT` direct-entry shortcut.**
> `-bios dumps/msm8953.bootrom.bin PBL_QFPROM=dumps/qfprom.bin PBL_EMMC=dumps/emmc.img` (no
> `PBL_SBL1_BOOT`) runs the real BootROM, which authenticates SBL1 and **hands off the genuine
> entry state**. That SBL1 runs its true init — reads the **CDT** (`CDT version:3, Platform
> ID:11, Major ID:1`), PMIC/charger, `clock_init` — then **`QSEE Image Loaded (1518752
> Bytes)`** (verified: `0x86500000`=`0xd518d09e` EL3 monitor, `0x86540000` QSEE body both
> populated), builds SMEM (`sbl1_pcba_config_smem`, `sbl1_ddr_sorting_result_smem`), and halts
> at the **next** image load: `Error code 3700000d at boot_config.c Line 227`. This is *far*
> past the direct-entry wall, and it loads QSEE to the right place — so the authentic SBL1→TZ
> handoff that sets `[0x86513198]` (frontier 3) is now only a few image-loads away.
> `[0x86513198]` is still 0 at this halt because the handoff happens *after* all images load.

The `boot_config.c:227` site, located with `PBL_SPIN_ERR` (freeze at the shared error recorder
`0x08022ce8`; at the halt `R01=0xe3`=227, `R02=0x3700000d`, caller `R14=0x08021c09`): the
loader at `0x08021bf4` calls `0x8021228` (a thunk → `0x802657c`) with `r0=[desc+0x10]`, and on
a non-zero return ORs the low-16 with `0x37000000` (`0x08021bfe`) → `0x3700000d`, so
`0x802657c` returned sub-error **`0xd`**. `R10=0x01000001` at the raise — the same alloc-fail
class as the DDR/DAL walls. `0x802657c` just wraps the signed-image loader **`0x804b168`**
(the one the notes document), which returns `0xd`. The failing image is **devcfg** (the
descriptor at `0x0805e204` has `[+0x10]=5` = image id 5 = `SBL1_GUIDS[5]`, and its name
pointer `[+0x38]→0x08054365` = `"DEVCFG Image Loaded"`). devcfg is ELF64 like TZ, and there is
**zero CE/crypto activity** between `QSEE Image Loaded` and the error — so it fails *early* in
`0x804b168`, before hashing, in one of its first sub-calls (`0x804ade0` / `0x804a59c` /
`0x804a7b4` / `0x804dc60`); the `0xd` is not a literal in `0x804b168` (propagated from a
deeper callee). This matters because **devcfg is the DeviceConfig source for the config blob
frontier 3 needs** — it is essential, not skippable.

The malloc path (`0x8026b48` → `0x804cb64`, heap-control struct at `*(0x0805efa4)`, lazy-init
`0x804d0a0`, region lookup `0x804cf78`) **works** for the general SBL1 heap — QSEE's 1.5 MB
load and the SMEM builds all allocate successfully, so there is no blanket "heap unprovisioned"
problem.

> [!caution] Inference to confirm. At the devcfg failure, `*(0x0805efa4)` points at a heap
> struct in the **`0x86300000` DDR/SMEM region** (`0x863000c0`) whose base `[+0xc]=0` and init
> flag `[+0x1c]=0` — i.e. an image-load/DDR heap that is **not** set up (distinct from the
> working early heap). Its backing region comes from `0x804cf78` (region-type lookup); a base
> of 0 means that region is unprovisioned. It is **plausible but not yet proven** that devcfg's
> `0xd` is this heap's alloc failing (the `R10=0x01000001` at the raise is consistent but may
> be stale). Two `0xd`-returning sites in the loader (`0x804a1de`/`0x8049c6a`, a
> `[region+0x34] & 0x2a` permission-flag check) were **ruled out** with spin stubs — neither
> fires — so the `0xd` is computed/propagated from a deeper callee, not those flag checks.

> [!caution] Probing caveat (costly mistake avoided). `0x804b168` is called **once per image**,
> so a first-hit spin stub inside it freezes on **QSEE's** (successful, image 1) invocation,
> **not devcfg's** (image 2) — a plain byte-patch spin cannot select the 2nd call. (An earlier
> "all pre-branch sub-calls return 0" reading was QSEE's, not devcfg's, and is discarded.) To
> pinpoint devcfg's `0xd`, the trap must be **conditional on the 2nd invocation** (or on the
> image id in `fp`): e.g. a small invocation counter in the machine, or a gdb breakpoint with
> an ignore-count. The confirmed facts stand: on the PBL path SBL1 loads QSEE then fails the
> **devcfg** load in `0x804b168` with `0xd` before any hashing; the aim is devcfg loads →
> remaining images → the TZ jump that sets `[0x86513198]`. The reusable `PBL_SPIN_ERR` /
> `PBL_SPIN_CTX` opt-in spin stubs stay in `qemu/msm8953.c`; the per-call S/F probes were
> removed after use.

### Session handover: devcfg `0xd` is a callee return, and the REA-gdb fix (2027-01-01)

~research #handover #sbl1 #devcfg

> [!success]
> **All 12 literal `movs r0,#0xd` sites are ruled out — devcfg's `0xd` is a value returned by a
> callee of the loader `0x804b168` and propagated up.** Enumerated every `movs r0,#0xd` in
> `sbl1.mbn` with capstone (12 sites: `0x8018ab4 0x8018c58 0x8018d56 0x8018d6a 0x8018d7e
> 0x801da4c 0x801e3a8 0x803d0c8 0x8042a0e 0x8049098 0x8049c6a 0x804a1de`), breakpointed them all
> with `gdb-multiarch`, and confirmed **none fire** on the PBL path: the boot stops at the error
> recorder `0x08022ce8` (`R02=0x3700000d`, `R04=0x0805e204` = the devcfg descriptor,
> `R14=0x08021c09`). So the `0xd` enters `r0` as a **callee's return value**, not a literal.

This sidesteps the earlier "can't select the 2nd invocation" problem entirely: **QSEE's load
succeeds**, so QSEE never executes a `movs r0,#0xd`; the first such site to fire on the whole
boot would be devcfg's — and none do. The loader `0x804b168`'s direct callees and their return
sites (the next breakpoint targets), from capstone:

| callee | return site | | callee | return site |
|---|---|---|---|---|
| `0x804a48c` | `0x804b1a0` | | `0x804a8e2` | `0x804b21c` |
| `0x804ade0` | `0x804b1a6` | | `0x804b2d8` | `0x804b248`/`0x804b288` |
| `0x804a59c` | `0x804b1bc` | | `0x804ae6a` | `0x804b25c` |
| `0x804a7b4` | `0x804b1cc` | | `0x804af08` | `0x804b29c` |
| `0x804dc60` | `0x804b1ea` | | `0x804dd5c`/`0x804dcfc` | (helpers) |
| `0x804b550` | `0x804b1f4` | | `0x804db44` | `0x804b2ba` |
| `0x804aa24` | `0x804b20a` | | | |

devcfg descriptor `@0x0805e204` (words): `+0x00=0x15 +0x04=0 +0x08=0x1b +0x0c=1 +0x10=5 (id)
+0x14=1 +0x18=1`, rest 0, `+0x3c→0x08054365` = `"DEVCFG Image Loaded"`.

**The devcfg trace is now DONE — `0xd` is a storage-device-read return in a devcfg-only load
path.** Walked the loader with `gdb-multiarch` using a **`stepi; continue`** pattern (key: plain
`continue` cannot resume *past* a hw breakpoint in AArch32 — it re-fires at the same PC; a
single `stepi` steps off it first, then `continue` reaches the next bp). Reading `R00` at each
callee return (QSEE's passes return success; the `R00=0xd` stop is devcfg's) gives the chain:

- In `0x804b168`, after `0x804a7b4` returns 0, a global check at `0x804b1e0` and `[r8]` at
  `0x804b1f8` (`cmp [r8],#1`) **split QSEE from devcfg**: QSEE has `[r8]!=1` → takes the
  authenticated CE-BAM hash-load path (`0x804aa24`, which works); **devcfg has `[r8]==1`** →
  takes the `0x804b212` branch → `bl 0x804b2d8`.
- `0x804b2d8` (entered only on the `[r8]==1` path, so QSEE never runs it) reads descriptor
  fields `r4+0x10..+0x2c` into a stack struct and is called **twice**: 1st all-success, **2nd**
  fails — `bl 0x804a368` (`0x804b3d0`) returns `0xd` at `0x804b3d4`.
- `0x804a368` returns `0x801eee0`'s value verbatim (its own literals are only `0x102`/`0x131`;
  it even special-cases `cmp r0,#0xb` as acceptable, so `0xb`/`0` are OK and `0xd` is the real
  failure). → `0x801eee0` (`0x801ef22 bl 0x801efbe`) → `0x801efbe`, which at `0x801f02a` does an
  **indirect call `blx r2`, `r2 = [[r5+0x14]]`** (a storage-device **ops-vtable** read, `r0 =
  [r5+0x1c]`, `r1 = sp+0xb8`) whose result becomes the propagated `0xd`.
- Confirmed `0xd` is **never a `movs r0,#0xd` literal**: the only one in the whole storage layer
  (`0x801e3a8`) does not fire. It is the device-read op's return value.

So devcfg loads through a **different, non-authenticated device-read path** than QSEE (QSEE's
BAM hash-load works; devcfg's vtable read at `0x801f02a` returns `0xd`). devcfg's own data is
fine — its partition in `dumps/emmc.img` holds the whole `devcfg.mbn` (0x9c5c B) and its
segments target valid DDR (`0x866e6000`/`0x866f5000`/`0x866f6000`). The fault is in the
**device object / read op** this path uses.

**ROOT CAUSE (traced to the literal): a header version/id mismatch, image says `0xc` vs
expected `5`.** Continued the `stepi; continue` walk down the read op `[r5+0x14]+8` =
**`0x804b5c4`** (the MBN/ELF hash-segment parser; R12=`0x0804b5c5` at the `blx` `0x801efa4`),
called `(r0=device-ctx 0x08057bb0 magic "BSBP", r1=1, r2=parse-ctx r4, r3=0x0806c128)`. It is
invoked twice: the 1st returns 0, the **2nd returns `0xd`** at `0x804b760` (`mov.w ip,#0xd`, log
line `0x671`). `0xd` is a **literal** after all — the earlier capstone sweep only matched
`movs r0,#0xd`; this is `mov.w ip,#0xd` (and a twin at `0x804b744`), a different encoding into a
different register, so the "no literal fires" reasoning held for `r0` but missed these.

At the failing check (`0x804b71e`–`0x804b74e`): `r3 = [r4+0x20] = 5` is the **expected** id
(the parse-ctx field; devcfg's loader descriptor `@0x0805e204` has `[+0x10]=5`), compared
against `[sp+0x60] = 0xc`, which `0x803a3b4` **parsed from the image's hash segment** read into
DDR at `[r4+0x10]=0x8672c7a8` (len `[r4+0x14]=0x1800`). The compare tries full / `>>16` / `&
0xffff` forms (so `[r4+0x20]` may pack major<<16|minor — a version, or an image id); none equal
`0xc`, so `ip=0xd`. Live values confirmed: `R03=5`, stack `[sp+0x60]=0x0000000c`, parse-ctx
`r4=0x08057e98` (`+0x10=0x8672c7a8 +0x14=0x1800 +0x18=0x8672c6a8 +0x1c=0x100 +0x20=5`).

So **the image sitting in the devcfg slot declares field `0xc` while SBL1's config expects `5`
for that slot.** `qemu/build_emmc.py` explicitly marks the devcfg (and keymaster) partition
**type GUID a "working guess … refined from the boot log"** — so the most likely cause is a
**slot/partition mismatch**: `dumps/devcfg.mbn` is (or is being read as) the image whose
embedded id/version is `0xc`, not the `5` SBL1's boot_config assigns to the devcfg slot. devcfg
takes the non-authenticated `[r8]==1` load path (vs QSEE's working CE-BAM hash-load), and that
path cross-checks the image's declared id/version against the descriptor.

> [!success] The compared `0xc` is the **SW_ID in devcfg.mbn's signing certificate**. Read the
> runtime buffers `0x803a3b4` parses: `[r4+0x18]=0x8672c6a8` holds SHA-256 **hashes**, and
> `[r4+0x10]=0x8672c7a8` is a **DER X.509 cert** (`30 82 04 cc 30 82 03 b4 …`, ASN.1 SEQUENCE
> len 0x4cc) with a Xiaomi/Beijing subject — i.e. the image's attestation cert. `0x803a3b4`
> (→`0x804b8e0`) parses that cert and extracts **`SW_ID = 0xc`** (QTI certs carry SW_ID/HW_ID/
> OEM_ID in OU fields). So devcfg.mbn is a **genuine, correctly-signed** image whose SW_ID is
> `0xc`, and the secure-boot check rejects it only because the descriptor supplies **expected
> `5`**. The three-way compare (`full`/`>>16`/`&0xffff`) is the standard SW_ID match. Open fork
> for the fix: **(A) is `5` the wrong expected value** — i.e. is our emulated boot state feeding
> the image *index* (`SBL1_GUIDS[5]`, descriptor `[0x0805e204]+0x10=5`) where SBL1 should supply
> the per-image expected SW_ID (then trace where `[r4+0x20]` is populated and correct the
> setup) — **or (B) is `dumps/devcfg.mbn` from a different build/device** than `sbl1.mbn`, so its
> cert legitimately disagrees? Do **not** patch past the check (breaks "full TZ"/no-stub);
> resolve it. Likely (A): `0xc` is a plausible real devcfg SW_ID and `5` looks like the array
> index, so the next concrete task is to trace the origin of the expected `[r4+0x20]`.

> [!success] **RESOLVED — a `build_emmc.py` partition-mapping bug; `dumps/devcfg.mbn` is the
> correct image.** Two confirmations: (1) the expected `[r4+0x20]` traces to the loader's `fp` =
> the descriptor's `+0x10` SW_ID field, and SBL1's descriptor table reads **QSEE=`0x7`,
> RPM=`0xa`** (both match the known QC SW_IDs, proving `+0x10` *is* the SW_ID), with
> **DEVCFG=`0x5`**. (2) The SW_ID in each dump's signing cert: `tz=7`, `rpm=0xa`,
> **`devcfg=5`** (correct!), **`keymaster64=0xc`**, `aboot=…09`. So the `0xc` SBL1 parsed while
> loading the devcfg slot (expects `5`) is **keymaster's** cert — SBL1's devcfg lookup lands on
> the **keymaster partition**. `qemu/build_emmc.py` flags exactly the devcfg(`[5]`) and
> keymaster(`[9]`) type GUIDs as unrecognised "working guesses"; that guess is wrong, so the
> devcfg slot resolves to keymaster's data. **The fix is in `build_emmc.py`** (make the
> partition SBL1 matches for devcfg carry `devcfg.mbn`), not the firmware. This retires the
> provenance worry — the dumps are a matched set (all `HW_ID=000460E1`, `OEM_ID=0`).

> [!success] **FIXED & VERIFIED — SBL1 now runs to completion and executes QSEE (the TZ
> handoff).** Each SBL1 image-load descriptor points at its type GUID via field `+0x38`:
> `QSEE→[0]`, `RPM→[1]`, `APDP→[8]`, and **`DEVCFG→[9]`** (`0x0805ed05`), **not `[5]`**.
> `build_emmc.py` had `devcfg.mbn` on `[5]` and `keymaster64.mbn` on `[9]`, so SBL1's devcfg
> lookup hit keymaster. Swapped (`devcfg→[9]`, `keymaster→[5]`; keymaster isn't in SBL1's
> descriptor table — TZ loads it later). After rebuilding `dumps/emmc.img`, the PBL→SBL1 boot
> now logs, in order: `QSEE Image Loaded (1518752)` → **`DEVCFG Image Loaded (34636)`** →
> `RPM Image Loaded (168980)` → `APPSBL Image Loaded (663596)` → **`QSEE Execution, Start/Delta`**
> (the authentic SBL1→TZ handoff that runs QSEE and sets `[0x86513198]` — **frontier 3 cleared
> for real**) → `USB D+ check` → **`SBL1, End`**, with no error. SBL1 version
> `BOOT.BF.3.3-00228`.

### New frontier: the SBL1→aboot handoff parks instead of entering aboot (2027-01-01)

~research #sbl1 #aboot #abl #handoff

After `SBL1, End` (+ the `Flash Throughput`/`DDR Frequency`/`Core 0 Frequency` stat lines), the
CPU does **not** enter aboot. It ends up spinning at **`0x002244dc`** (a RAM `b .`), with
`R10=0x01000001` — the same alloc/error class as the earlier error parks, reached via SBL1's
crash/reset stub `0x002244bc`. Verified with `gdb-multiarch`:
- **aboot is loaded and valid**: `dumps/emmc_appsboot.mbn` is ELF32, entry `0x8f600000`, PT_LOAD
  `paddr=0x8f600000` (in DDR). At runtime `[0x8f600000]=0xea000006` = the ARM `b +0x20` vector —
  a correct lk/aboot image in place.
- **but its entry is never reached**: a `hbreak *0x8f600000` is not hit in 40 s; the CPU is
  already parked at `0x2244dc`.

So SBL1 finishes cleanly but its final control transfer to APPSBL (aboot) does not happen — it
lands in a deliberate spin. The park is a small routine SBL1 copies to RAM and runs uncached
(read live at `0x002244c0`):
```
0x2244c0  movs r0,#1 ; blx 0x224464            ; (cache/MMU teardown helper)
0x2244c6  ldr r0,[pc] ; ldr r1,[r0] ; bic r1,#0x3e400000 ; bic r1,#0xc0000000 ; str r1,[r0]
0x2244d4  ldr r0,[pc] ; ldr r1,[r0] ; movs r1,#0 ; str r1,[r0]   ; clear a control reg
0x2244dc  b .                                   ; <-- spin forever
```
i.e. SBL1 tears down its MMU/caches and **spins** — it does **not** branch to `0x8f600000`.

> [!note] Architectural cause. The default `pbl_reset` path runs SBL1 at **secure EL1 AArch32
> with no active EL3 monitor** (`enter_aarch32_el1` just drops the a53 from its AArch64-EL3 reset
> into AArch32 S-EL1; `msm8953.c`). The **real TZ/QSEE monitor** (AArch64 at EL3, loaded by SBL1
> to `0x86500000`) is only made the live EL3 monitor in the *separate* `PBL_TZ_BOOT`/`PBL_TZ_ABL`
> modes. Entering aboot means switching to **non-secure** EL1 — a world switch only EL3 can do.
> With no EL3 monitor live in this path, SBL1's hand-off has nowhere to go, so it parks. This is
> the same split the earlier work hit from the other side ([[abl-boot-bypasses-tz]]: abl boots
> non-secure under `PBL_TZ_ABL` but QSEE cold-init **stalls for lack of SBL1-provisioned SMEM**).
>
> **The two halves now meet.** SBL1 runs for real and provisions the state; TZ-at-EL3 can boot
> abl non-secure. The integration task: after SBL1 reaches its park (state provisioned, TZ
> resident at `0x86500000`), hand control to the **real TZ monitor at EL3** so QSEE cold-init
> runs *with SBL1's genuine SMEM/state* (should no longer stall) and then erets to abl
> non-secure — i.e. unify the `pbl_reset` (SBL1) and `PBL_TZ_ABL` (TZ+abl) paths into one run,
> rather than resetting the CPU to the TZ entry from a clean state. Concretely: at the SBL1 park,
> reset the a53 into its AArch64-EL3 state at the TZ entry `0x86500000` **keeping DDR/SMEM
> intact** (TZ/QSEE/abl images and SBL1's SMEM are already in DDR), and let TZ cold-init + the
> `PBL_TZ_ABL` trampoline carry abl. Do **not** stub the world switch. Then: abl runs → USB →
> fastboot.

### Full TZ now executes on top of a real SBL1 boot (`PBL_SBL1_TZ_ABL`) (2027-01-01)

~research #tz #qsee #el3 #handoff #abl

The integration above is built (`qemu/msm8953.c`, `sbl1_to_tz` + the `arena_patch_tick`
park-watch) and **works**. Invocation:
```
PBL_SBL1_TZ_ABL=1 PBL_TZ_SEED=1 PBL_QFPROM=dumps/qfprom.bin PBL_EMMC=dumps/emmc.img \
  qemu-system-aarch64 -M msm8953 -nographic -bios dumps/msm8953.bootrom.bin
```
At SBL1's `0x2244dc` park the machine `cpu_reset`s the a53 to its AArch64-EL3 cold state (RAM,
SMEM, devices persist), points the reset PC at the TZ entry `0x86500000`, and arms the existing
`tz_handoff` (QSEE→abl) trampoline. Confirmed with `gdb-multiarch`: after `SBL1, End` the CPU
is `a64=1` running QSEE — **the first time the real EL3/QSEE firmware executes on top of a
genuine SBL1 boot** (not hand-synthesised state). This clears the central "with full TZ"
requirement for execution; abl does not yet boot because QSEE cold-init hits the wall below.

**QSEE cold-init dependency chain (from here).** Two surfaced so far:

1. *DevCfg config-id + apps clock vote* (`PBL_TZ_SEED`). Without them QSEE parks at an early
   error at `0x86540530` (the second of two asserts in the init at `0x865404d0`: the call
   `0x8654026c` returns nonzero). Seeding the config-id at `0x0194d000` (`0x200b0000`) and the
   `gcc_prng_ahb_clk` vote at `0x01845004` bit8 — the same values `tz_reset` seeds — advances
   QSEE well past it. SBL1 evidently does not leave these where QSEE reads them in this path;
   why (and whether SBL1 writes them elsewhere) is open. `PBL_TZ_SEED` gates it for an A/B.

2. *Service-registry init* (the current wall). With the seeds, QSEE reaches a data-abort **loop**:
   - First fault (caught by breaking the EL1 vector entry `0x865428c8` on a frozen start):
     `ELR_EL1=0x86577820`, `ESR_EL1=0x96000007` (data abort, **translation fault L3, read**),
     `FAR_EL1=0x86700058`.
   - `0x86577820` is the registry **lookup** loop: header at `0x866140f0`, count at `+0xc`
     (valid range `1..0xb`, else the assert-park at `0x86577844` that `tz_skip_registry_park`
     NOPs), entries at `+0x18` stride `0x78`. The count is **garbage-large**, so the loop walks
     ~8000 entries off the mapped region into unmapped `0x86700058`.
   - The count is written by `registry_init(src)` at **`0x86577238`**: `if (src) memcpy(0x866140f0,
     src, 0x558)` (`bl 0x8658a994`). `src` is the function's arg0, which traces straight back to
     **QSEE's boot argument** `x0` at the S-EL1 entry `0x86540000` (saved there, passed through
     cold-init `0x865403e4` as `x24`).
   - Why it loops forever: the EL1 abort handler (`0x865428c8` → context-save at `0x86542900`)
     cannot resolve an unmapped read, so it `eret`s back to `0x86577820`, which re-faults. (When
     the faulting SP is itself near the bottom of the mapped region the handler's own
     `sub sp,#0x130; stp` underflows below `0x86500000` and faults too — a second recursion.)

> [!warning] **Correction — this is a pre-existing EL3-monitor gap, not SBL1-specific.** A direct
> A/B at the QSEE entry `0x86540000` shows `x0 = 0x865131a8` and `[0x86513198] = 0x865131a8` are
> **identical in the synth `PBL_TZ_ABL` path and the SBL1 path**, and the synth path **also**
> fault-loops at `0x86542924`/`0x8654292c` — it does *not* reach the old `0x86544b94` park
> (that machine comment is stale). So the garbage registry is not something SBL1 does differently;
> it is how the EL3 monitor builds QSEE's boot arg in this emulation, the same both ways.
> `PBL_TZ_REGZERO` (zeroing the header at handoff) does nothing useful: QSEE's `registry_init`
> refills it from the same source. The SBL1 integration is sound; this blocker sits one level
> below it, in the monitor.

The monitor builds QSEE's boot arg at **`0x86500ccc`** (called from `0x86500210`): it `memcpy`s
`0x558` bytes (`0x86507268` is a plain memcpy) from the pointer in `[0x86513198]` into the buffer
`0x865131a8` (inside the monitor's `0x86513000` struct), then repoints `[0x86513198]` at
`0x865131a8`. The image at `0x865131a8` is zero.

**Root cause, confirmed.** Breaking the monitor `memcpy` (`0x86500cfc`) shows `src = 0x0`,
`len = 0x558`: the monitor copies QSEE's boot-param/registry blob **from VA `0x0`** — the BootROM
alias, whose first words are the AArch32 reset-vector branches (`0xea000022`, `0xea000070`, …,
the exact `0xea0000xx` seen in the registry, count word `[+0xc]=0xea000078`). `src` is `[0x86513198]`,
which is **`0`** because it is the **reset-time `x0`** handed to the TZ EL3 entry: the monitor
prologue stashes it (`0x86500004 msr tpidrro_el0, x0`; restored `0x86500010`) and later latches it
to `[0x86513198]`. Our `sbl1_to_tz`/`tz_reset` set the TZ entry PC but `cpu_reset` leaves `x0 = 0`,
so the monitor reads boot params from address 0. This is exactly the
[[The SBL1 → TZ handoff contract]] `x0` input documented in `el3_emulation_strategy.md` (the
2026-12-31 correction already names `[0x86513198]` the device-config pointer that is "normally set
by the SBL1→TZ handoff" and is `0` in the direct TZ boot).

> [!caution] Not an exploit and not "done". QSEE executes but does not complete cold-init; abl
> still does not boot. `PBL_TZ_SEED`/`PBL_TZ_REGZERO` are provisioning/diagnostic A/B gates, not
> a bypass of any TZ check.

**Next — wire SBL1's real config pointer into `x0` at the handoff.** The prerequisite the el3
note flagged ("run SBL1 to the handoff, blocked at its keymaster-load halt") is now met: the
devcfg GUID fix lets SBL1 run to completion. So the fix is no longer to hand-harvest a blob —
`sbl1_to_tz` should pass the **config-blob pointer SBL1 prepares for TZ** as `x0` (low 32 bits =
SBL1's `r0` at its `0x86500000` handoff; SBL1's three `0x86500000` literals are at `0x080422cc`
and `0x0804ebf0`/`0x0804ebf4`). Steps: (a) find SBL1's QSEE-exec handoff site and the `r0`
(config pointer, into SBL1 RAM / SMEM `0x86300000`) it materialises; (b) in `sbl1_to_tz` set that
into `x0` before the eret to the TZ entry (instead of the `cpu_reset` zero). Then the monitor
copies the **real** `0x558` registry (count `1..0xb`), the lookup at `0x86577820` succeeds, QSEE
finishes cold-init and parks, and the `tz_handoff` trampoline erets to abl non-secure → abl runs
→ USB → fastboot. Do **not** patch past the lookup. (Because the gap is the monitor's `x0` input,
the same `x0`/blob would also fix the synth `PBL_TZ_ABL` path.)

> [!success] **Fix mechanism proven; QSEE advances.** `PBL_TZ_X0CFG` points `x0` at a zeroed
> scratch blob (an *empty* registry, count 0 — the clean-boot state). Verified by gdb that `x0`
> at the entry becomes the monitor's memcpy source, and headless that QSEE **no longer
> fault-loops**: it runs much further and parks **cleanly** at `0x86577330` (a `b .`), the point
> where a service lookup for **key 5** (`0x865773bc`) returns not-found on the empty registry.
> So a sane `x0` removes the data abort; the remaining need is the **real** registry content.
>
> The boot-param/registry blob is `0x558 = 0x18` header + **11 × `0x78`** entries (count `1..0xb`
> at `+0xc`; each entry's id is its first word, read by the lookup at `0x86614108 + i·0x78`). To
> pass the key-5 lookup the blob must carry an entry with id `5` (and enough of its `0x78`-byte
> body that the caller's post-lookup use of it does not fault). That real blob is what SBL1
> assembles for the handoff. **Next:** obtain it — find where SBL1 builds the `~0x558` QSEE
> boot-param/registry (it drives `x0`/`r0` at SBL1's `0x86500000` handoff; candidate sources: a
> DevCfg-derived table or an SMEM item at `0x86300000`) and either point `x0` there in
> `sbl1_to_tz` or reconstruct it. Crafting a minimal `{count=1, id=5}` entry is a useful probe of
> the next blocker but is not the real registry.
>
> Probe result (`PBL_TZ_X0KEY5`, runtime-checked): with `entry[0].id = 5` the key-5 lookup does
> reach its **found** path (`0x8657783c`) — a real entry satisfies it. Two notes: the copied
> `count` at `[0x866140fc]` reads back `0` even when the blob's `+0xc` is `1` (the lookup still
> checks `entry[0]` unconditionally and matches on id, so the count field looks QSEE-managed, not
> a verbatim blob copy), and headless the boot still parks at `0x86577330` — cold-init performs
> **further service lookups for other keys** that a one-entry registry cannot satisfy. So the
> full real registry (all of SBL1's service entries) is required, not a single patched id.

**SBL1-side handoff — candidate function ruled out.** A function at `0x08042150` (Thumb) *looks*
like the QSEE launch — it loads the `0x86500000` literal, builds a launch descriptor on the stack
(`{0x86500000, 0x86500000, 0x800, 2, 0x30, 0x104}`, matching the table at `0x0804ebf0`), looks up
image attributes by selector (`0x0802641c`/`0x080263f2`) into a struct at `r4`, and for a `type==2`
image transfers via `blx 0x0800831c` (a `ldr pc,[pc,#-4]` trampoline to `*[0x08008320]`, the
AArch32→AArch64 EL3 switch; the literal is `0` in the static image). If this were the path, TZ's
`x0` would be `[r4]`.

> [!warning] But a `hbreak *0x08042150` is **never hit** across a full SBL1 run (90 s, target still
> running) — SBL1 does **not** execute `0x08042150`. So despite appearances this is not the
> executed QSEE handoff; the static match was misleading. The real path that logs "QSEE Execution"
> and sets the TZ `x0` is elsewhere and is still **open**.

**Executed QSEE handoff — fully traced (2027-01-01).** The function logging "QSEE Execution"
starts at `0x0804210a`; `0x0804214e cbz r0, 0x08042156` **skips** the `0x08042150` log call (so a
breakpoint there misses — the function *is* run). It builds a launch descriptor (copied to
`r4=0x00227f10`: `{entry=0x86500000, _, type=2, …}`), and for `type==2` does `blx 0x0800831c` at
**`0x08042232`** with `r0=0x86500000` (entry), `r1=0x08069c48`. `0x0800831c` is `ldr pc,[pc,#-4]`
→ the **runtime** switch routine at **`0x002244f0`** (RAM, beside the SBL1 park). That routine:
`mov r4,r1` … `mov r0,r4` (`r0 ← r1`) then `b 0x0022446c` into the AArch32→AArch64 EL3 entry — so
**TZ's AArch64 `x0` = SBL1's `r1` = `0x08069c48`**, and the jump target is `r0`'s entry.
(Captured with a harness spin-stub `PBL_SPIN_QSEE` at `0x08042232` + `monitor info registers`;
gdb cannot single-step the initial AArch64→AArch32 `eret`, so AArch32 register capture must use a
spin-stub, not a breakpoint.)

> [!warning] **But the real `x0` target is an empty registry here too.** `0x08069c48` is an SBL1
> boot-info struct; at the handoff `[0x08069c48+0xc] = 0` (the registry count) and
> `[+0x18] = 0` (entry[0].id). So the monitor's `0x558` copy from the *genuine* `x0` yields
> count-0 / id-0 — the same empty registry as `PBL_TZ_X0CFG`, and the key-5 lookup still parks at
> `0x86577330`. The pointer is now known and faithful, but **SBL1 does not populate the service
> entries** in this emulation. That is the real remaining gap.

> [!success] **Correction — the registry is NOT empty; it is the real image table (2027-01-01).**
> The "count 0" above was a read-indexing mistake. Dumping the full `0x558` blob at `x0 =
> 0x08069c48` shows a **magic header** `0xce473d94 0x3cb237ba`, version `1`, **count `6`** at
> `+0xc`, then 6 entries at `+0x18` stride `0x78` of `{id, type, load_base, …}`:
> `id 0` (base `0x08005000`), `id 7`=TZ (`0x86500000`), `id 5`=DevCfg (`0x866e6000`), `id 0x200`,
> `id 0xa`=RPM, `id 9`=abl (`0x8f600000`) — the QC SW_IDs of exactly the images SBL1 loaded. So
> `x0 = 0x08069c48` **is** the genuine boot-param/image registry. `sbl1_to_tz` now sets
> `x0 = 0x08069c48` by default (override `PBL_TZ_X0`); the blob persists in DDR across `cpu_reset`.

**Registry wired → QSEE advances past the lookup wall (2027-01-01).** With `x0 = 0x08069c48`,
QSEE cold-init no longer parks at `0x86577330`; it runs further and parks at a **new** site
`0x86540530` (`b .`), reached via a deliberate panic: `orr w0, wzr, #3; bl 0x86549428` (error
logger) after an init step returned non-zero. Not a data abort — `ESR/ELR/FAR = 0`.

**New wall — QSEE secure-memory init can't resolve a DeviceConfig path (2027-01-01, runtime-
confirmed).** The cold-init driver calls two steps; step A (`0x865a2f18`) passes, step B
(`0x8654026c`, the secure-memory/region setup that iterates a region table at `0x86611838`,
count at `0x866196a8`) returns non-zero → panic. Its **first** sub-call `0x8654088c` returns `-1`
(confirmed: `w0=0xffffffff`). `0x8654088c` does a DeviceConfig lookup of the path string
**`/dev/icbcfg/boot`** via `0x865bb890` → resolver `0x865baaf0` → `0x8655ad18`, which fetches a
config **source** handle via `0x8655a960(n)`: source 1 at global `[0x86612988]`, source 2 at
`[0x86612990]`, lazy-initialised (`0x8655b264` / `0x8655b28c`). At the park **both handles read
`0` ** — source-1 init `0x8655b264` (→ `0x8655b130`, parsing the built-in config descriptor at
`0x865fdd38`: magic `0x200b`, data ptr `0x865e5160`) runs but fails to populate `[0x86612988]`,
so every config lookup fails. The node `/dev/icbcfg/boot` **exists in `tz.mbn`** (QSEE's own
built-in config tree — 52 `/dev/` nodes), so the data is present; QSEE's DeviceConfig subsystem
is simply not initialised at runtime here.

**DeviceConfig gate solved — it is a config-id register compare (2027-01-01).** Source-1 init
`0x8655b130` walks a descriptor list and stores the handle to `[0x86612988]` **only when**
`desc->id` (`0x200b`, the built-in descriptor at `0x865fdd38`) equals the halfword at
`[0x866129a2]`. That halfword is filled by `0x8655b23c`, which reads **4 bytes from MMIO
`0x0194d000`** (the DevCfg config-id register) into `0x866129a0`. Our model does not back
`0x0194d000`, so it read 0, the ids never matched, no source registered. The real SoC reports
`0x200b0000` there. `sbl1_to_tz` now provisions `0x0194d000 = 0x200b0000` (and the apps clock vote
`0x01845004 = 0x100`) **by default** (opt out `PBL_TZ_NOSEED`; this is hardware-state provisioning,
not a bypass — the config-id is exactly QSEE's own built-in `0x200b`). Confirmed: the handle then
reads `0x86612988 = 0x865e5160`, DeviceConfig lookups resolve, and QSEE runs **past** the
secure-memory panic `0x86540530` to a new site `0x86543778`.

**New wall — QSEE hangs in a CPU-mask bit-loop (2027-01-01, runtime-confirmed).** At `0x86543778`
QSEE spins in a bounded-looking loop that only exits on a set bit of `w8`
(`tbnz w8,#0,exit; … w11 = w8 & (w9<<1); cbz w11,loop`). `w8` is the return of `0x865486dc`
(= `0x865a2808(w0=0x37)`), and at the park **`w8 = 0`** (confirmed) so the loop never exits.
`0x865a2808` is a per-CPU bookkeeping/dispatch routine: `[0x86600180]` is a per-CPU context array,
`0x86508220` returns the current-CPU index, and the caller (near `0x86543790`) walks a byte table
at `0x866113b0` indexed `0..7` — i.e. per-core state (MSM8953 has 8 cores). The machine is
`max_cpus = 1`. So the mask comes back empty (not even bit0/boot-CPU set) and the enumeration
hangs.

Disambiguated at the park: the per-CPU context array **exists** (`[0x86600180] = 0x866fb000`, not
null), the flag `[0x8661b030] = 0`, and the core byte-table `0x866113b0` is all `0xff`
(uninitialised sentinels). So this is **not** a null-context fault — the structures are present but
`0x865a2808(0x37)` still computes an empty mask (not even bit0/boot-CPU).

It is an SMP/CPU-enumeration step. `0x865a2808` tail-reaches `0x86544b08`, QSEE's cold-init **tail**
function, which loops `w19 = 0..7` over cores (skipping the current one), queries each core's
online state via `0x86591778` (reads the per-CPU struct `[0x86600180] + cpu*0x28`, fields
`+0xa8/+0xb0/+0xb4`, returns 1 when its counters match), builds `1<<cpu` into a mask, and then
**ends exactly at the handoff park `0x86544b94`** (`tz_qsee_park`). So finishing this CPU loop is
what would reach the abl handoff. With `max_cpus = 1`, no other core is online, the mask is empty,
and a bit-scan loop at `0x86543778` (exit needs a set bit of `w8`; `w8 = 0` confirmed) spins.

Backtrace at the hang: `0x86542504 → 0x86548d30 → 0x8658a860 → 0x86543b84 → (hang fn, pc
0x86543778)`. Note `x30 = 0x8654372c`, not `0x86543768` — so the bit-loop is entered by a path the
linear disasm does not capture (a branch target, not the `0x86543764` call site), so the exact
mask computation must be pinned by **single-stepping** the chain from `0x86542504`, not read
statically.

**Next (open):** single-step `0x86542504`→…→`0x86543b84` (or break `0x86591778` and read its
per-CPU inputs) to learn exactly what online-CPU condition QSEE's cold-init tail requires. Then
decide the faithful fix: provision the per-CPU state at `[0x86600180]+cpu*0x28` so `0x86591778`
reports the needed cores online, or bump the machine to MSM8953's 8 cores with secondary
bring-up. Clearing this loop lets `0x86544b08` reach `0x86544b94`, where `tz_do_handoff` already
fires the abl trampoline. This is the last known QSEE cold-init wall before the abl handoff.

**(Historical) Next session, step 3 — fix the devcfg slot.** (Now done, above.) Determine the
embedded id/version of each
`dumps/*.mbn` and which one carries `5` for SBL1's devcfg slot: (a) is `dumps/devcfg.mbn`
actually a different image (id `0xc`) mis-placed by the GUID guess, and the real id-`5` image
belongs in `SBL1_GUIDS[5]`? or (b) is the descriptor's expected `5` itself mis-derived (then
trace where `[r4+0x20]` is populated — the boot image table at/near `0x0805e204`)? Cross-check
`0x803a3b4` (what field of the hash segment it returns as `[sp+0x60]`) to name the field
exactly. Fix `build_emmc.py`'s devcfg partition (upstreamable data fix, not a stub), then:
devcfg loads → remaining images → the SBL1→TZ jump that sets `[0x86513198]` → QSEE cold-init →
abl + USB/fastboot.

**Debugging note that unblocked all of the above:** plain `continue` cannot resume *past* a hw
breakpoint while the CPU is in AArch32 under this aarch64 gdbstub — it re-fires at the same PC.
A single **`stepi` steps off the bp, then `continue`** reaches the next one; `stepi` itself
advances the AArch32 PC correctly. With that, walking the call tree (reading `R00` at each
callee return via `monitor info registers`, QSEE's passes return success, the `0xd` stop is
devcfg's) is reliable. This is how the whole `0x804b168 → 0x804b2d8 → 0x804a368 → 0x801eee0
→ 0x804b5c4 @0x804b760` chain was pinned.

> [!note] Tooling for the next session.
> - **Debugger:** `gdb-multiarch` is the only gdb that speaks this aarch64 QEMU target. REA's
>   bundled gdb is `x86_64-linux-gnu` and cannot. Fixed by setting `REA_GDB_COMMAND` in the
>   `rea` server's `env` in `~/.claude.json` to `/home/alex/.local/bin/gdb-multiarch`
>   (REA reads it at process start — **needs a Claude Code restart to take effect**).
> - **Reading AArch32 state:** gdb's `$pc`/`$r0` are garbage while the CPU is in AArch32. Use
>   gdb's `monitor info registers` (passes through to QEMU) for the true `R00`–`R15`.
> - `hbreak *0xVA` fires reliably; `continue` advances to the next breakpoint across the whole
>   boot. Single-stepping past a bp in AArch32 is unreliable — place the bp at the exact PC you
>   want and read there. The recorder `0x08022ce8` fires **exactly once** (devcfg only): a good
>   backstop so `continue` always returns.
> - **Invocation:** `PBL_QFPROM=dumps/qfprom.bin PBL_EMMC=dumps/emmc.img qemu-system-aarch64
>   -M msm8953 -nographic -S -gdb tcp::1234 -bios dumps/msm8953.bootrom.bin` (boot to the wall
>   ~20–26 s). `PBL_UART_TRACE=1` shows the `B -` boot log.

> [!warning]
> The `PBL_SBL1_BOOT` direct-entry path (`sbl1_reset` jumps straight to SBL1 `0x08008010`) is
> **not** the authentic path and is a dead end: it sets ELR/SPSR but leaves the PBL→SBL1
> handoff registers unset, so SBL1's early main threads a **garbage context (`r0=0x1d3`, the
> SVC-CPSR constant)** and parks at `Error code 1000001 at sbl1_mc.c Line 355`. Confirmed with
> the spin stubs below and an A/B sweep (default / `PBL_NO_HLOS_STUB` / `PBL_NO_MC_STUB` all
> hit line 355 identically — it is early, before those stub sites). The keymaster frontier the
> notes describe was a *different*, also-direct-entry state reached with extra temporary stubs;
> neither is the authentic chain. **Investigate `boot_config.c:227` on the PBL path instead.**
> The line-355 trace is kept below only as a record of the dead-end diagnosis.

The boot log ends `… elf_segs_hash_verify_entry … SBL1, Start → Error code 1000001 at
sbl1_mc.c Line 355`. Verified live that **all committed arena stubs apply** (e.g. the HLOS
stub at `0x08022dba` reads back its patch `03 e0 13 48`), so this is a genuine new wall, not a
missing stub. Line numbers are not execution order: line 355 is reached *after* the 1462/CPR
stubs.

Located with an **opt-in spin stub** (`qemu/msm8953.c`, env `PBL_SPIN_ERR`, applied via a new
`!ENV` "apply-only-when-set" convention in the arena-patch loop): patch the error-record
function entry `0x08022ce8` to Thumb `b .` (`fe e7`) so the monitor reads the frame intact.
At the freeze: `R01=0x163` (=355), `R02=0x01000001` (error code), `R00=0x08047888`
(→ `"sbl1_mc.c"`), `R14=0x08047877` (the caller). So the panicking site is `0x08047868`.

Disassembly (Thumb) of the function at `0x08047788`:
```
0x08047788  push {r4,r5,r6,lr}; sub sp,#0x78; mov r4,r0   ; r4 = arg0 (a context handle)
0x0804778e  cmp r4,#0 ; beq 0x8047868                     ; arg0 == NULL  -> error (line 355)
0x08047792  ldr r1,[r4,#0x30] ; cmp r1,#0 ; beq 0x8047868 ; [arg0+0x30] == NULL -> error
0x08047798  movs r2,#0x78 ; mov r0,sp ; bl 0x8041f78       ; (success path: build the struct)
…
0x08047868  ldr r0,…; movw r1,#0x163; ldr r2,…(=0x01000001); ldr r3,[r0]; adr r0,…"sbl1_mc.c"; blx r3
```
So **line 355 is a null-context guard, not a heap alloc**: the function requires both its arg0
(`r6` at the one caller `0x0804725a`: `mov r0,r6; bl 0x8047788`) and `[arg0+0x30]` to be
non-NULL. The `+0x30` sub-object is never populated — an upstream init did not build it (the
calls just before the site are `0x80465c0` and `0x8023e0c`). This is the same
unprovisioned-state class as the DDR/CPR/1462 walls: SBL1 expects a context/resource that the
idealised machine has not set up.

Spin-trapping the guard's entry `0x08047788` (env `PBL_SPIN_CTX`) shows **arg0 itself is
garbage: `r0 = r6 = 0x000001d3`** (the AArch32-SVC CPSR constant, i.e. an uninitialised/leaked
value — not NULL, not a pointer), with caller-return `R14=0x0804725f`. So it is the *context
handle*, not its `+0x30` field, that was never built. Tracing up: the one caller's enclosing
function `0x080471f4` takes the context as **its own arg0** (`0x080471f6 mov r6,r0`) and only
threads it down — so the bad `0x1d3` context originates **above** `0x080471f4`. **Next:**
walk one more frame up to find where this context pointer should be produced (a handle
lookup/alloc that the unprovisioned machine leaves unset), then either provide that resource
or, matching the committed-stub pattern, make the guard non-fatal so the cascade continues
toward the TZ handoff. The `PBL_SPIN_ERR`/`PBL_SPIN_CTX` opt-in spin stubs (`qemu/msm8953.c`)
are the reusable tool for this frame-by-frame trace.

## Harness scope and what "complete" means (2026-12-27)

A note for future sessions, so effort goes where it can pay off. The emulation harness is
**infrastructure** for the TZ attack-surface research, not the deliverable; the deliverable is
a vulnerability or a documented negative result, and there is still **no exploit**.

What the harness does now:

- **PBL → SBL1, both boot paths.** The BootROM authenticates SBL1 (modelled crypto engine)
  and jumps to `0x08008010` from the reset-config seeds *and* from the real device fuses
  (`--qfprom`), guarded by `harness/pbl_smoke.py`.
- **SBL1 early boot** runs through clocks/UART/SDCC into eMMC image reading, then stalls in
  the chunked-transfer loop. Root cause is now exact: the uninitialised device-geometry field
  `handle[0xdc]` (see the correction above), i.e. block-device *detection* the harness does not
  model — the one open harness gap that is actually workable.
- **`tz_lift`** runs the AArch64 EL3 body to the S-EL1 eret, continues into QSEE cold-init
  (`--into-qsee`), and drives every dispatch-table handler for the dynamic x20 audit
  (`--audit-dispatch`).

> [!danger]
> **Out of scope — do not attempt: a single end-to-end BootROM→SBL1→TZ emulation.** TZ runs
> at AArch64 EL3 and Unicorn 2.x cannot execute AArch64 EL3 (settled empirically in
> [[EL3 emulation strategy for MSM8953]]). No model or stub changes this; it is a property of the
> engine. The ARM32 PBL/SBL1 harness and the AArch64 `tz_lift` are therefore permanently two
> tracks — the most the ARM32 side can show is SBL1 *authenticating* `tz.mbn` and reaching the
> handoff. Closing this would mean replacing Unicorn with full-system QEMU AArch64, a different
> tool, not an extension of this one. "Harness complete" is bounded above by this wall.

The two harness tasks that *are* workable and still open: (1) model the SBL1 block-device
detection that fills `handle[0xdc]` so SBL1 boots through; (2) drive SMCs into QSEE *after*
cold-init (the current `--audit-dispatch` enters handlers cold — see its caveat).

## Live test candidates

> [!info]
> Everything below needs the handset. Nothing here has been attempted. Collected here so the
> device work can be done in one sitting rather than rediscovered piecemeal, and ordered so
> each test either confirms a static finding or kills it cheaply.

Ordered by value per unit of effort. Tests 1–3 are cheap and either confirm the foundation of
all the static work or invalidate it.

### 1. Confirm the SMC argument register — does the x20 model hold?

> [!question]
> Every static finding rests on `x20` being EL1's `x20` at trap time. It is inferred from
> three instructions (no handler assigns it; the restores read `[sp,#0xa0]`; the generic entry
> stub stored EL1's `x20` there), not observed. If this is wrong, the whole x20 analysis is
> void.

Method: kernel module that sets `x20` to a known scratch address, issues an SMC that TZ
answers, and checks whether the value TZ read came from that address. A one-shot confirmation
that makes the rest trustworthy.

> [!success]
> **Answered in emulation, no device needed.** `harness/tz_lift.py --dispatch <idx>` jumps
> to the dispatcher at `0x86501c20` with `x20` pointing at a sentinel-filled buffer and logs
> every access to it. The per-handler offsets recorded by the static `x20` audit are
> reproduced **in execution**:
>
> | dispatch index | handler | observed `[x20+N]` reads |
> | --- | --- | --- |
> | `0x19` | `0x86502398` | `+0x8`, `+0x0` |
> | `0x1d` | `0x86502420` | `+0xf8`, `+0x100`, `+0x8` |
> | `0x21` | `0x8650247c` | `+0x20`, `+0x18`, `+0x10`, `+0x8`, `+0x40` |
>
> These match the [[x20 audit: first pass]] table exactly. So TZ does dereference the
> caller-supplied `x20` at the documented offsets — the inference the whole analysis rests on
> is confirmed. (The lift runs at EL1 with EL3 faked; it proves the *dereference*, not the
> live doorbell/CPU gating, which is Test 2.)

### 2. Mailbox doorbell gate — is the primitive usable?

> [!danger]
> This decides whether [[A read-then-write primitive via a cross-CPU mailbox]] is a real
> arbitrary read-then-write or an unreachable intra-service mailbox.

Method: drive the EC `0x21` producer with `x20` pointing at known data, pinned to successive
CPUs, and observe whether `DAT_8650ebb8` gets populated. The gate is
`FUN_865000d4() + 1 == DAT_8650d0a9`; the question is whether one thread can arm
`DAT_8650d0a9` and then satisfy the producer on the right CPU, or whether it genuinely needs a
peer. If satisfiable, follow through the consumer at masked FID `0x04000000` and confirm
`[SP_EL0]` receives the value.

> [!success]
> **Static resolution (instruction-verified): the gate is same-core, so no peer CPU is
> required.** `FUN_865000d4` (`0x865000d4`) is `mrs x0, mpidr_el1; ubfx x1,x0,#0,#8;
> ubfx x0,x0,#8,#8; add x0,x1,x0,lsl#2` — a **stable per-core index** (`aff0 + (aff1<<2)`),
> constant for a given core across calls. In the producer `ec_21` the gate is
> `bl 0x865000d4; add x6,x0,#1; ldrb w12,[0x8650d0a9]; cmp x6,x12; b.ne skip` and the consumer
> arms `DAT_8650d0a9 = FUN_865000d4()+1`. Since the index is identical on repeat calls on one
> core, the core that arms (consumer, slot empty) also satisfies the producer (`cpuid+1 ==
> cpuid+1`): a single EL1 thread **pinned to one core** can run consumer → producer → consumer
> without a peer. The note's "needs a peer CPU" assumption is wrong.
>
> Remaining preconditions (so this stays a lead, not an exploit): EL1 execution to set `x20`
> and `SP_EL0`; the full consumer `FUN_86501b4c` reaches the mailbox branch only past a flag
> bit (`tbz w19,#0`) and a type check (`w26 & 0xf` in `[8,10]` at `0x86501bc4`), which must be
> satisfied; the slot sentinel (`DAT_8650ebb8 == 0xdeadbeef`) must hold for the first arm; and
> the three SMC selectors must be independently invocable. Next: confirm those consumer-branch
> conditions at instruction level, then (device) drive the sequence on a pinned core and watch
> `[SP_EL0]`.

> [!success]
> **Consumer branch now verified at instruction level — the chain is complete.** In the
> consumer dispatcher the selector is `and w9, [x20], #0x3f00ffff` and the mailbox branch is
> `cmp w9, #0x04000000` (`0x86501e28`). The sentinel is built inline
> (`mov w8,#-0x21530000; movk w8,#0xbeef` = `0xdeadbeef` at `0x86501e34`), which is why an
> immediate scan missed it. Then:
> - slot `== 0xdeadbeef` (empty): `bl 0x865000d4; add w25,w0,#1; strb w25,[0x8650d0a9]` — arm
>   doorbell to `cpuid+1` (`0x86501e48`);
> - slot `!= 0xdeadbeef` (filled): branch to `0x86502078` = `str x11, [x20]` — a **64-bit write**
>   of the slot (zero-extended from the 32-bit `ldr w11,[0x8650ebb8]`) to `[x20]`, and `x20 = x0
>   = SP_EL0`, the caller's address.
>
> So the whole three-step chain is proven from the binary: (1) consumer, masked FID
> `0x04000000`, slot empty → arm `cpuid+1`; (2) producer `ec_21` on the same core →
> `cpuid+1 == cpuid+1` → `[x20_p+8]` (32-bit, caller addr **A**) into the slot; (3) consumer,
> slot filled → `str` slot to `[SP_EL0]` (caller addr **B**). A and B are independent and
> caller-chosen; it is single-core. This is an **arbitrary 32-bit read → arbitrary 64-bit write
> of the result**, reachable by a single EL1 thread pinned to one core. The only unproven links
> left are device-level: (a) which SMC FID lands in `ec_21` (producer reachability), (b) the
> boot-time initial value of the `0x8650ebb8` slot (`0xdeadbeef` is the "empty" sentinel; needs
> confirming it starts there), and (c) nothing resets the slot to `0xdeadbeef` after a drain, so
> reading a *fresh* address twice may be one-shot until a reset path is found. These are the
> device tests, not static gaps.

### 3. Which handset is this, and is there a `hyp` partition?

> [!tip]
> Cheapest test in the list, and it settles the [[EL2 is architecturally unreachable]] note.

Method: read the GPT partition list. The codename decides which Firehose loader applies
([[Flash and delivery paths for MSM8953]]), and a `hyp` partition would force a revision of
the EL2 conclusion.

### 4. Runtime confirmation of `SCR_EL3`

Method: any TZ-exposed path that reports the EL3 `SCR_EL3` value, or boot-time tracing. The
static claim is that TZ writes `0xE00` and never sets `HCE`. Worth confirming on the live
device, since a single differing value would undermine the note.

### 5. Enumerate accepted SMC function IDs at runtime

Method: sweep masked FIDs and record which return a result versus `-1`. Gives the real,
device-accepted ABI rather than the static dispatch map, and may surface IDs the static map
misses.

### 6. EDL read/write round-trip

> [!warning]
> Brick risk. Do this only after 1–5, and on a sacrificial partition first.

Method per [[Flash and delivery paths for MSM8953]] phase 4: enter EDL 9008, load a Firehose
programmer for this exact device, print the GPT, read a known partition and compare it
byte-for-byte against the existing `/dev/mem` dump, then write and read back a non-critical
partition. The point is to prove Firehose genuinely writes eMMC rather than accepting XML and
returning misleading success.

> [!caution]
> Test 1 is the one to do first. It is the cheapest test on the list and it either validates
> or invalidates the assumption every other static finding rests on.

## Next steps

> [!success]
> **Emulation track (2026-12-27) — done and documented in
> [[EL3 emulation strategy for MSM8953]].** Settled empirically that Unicorn 2.x cannot
> execute AArch64 EL3 (`harness/el3_probe.py`); built the capstone helper `harness/mbn.py`
> and the userspace lift `harness/tz_lift.py`; downloaded and SHA-256-verified the stock
> images into `dumps/`; derived the SBL1→TZ handoff contract and full EL3 MMU/stack
> bring-up; and **confirmed the central `x20` finding in execution** (Live Test #1). Chosen
> dynamic path: QEMU **system** (spec written, not yet installable offline); the Unicorn
> lift is the offline stand-in. It now runs TZ's **entire EL3 cold init** to the `eret`
> handoff: the APCC poll at `0x0b1c0858` is a command/ack FSM, modelled as a latch
> (`tz_lift.py` `_on_apcs_cmd`); with `CurrentEL` faked to EL3 and SYS maintenance
> no-op'd, TZ completes MMU bring-up (`SCTLR_EL3=0x81005`) and `eret`s to the **S-EL1
> body (QSEE) at `0x86540000`** (`SPSR_EL3=0x1c5`, EL1h). The `0x86500000` segment is the
> EL3 monitor; `0x86540000` is secure-EL1. See [[EL3 emulation strategy for MSM8953]],
> "Full EL3 cold init to the S-EL1 handoff".
>
> **QSEE S-EL1 now boots in the lift (`tz_lift.py --into-qsee`).** Letting the eret
> proceed (it consumes `ELR_EL1`, mirrored to `0x86540000`) carries execution into the
> QSEE secure-EL1 body, which runs **~1.34M instructions** of cold init across
> `0x86540000..0x8658ad70` and settles at a `b .` park at `0x86577844`. One faithful
> addition was needed: `msr`-immediate PSTATE writes (`msr daifset/daifclr, #imm`) raise
> `UC_ERR_EXCEPTION` in Unicorn and are not caught by the register-form INS_MSR hook, so
> `_on_pstate` steps over them (interrupt-masking has nothing to affect in the lift). The
> `b .` is a wait/park; whether it is boot-complete-park (awaiting an SMC/interrupt the
> lift cannot deliver) or an error park is not yet determined. So the chain now
> demonstrably runs **PBL auth → (SBL1→TZ handoff contract) → EL3 cold init → QSEE S-EL1
> cold init**, the TZ side executing end to end in emulation.

- [ ] **Top open research direction — QSEE S-EL1 syscall audit.** The EL3 monitor dispatch
      table (`0x86500000`) is now exhausted (all benign). The richer, un-audited surface is the
      **secure-EL0 → QSEE syscall boundary**: the entry chain is mapped in
      [[QSEE S-EL1 syscall dispatch (the S-EL0 trusted-app boundary)]] (`VBAR_EL1=0x86541000` →
      sync `0x86541400` → svc_dispatch `0x86542200` → wrapper `0x86584d88` → dispatcher
      `0x86582c70`, syscall # in `x0`). The table is now enumerated: two bounds-checked jump
      tables (`0x865e9e80` ×11, `0x865e9ab8` ×121) giving **~73 real handlers**, each reading TA
      args from the `x19` block. The shared pointer gate `0x8658850c` is sound (region membership
      + `ptr+size` overflow check), so the classic unvalidated-pointer bug is mitigated at the
      common path. Residual audit targets: handlers that skip the gate, validate one field but
      deref another, size-mismatch, or TOCTOU.
      - [x] **Static taint pass + real-work callees — done.** No handler dereferences a TA value
        without gating; the ~25 gate-less handlers take scalars or validate 64-bit args in the
        callee (handle lookup `0x865863fc` / window bound `0x8657f974`). Two real-work callees
        re-checked (`0x865a3bc8` operates on the looked-up object; `0x865b76a0` is a `ret` stub).
      - [x] **Dynamic sweep — done (`tz_lift.py --audit-syscalls`).** Warms into the QSEE park,
        then enters the dispatcher per real selector (negative selectors) with a sentinel arg
        block. All **72** handlers read only scalar arg words; **none** follows a caller word as a
        pointer. See [[Dynamic cross-check: the `--audit-syscalls` sweep]]. Floor only: the parked
        gate rejects the sentinel before the copy bodies.
      - [x] **Size-mismatch class — closed.** All 84 `bl 0x8658850c` sites classified by `x1`
        (size) setter (`scratchpad/gatesize.py`): 52 pass a constant (fixed-struct validation),
        and every non-constant (caller-derived) size belongs to a validate-then-`return-error`
        handler that never copies. No handler gates a caller length then copies a different count.
        See [[The gate-size audit closes the size-mismatch class]].
      - [x] **TOCTOU + continuation-reread — closed.** The dispatcher's single caller
        (`0x8658501c`) sets the arg pointer to an S-EL1 stack buffer (`add x1, sp, #0x18`) that the
        wrapper fills via the copy loop `0x865422bc` (29 words from the saved S-EL0 context at
        `0x86602c9c`). So the arg block handlers read is an immutable S-EL1 snapshot: S-EL0 cannot
        swap a validated pointer before use, and a continuation re-reading `[x19+N]` re-reads the
        same word. See [[The arg block is an S-EL1 snapshot: TOCTOU and continuation-reread closed]].
      - [x] **Buffer-contents double-fetch — examined, clean.** Classified all 84 gate sites by
        their post-success path (`scratchpad/postgate.py`): the surface is overwhelmingly
        *validate-then-`return-error` stubs* (load an arg for the log, set a negative error code
        `-0x5f..-0x73`, branch to a shared log tail), and the handful of real handlers pass the
        **gate-validated pointer** to a sub-function rather than re-reading a length/type from the
        buffer. No handler was found that reads a size/count from a validated S-EL0 buffer twice
        and copies on the second read. (This QSEE build stubs most syscalls.)
      - [x] **Live current-task object — done.** `--audit-syscalls` now arms a synthetic task
        (`install_fake_task`) whose permitted window covers the sentinel span, so the gate
        `0x8658850c` accepts the sentinel pointer and gated handlers run their post-gate bodies.
        Armed result: 16 handlers dereference a caller arg as a pointer, **all read-only
        (`W=0`)** — no write-through a caller pointer; two (`0x8658370c`, `0x86583750`) run
        44-word read-in loops. The floor caveat in the attack map is lifted.
- [~] Audit every handler that touches `[x20 + N]` for anything beyond
      compare-and-write-constant. **Dynamic whole-table pass done** (`tz_lift.py
      --audit-dispatch`, see
      [[x20 audit: dynamic whole-table cross-check (`--audit-dispatch`, 2026-12-27)]]): only
      `0x06`/`0x07`/`0x0b` follow the caller pointer, all reads, none
      writing through it; `0x0b`'s copy is a fixed `0x210` behind a gate. The flagged handlers
      were then read statically (see "Static follow-up on the flagged handlers"): all bounded
      or benign (`0x86505000` clamps to `min(len,cap)`; `0x21`/`0x2a` store caller values into
      TZ objects; `0x2a`'s indirect call is through a TZ global). The deferred use of those
      stored values is now traced too (see the per-core staging-buffer item below): benign.
- [x] **TZ lead resolved (benign) — the per-core SMC staging buffer.** Handlers `0x21`/`0x0b`/
      `0x2a` persist caller data into `0x8650d700 + cpu*0x210`; the consumer trace (see "Static
      follow-up on the flagged handlers") shows every reader either returns a staged word to the
      caller or branches on the `+0x208` tag — none dereferences a staged value. The one
      high-privilege consumer (`0x86502b28`, the `TTBR*_EL1`/`TCR`/`SCTLR` context-restore) draws
      only from EL3's own register-bank save; no handler writes caller data to those offsets.
      Cross-call surface closed.
- [x] **Workable harness task 1 (the `0x08041f3e` hang) — fixed.** It was UART console output,
      not block-device geometry: `0x078af000` is BLSP1_UART1 MMIO, zero-backed by the harness, so
      the TX-FIFO-geometry register `+0xdc` read as 0 (see the correction and
      [[UART model: SBL1's console write no longer hangs]]). `harness/pbl/uart.py` models the TX
      path; SBL1 now runs ~530k instructions past the wall, drains 1110 console bytes, and parks
      at `0x002244dc` (next frontier below). SBL1 runs need `--max-map 0` (its memory init touches
      >256 pages).
- [x] **SBL1 — SPMI PMIC-arbiter model built (`harness/pbl/spmi.py`); bus-busy wall cleared.** The
      arbiter STATUS registers (channel block `+0x8` in the chnls/obsrvr regions, bit0 = DONE) are
      seeded to DONE, so SBL1's pre-issue check and completion poll both pass; the 8× `SPMI bus
      busy` retries are gone and `pbl_smoke.py` still reaches the SBL1 entry on both paths. Full
      trace and register map in [[SPMI PMIC-arbiter investigation]].
- [ ] **SBL1 next frontier — a failed PMIC resource-table lookup (not the type map).** With the
      arbiter satisfied, `pm_device_init` does 7 fixed `RDATA0` reads then spins in a resource-table
      lookup `0x0803c760` (`table[r1+r0*12]`) that returns `0xffffffff` (not-found) and aborts at
      `boot_error_handler.c:555` (`Error code 8`). An A/B test proved the error is **not** gated on
      the peripheral ID block (nonzero RDATA0 changes nothing), so the earlier "peripheral-type map"
      framing was wrong — the trigger is an unpopulated resource-ID table `0x0806cf28` (all
      `0xffffffff`). That table is filled by the PMIC peripheral driver *probe*, which runs only
      for peripherals the SPMI enumeration finds present — so a PM8953 type/subtype map is needed
      after all, but *indirectly* (valid descriptor → driver probes → registers resource id). Next
      step: model the PM8953 peripheral(s) whose probe writes `< 0xe` into `0x0806cf28[0..1]`.
      Device-specific and non-trivial; see [[SPMI PMIC-arbiter investigation]]. Old framing kept
      for context:
      - [x] **Refined (`2026-12-28`): the wall is a single missing entry, and it is not an SPMI
        timeout.** The completion poll `0x0804e55c` succeeds on every call (STATUS DONE) — the
        "bus busy → code 8" framing is disproven. The resource-id table `0x0806cf28` is in fact
        populated for ids `1..6` (`= 2*id`) by the registration loop `0x080419c0` (write at
        `0x08041a80`); only `table[0]` is left `0xffffffff`, so `0x0803e46c(id=0)` fails translate
        (`0x16` → `0xe`) and that is what `boot_error_handler.c:555` reports as code 8. See
        [[Corrected: `Error code 8` is not an SPMI bus timeout — it is a missing resource-id (`2026-12-28`)]].
      - [x] **code 8 is SBL1's *generic* abort — and neither the resource table nor config is the
        cause (`2026-12-28`).** An A/B (seed id 0 → table fully `{0,2,4,6,8,0xa,0xc}`) still parks at
        code 8, so the resource gap is a red herring. A config-handle lead was also chased and
        **disproven** (the `/boot/pmic` open returns a valid handle `0xffffffff`; the DALConfig store
        is embedded and intact). The reliable abort path (harness last-40 PCs at a capped run) is a
        check in the `0x08007xxx` PMIC-init cluster returning `0` → abort thunk `0x08006364` →
        `0x08006a94` → stub `0x0801b3f0` → `boot_error_handler.c:555`. SPMI/PMIC register layer,
        APID enum, resource-id and config all work; the boot dies on a specific, not-yet-identified
        check in `pm_device_init`. The check is now pinned: `0x080071e4` returns 0 (→abort) when
        `[struct+0xc] & 3 == 0` — a flag field's low 2 bits clear. **Next step (off-device): trace
        the `struct` arg into `0x080071e4` and find what should set `[struct+0xc]` low bits.**
        See [[code 8 is SBL1's generic abort code; the failing check is still in the PMIC-init cluster (`2026-12-28`)]].
- [~] **(superseded) model the SPMI PMIC arbiter (and PM8953 behind it).** The
      `0x002244dc` self-loop is SBL1's `boot_error_handler` (`boot_error_handler.c:555`, error
      code 8), reached because `pm_device_init` logs `SPMI Fatal: SPMI bus busy` ×8 then aborts
      (see the UART boot-log success block). See [[SPMI PMIC-arbiter investigation]] for the full
      trace. What is pinned (all dynamic, `--max-map 0` run to the park):
      - SBL1's arbiter base is a **unified `0x02000000`** (DT `spmi@200f000`; regions reached as
        `+0xa000` cnfg, `+0x400000` chnls, `+0xc00000` obsrvr).
      - The transaction wait `0x0804e55c` decodes a STATUS register with bits **DONE=0, FAILURE=1,
        DENIED=2, DROPPED=3**; its timeout fallthrough returns **error code 8** = "bus busy"
        (checks `0x0200a028` bit0 on the way: set→code 2, clear→code 8).
      - The channel-busy poll `0x08017c6c` reads `0x02c0_8008`-stride-`0x8000` and treats bit0
        **clear** as idle — zero-backed memory already passes it.
      - The busy path captures diagnostics (`0x08017db4`: reads `0x0200b000`, `0x0200a02c`,
        `0x0200a028`, 8× — once per retry) via a thunk at `0x0802de00`, through the SPMI error
        reporter `0x08018a40` (next to the `SPMI Fatal:` strings).
      - **Blocker:** the actual transaction/decision code runs from **runtime-relocated RAM
        (`0x0806cxxx`)** that the error path scrubs to zero before the park, and `0x0804e55c`'s
        STATUS read never fired in the captured window — so the exact busy register/bit for *this*
        `pm_device_init` path is not yet pinned. It must be captured live (hook first-exec in
        `0x0806c000..0x0806d000` and dump the RAM code then), not statically or at the park.
      - Even once the arbiter is modelled, `pm_device_init` then reads **PM8953 PMIC** registers
        (chip id/revision, straps, regulator config) whose values steer the boot — a large
        device-specific surface. A guessed STATUS/response value is forbidden (no-ducktaping); the
        model needs the live RAM trace first. This is a genuine multi-session, multi-peripheral
        effort (arbiter + PM8953), not a quick model.
- [x] **Workable harness task 2 (done):** exercise handlers *after* EL3 cold-init.
      `tz_lift.py --audit-dispatch-warm` runs cold-init to the S-EL1 handoff before each
      handler; result matches the cold sweep and still shows no write through a caller
      pointer with gated paths reachable. (A fuller version would also set up a NS→EL3 SMC
      trap frame rather than entering the dispatcher directly.)
- [x] **Lead from the fuse trace — downgraded:** the 256-bit fuse secret's destination is
      pinned at `0x08002c38`–`0x08002c58` (on-chip boot SRAM, reused by later stages), so it is
      unlikely to survive to a Firehose/EDL peek; disclosure via peek is improbable (not proven
      on-device). Only remaining angle: what the PBL feeds the secret into (crypto boot key?).
      See [[What the PBL actually reads from the fuses (consumption trace, 2026-12-27)]].
- [x] Resolve the two 64→32 truncation sites at `0x865025d0` / `0x865025e8` — **done**: `0x2f`
      is a cache-size getter (`CCSIDR_EL1`; caller arg is an L1/L2 selector), `0x30` returns the
      constant `0x3000`; the `ubfx` only zero-extends a small value into the return slot. Benign,
      nothing feeds a later range check. See "Static follow-up on the flagged handlers".
- [x] Confirm which handset this is — **sakura** (Redmi 6 Pro); stock images in `dumps/`
      hash byte-identical to the recorded values.
- [ ] Confirm EDL works on the exact handset and read back a partition byte-for-byte against
      the existing `/dev/mem` dump.
- [~] Explain why branches at `0x117388` fall through in the harness (unicorn-version
      behaviour?) — every run past init dies there; see [[PBL emulation harness: first runs]].
      Narrowed: the AArch64 probe shows Unicorn's guest MMU-enable throws `UC_ERR_EXCEPTION`
      at both EL1 and EL3 even for an identity map, so the system MMU is not usable — a
      cross-ISA data point consistent with a page-table-related cause.
- [ ] Locate the packet RX/dispatch site (`0x106174`, `0x1061c4`, `0x10a070`) and pick the
      EDL boot-mode value from `0x105fb8`'s Sahara responses.
