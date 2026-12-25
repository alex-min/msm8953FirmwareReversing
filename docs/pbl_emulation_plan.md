# PBL emulation plan for MSM8953

~research #android #msm8953 #pbl #edl #sahara #emulation

> [!abstract]
> A plan to run the Qualcomm PBL (BootROM) of an MSM8953 under emulation so that
> EDL/Sahara-path bugs can be exercised **without a device**. This note is the harness
> spec: memory map, reset contract, and the Sahara module map recovered so far from
> `msm8953.bootrom.bin`.
>
> **No exploit exists.** Nothing here has been run — every statement is static analysis of
> the dump unless marked as inference.

> [!info]
> Companion to [[Flash and delivery paths for MSM8953]], which answers the delivery side
> (can a modified image be written/booted). This note answers the *execution* side
> (can the code that decides EDL vs. normal boot be run off-device).

## Why emulate at all

> [!summary]
> The PBL is the only code on the device that decides "normal boot" vs. "EDL/Sahara", and
> it is the code that the public CVE-2026-25262-class bugs target. It cannot be reached
> from Linux, cannot be attached to with a debugger, and poking it live risks a brick.
> Emulation is the only way to iterate on it safely.

Scope decision (agreed earlier): **EDL/Sahara path only**, not full boot. Full boot would
require modelling DDR training, eMMC, and PMIC — none of which the Sahara path needs.

Tooling decision: **Unicorn first**, not QEMU. QEMU has no upstream Qualcomm SoC model
that would match this memory map, so a custom machine would have to be written either way.
HALucinator-style host-memory modelling and a custom QEMU machine remain upgrade paths if
the Unicorn harness runs out of road.

## Source artifact

| Property | Value |
| --- | --- |
| File | `dumps/msm8953.bootrom.bin` (gitignored — see [[Local-only files (never commit)]] in `AGENTS.md`) |
| SHA-256 | `ee1a713ce81997e8351f407174929b336468a6d1cd4058b06585b4abb605cbe7` |
| Size | 98 226 bytes (`0x17fb2`) |
| Arch / state | AArch32, ARM (not Thumb) at the entry points examined |
| Load base | `0x00100000` |
| Strings | `./apps/pbl_sahara.c`, `./apps/pbl_auth.c`, `./apps/pbl_flash.c`, `./apps/pbl_flash_sdcc.c`, `./shared/pbl_elf_loader.c`, `SHA1`, `SHA256`, `CRASH_DUMP` |

> [!caution]
> **Provenance of this dump has never been confirmed** — own EDL peek vs. a download.
> If it is not a genuine read of this device's BootROM, everything below is speculative.
> Ask before relying on it.

### Load base evidence

- The dump begins with a standard ARM vector table whose reset entry is
  `ldr pc, [pc, #0x30c]` at VA `0x0`, whose literal at offset `0x314` is `0x00100094` —
  i.e. the vector at `0x0` jumps into the image's own reset code.
- Reset code sets `VBAR = 0x00100000` (`mcr p15,0,r0,c12,c0,0` at `0x1000b0`).

> [!tip]
> Both are consistent only if the **same bytes are visible at `0x00000000` and
> `0x00100000`** (MSM8937-style ROM mirror). Treat "identical mirror" as
> inference from those two facts, not as a read of the SoC's address map.

- ROM window size is *probably* exactly `0x18000` (96 KiB): the dump ends at `0x17fb2`,
  78 bytes short of `0x18000`, and the code references addresses just past the end
  (`0x00118200`, `0x00118700`) that look like the next region rather than more ROM.

## Memory map for the harness

> [!summary]
> What Unicorn has to `mem_map` before the first instruction. "Evidence" says why each
> region exists; unmarked rows are required because the code literally addresses them.

| Region | Size | Kind | Why |
| --- | --- | --- | --- |
| `0x00000000` | `0x18000` | ROM, read/execute | Reset vector fetch (see above) |
| `0x00100000` | `0x18000` | ROM, read/execute | Primary mapping; `VBAR = 0x100000`; all code |
| `0x00118000` | `0x10000` | RAM, read/write | Region literals `0x00118100`–`0x00118700` and `0x00120100`–`0x00128100` appear as 0x100-stride slot addresses; `mov r?, #0x118000` / `#0x128000` exist as immediates |
| `0x00200000` | `0x200000` | RAM, read/write | Stack `0x00205400`, globals `0x00205400`–`0x0020963c`, jump slot `0x00210000`, PBL context struct `0x0021863c` |
| `0x004ab000` | `0x1000` | MMIO | Written by the `0x105910` path (`sub r0, r0, #0xc60000` from `0x0110b000`) |
| `0x0073a000` | `0x1000` | MMIO | 8-core register block — offsets `0x310+4*core`, `0x390`, `0x394` |
| `0x007ff1ff` | — | constant, not memory | Mask operand only (`and r1, r1, r2` at `0x105934`) |
| `0x000a2000` | `0x8000` | MMIO | Boot-config block: `0x000a2090`, `0x000a601c`, `0x000a602c`, `0x000a6060`, `0x000a606c` |
| `0x00800000`, `0x00f00000`, `0x40000000`, `0x80000000` | — | constants | `MOV`-immediate operands (sizes/flags), not addresses to map |
| `0x01000000`, `0x01100000`, `0x01840000`, `0x0193f000` | `0x1000` each (or larger) | MMIO | e.g. `0x0110b000` read/modified at `0x105928`; `0x0193d000+0x100` read at `0x105304` |
| `0x01940000` | `0x1000` | MMIO | **Warm-boot cookie** read first thing at reset (`0x1000b8`) |
| `0x0b01xxxx`, `0x0b11xxxx`, `0x0b12xxxx`, `0x0b1dxxxx` | page each | MMIO | Literal-pool inventory; classification unknown |
| `0x0700c000`, `0x070f88xx`, `0x070fc000` | page each | MMIO | Literal-pool inventory; clock-ish, unconfirmed |
| `0x08003000`–`0x08005000` | `0x2000` | RAM or shared SRAM | Heavy data-structure usage (`0x080034b0` ×19, `0x080037a8` ×21, `0x080033e8`, `0x08003438`, `0x080040c8`, `0x08005000`) — treated as a buffer/struct area |

> [!danger]
> **The `0x00210000` problem.** The cold path ends with `ldr pc, [0x00210000]` — a jump
> to the *word stored at* `0x00210000`. No code in the image ever writes `0x00210000`
> (only one xref, the `ldr pc` itself), so at reset that word must come from hardware.
> The only self-consistent value is `0x001100a4` — the ROM word at `0x00110000` is a
> function pointer to `0x001100a4`, which is exactly the stage-2 entry the *other* path
> calls. So the harness must either
> (a) map `0x00200000` as RAM and **pre-store `0x001100a4` at `0x00210000`**, or
> (b) take the other boot path (see below), which never reads `0x00210000`.
> This is unresolved as a statement about real hardware; it is a solved problem for the
> harness.

## Reset path, decoded

> [!summary]
> Full cold-reset sequence, read straight from the dump (`0x100094`–`0x1001a8`).
> This is the entry contract for the emulator.

```asm
0x100094  mcr p15,0,r0,c13,c0,2        ; TPIDRPRW
0x100098  mcr p15,0,r1,c13,c0,4        ; TPIDRURO
0x10009c  mrc p15,0,r0,c0,c0,5         ; MPIDR
0x1000a0  and r0, r0, #0xf
0x1000a4  cmp r0, #0
0x1000a8  bne 0x100290                 ; secondary core -> hang (b .)
0x1000ac  mov r0, #0x100000
0x1000b0  mcr p15,0,r0,c12,c0,0        ; VBAR = 0x00100000
0x1000b4  mov r1, #0x1940000
0x1000b8  ldr r0, [r1]                 ; warm-boot cookie
0x1000bc  tst r0, #1
0x1000c0  beq 0x1000dc                 ; bit0 clear -> cold path
0x1000c4  bic r0, r0, #1
0x1000c8  str r0, [r1]                 ; consume cookie
0x1000cc  bic r0, r0, #2
0x1000d0  ldr r1, =0x00100040
0x1000d4  mcr p15,0,r1,c12,c0,0        ; VBAR -> fail-safe hang table
0x1000d8  bx r0                        ; WARM BOOT: jump to cookie & ~3
0x1000dc  ldr r0, =0x000a606c
0x1000e0  ldr r1, [r0]
0x1000e4  ldr r2, =0xffffffff
0x1000e8  and r1, r1, r2               ; read-modify-write that changes nothing
0x1000ec  str r1, [r0]
0x1000f0  ldr r0, =0x000a2090
0x1000f4  ldr r1, [r0]
0x1000f8  tst r1, #1
0x1000fc  bne 0x100258                 ; set -> zero regs, sp=0, hang
0x100100  ldr r0, =0x00205400
0x100104  msr cpsr_c, #0xd3   ; SVC: sp = 0x00205400
0x10010c  msr cpsr_c, #0xdb   ; UND: sp = 0x00205400
0x100114  msr cpsr_c, #0xd7   ; ABT: sp = 0x00205400
0x10011c  msr cpsr_c, #0xd3
0x100120..0x100144  mov r3..fp, #0      ; r3-r11 cleared
0x100148..0x10017c  nop  x15
0x100188  ldr r0, =0x000a602c
0x10018c  ldr r1, [r0]
0x100190  tst r1, #0x20
0x100194  bne 0x1001a4                 ; bit5 SET  -> full-init path
0x100198  ldr r0, =0x00100060          ; bit5 CLEAR
0x10019c  bl  0x1002e4                 ;   VBAR -> fail-safe hang table
0x1001a0  ldr pc, [pc, #0x18c]         ;   *0x00210000  <-- the mystery jump
0x1001a4  ldr r0, =0x00105910
0x1001a8  bx  r0                       ; full-init path
```

Three vector tables exist, all inside the image:

| Table | VBAR value | Contents |
| --- | --- | --- |
| `0x00100000` | set at `0x1000b0` | Real table: reset → `0x100090`, undef → `0x1001cc`, prefetch → `0x1001e0`, data → `0x1001f4`, reserved → `0x100208`, IRQ → `0x10021c`, FIQ → `0x100230`, + `0x100244` |
| `0x00100040` | set on warm-boot | All 8 entries `b .` (fail-safe hang) |
| `0x00100060` | set on the bit5-clear path | All 8 entries `b .` (fail-safe hang) |

> [!tip]
> Consequence for the harness: **an exception taken during emulation silently hangs**
> rather than faulting informatively. Hook `0x100244`, `0x100258`, `0x100290` and the
> three tables' self-loops as "dead" markers so a stall is diagnosed instead of guessed.

## Reset-time register contract

> [!summary]
> Exact values the harness must return on the first reads, and what happens otherwise.
> This is the whole of the "which reads must return which flag values" question.

| Address | Bits | Required | Else |
| --- | --- | --- | --- |
| `0x01940000` | 0 | `0` | Non-zero = warm boot: clears bit0/bit1, sets `VBAR=0x100040`, `bx (value & ~3)` — jumps to an address you did not choose |
| `0x000a2090` | 0 | `0` | Set → `0x100258`: registers zeroed, `sp = 0`, hang |
| `0x000a602c` | 5 | `1` | Clear → `ldr pc,[0x00210000]` (needs the pre-stored word) |
| `0x000a602c` | 3:1 | boot mode `0`–`7` | Selected value is read as `ubfx r4,r0,#1,#3` at `0x1052b8` and asserted `< 8`; also selects Sahara response `0x15` vs `0x0d` in `FUN_00105fb8` |
| `0x000a602c` | 7:6 | index `0`–`3` | Read at `0x10399c`, passed to `FUN_00116564` which must return non-zero (assert at `0x1039c4`) |
| `0x000a602c` | 8 | — | Consumed only when the index in bits 7:6 is 2 or 3 (`0x10b944`) |
| `0x000a601c` | 3 | see below | Gates whether the boot-mode field or `0x000a606c` bit15 is authoritative (`0x1052ac`) |
| `0x000a606c` | 15 | — | If `0x000a601c` bit3 is clear and this is set → mode field forced to `3` (`0x1052f4`) |
| `0x000a6060` | — | written | `*(0x000a6060) = 1` when the bit15 branch is taken |
| MPIDR | 3:0 | `0` | Non-zero → `0x100290` hang (only core 0 runs) |

> [!question]
> **Which boot-mode value (bits 3:1 of `0x000a602c`) corresponds to EDL?** Not yet known.
> The two observed outcomes are Sahara responses `0x0d` and `0x15`, selected by that
> field in `FUN_00105fb8`. This is the single most important value to pin down next.

> [!caution]
> The `0x1000e0` read-modify-write of `0x000a606c` with mask `0xffffffff` changes
> nothing. Either the mask is a placeholder for a value the compiler could not constant
> fold, or the dump differs from the shipping code. Do not build an assumption on it.

## Boot-configuration register block `0x000a6000`

Recovered field usage (all observed):

| Offset | Field | Use |
| --- | --- | --- |
| `+0x10` | `*(0x000a6010) & 0x1f` | read at `0x105270` |
| `+0x1c` | `*(0x000a601c)` bit 3 | boot-path gate at `0x1052ac` |
| `+0x2c` | `0x000a602c` | boot mode bits 3:1, path bit 5, index bits 7:6, extra bit 8 |
| `+0x30 + 4*n` | `*(0x000a6030 + 4*n)` bit 5 | per-index flag at `0x10b924`, `n` from the caller |
| `+0x60` | `0x000a6060` | written `1` on one branch |
| `+0x6c` | `0x000a606c` | bit 15 selects a forced mode of `3` |

## The `0x00105910` full-init path

Taken when `0x000a602c` bit 5 is set. Observed sequence:

1. `r0 = *0x00110000` → `blx r0` → calls **`0x001100a4`** (stage-2 entry: pushes
   `{r4,lr}`, calls `**0x00110400` (= `0x00110524`), then `bl 0x110004` which is the
   MMU/cache-disable sequence, returns `1`). Return `0` → `0x100258` hang.
2. `*(0x0110b000) = (*(0x0110b000) & 0x007ff1ff) | 0x800` (`0x105928`–`0x10593c`)
3. `*(0x0110b000 - 0xc60000) = 1`, i.e. `*(0x004ab000) = 1` (`0x105940`–`0x10594c`)
4. `bl 0x103ddc`, `bl 0x10f21c`
5. `bl 0x1059e0` = **`pbl_ram_init`** (source string `./apps/pbl_ram_init.c`, lines
   `0xaa` / `0xb1`): copies the ROM template at `0x0010d608` into the RAM struct at
   `0x0021863c`, then a second call with length `0x78`
6. `bl 0x10f2b0`
7. Stores the result at `0x0021863c + 0x58`
8. Walks the init-callback table at `0x0010ce0c` (21 words, interleaved non-NULL/NULL),
   calling each non-NULL entry with `r0 = 0`:
   `0x108c8c, 0x10398c, 0x103694, 0x105a84, 0x103b38, 0x10527c, 0x103c5c, 0x10306c,
   0x105af0, 0x104130, 0x103d94, 0x103694`

> [!tip]
> `0x10527c` in that table is the function that reads `0x000a601c` / `0x000a602c` /
> `0x000a606c` and `0x0193d000+0x100` — i.e. **boot-strap interpretation runs as an init
> callback, after reset**. So the register contract above can be extended by whatever
> those callbacks read.

## Sahara module map

Source file `./apps/pbl_sahara.c` (string addresses `0x105d04`, `0x105d74`, `0x105e70`,
`0x106110`, `0x106158`, `0x1061b0`).

### RAM context struct

`FUN_00105260` (`0x105260`) is a one-instruction getter: `ldr r0, [pc] ; = 0x0021863c`.
So **`0x0021863c` is the PBL context struct** — every `FUN_00105260()` call in the Sahara
code returns it. It is populated from the ROM template at `0x0010d608` by `pbl_ram_init`.

ROM template (`0x10d608`, `0x78` bytes) as recovered:

```
0x10d608  0x00000015   0x00000001   0x080033e8   0x00000000
0x10d618  0x00020000
0x10d61c  0x105d18  0x105dbc  0x105d94  0x105dac  0x105de8  0x105d8c
0x10d634  0x106144  0x10616c  0x105e90  0x105fb0  0x10613c  0x106140
0x10d64c  0x106170  0x00020000  0x106174  0x10a070  0x105df8
0x10d660  0x105cbc  0x00020000
0x10d668  0x00000024  0x08003000  0x00000000  0x08003010  0x08003048
```

> [!caution]
> Reading `0x10d61c`–`0x10d65c` as one flat "handler table" is **an interpretation**.
> The `0x00020000` words at `0x10d650`/`0x10d664` do not fit a pure pointer array, so
> the structure is more likely pointer arrays separated by size fields (`0x20000` = 128 KiB
> buffer sizes, `0x08003000`/`0x080033e8`/`0x08005000` buffer pointers). Verify before
> treating any index as "command N's handler".

### Functions in the Sahara range

| Address | Role (observed) |
| --- | --- |
| `0x105260` | `get_ctx()` → `0x0021863c` |
| `0x10527c` | boot-strap reader (init callback, see above) |
| `0x105cbc` | packet validator: `FUN_00103320(param+4, *(param+0x38)+0x14, *(param+0x3c))`; `FUN_00103320` is in `./apps/pbl_auth.c` (SHA context setup + `FUN_0010a5c0` verify). Refs: `0x105cc8`, `0x10d660` |
| `0x105d18` | init-once: asserts `./apps/pbl_sahara.c:0xde`, indirect call through `**(DAT_00105d88+4)`, sets a flag to 1 on success |
| `0x105e90` | `switch (cmd)` on `param_1` with cases `0,1,2,3,6,7` → returns a buffer pointer and a length (`0`, `4`, `0x18`, `0x60`, `0x100`, `4`); cases 1/2/3 go through `pbl_auth.c` helpers (`0x1032b4`, `0x1031e4`, `0x103148`) |
| `0x105fb8` | state machine: null-checks `param_1` and `*(param_1+0x28)`; indirect call via `*DAT_00106124`; `*(param_1+0x40) = DAT_00106128`; writes `*(ctx+0x2cc)`/`+0x2dc = 0x294`; reads boot mode `(*(0x000a602c) & 0xf) >> 1` and asserts `<= 7`; on `ctx+0x30 == 1/2` picks response `0x15` or `0x0d`; writes `**(param_1+0x28) = 10` |
| `0x106174`, `0x1061c4` | further Sahara entry points (not yet decompiled) |
| `0x117104` | called by `0x105d18`; must return non-zero or assert fires |

### Dispatch

`0x001035bc` is a dispatcher over the RAM struct: sets `ctx+0x34 = 1`, normalises `ctx+4`
between `0x81` and `3`, walks a 16-entry table at `0x0010ce5c`
(`0x103d94, 0x103694, 0x105a84, 0x103b38, 0x103c5c, 0x10306c, 0x105af0, 0x104130` +
NULLs), then `blx *(ctx+0x24)` with `r0 = *(ctx+8)` and `b .` (hang) — a **handoff**.
Its only caller is `0x103f7c`, inside a function that also reads `*(0x08005000)` and
`ctx+0x38`.

> [!question]
> **Where do host packets enter?** The packet *validator* (`0x105cbc`) and *responses*
> (`0x0d`/`0x15`) are located, but the RX path — the code that pulls bytes off USB/UART
> and indexes the handler table — has not been found. No literal in the image names the
> handler table directly (`0x10d61c` has zero xrefs); it is reached only through the RAM
> copy at `0x0021863c + 0x14`. Finding the `ldr rt,[rn,#0x14]` + `blx` site is the next
> concrete step.

## Open questions

- [ ] Provenance of `msm8953.bootrom.bin` — own dump or download? (asked, unanswered)
- [ ] Which boot-mode value in `0x000a602c[3:1]` selects EDL/Sahara vs. normal boot.
- [ ] What the bit5-clear path really is — hardware alias at `0x00210000`, or a path only
      reachable after a previous pass initialised RAM.
- [ ] Whether `0x00118000`/`0x00128000` are SRAM (in-image window) or another mapping.
- [ ] What `0x08003000`–`0x08005000` is — DDR, shared SRAM, or MMIO.
- [ ] Which addresses in the `0x0b01/0x0b11/0x0b12/0x0b1d` and `0x0700/0x070f` blocks are
      MMIO (no SVD for MSM8953; needs manual range sorting).
- [ ] The EDL trigger mechanism: the public magic words `0x322A4F99` / `0xC67E4350` /
      `0x77777777` do **not** appear in this dump, so the family-specific trigger must be
      found in code.

## Next steps

- [ ] Pin down the packet RX path (search for indexed loads from `ctx+0x14`).
- [ ] Decompile `0x106174` / `0x1061c4` and the `0x10a070` handler.
- [ ] Decide the boot-mode value for EDL by correlating `FUN_00105fb8`'s `0x0d`/`0x15`
      responses with the Sahara protocol.
- [ ] Write the Unicorn harness against the register contract above; first milestone is
      reaching `pbl_ram_init` (`0x1059e0`) without a hang.
- [ ] Second milestone: reach `0x105cbc` (packet validator) with a synthetic packet.

> [!danger]
> This is a *static* plan. No code has been executed, no packet has been sent, and no
> vulnerability has been demonstrated. Do not upgrade any row above to "bug" without
> evidence from a run.
