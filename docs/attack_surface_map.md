# Static attack surface map for tz.mbn

~analysis #trustzone #msm8953 #ghidra

> [!abstract]
> Read-only static analysis of the 1,531,776-byte ELF64 AArch64 `tz.mbn`. No Ghidra or
> GhidraMCP bridge was used — done with binutils, capstone and raw file reads.
> Virtual addresses below are image VAs; the first executable LOAD maps VA `0x86500000` to
> file offset `0x3000`.

> [!info]
> Parent note: [[MSM8953 TrustZone EL3 research]]. Two findings in this map were later
> corrected or killed by decompilation — see [[EC decoding is wrong here]] and
> [[Candidate 1 was a false positive]].

## EL3 exception and SMC dispatch

The handler at `0x86501c20` masks the exception value to 32 bits and performs
`ldr x14,[table,index,lsl #3]`, with table VA `0x86508350` (file offset `0xb350`). Entries
`0x00`–`0x38` are valid; `0x39` is a `0xdeaddead` sentinel and the following bytes are not
jump-table entries.

> [!tip]
> Re-derived independently and confirmed: **49 unique handler targets**, not 57. Eight
> indices share the default handler at `0x86501dc0`.

| Index | Target | Index | Target |
| --- | --- | --- | --- |
| `00` | `8650208c` | `01` | `865020d0` |
| `02` | `865020f0` | `03` | `86502104` |
| `04` | `86502124` | `05` | `86502134` |
| `06` | `8650213c` | `07` | `86502144` |
| `08` | `86502150` | `09` | `8650215c` |
| `0a` | `8650219c` | `0b` | `865021c4` |
| `0c` | `86502220` | `0d` | `86502240` |
| `0e` | `8650224c` | `0f` | `86501dc0` |
| `10` | `865022f0` | `11` | `86502310` |
| `12` | `86502324` | `13` | `86502330` |
| `14` | `8650233c` | `15` | `86502348` |
| `16` | `86502360` | `17` | `86502368` |
| `18` | `86502388` | `19` | `86502398` |
| `1a` | `86502404` | `1b` | `86502410` |
| `1c` | `86502418` | `1d` | `86502420` |
| `1e` | `86501dc0` | `1f` | `86501dc0` |
| `20` | `86502470` | `21` | `8650247c` |
| `22` | `865024f4` | `23` | `86501dc0` |
| `24` | `86502500` | `25` | `86502508` |
| `26` | `86502514` | `27` | `8650252c` |
| `28` | `86502540` | `29` | `86502548` |
| `2a` | `8650257c` | `2b` | `86502588` |
| `2c` | `86501c50` | `2d` | `86501c50` |
| `2e` | `865025c8` | `2f` | `865025d0` |
| `30` | `865025e8` | `31` | `86502600` |
| `32` | `86502610` | `33` | `86501dc0` |
| `34` | `86502620` | `35` | `86501dc0` |
| `36` | `86501dc0` | `37` | `86501dc0` |
| `38` | `86502668` | `39` | `0xdeaddead` sentinel |

### EC decoding is wrong here

> [!warning]
> **Correction.** This map originally read index `0x17` as "SMC from AArch64 lower EL",
> `0x18` as SMC from AArch32, and `0x2a` as HVC. All three are wrong. The common handler at
> `0x865012d0` computes `EC = (ESR_EL3 >> 26) & 0x3f`, so against the AArch64 ESR table:
>
> - `0x11` SMC from AArch32 lower EL
> - `0x12` **SMC from AArch64 lower EL**
> - `0x17` Permission fault from lower EL, AArch64
> - `0x18` Instruction Abort from lower EL, other (translation)
> - `0x2a` System register access from EL2, AArch64
> - `0x2c` Data Abort from EL1, AArch64 (translation)
>
> So the real SMC handlers are `0x86502310` and `0x86502324`, not `0x86502368`/`0x86502388`.

### SMC function-ID dispatch

The handler at `0x86502398` reads the function ID from `[x20,#8]` and masks it with
`0x3fffffff`, then range-compares. Recognised IDs and behaviour:

| Masked SMC ID | Entry / handler | Behaviour seen |
| --- | --- | --- |
| `0x02000102` | `0x86502a58` | common return path |
| `0x02000109` | `0x86502a58` | common return path |
| `0x02000305` | `0x86502a58` | common return path |

The common path at `0x86502a58` stores zero to the return slot.

> [!tip]
> **Correction to the original conclusion here too.** The map reported "no `0x8200xxxx` or
> `0xc200xxxx` constant was observed". That is true but misleading: the dispatch masks the
> incoming FID with `0x3fffffff`, which strips bits 30/31 by construction, so a literal
> search for `0xC200xxxx` can never match. Do not conclude there is no vendor SMC ABI.

A second ID switch in the same subsystem starts at `0x86501c94`. It masks to the same
`0x3fffffff` and has these code-backed cases — additional callable surface, but **not** to
be mislabelled as direct lower-EL SMC IDs without tracing the selecting caller:

| ID | Case code / operation address |
| --- | --- |
| `0x02000102` | `0x86501eec` → `0x86502e48` |
| `0x02000109` | `0x86501d0c` → `0x865033e8` |
| `0x02000304` | `0x86501e5c` |
| `0x02000500` | `0x86501e00` |
| `0x02000501` | `0x86501e10` |
| `0x02000502` | `0x86501e88` → `0x86503304` |
| `0x02000901` | `0x86501dcc` |
| `0x02000902` | `0x86501ddc` → `0x86502efc` |
| `0x02001102` | `0x86501f10` → `0x86503470` (currently `ret`) |
| `0x04000000` | `0x86501e24` |
| `0x04000020` | `0x86501eac` |
| `0x3400fa04` | `0x86501d34` |

There is also a special family around `0x340105ff`–`0x34010603`, dispatched through the
five-entry table at VA `0x86508328`, with targets `0x86501d88`, `0x86501dc0`, `0x865027c4`,
`0x86501eb0`, `0x86501ecc`.

## String and interface inventory

### Build and provenance

- `QC_IMAGE_VERSION_STRING=TZ.BF.4.0.5-202044` (file offset `0xe50a4`)
- `OEM_IMAGE_VERSION_STRING=CRM` (`0xe50ef`)
- `May 17 2019` (`0xd3130`) — a 2019 build
- `msm_hw_id_upper`, `msm_hw_id_lower`, `image_version`, `CORE_RG_INDEX`, `IS_GPIO_PROTECTED`

### Secure services, files, and device interfaces

- `/qsee/img_auth`, `APP_ID`, `/secboot/oem_secapp`, `/secboot/oem_general`,
  `/secboot/anti_rollback`, `/tz/oem`, `/tz/oem/kdf_fix`
- `/dev/vmidmt`, `/dev/xpu2`, `/core/hwengines/bam`, `/ac/xpu`, `/dev/icbcfg/boot`,
  `/dev/ABTimeout`, `/dev/NOCError`, `/dev/BIMCError`, `/dev/ABTimeoutOEM`,
  `/dev/BIMCErrorOEM`
- Large inventories of `/dev/buses/qup/blsp_qup_1..12`, UART 1..12, SPI 1..12,
  `spi_ssc_1..2`; clock and PMIC paths such as `/clk/qdss`, `/clk/ce1`, `/tz/pmic`
- Key labels: `core trustzone direct key derivation label`,
  `core trustzone application key label securemsm`, RPMB version-counter cipher/HMAC labels,
  `Wrapping key`, `QSEE_Dynamic`, FDE/keystore labels
- Macchiato device-authentication/provisioning, X.509, ECDH/ECDSA/RSA, HMAC and cipher error
  strings — substantial cryptographic and certificate-parsing surface

### Logging, faults, and diagnostics

`NON_SECURE_WDT`, `SECURE_WDT`, `NOC_ERROR`, `BIMC_ERROR`, `SMEM`, `XPU_VIOLATION`,
`QSEE_ERR`, `QSEE_STACK_CHK_ERR`, `CRASH_DUMP`, `DEBUG`, plus extensive XPU/VMIDMT/SMMU
fault-dump strings.

> [!caution]
> These are diagnostic code paths, not proof of unauthenticated reachability.

### High-value debug and test indicators

- Certificate metadata includes `SecTools Test User`, `DEBUG`, and a qdst
  development-attestation CRL URL
- `disable_xpu_ac`, `use_root_of_trust_only`, `auth_use_serial_num`, `Unlocked successfully`,
  `OEM_force_app_key_zero_fuse_address`, `OEM_force_app_key_zero_fuse_mask`

> [!warning]
> Strong indicators of factory/development provisioning features, but no direct evidence was
> found that an unauthenticated public SMC selects them. **Inference / high-interest
> follow-up, not a demonstrated bypass.**

No clear QSEE app filename list was recovered from printable strings; the image contains the
QSEE loader and authentication infrastructure rather than an obvious app manifest.

## Ranked bug-surface candidates

> [!abstract]
> Static candidates, not confirmed vulnerabilities. "High" means the instruction sequence
> directly demonstrates an unchecked caller-derived pointer or length at a security boundary.
> "Medium" means the risk depends on an unobserved validator or a trusted context invariant.

> [!danger]
> **Read this first:** all of these handlers dereference `x20`, which is never assigned in any
> handler body and is restored from the saved exception frame at `[sp,#0xa0]`. It therefore
> holds **EL1's `x20` at trap time** — an attacker-chosen pointer. See
> [[Central finding: TZ dereferences EL1-controlled pointers]].

### Candidate 1 was a false positive

> [!success]
> Originally ranked first at "High/medium". **Killed by decompilation.**
> The `0x02000502` path at `0x86501e88` does load `x0=[x20+0x10]` and `w1=[x20+0x18]`, but
> the callee `FUN_86503304` gates the write behind `FUN_8650335c`, which compares the pointer
> against 18 known IPC addresses at `0x86508520` before dereferencing. Ghidra rendered the
> call as `FUN_8650335c()` with no visible argument, which is what made it look unchecked;
> `mov x20, x0` at `0x86503314` shows the pointer is passed straight through un-dereferenced.
> **It is a correct allowlist, not a bug.**

### Candidate 2 — caller-controlled pointer plus 32-bit length — high/medium

At `0x86501e88` the pair `(x0=[x20+0x10], w1=[x20+0x18])` is passed to `0x86503304`; at
`0x8650331c` the length is copied into `w19` and then written through `x20`-derived state.
Separately, several handlers pass caller fields into the generic copy/zero routines:
`0x86502548` computes a page count from `x9=[x20,#0x10]` and invokes `0x8650532c` with
`x2=(x9+0xfff)>>10`, while `0x86502738` does the same from `[x20,#0x10]` and `[x20,#8]`.
Those routines ultimately call a service callback with caller pointers and sizes. The image
shows arithmetic and callback use but not the underlying ownership check — prioritise for
integer-overflow and shared-buffer validation.

### Candidate 3 — 64-bit to 32-bit truncation — medium

At `0x865025d0` and `0x865025e8` caller values are loaded as `w0` and the result from
`0x86503478`/`0x8650347c` is reduced with `ubfx ... #0x20` before being returned. At
`0x86502668`, results from `0x865035fc` and `0x86503608` are masked with
`and x14/x15,#0xffffffff`. Not a write primitive by itself, but an exact truncation boundary
worth checking where the returned values feed later address or range checks.

### Candidate 4 — unchecked structure fields used as pointers — medium

At `0x86502420` fields `[x20,#0xf8]`, `[x20,#0x100]`, and `[x20,#8]` are copied or used; when
`[x20,#8]` is nonzero the handler calls `0x86507268` with an external context and fixed size
`0x108`. At `0x8650247c` fields at offsets `0x8,0x10,0x18,0x20,0x40` are copied into a newly
allocated object and later used as callback/context state. No local per-field range checks
are visible.

### Candidate 5 — HVC lower-EL interface with caller pointers — medium

Index `0x2a` reaches `0x8650257c`, which loads two caller arguments and calls `0x86505478`;
that path stores them into a service object and invokes indirect callbacks. No obvious SCR
ownership test at the immediate call site. The service allocator at `0x86505de0` may enforce
the required isolation.

> [!success]
> **Negative findings.** No code-backed unchecked variable-length `memcpy` with a clearly
> attacker-controlled length was found, and no demonstrated integer-overflow-to-write
> sequence. The strongest concrete findings are caller-derived pointer use and the explicit
> 32-bit truncation sites.

## QSEE S-EL1 syscall dispatch (the S-EL0 trusted-app boundary)

Everything above maps the **EL3 monitor** at `0x86500000` (the `x20` dispatch table, now fully
audited — see [[Central finding: TZ dereferences EL1-controlled pointers]] and the FINDINGS
x20-audit sections). The **QSEE secure-EL1 OS** at `0x86540000` is a separate body with its own
attack surface: the syscalls that secure-EL0 **trusted apps** make into the QSEE kernel. That is
the classic Qualcomm TrustZone surface (Beniamini's QSEE syscall work, cf.
`docs/trustzone_vulnerability_inventory.md`). This section maps the entry chain and the syscall
table; the per-syscall argument audit is not yet done.

The chain, all read directly from the binary:

| Step | Address | What it does |
| --- | --- | --- |
| S-EL1 entry stub | `0x86540000` | relocation/startup; sets `VBAR_EL1 = 0x86541000`, stack `0x8669e000`, calls init `0x865403e4`, `br` to main `0x865424e8` |
| Vector base | `VBAR_EL1 = 0x86541000` | the S-EL1 exception vector table (ARMv8 layout, 16 × `0x80`) |
| Lower-EL AArch64 sync | `0x86541400` (`VBAR+0x400`) | reads `ESR_EL1`, `ubfx #0x1a,#6` to get **EC**: `EC==0x15` (SVC from AArch64) → SVC path; `EC==0x7` (FP/SIMD trap) → `0x86542834`; else fault `0x865423e0` |
| SVC dispatch | `0x86542200` (via literal `[0x86541448]`) | saves the full S-EL0 context (`x3..x30`, `SP_EL0`, `ELR_EL1`, `SPSR_EL1`) into the per-core context block topped at `0x86602d9c`; switches to kernel stack `0x866030b8`; if `x0 != [0x866030bc]` calls context-switch `0x8658cf04`; rebuilds `DAIF` from `SPSR`; `blr` through literal `[0x865424b0]` |
| Wrapper | `0x86584d88` (via `[0x865424b0]`) | `w0` = syscall selector (→ `w19`), `w1` = arg (→ `w20`); handles two **control** selectors inline (`-0xff` / `-0x100`, via `cmn`) and routes every other selector to the real dispatcher with `w0` = selector, `x1` = pointer to the saved S-EL0 arg block (`sp+0x18`) |
| Syscall dispatcher | `0x86582c70` (`w0`=selector, `x1`=arg block → `x19`) | two **bounds-checked** jump tables (below); out-of-range → error `0x86582d48` |

So a trusted app in S-EL0 reaches the QSEE kernel by `svc`, with the **syscall number in `x0`**
(negative-encoded) and arguments in the saved register block, which the dispatcher hands to each
handler as `x19`; handlers read their arguments as `[x19]`, `[x19+8]`, ….

### The QSEE syscall table

`0x86582c70` splits the selector into two ranges and indexes a jump table in each, both with an
explicit unsigned bound (so the dispatch itself is **not** an out-of-bounds-index primitive):

```
cmn  w0, #0x7a          ; selector vs -0x7a
b.gt <table 2>          ; selector >= -0x79  → table 2
; table 1: selector <= -0x7a
add  w11, w0, #0xfc     ; idx = selector + 0xfc
cmp  w11, #0xa ; b.hi error      ; bound [0,0xa]  (11 entries)
ldr  x14, [0x865e9e80, w11, lsl #3] ; br x14
; table 2:
add  w10, w0, #0x79     ; idx = selector + 0x79
cmp  w10, #0x78 ; b.hi error     ; bound [0,0x78] (121 entries)
ldr  x15, [0x865e9ab8, w10, lsl #3] ; br x15
```

- **Table 1** — base `0x865e9e80`, 11 entries, selector `= idx - 0xfc` (selectors `-0xfc..-0xf2`,
  i.e. `0xffffff05..0xffffff0e`). All 11 are real handlers (`0x86582d70`, `…d7c`, `…d8c`, `…d9c`,
  `…dbc`, `…dc8`, `…dd8`, `…e14`, `…e34`, `…e64`, plus the inline `0x86582cd0` for `-0xfc`).
- **Table 2** — base `0x865e9ab8`, 121 entries, selector `= idx - 0x79` (selectors `-0x79..-1`,
  i.e. `0xffffff87..0xffffffff`). 62 entries are real handlers; the other 59 point at the common
  error stub `0x86582d48`. The live selectors span `-121..-1` sparsely (e.g. `-1`→`0x86583b98`,
  `-2`→`0x86583b84`, `-30`→`0x86583a2c`, `-50`→`0x8658466c`, `-121`→`0x86582d04`).

Net: **~73 real QSEE syscall handlers** (62 + 11), each reading TA-controlled arguments from the
`x19` block. That is the concrete S-EL0→S-EL1 attack surface to audit.

### The shared argument validator `0x8658850c` is sound

Sampling handlers (`-67`/`0x8658346c`, `-66`/`0x865834c4`, `-56`/`0x86583600`, …) shows a
consistent shape: load a TA argument (`ldr x0, [x19]` / `[x19+0x20]`), then call
`0x8658850c(ptr, size, task_ctx = [0x86615…+0x6e0], type, flags)` and **bail to an error path if
it returns 0** (`cbz w0, <fail>`). `0x8658850c` is a real pointer-range validator, not a stub:

- rejects `size == 0`;
- **checks `ptr + size` for 64-bit wraparound** — `cmn x19, x22; cset w10, hs; tbnz` rejects the
  overflow case, closing the `ptr+len` integer-overflow class;
- requires `[ptr, ptr+size)` to lie inside a permitted region: a task-relative region
  (`task_ctx+0x278`), two global regions (`0x86611d68`, `0x86611c50`) checked via `0x865884a8`, a
  region-id check (`0x8657fe54` on `[task_ctx+0x30]`), or an explicit `[base, base+len]` window
  (`[task_ctx+0x218]`, `[task_ctx+0x220]`) with a `cmp`/`ccmp` containment test.

So the common path for a TA-supplied pointer **is** validated for membership and overflow before
use — the classic QSEE unvalidated-pointer bug is mitigated at this gate.

A taint pass over all ~73 handlers (`scratchpad/audit73.py`: `[x19+N]` loads tainted, flagged if
a tainted value is used as a memory base before any gate call) found **no handler that
dereferences a TA value in its own body without first gating**. ~25 handlers call no
`0x8658850c`, but they are not unvalidated: most take a 32-bit/byte scalar (`ldr w0`/`ldrb
w0, [x19]` — a handle or flag, not a pointer), and the ones passing a 64-bit `[x19]` to a callee
validate it there. Two sampled callees confirm the shape: `0x8657f974` (sel `-0xfc`) bounds the
value as `ptr + size <= 0x1000000000` in an overflow-safe `cmp ptr, (boundary - size)` form, and
`0x86586454` (sels `-110`/`-109`/`-106`) treats the value as a **handle**, resolving it through a
table lookup (`0x865863fc`) and erroring if absent. So TA arguments are validated across the
surface — by the shared gate, by a window bound, or by handle resolution — and no gate-less
handler was found to deref a raw TA pointer.

> [!caution]
> **Surface map plus an initial audit — not a cleared surface and not a finding.** The dispatch
> is bounds-checked, the shared pointer gate `0x8658850c` is sound, and the in-body taint pass
> found no handler dereferencing a raw TA value without validation. That still leaves the deeper
> residual targets, which the first pass does not reach: (1) the **shared continuation routines**
> each handler tail-branches into after its gate — do they re-read an *unvalidated* `[x19+…]`
> field, or only use the gated pointer? — *closed, see "The arg block is an S-EL1 snapshot" below*;
> (2) **size mismatch** — a handler validating `N` bytes then a continuation reading/writing more —
> *closed, see "The gate-size audit closes the size-mismatch class" below*; (3) **TOCTOU** —
> validate, then re-read or TA-remap before use — *closed by the same snapshot (1) relies on*;
> (4) a full callee-side audit of the ~25 gate-less handlers' 64-bit-arg paths (two
> sampled, both safe). The one class still genuinely open is a **double-fetch of validated-buffer
> contents** (narrowed below). Nothing here is a vulnerability until a specific handler is shown to
> mishandle a caller argument.

### The gate-size audit closes the size-mismatch class

The gate `0x8658850c` takes `(x0 = ptr, x1 = size, x2 = task, w3 = code, w4 = flag)` and rejects
`size == 0`, a null ptr/task, and a `ptr + size` 64-bit wrap (`cmn x19,x22; cset hs`) before the
region-membership check. A size-mismatch bug needs a handler that gates a **caller-controlled**
length and then copies a *different* count, so the question reduces to: which gate calls take a
caller length? Scanning all **84** `bl 0x8658850c` sites and classifying the `x1` setter
(`scratchpad/gatesize.py`):

- **52 pass a constant** (`1,4,8,0x1c,0x20,0x24,0x3a,0x40`) — fixed-struct validation; the gate
  proves the pointer covers exactly that many bytes. No caller length, no mismatch.
- **The non-constant sizes all belong to validate-then-**`return-error` **handlers.** Every gate
  call whose size comes from the `[x19]` arg block (`0x86583204`, `0x86583be0`, `0x86583d9c`) or
  from a TZ object field (`0x86583c50` ← `[x20]`, `0x8658485c` ← `[x5]`, …) is immediately
  followed by `cbz w0, <err>` and, on success, an `ldp` of the pair into log arguments, a log
  call, and a **negative error return** (`-0x5f`, `-0x67`, `-0x73`, `-0x22`) through the shared
  tail `0x8658465c`/`0x86583ae8`. None of them copies. These are defensively-validated
  stub/unsupported syscalls.

So no handler validates a caller length and then performs a copy of a different size: the
real-work handlers copy fixed, gate-proven extents, and the handlers that take a caller length
refuse the call. Residual (2) is closed; (1) continuation re-reads and (3) TOCTOU remain, though
the same split (fixed-size real work vs. caller-size-but-no-copy) leaves them little surface.

### Dynamic cross-check: the `--audit-syscalls` sweep

`tz_lift.py --audit-syscalls` now drives the surface the way `--audit-dispatch` drives EL3, one
EL down. It warms one machine through EL3 cold-init and the `eret` to the QSEE S-EL1 park
(`0x86577844`), then enters the dispatcher `0x86582c70` once per real selector with `w0` set to
that selector (the selectors are **negative**: the dispatcher indexes `table[w0 + bias]`, so
TABLE2 entry *i* is `w0 = i − 0x79` and TABLE1 entry *i* is `w0 = i − 0xfc`) and `x1`/`x19`
pointing at a sentinel-filled argument block. Hooks record which arg words each handler reads and
whether it ever follows a sentinel value (a caller-controlled word) as a pointer.

Result across all **72** real selectors: handlers read their scalar arg words (e.g. sel `−115`
reads six words at `+0x0..+0x28`), and **not one dereferences a caller-supplied value as a
pointer** — the dynamic confirmation of the static taint pass. The five/six selectors that read
no arg are the log-and-return / tiny stubs (`−50 → 0x8658466c`, `−1/−2/−3`, `−246/−244`).

> [!note]
> The original floor caveat (below) is now lifted. `--audit-syscalls` **arms a synthetic
> current-task object** (`install_fake_task`) whose permitted window covers the sentinel span,
> so the gate `0x8658850c` *accepts* the sentinel pointer and gated handlers run their post-gate
> bodies. Armed result: **16 handlers dereference a caller arg as a pointer, every one
> read-only (`W = 0`)** — none writes back through a caller-controlled pointer. Two
> (`−0x2b → 0x8658370c`, `−0x2a → 0x86583750`) run 44-word read loops (genuine copy-in bodies,
> now exercised); the rest read 1–3 words. So the post-gate surface is read-in only: no
> write-through primitive, and no handler re-reads a size from the buffer to drive a second
> larger copy (consistent with the static size-mismatch result). The gate window structure is a
> table at `task+0x278` of 0x28-byte `(base@+0x8, size@+0x10, perm@+0x18)` entries, checked by
> `0x865884a8` (`base <= ptr && ptr+size <= base+size && perm matches`).
>
> Original floor caveat (superseded):
> In the parked state the gate's current-task window (`[0x86615000 + 0x6e0]`) is unset, so gated
> handlers reject the sentinel pointer at `0x8658850c` and bail before any copy path. So the
> sweep proves the key property (no handler dereferences a TA word *before* the gate) but cannot
> exercise the post-gate copy bodies.

### The arg block is an S-EL1 snapshot: TOCTOU and continuation-reread closed

Residuals (1) continuation re-read and (3) TOCTOU both hinge on one question: is the `x19` arg
block handlers read **live S-EL0 (caller) memory**, or an **S-EL1 copy**? The dispatcher has a
single caller, `0x8658501c`, and it sets the arg pointer with `add x1, sp, #0x18` — an **S-EL1
stack buffer**. The wrapper `0x86584d88` fills that buffer before dispatch: it calls the copy loop
`0x865422bc` with `x0 = sp+0x18`, `w1 = 0x1d`, which copies **29 words** from a fixed TZ-side
staging region (`*(0x865424b8) = 0x86602c9c`, the saved S-EL0 register context) into the stack
buffer, one `ldr`/`str` pair per word.

So the syscall arguments are a one-time **immutable snapshot** taken into S-EL1 memory at dispatch.
Consequences:

- **TOCTOU (3) closed.** A handler that validates a pointer arg through the gate and later
  dereferences it reads that pointer from the S-EL1 snapshot, not from caller memory — S-EL0
  cannot swap the pointer value between the check and the use.
- **Continuation re-read (1) closed.** A continuation re-reading `[x19+N]` re-reads the same
  snapshot word; there is no "unvalidated field that changed since the gate."

> [!caution]
> One narrower class remains and is **not** closed by the snapshot: a **double-fetch of the
> pointed-to buffer contents** — a handler that reads a length/type from a *validated S-EL0
> buffer*, then re-reads the same buffer and acts on the second value, while another S-EL0 core
> mutates it. The snapshot protects the argument words, not the data they point at. The surface is
> small given the size-mismatch result (real-work handlers copy fixed, gate-proven extents; the
> caller-length handlers do not copy), but a per-handler double-fetch pass over the buffers the
> gated handlers *do* read is the honest remaining check.

## Structural notes

- No section headers; the image is organised entirely by 13 program headers and LOAD segments.
- File size is `0x175f80`. The last LOAD has file offset/size `0x176000/0`, so there is no
  meaningful appended payload past the final mapped segment.
- RW data contains configuration/property tables, device paths, key labels, certificate
  material and cryptographic constants. Initial data includes Xiaomi attestation/root
  certificate subjects and `DEBUG`/test certificate metadata. This looks like embedded trust
  material, not an obvious raw private-key blob — static strings alone cannot establish key
  secrecy.
- The `May 17 2019` banner and `TZ.BF.4.0.5-202044` image version date the build.
- No obvious self-integrity routine that hashes the complete image or verifies a signature over
  its own mapped range.

> [!caution]
> That last point is a negative static result, not proof that boot-chain verification is
> absent. PBL/SBL external authentication is expected, and this image contains normal
> cryptographic and X.509 code that may verify other objects.
