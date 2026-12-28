# AGENTS.md

Research notes for reverse-engineering the TrustZone/EL3 firmware of an MSM8953
(Snapdragon 425/625) Xiaomi phone. **No source code, no build/test/lint** — the
Markdown notes are the deliverable. Hardware is the requester's own device.

## Reading order / source of truth

All research notes live in `docs/`.

- `docs/FINDINGS.md` — master note: current status, live leads, next steps, device-test checklist.
- `docs/attack_surface_map.md` — static analysis of `tz.mbn` (dispatch tables, string inventory).
- `docs/flash_delivery_paths.md` — delivery side (EDL/Firehose): can a modified image be written/booted.
- `docs/aboot_fastboot_surface.md` — aboot/appsboot fastboot command→handler map (unauthenticated USB-input surface).
- `docs/trustzone_vulnerability_inventory.md` — public CVE/QPSA triage.
- `docs/pbl_emulation_plan.md` — BootROM harness spec: memory map, reset register contract,
  Sahara module map.
- `docs/el3_emulation_strategy.md` — whether/how to emulate the EL3 firmware. Settles
  empirically that Unicorn 2.x does not execute AArch64 EL3; ranks strategies; carries the
  executed SBL1→TZ handoff contract and the cold-start device-dependency order.
- `harness/pbl_harness.py` — the Unicorn BootROM harness built from that spec; run status
  lives in FINDINGS, section "PBL emulation harness: first runs".
- `harness/el3_probe.py` — standalone Unicorn probe behind the EL3 strategy note
  (`.venv/bin/python harness/el3_probe.py`; needs `keystone-engine`). No firmware required.
- `harness/mbn.py` — capstone ELF helper for the `.mbn` images (VA read/disasm/word-search);
  the independent cross-check tool, used for the handoff derivation.
- `harness/tz_lift.py` — runs `tz.mbn` at EL1 (qemu-user-style via Unicorn): fakes EL3/EL2
  `msr`/`mrs`, MMU off, logs MMIO to trace cold init. `--mmio-fill 0xff` passes poll loops.
  `--into-qsee` continues through the EL3→S-EL1 eret into the QSEE secure-EL1 body (which
  cold-inits ~1.34M instructions to a `b .` park at `0x86577844`); it adds `_on_pstate` to
  step over `msr`-immediate PSTATE writes Unicorn can't execute. `--audit-dispatch` sweeps
  all 49 EL3 dispatch-table handlers with `x20` pointing at a sentinel-filled caller buffer
  and maps each handler's caller-pointer footprint, tagging nested dereferences read vs write
  (FINDINGS "x20 audit: dynamic whole-table cross-check"); `--audit-dispatch-warm` first runs
  EL3 cold-init to the handoff so gated, state-dependent handler paths are exercised.
  `--audit-syscalls` is the same idea one EL down: it warms into the QSEE S-EL1 park, then enters
  the QSEE syscall dispatcher `0x86582c70` once per real selector (selectors are **negative** —
  `table[w0+bias]`, TABLE2 `w0=i-0x79`, TABLE1 `w0=i-0xfc`) with `x1`/`x19` at a sentinel arg
  block, flagging any handler that follows a caller word as a pointer. It **arms a synthetic
  current-task object** (`install_fake_task`: a window table at `task+0x278`, entries
  `(base@+0x8,size@+0x10,perm@+0x18)` checked by `0x865884a8`, stored at `[0x86615000+0x6e0]`)
  covering the sentinel span, so the gate `0x8658850c` accepts the sentinel pointer and gated
  handlers run their post-gate bodies: 16 then deref a caller arg as a pointer, **all read-only
  (`W=0`)** — no write-through a caller pointer (two run 44-word read-in loops).
  Results in the EL3 strategy note, "Userspace lift results", the attack-surface map "Dynamic
  cross-check: the `--audit-syscalls` sweep", and FINDINGS "PBL emulation harness: first runs" /
  the Next-steps success block.

Where notes disagree, `docs/FINDINGS.md` wins — it carries the later corrections.

## Note conventions (Trilium format)

- Notes are structured for Trilium export: `[[Exact Heading Text]]` wiki links (may
  cross files) and a `~research #tag` line under each title. Link targets must match
  headings **exactly**; renaming a heading means grepping every file for the old
  `[[link]]` (a past commit fixed three broken ones).
- Corrections are appended in place as `> [!warning]` blocks; the superseded claim
  stays visible above. Tables in `docs/attack_surface_map.md` (EC decode table, Candidate 1)
  are known-wrong until read together with their correction sections.
- Callouts mark evidence level; `[!caution]` / `[!danger]` flag inference or unproven
  claims. Keep that discipline: every claim must be evidence-backed from the binary or
  explicitly marked as inference. There is **no exploit yet** — do not upgrade a lead
  to a vulnerability.

## Local-only files (never commit)

- `dumps/*.mbn` (`sbl1.mbn`, `tz.mbn`, `emmc_appsboot.mbn`) — OEM-copyrighted firmware,
  gitignored (the `*.mbn` pattern matches at any depth).
- `dumps/*.bin` (`msm8953.bootrom.bin` = PBL/BootROM dump, load base `0x00100000`;
  `qfprom.bin` = QFPROM fuse dump, 28671 bytes, base `0x000A0000` — device-unique fuse
  data, potential keys/serials) — same policy, gitignored. The fuse dump is real
  ground-truth config and is now a working input: `pbl_harness.py --qfprom dumps/qfprom.bin`
  overlays it at `0x000A0000` (machine.py, after the reset contract) and boots the PBL
  through its full hardware-init path to SBL1. That path brings up extra NoC/CPU-bus RCGs
  and self-clearing apply bits the simplified seeded path skips; they are modelled in
  `cli.py` (six unlisted RCGs) and `devices.py` STUB_AND (0x0b111050/0x0b1d1050/0x01831018).
  With `--qfprom` the real fuses override `--bootmode`/`--index`. See FINDINGS "Real QFPROM
  fuses boot the PBL to SBL1".
- `FWRE.gpr` / `FWRE.rep/` — Ghidra project for `tz.mbn`, gitignored via `FWRE.*`.
- `.delta/` — agent worktree/clone staging, excluded only by local `.git/info/exclude`
  (not the committed `.gitignore`). Check `git status` before committing.

## Tooling quirks

- `tz.mbn` is **already imported and analysed** in `FWRE.gpr` (2954 functions; the 49
  exception jump-table targets are named `ec_<idx>_handler` / `default_handler`,
  common handler `el3_exception_common` at `0x865012d0`). Re-open the project;
  don't re-import.
- `tz.mbn` address map: executable LOAD maps VA `0x86500000` → file offset `0x3000`;
  exception jump table VA `0x86508350` → offset `0xb350`.
- `gh` on PATH is a dispatcher (`~/.local/bin/gh`): `gh status|get|post|post-raw|schema`
  route to the GhidraMCP bridge, everything else to the GitHub CLI. So `gh pr list`
  works, but `gh status` is **not** a GitHub command.
- Ghidra decompilation has misled before (an allowlist gate rendered as an unchecked
  call). Confirm against instructions before trusting decompiler output; binutils +
  capstone were used for independent checks.
- `msm8953.bootrom.bin` has **no persisted Ghidra project**. It was analysed through an
  ephemeral REA/Ghidra session (raw-binary, `architecture: arm`, `entry_point: 0x100000`,
  279 procedures) — evidence IDs die with that session, so re-open rather than assume
  prior annotations survive. Local capstone scans over the dump are the reliable
  cross-check: literal pool is `addr + 8 + disp` in ARM mode.
- Raw images now live in `dumps/` (moved from the repo root); the harness lives in
  `harness/pbl/` (one job per module: `address_map`, `image`, `machine`, `devices`,
  `clocks`, `sdc`, `crypto`, `model`, `run`, `report`, `output`, `cli`), run via the
  thin launcher `.venv/bin/python harness/pbl_harness.py --steps N`
  (deps declared in `pyproject.toml`). The Ghidra project holds its own imported copy of
  `tz.mbn`, so re-opening `FWRE.gpr` should not need the original path — a re-import
  would use `dumps/tz.mbn`.
- Unicorn 2 hands unmapped hooks the raw `uc_mem_type` enum: **19/20/21** =
  read/write/fetch, not 1/2/3.
- In a `UC_HOOK_MEM_READ` callback the `value` argument is **not** the data being
  read (it is meaningful only for writes); to see what a read returns, call
  `uc.mem_read(addr, size)` inside the hook. Misreading this once produced a wrong
  "flag reads back 0" claim (FINDINGS, the PMIC translate correction).
- The "ghost walk" (every branch after `0x110478` falling through, no register
  effect, hooks reporting ROM PCs while nothing executes) was a **Unicorn artifact,
  not a PBL finding**: QEMU 2.x adds FCSEIDR (`mcr p15,0,r0,c13,c0,0`, the first
  instruction of the `0x110478` function, carrying stale `r0=0x204801`) to every
  VA < 0x02000000 without masking to bits 31:25, so fetches read `0x204801+PC`.
  The harness NOPs that write by default (`--keep-fcse` restores it). Don't
  re-diagnose `0x117388`/`0x117310` as PBL behaviour: `0x117310` is the generic
  `wait_for_bit(addr, mask)` (max 1000 timer ticks).
- Hooks fire *before* the access completes: a `mem_write` done inside a hook is
  not seen by the access that triggered it, only by the next one. Peripheral
  models therefore settle registers at the next instruction boundary
  (`pbl/model.py`: `install`, `before_instruction`, `describe`).
- Clocks are a real model, not stubs (`pbl/clocks.py`): semantics from the
  kernel's `drivers/clk/qcom/clk-branch.h` (CBCR `ENABLE`=bit0, `CLK_OFF`=bit31)
  and `clk-rcg2.c` (CMD_RCGR `UPDATE`=bit0 self-clears; CFG/M/N/D at +4/8/c/10);
  names parsed from `../linux/drivers/clk/qcom/gcc-msm8953.c` (offsets relative
  to GCC base 0x01800000). `wait_for_bit` at `0x117310` returns 1 when the bit is
  **clear** — the PBL waits for `CLK_OFF` to clear and `UPDATE` to self-clear.
  Use `../linux` (MSM8953 kernel tree) as the reference for any peripheral.
- eMMC is modelled, not stubbed (`pbl/sdc.py`): the SDC register table the PBL uses is at
  `0x10d29c` (SDCC1 `0x07824000`, SDCC2 `0x07864000`), status `0x40`=response,
  `0x200000`=RX-FIFO-half-full (data is read 32 bytes at a time from `+0x400`),
  `0x800000`=card-busy (R1b wait), `0x018007FF`=idle, clock `+0x00` bit7 self-clears.
  `PBL_SDC_TRACE=1` logs every register write. The PBL boots the partition whose type GUID
  is the literal at `0x10d314`, validates **both** GPT headers (primary at LBA 1 and the
  backup at the last LBA — a one-header disk is rejected), and takes the device size from
  `EXT_CSD[215:212]` (`0x104c3c`); an all-zero `EXT_CSD` makes size 0 and the flow dies.
  `--emmc IMG` / `--emmc-part FILE:LBA` feed it images.
- The crypto engine is modelled, not stubbed (`pbl/crypto.py`): the CE register block is
  at `0x0073a000` (Qualcomm "qce v5", offsets per `../linux/drivers/crypto/qce/regs-v5.h`).
  It is a faithful SHA-256 engine so the PBL's SBL1 authentication actually passes and the
  PBL jumps to the SBL1 entry `0x08008010` instead of dropping to Sahara. `CRYPTO_VERSION`
  (+0x000) must report major 5 (top byte); the driver writes `AUTH_IV0..7` (+0x310, running
  state, **big-endian** words), `AUTH_SEG_CFG` (+0x300, `AUTH_LAST`=bit16), `AUTH_SEG_SIZE`
  (+0x304), `GOPROC` (+0x120) **first**, then streams the segment's bytes word-by-word
  through the FIFO at `CRYPTO_DATA_IN` (+0x010); `CRYPTO_STATUS` (+0x100) must read `0x3C06`
  (bit0 error clear, bit1 op-done, bit2 FIFO-ready, bits 13:10 GO-done). The model chains
  state across GOs and pads on `AUTH_LAST` (`AUTH_BYTECNT` +0x390 reads 0, so the model
  tracks the total length). QFPROM fuses are **not** needed — `0x79xxx` near `0x113774` is a
  generic register-array writer (`0x113740`), not a secure-boot gate. See FINDINGS
  "PBL authenticates SBL1 and jumps to it".
- BLSP1_UART1 is modelled (`pbl/uart.py`): the register block is at `0x078af000`
  (`serial@78af000` in the MSM8953 DT). SBL1 writes its boot console here; the device-open
  `0x08046108` reads the read-only TX-FIFO-geometry register `+0xdc` as `1<<(reg&0xf)` and
  programs the TX capacity `+0x44 = (1<<(reg&0xf))/2`, which the chunked writer `0x0801703a`
  (bytes to `+0x100`, bounded by `+0x44 - level(+0x4c)`) uses. Zero-backed MMIO made that 0 and
  the drain loop at `0x08041f3e` spun forever (**this is the old "SBL1 zero-size transfer" hang,
  previously mis-read as eMMC geometry**). The model pre-maps the page and seeds `+0xdc` (nonzero
  FIFO code, `PBL_UART_FIFO_CODE`), `+0x4c`=0 (empty), `+0xb4`=1 (ready); TX bytes are discarded
  (`PBL_UART_TRACE=1` to log). SBL1 then runs ~530k instructions on, draining ~1110 console
  bytes, and parks at a RAM wait loop `0x002244dc`. **SBL1 runs need `--max-map 0`** — its memory
  init legitimately touches >256 pages, past the default "wild access" cap. See FINDINGS
  "UART model: SBL1's console write no longer hangs".
- The SPMI PMIC arbiter is modelled (`pbl/spmi.py`): SBL1's `pm_device_init` talks to the PMIC
  over the arbiter (`spmi@200f000`) at a unified base `0x02000000`, reaching channel blocks at
  `+0x400000` (chnls) / `+0xc00000` (obsrvr); the transaction STATUS is at block `+0x8`, bit0 DONE
  (decode in `0x0804e55c`). Both the pre-issue check `0x08017c6c` and the completion poll require
  bit0 **set**, so zero-backed MMIO reported `SPMI bus busy` (error code 8, `boot_error_handler.c
  :555`). The model pre-maps the chnls/obsrvr regions and seeds every block's STATUS to DONE
  (instant-completion arbiter; `PBL_SPMI_STATUS`/`PBL_SPMI_TRACE`). That clears the bus-busy wall
  (16 transactions complete; no `pbl_smoke` regression). See FINDINGS "SPMI PMIC-arbiter
  investigation".
- PM8953 PMIC read data is modelled incrementally (`pbl/pm8953.py`): the arbiter model returns 0
  for read data, so `pm_device_init`'s resource registration (`0x080419c0`) finds nothing and
  SBL1 parks in `boot_error_handler`. SBL1 reads PMIC registers through two helpers that carry the
  full `periph:reg` address (the v2 arbiter CMD holds only the register byte): `0x0803baa8(sid,
  addr, len, outbuf=r3)` and `0x0803ba68(sid, addr, outbuf=r2, _)`. The periph/APID map lives in
  arbiter config SBL1 programs at runtime, so instead of seeding RDATA the model records the
  output pointer at each helper's **entry** and, at the helper's **return epilogue** (`0x0803ba82`
  / `0x0803bac2`), overwrites that buffer with the mapped value and forces `r0=0`. **No PC
  redirection** — that is unreliable under this Unicorn build (it broke the boot after one read);
  the helper runs and only its result is corrected. `REGS` is keyed by the 16-bit addr, each entry
  from SBL1's own compare: `0x0102` (periph1 ID block) → PERPH_TYPE byte `0x51` (`cmp r0,#0x51` at
  `0x08041a10`), `0x0804` (periph8 reg4) → `1` (`cmp r0,#1` at `0x0803e3c2`). Unmapped reads return
  0 so each new wall surfaces as the boot advances (`PBL_PM8953_TYPE`/`PBL_PM8953_TRACE`; no
  `pbl_smoke` regression). PMIC init is a long cascade. See FINDINGS "SPMI PMIC-arbiter
  investigation".
- `ctx+0x38` is the PBL's **MMU-active guard**, not a fatal flag: set by `0x1107c0`
  after MMU enable, cleared by `0x110840` after disable, read at `0x1105b0` to skip
  re-enabling. It does not trigger hangs — in the `0x103e8c` crash arm it only adds a
  RAM scrub before the hang; the old "next log call wipes RAM and hangs at `0x100258`"
  claim is retired (pre-stub reproduction: the fatal fires with the flag at 0, no
  scrub). See FINDINGS "Corrected: ctx+0x38 is an MMU-active guard, not a fatal flag".
  The PBL has **no UART** — `0x103e8c` writes a 5-entry RAM event
  ring; the harness taps it as `PBL-LOG`. Strings name the modules:
  `pbl_{auth,error_handler,flash_sdcc,flash,hw_init,mc,ram_init,sahara}.c`,
  `pbl_elf_loader.c`, `pbl_timer.c`.

## Git

Single `master` branch, origin `pem120/msm8953FirmwareReversing`. Commit messages are
imperative one-line research summaries ("Find a read-then-write primitive in the TZ SMC mailbox").

## Safety

The device tests in `docs/FINDINGS.md` ("Live test candidates") are all unattempted; EDL
flashing carries brick risk. Never perform device or flash operations without explicit
user confirmation.
