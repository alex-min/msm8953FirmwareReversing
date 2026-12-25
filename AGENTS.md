# AGENTS.md

Research notes for reverse-engineering the TrustZone/EL3 firmware of an MSM8953
(Snapdragon 425/625) Xiaomi phone. **No source code, no build/test/lint** — the
Markdown notes are the deliverable. Hardware is the requester's own device.

## Reading order / source of truth

All research notes live in `docs/`.

- `docs/FINDINGS.md` — master note: current status, live leads, next steps, device-test checklist.
- `docs/attack_surface_map.md` — static analysis of `tz.mbn` (dispatch tables, string inventory).
- `docs/flash_delivery_paths.md` — delivery side (EDL/Firehose): can a modified image be written/booted.
- `docs/trustzone_vulnerability_inventory.md` — public CVE/QPSA triage.
- `docs/pbl_emulation_plan.md` — BootROM harness spec: memory map, reset register contract,
  Sahara module map.
- `harness/pbl_harness.py` — the Unicorn BootROM harness built from that spec; run status
  lives in FINDINGS, section "PBL emulation harness: first runs".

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
- `dumps/*.bin` (`msm8953.bootrom.bin` = PBL/BootROM dump, load base `0x00100000`) — same
  policy, gitignored.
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
  `harness/pbl_harness.py`, run as `.venv/bin/python harness/pbl_harness.py --steps N`
  (deps declared in `pyproject.toml`). The Ghidra project holds its own imported copy of
  `tz.mbn`, so re-opening `FWRE.gpr` should not need the original path — a re-import
  would use `dumps/tz.mbn`.
- Unicorn 2 hands unmapped hooks the raw `uc_mem_type` enum: **19/20/21** =
  read/write/fetch, not 1/2/3. Harness blocker: branches at ROM `0x117388` fall through
  to the next instruction (`--fix-bxlr` too) — harness/Unicorn issue, **not** a PBL
  finding; see FINDINGS, "PBL emulation harness: first runs".

## Git

Single `master` branch, origin `pem120/msm8953FirmwareReversing`. Commit messages are
imperative one-line research summaries ("Find a read-then-write primitive in the TZ SMC mailbox").

## Safety

The device tests in `docs/FINDINGS.md` ("Live test candidates") are all unattempted; EDL
flashing carries brick risk. Never perform device or flash operations without explicit
user confirmation.
