#!/usr/bin/env python3
"""Regression guard: both PBL boot paths must reach the SBL1 entry.

The harness now boots the PBL two ways -- from the empirically-tuned reset-config
seeds (the baseline) and from the real device fuses (`--qfprom dumps/qfprom.bin`,
which selects the full hardware-init path). Both must authenticate SBL1 and jump
to its entry `0x08008010`. The clock-model / STUB tables feed both paths, so an
edit that fixes one can silently break the other; this check runs both and fails
loudly if either stops reaching the ROM tail.

Slow (each path is a few million instructions); run on demand, not per commit:
    .venv/bin/python harness/pbl_smoke.py

Needs the local-only dumps (msm8953.bootrom.bin, dumps/sbl1.mbn, dumps/qfprom.bin);
if any is missing it SKIPS (exit 0) rather than failing, so it is safe to invoke
in an environment without the gitignored firmware.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pbl import image
from pbl.cli import build_models, parse_args
from pbl.machine import build
from pbl.run import Instrumentation, RunState
from pbl.address_map import ROM_ALIAS
from unicorn import UC_HOOK_CODE

SBL1_ENTRY = 0x08008010
# Safety ceiling only -- the hook stops each run the moment it reaches the entry
# (baseline ~4.12M insns; the full-init --qfprom path ~10.46M, as it brings up far
# more clocks). Sized above the slower path.
STEP_CAP = 14_000_000
ROOT = Path(__file__).resolve().parent.parent
DUMP = ROOT / "msm8953.bootrom.bin"
SBL1 = ROOT / "dumps" / "sbl1.mbn"
QFPROM = ROOT / "dumps" / "qfprom.bin"


def boots_to_sbl1(extra_argv):
    """Run one configuration until it first executes the SBL1 entry (then stop),
    and return the ROM-tail address the harness recorded (None if never reached)."""
    argv = ["--dump", str(DUMP), "--emmc-part", f"{SBL1}:0x8000",
            "--steps", str(STEP_CAP), "--quiet-maps", "--quiet-log", "--no-pbl-log"] + extra_argv
    args = parse_args(argv)
    rom, _ = image.load(args.dump, args.keep_fcse, args.no_mmu, args.patch_addr)
    uc = build(rom, args)
    state = RunState()
    inst = Instrumentation(args, state, build_models(args))
    inst.install(uc)
    uc.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.emu_stop(),
                begin=SBL1_ENTRY, end=SBL1_ENTRY)
    try:
        uc.emu_start(ROM_ALIAS, 0xFFFFFFFFFFFFFFFF, count=STEP_CAP)
    except Exception as exc:
        print(f"    emu stopped: {exc}", file=sys.stderr)
    return state.first_rom_tail_exec, state.n


def main():
    missing = [p for p in (DUMP, SBL1, QFPROM) if not p.exists()]
    if missing:
        print("SKIP: missing local-only dump(s): " + ", ".join(p.name for p in missing))
        return 0
    cases = [("baseline (reset-config seeds)", []),
             ("real fuses (--qfprom)", ["--qfprom", str(QFPROM)])]
    failed = False
    for name, extra in cases:
        got, steps = boots_to_sbl1(extra)
        ok = got == SBL1_ENTRY
        failed |= not ok
        mark = "PASS" if ok else "FAIL"
        where = f"reached {got:#010x} at {steps} insns" if got else f"never reached ROM tail ({steps} insns)"
        print(f"[{mark}] {name}: {where}")
    if failed:
        print("REGRESSION: a boot path no longer reaches the SBL1 entry 0x08008010")
        return 1
    print("OK: both boot paths reach the SBL1 entry 0x08008010")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
