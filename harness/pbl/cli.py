"""Command line for the PBL harness."""

import argparse
from pathlib import Path

from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

from . import image, report
from .address_map import ROM_ALIAS
from .machine import build
from .output import log
from .run import NEVER, Instrumentation, RunState
from .clocks import ClockController
from .devices import DeviceModel

REPO = Path(__file__).resolve().parent.parent.parent
DUMP = REPO / "dumps" / "msm8953.bootrom.bin"
# Board driver used to name the clock registers; optional.
KERNEL_GCC = REPO.parent / "linux" / "drivers" / "clk" / "qcom" / "gcc-msm8953.c"
GCC_BASE = 0x01800000

USAGE = """\
    .venv/bin/python harness/pbl_harness.py
    .venv/bin/python harness/pbl_harness.py --bootmode 2 --steps 500000
    .venv/bin/python harness/pbl_harness.py --bit5-clear   # the ldr pc,[0x210000] path
"""


def parse_args(argv=None, description=""):
    p = argparse.ArgumentParser(
        prog="pbl_harness.py",
        description=description,
        epilog="usage examples:\n" + USAGE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    def addr_list(flag, metavar, help_, dest=None):
        p.add_argument(flag, dest=dest, action="append", default=[], metavar=metavar, help=help_ + " (repeatable)")

    p.add_argument("--dump", type=Path, default=DUMP, help="BootROM dump to run")

    g = p.add_argument_group("reset configuration")
    g.add_argument("--bootmode", type=int, default=2, choices=range(8), help="value of 0x000a602c[3:1] (default 2)")
    g.add_argument("--index", type=int, default=0, choices=range(4), help="value of 0x000a602c[7:6] (default 0)")
    g.add_argument("--bit5-clear", action="store_true", help="take the ldr pc,[0x00210000] path instead of 0x00105910")
    g.add_argument("--warm", action="store_true", help="set 0x01940000 bit0 to exercise the warm-boot cookie path")

    g = p.add_argument_group("run control")
    g.add_argument("--steps", type=int, default=200_000, help="instruction budget")
    g.add_argument("--max-map", type=int, default=256, metavar="N", help="stop after N auto-mapped pages (0 = unlimited)")
    g.add_argument("--map-page", action="append", default=[], metavar="ADDR", help="extra page to pre-map (repeatable)")

    g = p.add_argument_group("image patches")
    g.add_argument("--keep-fcse", action="store_true", help="do not NOP the FCSEIDR write at 0x11047c (reproduces the ghost walk)")
    g.add_argument("--no-mmu", action="store_true", help="NOP every SCTLR write so addressing stays flat (diagnostic; not needed with the FCSE workaround)")
    addr_list("--patch-addr", "ADDR:WORD", "DEBUG: write WORD (hex) at ADDR before the run")

    g = p.add_argument_group("observation")
    g.add_argument("--trace-range", metavar="LO:HI", help="log PC + registers for every instruction in [LO,HI], e.g. 0x117310:0x11738c")
    g.add_argument("--full-trace", action="store_true", help="disassemble every executed instruction")
    addr_list("--break", "ADDR", "log registers when execution reaches ADDR", dest="breakp")
    addr_list("--watch", "ADDR", "log every write to ADDR with the PC")
    addr_list("--peek", "ADDR:LEN", "dump LEN bytes at ADDR after the run, e.g. 0x00200000:0x460")
    g.add_argument("--no-pbl-log", action="store_true", help="do not tap the PBL event-log writer at 0x103e8c")
    g.add_argument("--quiet-log", action="store_true", help="no live PBL-LOG lines (the summary still prints)")
    g.add_argument("--quiet-maps", action="store_true", help="no per-fault auto-map lines (the summary still lists them)")
    addr_list("--flush-tb", "ADDR", "DEBUG: flush Unicorn's translation-block cache when ADDR executes")
    return p.parse_args(argv)


def build_models(args):
    models = [DeviceModel()]
    gcc = ClockController(GCC_BASE, "gcc")
    # Branches the kernel driver does not list; evidence is the PBL's own
    # enable-and-wait-for-CLK_OFF-clear at 0x116ef4 / 0x116f1c.
    gcc.add_branch(0x0182602C, "sdcc1 block +0x2c (unlisted)")
    gcc.add_branch(0x0182701C, "sdcc2 block +0x1c (unlisted)")
    if KERNEL_GCC.exists():
        nb, nr = gcc.load_kernel_driver(KERNEL_GCC)
        log(f"  clocks: {nb} branches, {nr} generators from {KERNEL_GCC.name}")
    else:
        # Minimum the PBL touches, offsets as in gcc-msm8953.c.
        for off, n in ((0x16004, "crypto_clk_src"), (0x42004, "sdcc1_apps_clk_src"), (0x43004, "sdcc2_apps_clk_src")):
            gcc.add_rcg(GCC_BASE + off, n)
        for off, n in ((0x42018, "gcc_sdcc1_apps_clk"), (0x4201C, "gcc_sdcc1_ahb_clk"),
                       (0x43018, "gcc_sdcc2_apps_clk"), (0x4301C, "gcc_sdcc2_ahb_clk")):
            gcc.add_branch(GCC_BASE + off, n)
        log(f"  clocks: built-in minimum table ({KERNEL_GCC} not found)")
    return models + [gcc]


def main(argv=None):
    args = parse_args(argv, description=__doc__ or "Unicorn harness for the MSM8953 PBL dump (EDL/Sahara scope).")
    rom, image_len = image.load(args.dump, args.keep_fcse, args.no_mmu, args.patch_addr)

    uc = build(rom, args)
    state = RunState()
    models = build_models(args)
    inst = Instrumentation(args, state, models)
    inst.install(uc)

    for note in image.NOTES:
        log("  " + note)
    log(f"image {args.dump.name}: {image_len:#x} bytes, sha-prefixed entry at 0x0 -> {int.from_bytes(rom[0x314:0x318], 'little'):#x}")
    log(
        f"config: bootmode={args.bootmode} index={args.index} "
        f"path={'bit5-clear (ldr pc,[0x210000])' if args.bit5_clear else 'bit5-set (0x105910)'}"
        f"{' warm-cookie' if args.warm else ''}"
    )
    log(f"budget: {args.steps} instructions\n")

    try:
        uc.emu_start(ROM_ALIAS, NEVER, count=args.steps)
    except Exception as exc:
        state.stop = f"emu stopped: {exc}"
    if state.stop is None and state.n >= args.steps:
        state.stop = f"instruction budget {args.steps} exhausted"

    state.pc_final = uc.reg_read(UC_ARM_REG_PC)
    state.sp_final = uc.reg_read(UC_ARM_REG_SP)
    report.print_report(uc, state, args, models, inst.md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
