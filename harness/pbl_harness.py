#!/usr/bin/env python3
"""First-pass Unicorn harness for the MSM8953 PBL (BootROM) dump.

Scope: EDL/Sahara only. No device, no flashing, no network.

Memory map, reset register contract and milestone addresses come from
docs/pbl_emulation_plan.md. Unmapped accesses are mapped on demand and logged,
so the run doubles as a discovery pass for regions the static inventory missed.

Usage:
    .venv/bin/python harness/pbl_harness.py
    .venv/bin/python harness/pbl_harness.py --bootmode 2 --steps 500000
    .venv/bin/python harness/pbl_harness.py --bit5-clear   # the ldr pc,[0x210000] path
"""

import argparse
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from unicorn import (
    Uc,
    UC_ARCH_ARM,
    UC_MODE_ARM,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
)
from unicorn.arm_const import (
    UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R2,
    UC_ARM_REG_R4,
)

REPO = Path(__file__).resolve().parent.parent
DUMP = REPO / "dumps" / "msm8953.bootrom.bin"

ROM_BASE = 0x00100000
ROM_ALIAS = 0x00000000
ROM_SIZE = 0x18000  # dump is 0x17fb2; window is probably exactly 0x18000

SRAM_BASE = 0x00118000
SRAM_SIZE = 0x18000  # covers the 0x100-stride slots up to 0x128100

RAM_BASE = 0x00200000
RAM_SIZE = 0x200000  # stack 0x205400, ctx 0x21863c, jump slot 0x210000

# Seeded MMIO pages (see the register-contract table in docs/pbl_emulation_plan.md).
MMIO_PAGES = {
    0x000A0000: 0x8000,  # boot-config block: 0xa2090 0xa6010 0xa601c 0xa602c 0xa6060 0xa606c
    0x004AB000: 0x1000,  # written by the 0x105910 path
    0x0073A000: 0x1000,  # 8-core register block
    0x01100000: 0x10000,  # 0x0110b000
    0x0193D000: 0x3000,  # 0x0193d000 + 0x100 (stops at 0x01940000)
    0x01940000: 0x1000,  # warm-boot cookie
    0x08003000: 0x4000,  # buffer/struct area
}

# Minimal stub devices: words whose reads must always carry a status bit.
# Format: address -> OR-mask forced into memory on every read, so that a
# "start then poll for done" handshake completes instead of spinning.
# The mask must be forced on the READ side: UC_HOOK_MEM_WRITE fires before the
# store commits, so a write-side force is immediately clobbered by the store.
# Discovered from traces, not from documentation — see docs/pbl_emulation_plan.md.
STUB_OR = {
    0x0B12102C: 0x4,  # 0x0b121000 block: write 0x13 to +0x28, set +0x2c bit0,
    # then poll +0x2c bit2 (found at 0x116518)
}

# Words whose reads must have certain bits forced CLEAR (hardware "done" bits
# that the PBL sets to start an operation and waits to be cleared).
# Format: address -> AND-mask applied to the value read (bits to keep).
STUB_AND = {
    0x01816004: 0xFFFFFFFE,  # PLL/clock block: code sets bit0 (busy) at 0x1164c8
    # then polls for it to clear (0x116538); never clears
    # in RAM -> 1000-iter timeout -> pbl_hw_init.c:0x116 fail
}

# Addresses whose reach answers a question in docs/pbl_emulation_plan.md.
MILESTONES = {
    0x00100094: "reset entry",
    0x00105910: "bit5 full-init path",
    0x001059E0: "pbl_ram_init",
    0x001059A4: "post-init hang (b .)",
    0x001100A4: "stage-2 entry",
    0x00110004: "MMU/cache disable",
    0x001035BC: "ctx dispatcher",
    0x00105CBC: "sahara packet validator",
    0x00105FB8: "sahara state machine",
    0x00106068: "ctx+0x34 read in sahara",
    0x00100258: "HANG zero-regs",
    0x00100290: "HANG secondary-core",
    0x00100244: "HANG vector slot",
}

HANG_LOOPS = {0x00100258, 0x00100290, 0x00100244, 0x001059A4, 0x001059B4}


def parse_args():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--dump", type=Path, default=DUMP)
    p.add_argument(
        "--bootmode",
        type=int,
        default=2,
        choices=range(8),
        help="value of 0x000a602c[3:1] (0-7); default 2",
    )
    p.add_argument(
        "--index",
        type=int,
        default=0,
        choices=range(4),
        help="value of 0x000a602c[7:6]; default 0",
    )
    p.add_argument(
        "--bit5-clear",
        action="store_true",
        help="take the ldr pc,[0x00210000] path instead of 0x00105910",
    )
    p.add_argument(
        "--warm",
        action="store_true",
        help="set 0x01940000 bit0 to exercise the warm-boot cookie path",
    )
    p.add_argument("--steps", type=int, default=200_000, help="instruction budget")
    p.add_argument("--full-trace", action="store_true", help="log every instruction")
    p.add_argument(
        "--map-page",
        action="append",
        default=[],
        metavar="ADDR",
        help="extra page to pre-map (repeatable)",
    )
    p.add_argument(
        "--watch",
        action="append",
        default=[],
        metavar="ADDR",
        help="log every write to this address with the PC (repeatable)",
    )
    p.add_argument(
        "--break",
        dest="breakp",
        action="append",
        default=[],
        metavar="ADDR",
        help="log PC/LR/regs when execution reaches this address (repeatable)",
    )
    p.add_argument(
        "--no-mmu",
        action="store_true",
        help="NOP the SCTLR.M-set writes in 0x110478 so addressing stays flat "
        "(the PBL's own page tables at 0x200000 otherwise remap and "
        "divert bx lr into ROM padding)",
    )
    p.add_argument(
        "--fix-bxlr",
        action="store_true",
        help="DEBUG: rewrite the `bx lr` at 0x117388 as `b 0x1107bc` to test "
        "whether Unicorn mishandles that specific bx",
    )
    p.add_argument(
        "--max-map",
        type=int,
        default=256,
        metavar="N",
        help="stop the run after this many auto-mapped pages (0 = unlimited); "
        "bounds wild-pointer runs that would otherwise map pages forever",
    )
    return p.parse_args()


def log(msg):
    print(msg, flush=True)


def main():
    args = parse_args()
    image = args.dump.read_bytes()
    if len(image) > ROM_SIZE:
        sys.exit(f"dump is {len(image):#x} bytes, larger than the {ROM_SIZE:#x} window")
    rom = image.ljust(ROM_SIZE, b"\x00")

    # Optional: keep addressing flat by NOP-ing every `mcr p15,0,Rt,c1,c0,0`
    # (SCTLR write) in the image. The PBL's own page tables at 0x200000 are
    # built for its expected map; in a flat harness they remap bx lr into ROM
    # padding (observed at 0x117388 -> 0x11738c).
    if args.no_mmu:
        sctlr_writes = (
            0x10018,
            0x10028,
            0x1006C,
            0x10094,
            0x10464,
            0x10470,
            0x104B8,
            0x104C8,
        )
        patched = bytearray(rom)
        n = 0
        for off in sctlr_writes:
            word = struct.unpack_from("<I", patched, off)[0]
            if (word & 0xFFFF0FF0) == 0xEE010F10:  # mcr p15,0,Rt,c1,c0,0
                struct.pack_into("<I", patched, off, 0xE1A00000)  # mov r0,r0 (NOP)
                n += 1
        log(f"  --no-mmu: patched {n} SCTLR writes to NOP")
        rom = bytes(patched)

    if args.fix_bxlr:
        patched = bytearray(rom)
        off = 0x17388
        word = struct.unpack_from("<I", patched, off)[0]
        if word == 0xE12FFF1E:  # bx lr
            # b 0x1107bc : PC=0x117390, delta=(0x1107BC-0x117390)/4 = -0x1AF5
            struct.pack_into("<I", patched, off, 0xEAFFE50B)
            log(f"  --fix-bxlr: patched {ROM_BASE + off:#010x} bx lr -> b 0x1107bc")
        else:
            log(
                f"  --fix-bxlr: word at {ROM_BASE + off:#010x} is {word:#010x}, not bx lr"
            )
        rom = bytes(patched)

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)

    # ROM at both 0x0 (reset vector fetch) and 0x00100000 (VBAR).
    uc.mem_map(ROM_ALIAS, ROM_SIZE, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(ROM_ALIAS, rom)
    uc.mem_map(ROM_BASE, ROM_SIZE, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(ROM_BASE, rom)

    uc.mem_map(SRAM_BASE, SRAM_SIZE, UC_PROT_ALL)
    uc.mem_map(RAM_BASE, RAM_SIZE, UC_PROT_ALL)
    for base, size in MMIO_PAGES.items():
        uc.mem_map(base, size, UC_PROT_ALL)
    for addr in args.map_page:
        base = int(addr, 0) & ~0xFFF
        uc.mem_map(base, 0x1000, UC_PROT_ALL)

    # --- reset-time register contract -------------------------------------
    uc.mem_write(0x01940000, struct.pack("<I", 1 if args.warm else 0))
    uc.mem_write(0x000A2090, struct.pack("<I", 0))  # bit0 must be 0
    uc.mem_write(0x000A6010, struct.pack("<I", 0))
    uc.mem_write(0x000A601C, struct.pack("<I", 0x8))  # bit3 set -> use 0xa602c
    uc.mem_write(0x000A6060, struct.pack("<I", 0))
    uc.mem_write(0x000A606C, struct.pack("<I", 0))
    word = (
        (args.bootmode << 1) | (args.index << 6) | (0x20 if not args.bit5_clear else 0)
    )
    uc.mem_write(0x000A602C, struct.pack("<I", word))

    # The bit5-clear path reads a jump target from RAM; no code in the image
    # ever writes it, so seed it with the ROM's own stage-2 pointer (see note).
    uc.mem_write(RAM_BASE + 0x10000, struct.pack("<I", ROM_BASE + 0x100A4))

    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)  # SVC, IRQ/FIQ masked (reset state)
    uc.reg_write(UC_ARM_REG_PC, ROM_ALIAS)  # fetch the reset vector at 0x0

    # --- state -------------------------------------------------------------
    state = {"n": 0, "last_pc": None, "stall": 0, "stop": None, "prev_pcs": []}
    seen_milestones = []
    unmapped = {}
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True

    def note_pc(pc):
        if pc in MILESTONES and (not seen_milestones or seen_milestones[-1][0] != pc):
            seen_milestones.append((pc, MILESTONES[pc]))
            log(f"  [{state['n']:>7}] MILESTONE {pc:#010x}  {MILESTONES[pc]}")

    def on_code(uc_, address, size, _user):
        state["n"] += 1
        note_pc(address)
        # First time execution leaves ROM: report how it got there.
        if not (ROM_ALIAS <= address < ROM_BASE + ROM_SIZE) and not state.get(
            "ram_logged"
        ):
            state["ram_logged"] = True
            lr = uc_.reg_read(UC_ARM_REG_LR)
            log(
                f"  [{state['n']:>7}] FIRST EXEC IN RAM at {address:#010x} "
                f"lr={lr:#010x} sp={uc_.reg_read(UC_ARM_REG_SP):#010x}"
            )
            log(
                "      preceding PCs: " + " ".join(f"{p:#x}" for p in state["prev_pcs"])
            )
        # First time execution reaches the ROM tail (data/padding past real code).
        if address >= ROM_BASE + 0x1738C and not state.get("tail_logged"):
            state["tail_logged"] = True
            lr = uc_.reg_read(UC_ARM_REG_LR)
            log(
                f"  [{state['n']:>7}] FIRST EXEC IN ROM TAIL at {address:#010x} "
                f"lr={lr:#010x}"
            )
            log(
                "      preceding PCs: " + " ".join(f"{p:#x}" for p in state["prev_pcs"])
            )
        if args.full_trace:
            for ins in md.disasm(uc_.mem_read(address, min(size, 8)), address):
                log(f"    {address:#010x}: {ins.mnemonic} {ins.op_str}")
        if address in HANG_LOOPS:
            state["stop"] = f"reached hang loop at {address:#x}"
            uc_.emu_stop()
            return
        if address == state["last_pc"]:
            state["stall"] += 1
            if state["stall"] >= 8:
                state["stop"] = f"PC stuck at {address:#x}"
                uc_.emu_stop()
                return
        else:
            state["stall"] = 0
        state["last_pc"] = address
        state["prev_pcs"].append(address)
        del state["prev_pcs"][:-40]
        if state["n"] >= args.steps:
            state["stop"] = f"instruction budget {args.steps} exhausted"
            uc_.emu_stop()

    def on_unmapped(uc_, access, address, size, value, _user):
        base = address & ~0xFFF
        span = ((address + size - 1) & ~0xFFF) - base + 0x1000
        # 3 = legacy FETCH_UNMAPPED, 21 = unicorn2's raw UC_MEM_FETCH_UNMAPPED
        prot = UC_PROT_READ | UC_PROT_EXEC if access in (3, 21) else UC_PROT_ALL
        try:
            uc_.mem_map(base, span, prot)
        except Exception as exc:  # already mapped / overlap
            unmapped[(base, "error")] = str(exc)
            return False
        unmapped[base] = unmapped.get(base, 0) + 1
        # Unicorn 2 hands the raw uc_mem_type enum to unmapped hooks:
        # 19=READ_UNMAPPED, 20=WRITE_UNMAPPED, 21=FETCH_UNMAPPED (1/2/3 are the
        # legacy codes; an even earlier version tested access==0 and mislabeled
        # every read as a write). 21=fetch confirmed by the wild march: one fault
        # per page, exactly 1024 instructions (one page of zero-word NOPs) apart,
        # fault address locked to the marching PC.
        kind = {
            19: "read",
            20: "write",
            21: "fetch",
            1: "read",
            2: "write",
            3: "fetch",
        }.get(access, f"access{access}")
        pc = uc_.reg_read(UC_ARM_REG_PC)
        log(
            f"  [{state['n']:>7}] auto-mapped {base:#010x}+{span:#x} ({kind}) "
            f"at {address:#010x} from pc {pc:#010x}"
        )
        state["mapcount"] = state.get("mapcount", 0) + 1
        if args.max_map and state["mapcount"] >= args.max_map:
            state["stop"] = f"auto-map limit {args.max_map} reached (wild access)"
            uc_.emu_stop()
        return True

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(
        UC_HOOK_MEM_UNMAPPED
        | UC_HOOK_MEM_FETCH_UNMAPPED
        | UC_HOOK_MEM_READ_UNMAPPED
        | UC_HOOK_MEM_WRITE_UNMAPPED,
        on_unmapped,
    )

    stub_hits = {}

    def on_read(uc_, access, address, size, value, _user):
        mask = STUB_OR.get(address)
        if mask is not None:
            stub_hits[address] = stub_hits.get(address, 0) + 1
            raw = bytes(uc_.mem_read(address, 4))
            current = struct.unpack("<I", raw)[0] if len(raw) == 4 else 0
            if (current & mask) != mask:
                uc_.mem_write(address, struct.pack("<I", current | mask))
        keep = STUB_AND.get(address)
        if keep is not None:
            stub_hits[address] = stub_hits.get(address, 0) + 1
            raw = bytes(uc_.mem_read(address, 4))
            current = struct.unpack("<I", raw)[0] if len(raw) == 4 else 0
            if (current & keep) != current:
                uc_.mem_write(address, struct.pack("<I", current & keep))

    uc.hook_add(UC_HOOK_MEM_READ, on_read)

    watch_addrs = {int(a, 0) for a in args.watch}
    if watch_addrs:

        def on_watch_write(uc_, access, address, size, value, _user):
            if address in watch_addrs:
                pc = uc_.reg_read(UC_ARM_REG_PC)
                log(
                    f"  [{state['n']:>7}] WRITE {address:#010x} <= {value:#010x} "
                    f"(size {size}) at pc {pc:#010x}"
                )

        uc.hook_add(UC_HOOK_MEM_WRITE, on_watch_write)

    break_addrs = {int(a, 0) for a in args.breakp}
    if break_addrs:

        def on_break(uc_, address, size, _user):
            if address in break_addrs:
                lr = uc_.reg_read(UC_ARM_REG_LR)
                r0 = uc_.reg_read(UC_ARM_REG_R0)
                r2 = uc_.reg_read(UC_ARM_REG_R2)
                r4 = uc_.reg_read(UC_ARM_REG_R4)
                cpsr = uc_.reg_read(UC_ARM_REG_CPSR)
                raw = bytes(uc_.mem_read(address, 4)).hex()
                log(
                    f"  [{state['n']:>7}] BREAK {address:#010x} "
                    f"lr={lr:#010x} r0={r0:#010x} r2={r2:#010x} r4={r4:#010x} "
                    f"cpsr={cpsr:#010x} T={cpsr >> 5 & 1} bytes={raw}"
                )

        uc.hook_add(UC_HOOK_CODE, on_break)

    # --- run ---------------------------------------------------------------
    log(
        f"image {args.dump.name}: {len(image):#x} bytes, sha-prefixed entry at 0x0 -> "
        f"{struct.unpack_from('<I', rom, 0x314)[0]:#x}"
    )
    log(
        f"config: bootmode={args.bootmode} index={args.index} "
        f"path={'bit5-clear (ldr pc,[0x210000])' if args.bit5_clear else 'bit5-set (0x105910)'}"
        f"{' warm-cookie' if args.warm else ''}"
    )
    log(f"budget: {args.steps} instructions\n")

    try:
        # `until` must differ from the entry PC, otherwise Unicorn returns at once.
        uc.emu_start(ROM_ALIAS, 0xFFFFFFFF, count=args.steps)
    except Exception as exc:
        state["stop"] = f"emu stopped: {exc}"
    if state["stop"] is None and state["n"] >= args.steps:
        state["stop"] = f"instruction budget {args.steps} exhausted"

    pc = uc.reg_read(UC_ARM_REG_PC)
    sp = uc.reg_read(UC_ARM_REG_SP)
    log("\n=== result ===")
    log(f"instructions executed : {state['n']}")
    log(f"final PC              : {pc:#010x}")
    log(f"final SP (current mode): {sp:#010x}")
    log(f"stop reason           : {state['stop'] or 'emulator returned'}")
    if seen_milestones:
        log("milestones reached    :")
        for addr, name in seen_milestones:
            log(f"    {addr:#010x}  {name}")
    else:
        log("milestones reached    : none")
    if unmapped:
        log("regions auto-mapped   :")
        for base in sorted(k for k in unmapped if isinstance(k, int)):
            log(f"    {base:#010x}  ({unmapped[base]} fault(s))")
    if stub_hits:
        log("stub-device writes    :")
        for addr in sorted(stub_hits):
            log(
                f"    {addr:#010x}  ({stub_hits[addr]} write(s), "
                f"{STUB_OR.get(addr, 0):#x} forced)"
            )

    # PBL context struct (get_ctx -> 0x0021863c) as it looks at the stop point.
    CTX = 0x0021863C
    try:
        blob = bytes(uc.mem_read(CTX, 0x78))
        log(f"context struct at {CTX:#010x}:")
        for off in range(0, 0x78, 4):
            v = struct.unpack("<I", blob[off : off + 4])[0]
            mark = "  <-- gate field (+0x38, must be 1)" if off == 0x38 else ""
            log(f"    +0x{off:02x} = 0x{v:08x}{mark}")
    except Exception as exc:
        log(f"(ctx dump failed: {exc})")

    # Backtrace: the current SP points into the RAM stack; return addresses in
    # ROM are a cheap stack walk (no frame-pointer reliability in this image).
    log("stack return addresses:")
    walked = 0
    try:
        for off in range(0, 0x80, 4):
            word = struct.unpack("<I", bytes(uc.mem_read(sp + off, 4)))[0]
            if ROM_BASE <= word < ROM_BASE + ROM_SIZE:
                log(f"    [sp+{off:#04x}] {word:#010x}")
                walked += 1
            if walked >= 8:
                break
    except Exception as exc:
        log(f"    (stack walk failed: {exc})")
    if not walked:
        log("    none")
    log("last 40 PCs           :")
    log("    " + " ".join(f"{p:#x}" for p in state["prev_pcs"]))

    # Show what the last instruction looked like, to diagnose a stall.
    if state["prev_pcs"]:
        at = state["prev_pcs"][-1]
        try:
            raw = uc.mem_read(at, 8)
            ins = next(md.disasm(raw, at), None)
            if ins:
                log(f"at final PC           : {ins.mnemonic} {ins.op_str}")
        except Exception:
            pass


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        exit(0)
