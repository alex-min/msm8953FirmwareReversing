#!/usr/bin/env python3
"""Lift and run tz.mbn (AArch64 EL3) in userspace-style emulation.

Approach endorsed by the maintainer ("qemu user should do"): don't try to boot TZ
as full-system EL3 firmware (Unicorn can't -- see docs/el3_emulation_strategy.md,
"Unicorn 2.x does not execute AArch64 EL3"), run its code at EL1 with the EL3
machinery faked. Unicorn is the library form of qemu-user's TCG engine, so this is
the offline realization of the qemu-user path (the qemu-aarch64 user binary is not
installed here).

What it does:
  - loads tz.mbn's PT_LOAD (and the 0x866fd000 data) segments at their VAs;
  - intercepts every EL3/EL2 msr/mrs via MRS/MSR instruction hooks, backed by a
    shadow system-register file (reads return the shadow, writes update it), so the
    privileged accesses that would fault at EL1 become no-ops that record intent;
  - keeps the MMU off (Unicorn can't walk guest tables anyway) -- the page tables
    TZ programs into TTBR0_EL3 are simply recorded, not activated;
  - maps unmapped accesses on demand, zero-filled, and LOGS them in order, so the
    MMIO TZ touches during cold init is produced empirically (the real
    device-dependency order, cf. the predicted table in the strategy note).

Run: .venv/bin/python harness/tz_lift.py --max-insns 200000 [--trace]
"""
import argparse
import struct
import sys

from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError, UC_HOOK_INSN,
                     UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
                     UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_CODE)
from unicorn import arm64_const as A

sys.path.insert(0, __file__.rsplit("/", 2)[0])
from harness.mbn import Image

ENTRY = 0x86500000
PAGE = 0x1000


def log(*a):
    print("[tz-lift]", *a, file=sys.stderr)


class TzLift:
    def __init__(self, path, trace=False, mmio_fill=None):
        self.img = Image(path)
        if not self.img.is64:
            raise ValueError("tz.mbn should be AArch64")
        self.trace = trace
        self.mmio_fill = mmio_fill   # byte value to back new MMIO reads with (e.g. 0xff)
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        self.sysregs = {}          # (op0,op1,crn,crm,op2) -> value (shadow EL3/EL2 regs)
        self.mmio = []             # ordered (pc, addr, size, kind) of modelled MMIO
        self.mapped = set()
        self._load_segments()
        self._install_hooks()

    # -- memory ----------------------------------------------------------------
    def _map(self, base, size):
        base &= ~(PAGE - 1)
        size = (size + (PAGE - 1)) & ~(PAGE - 1)
        for off in range(0, size, PAGE):
            p = base + off
            if p not in self.mapped:
                self.uc.mem_map(p, PAGE)
                self.mapped.add(p)

    def _load_segments(self):
        for va, filesz, memsz, off, pt in self.img.segs:
            if memsz == 0 or va == 0:
                continue
            self._map(va, memsz)
            if filesz:
                self.uc.mem_write(va, self.img.data[off:off + filesz])
        log(f"loaded {len(self.mapped)} pages from {self.img.path}")

    # -- system registers ------------------------------------------------------
    @staticmethod
    def _key(cp):
        return (cp.op0, cp.op1, cp.crn, cp.crm, cp.op2)

    def _on_mrs(self, uc, reg, cp, user):
        val = self.sysregs.get(self._key(cp), 0)
        uc.reg_write(reg, val)
        uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_PC) + 4)
        return 1

    def _on_msr(self, uc, reg, cp, user):
        self.sysregs[self._key(cp)] = uc.reg_read(reg)
        uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_PC) + 4)
        return 1

    # -- MMIO (unmapped) -------------------------------------------------------
    def _on_unmapped(self, uc, access, addr, size, value, user):
        pc = uc.reg_read(A.UC_ARM64_REG_PC)
        kind = {19: "r", 20: "w", 21: "x"}.get(access, str(access))
        self.mmio.append((pc, addr, size, kind))
        if kind == "x":
            log(f"FETCH-unmapped at {addr:#x} from pc={pc:#x} -- stop")
            return False   # can't fetch garbage; stop the run
        new_page = (addr & ~(PAGE - 1)) not in self.mapped
        self._map(addr, size)  # back it with RAM and continue
        if self.mmio_fill is not None and new_page and kind == "r":
            self.uc.mem_write(addr & ~(PAGE - 1), bytes([self.mmio_fill]) * PAGE)
        if self.trace:
            log(f"MMIO {kind}{size*8} {addr:#x} pc={pc:#x}")
        return True

    def _on_code(self, uc, addr, size, user):
        if self.trace:
            ins = next(self.img.cs.disasm(bytes(uc.mem_read(addr, size)), addr), None)
            if ins:
                log(f"{addr:#010x}  {ins.mnemonic}\t{ins.op_str}")

    def _install_hooks(self):
        u = self.uc
        u.hook_add(UC_HOOK_INSN, self._on_mrs, None, 1, 0, A.UC_ARM64_INS_MRS)
        u.hook_add(UC_HOOK_INSN, self._on_msr, None, 1, 0, A.UC_ARM64_INS_MSR)
        u.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED
                   | UC_HOOK_MEM_FETCH_UNMAPPED, self._on_unmapped)
        if self.trace:
            u.hook_add(UC_HOOK_CODE, self._on_code)

    # -- run -------------------------------------------------------------------
    def run(self, max_insns=200000, x0=0, x30=0):
        self.uc.reg_write(A.UC_ARM64_REG_X0, x0)
        self.uc.reg_write(A.UC_ARM64_REG_X30, x30)
        try:
            self.uc.emu_start(ENTRY, 0, count=max_insns)
            stop = "count/until reached"
        except UcError as e:
            stop = f"{e} at pc={self.uc.reg_read(A.UC_ARM64_REG_PC):#x}"
        return stop

    # -- SMC dispatcher exerciser ---------------------------------------------
    def exercise_dispatcher(self, index, disp=0x86501c20, max_insns=20000):
        """Jump to the x20-indexed SMC dispatcher with x20 pointing at a caller
        buffer full of sentinels, and log every access to that buffer. Tests the
        project's central claim (FINDINGS Live Test #1): is x20 a caller-controlled
        pointer that TZ dereferences?"""
        BUF = 0x44000000
        STK = 0x50000000
        self._map(BUF, 0x1000)
        self._map(STK, 0x10000)
        # distinctive sentinels so we can see which offset is read where
        sentinels = {0x00: index, 0x08: 0xA1A1A1A1A1A1A1A1, 0x10: 0xB2B2B2B2B2B2B2B2,
                     0x18: 0xC3C3C3C3C3C3C3C3, 0x20: 0xD4D4D4D4D4D4D4D4,
                     0x30: 0xE5E5E5E5E5E5E5E5, 0x48: 0xF6F6F6F6F6F6F6F6,
                     0xf8: 0x1717171717171717, 0x100: 0x2828282828282828,
                     0x198: 0x3939393939393939}
        for off, val in sentinels.items():
            self.uc.mem_write(BUF + off, struct.pack("<Q", val))
        buf_hits = []

        def on_buf(uc, access, addr, size, value, user):
            if BUF <= addr < BUF + 0x1000:
                pc = uc.reg_read(A.UC_ARM64_REG_PC)
                kind = "W" if access in (20,) else "R"
                buf_hits.append((pc, addr - BUF, size, kind, value))
            return True
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_buf, None, BUF, BUF + 0x1000)
        self.uc.reg_write(A.UC_ARM64_REG_X20, BUF)
        self.uc.reg_write(A.UC_ARM64_REG_X19, 0)
        self.uc.reg_write(A.UC_ARM64_REG_X28, index)   # FID-derived dispatch index
        self.uc.reg_write(A.UC_ARM64_REG_SP, STK + 0x8000)
        try:
            self.uc.emu_start(disp, 0, count=max_insns)
            stop = "count reached"
        except UcError as e:
            stop = f"{e} at pc={self.uc.reg_read(A.UC_ARM64_REG_PC):#x}"
        print(f"== dispatcher exercise: index w28={index:#x}, x20={BUF:#x} ==")
        print(f"stop: {stop}")
        print(f"caller-buffer (x20) accesses: {len(buf_hits)}")
        for pc, off, size, kind, val in buf_hits[:30]:
            v = f" val={val:#x}" if kind == "W" else ""
            print(f"  {kind}{size*8:<2} [x20+{off:#05x}]  pc={pc:#x}{v}")
        return buf_hits

    def report(self, stop):
        print("== tz.mbn userspace lift ==")
        print(f"entry {ENTRY:#x}  stop: {stop}")
        print(f"final pc={self.uc.reg_read(A.UC_ARM64_REG_PC):#x}")
        print(f"\nEL3/EL2 sysreg writes captured ({len(self.sysregs)}):")
        names = {(3,6,1,1,0):"SCR_EL3",(3,6,1,0,0):"SCTLR_EL3",(3,6,2,0,0):"TTBR0_EL3",
                 (3,6,2,0,2):"TCR_EL3",(3,6,10,2,0):"MAIR_EL3",(3,6,12,0,0):"VBAR_EL3",
                 (3,6,1,1,2):"CPTR_EL3",(3,4,2,0,0):"TTBR0_EL2",(3,4,1,0,0):"SCTLR_EL2"}
        for k, v in self.sysregs.items():
            print(f"  {names.get(k, str(k)):12} = {v:#x}")
        print(f"\nMMIO touches in order ({len(self.mmio)} total, first 40):")
        seen = []
        for pc, addr, size, kind in self.mmio:
            base = addr & ~0xFFF
            tag = (base, kind)
            if tag not in seen:
                seen.append(tag)
                print(f"  {kind}{size*8:<2} {addr:#010x}  (pc {pc:#x})")
            if len(seen) >= 40:
                break


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image", nargs="?", default="dumps/tz.mbn")
    ap.add_argument("--max-insns", type=int, default=200000)
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--mmio-fill", type=lambda s: int(s, 0), default=None,
                    help="byte to back new MMIO read pages with, e.g. 0xff to pass poll loops")
    ap.add_argument("--x0", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--x30", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--dispatch", type=lambda s: int(s, 0), default=None,
                    help="jump straight to the x20 dispatcher with this w28 index and test x20 deref")
    args = ap.parse_args()
    lift = TzLift(args.image, trace=args.trace, mmio_fill=args.mmio_fill)
    if args.dispatch is not None:
        lift.exercise_dispatcher(args.dispatch, max_insns=args.max_insns)
        return 0
    stop = lift.run(max_insns=args.max_insns, x0=args.x0, x30=args.x30)
    lift.report(stop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
