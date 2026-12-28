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

# APCS cold-init handshake (decoded from tz.mbn 0x865017ec, the function that
# stalled the lift). It is a command/acknowledge FSM: TZ writes a command code to
# the command register, then polls the ack bit = log2(cmd) in two status words;
# a new command drops the previous ack (one poll waits for a bit to *clear*). The
# faithful model is therefore a latch: on a write to the command register, set both
# status words to the written value. See docs/el3_emulation_strategy.md.
APCS_CMD = 0x0b1c0850      # [x8-8]  command register (TZ writes 1/2/4/8)
APCS_STATUS = 0x0b1c0858   # [x8]    primary ack status
APCS_STATUS2 = 0x0b1c08b0  # [x8+0x58] secondary ack status
APCS_PAGES = (0x0b010000, 0x0b110000, 0x0b1c0000)  # cluster + APCC blocks

HANDOFF_ERET = 0x865002d8   # the EL3 cold-init eret to the S-EL1 body (QSEE)

# QSEE S-EL1 syscall front (docs/attack_surface_map.md "QSEE S-EL1 syscall dispatch").
QSEE_SYSCALL_DISP = 0x86582c70   # selector in w0, arg block in x1 (-> x19)
QSEE_TABLE1 = (0x865e9e80, 0xfc, 11)   # (base, selector bias, entries)
QSEE_TABLE2 = (0x865e9ab8, 0x79, 121)
QSEE_PARK = 0x86577844           # the b . QSEE cold-init settles at


def log(*a):
    print("[tz-lift]", *a, file=sys.stderr)


class TzLift:
    def __init__(self, path, trace=False, mmio_fill=None, apcs=True, into_qsee=False):
        self.into_qsee = into_qsee   # continue through the eret into the S-EL1 body
        self.img = Image(path)
        if not self.img.is64:
            raise ValueError("tz.mbn should be AArch64")
        self.trace = trace
        self.mmio_fill = mmio_fill   # byte value to back new MMIO reads with (e.g. 0xff)
        self.apcs = apcs             # model the APCS cold-init handshake
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        self.sysregs = {}          # (op0,op1,crn,crm,op2) -> value (shadow EL3/EL2 regs)
        # The lift runs guest code at EL1 but *is* the EL3 firmware: CurrentEL must
        # read as EL3 (3<<2) so TZ's own "am I at EL3?" checks (e.g. 0x86508234,
        # gating the EL3 page-table setup) take the right path.
        self.sysregs[(3, 0, 4, 2, 2)] = 3 << 2   # CurrentEL = EL3
        self.mmio = []             # ordered (pc, addr, size, kind) of modelled MMIO
        self.apcs_log = []         # (pc, cmd) command writes the APCS model answered
        self.handoff = None        # EL3->S-EL1 eret handoff, captured when reached
        self.mapped = set()
        self._syscall_hooks = False    # probe_syscall installs its hooks once
        self._syscall_sink = None
        self._load_segments()
        self._install_hooks()
        if self.apcs:
            self._install_apcs()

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

    # elr_el3 is written by TZ for its eret handoff, but the guest runs at EL1, so
    # the eret actually consumes ELR_EL1: mirror it there too, so the handoff lands
    # on the real target instead of 0.
    _MIRROR = {(3, 6, 4, 0, 1): A.UC_ARM64_REG_ELR_EL1}

    def _on_msr(self, uc, reg, cp, user):
        key = self._key(cp)
        val = uc.reg_read(reg)
        self.sysregs[key] = val
        if key in self._MIRROR:
            uc.reg_write(self._MIRROR[key], val)
        uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_PC) + 4)
        return 1

    def _on_sys(self, uc, reg, cp, user):
        # SYS-class maintenance (tlbi/ic/dc/at). The lift keeps the MMU off and
        # holds no real TLB/caches, so these EL3 ops (which would fault at EL1)
        # are no-ops: just step over them.
        uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_PC) + 4)
        return 1

    def _on_pstate(self, uc, addr, size, user):
        # MSR-immediate PSTATE writes (msr daifset/daifclr/spsel/pan/..., #imm) set
        # interrupt-mask and mode bits. Unicorn's AArch64 model raises UC_ERR_EXCEPTION
        # on them, and the lift has no interrupt/exception machinery for them to affect,
        # so step over them. The MSR-immediate form is not caught by the INS_MSR hook
        # (register form only); gate on the system-instruction opcode space (0xD5...)
        # so ordinary instructions are not decoded.
        word = int.from_bytes(uc.mem_read(addr, 4), "little")
        if word >> 24 != 0xD5:
            return
        ins = next(self.img.cs.disasm(word.to_bytes(4, "little"), addr), None)
        if ins and ins.mnemonic == "msr" and "#" in ins.op_str:
            uc.reg_write(A.UC_ARM64_REG_PC, addr + 4)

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
        u.hook_add(UC_HOOK_INSN, self._on_sys, None, 1, 0, A.UC_ARM64_INS_SYS)
        u.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED
                   | UC_HOOK_MEM_FETCH_UNMAPPED, self._on_unmapped)
        if self.trace:
            u.hook_add(UC_HOOK_CODE, self._on_code)
        if self.into_qsee:
            u.hook_add(UC_HOOK_CODE, self._on_pstate)
        # capture the EL3->S-EL1 cold-init eret (0x865002d8); by default stop there
        # (the S-EL1 body, QSEE, is a separate OS), or with --into-qsee continue into it.
        u.hook_add(UC_HOOK_CODE, self._on_handoff, None,
                   HANDOFF_ERET, HANDOFF_ERET)

    def _on_handoff(self, uc, addr, size, user):
        if self.handoff is not None:
            return
        self.handoff = {
            "elr_el3": self.sysregs.get((3, 6, 4, 0, 1), 0),
            "spsr_el3": self.sysregs.get((3, 6, 4, 0, 0), 0),
            "x0": uc.reg_read(A.UC_ARM64_REG_X0), "x1": uc.reg_read(A.UC_ARM64_REG_X1),
            "x2": uc.reg_read(A.UC_ARM64_REG_X2), "x3": uc.reg_read(A.UC_ARM64_REG_X3),
        }
        # Default: stop here, the S-EL1 body (QSEE) is a separate OS. With --into-qsee,
        # let the eret proceed (it consumes ELR_EL1, mirrored to the S-EL1 entry) and
        # keep running so the first QSEE instructions and their faults are observed.
        if not self.into_qsee:
            uc.emu_stop()

    # -- APCS handshake model --------------------------------------------------
    def _install_apcs(self):
        from unicorn import UC_HOOK_MEM_WRITE
        for p in APCS_PAGES:
            self._map(p, PAGE)        # mapped RAM so these are not "unmapped MMIO"
        # latch: a write to the command register sets both ack status words
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_apcs_cmd, None,
                         APCS_CMD, APCS_CMD + 4)

    def _on_apcs_cmd(self, uc, access, addr, size, value, user):
        cmd = value & 0xFFFFFFFF
        uc.mem_write(APCS_STATUS, struct.pack("<I", cmd))
        uc.mem_write(APCS_STATUS2, struct.pack("<I", cmd))
        self.apcs_log.append((uc.reg_read(A.UC_ARM64_REG_PC), cmd))
        if self.trace:
            log(f"APCS cmd={cmd:#x} -> ack bit{cmd.bit_length()-1 if cmd else '-'}")
        return True

    # -- run -------------------------------------------------------------------
    def run(self, max_insns=200000, x0=0, x30=0):
        self.uc.reg_write(A.UC_ARM64_REG_X0, x0)
        self.uc.reg_write(A.UC_ARM64_REG_X30, x30)
        try:
            self.uc.emu_start(ENTRY, 0, count=max_insns)
            if self.into_qsee:
                pc = self.uc.reg_read(A.UC_ARM64_REG_PC)
                stop = (f"ran into QSEE S-EL1, stopped at pc={pc:#x} (count reached)"
                        if pc >= 0x86540000 else "count/until reached")
            elif self.handoff:
                stop = "EL3 cold-init complete: eret handoff to S-EL1"
            else:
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

    # -- whole-table x20 audit -------------------------------------------------
    # Each slot of the caller buffer is seeded with a distinctive value that is also
    # a *mappable pointer* in a reserved window, so when TZ follows a buffer value as
    # a pointer (a nested dereference of attacker-controlled data) it lands in that
    # window and we see it -- and whether it is a READ (copy from the caller address)
    # or a WRITE (store to the caller address = an arbitrary-write primitive).
    SENTINEL_BASE = 0x5500000000
    SENTINEL_SPAN = 0x100000

    @classmethod
    def _sentinel(cls, off):
        return cls.SENTINEL_BASE | (off << 8) | 0xAA

    def probe_handler(self, index, disp=0x86501c20, max_insns=60000, warm=False):
        """Enter one dispatch-table handler (w28=index) with x20 pointing at a
        sentinel-filled caller buffer. Return which buffer offsets the handler
        reads/writes and every nested dereference of a buffer value, tagged R/W.

        warm=False (default): cold machine. Handler-internal branches that depend on
        registers other than x20 take the zero-filled path, so the offset set is a
        floor, not a proof of the complete structure.

        warm=True: run EL3 cold-init to the S-EL1 eret handoff first, so the handler
        executes with the EL3 context-save areas and globals that cold-init set up --
        exercising the state-dependent (gated) paths the cold probe cannot reach."""
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        BUF, STK = 0x44000000, 0x50000000
        if warm:
            # run ENTRY -> cold init -> eret handoff (stops there, into_qsee False)
            self.run(max_insns=4_000_000)
        self._map(BUF, 0x1000)
        self._map(STK, 0x10000)
        for off in range(0, 0x200, 8):
            self.uc.mem_write(BUF + off, struct.pack("<Q", self._sentinel(off)))
        reads, writes, nested = [], [], []

        def on_buf(uc, access, addr, size, value, user):
            if BUF <= addr < BUF + 0x1000:
                (writes if access == 20 else reads).append((addr - BUF, size, value))
            return True

        def on_nested(uc, access, addr, size, value, user):
            src = (addr >> 8) & 0xFFF            # which [x20+src] value was followed
            pc = uc.reg_read(A.UC_ARM64_REG_PC)
            nested.append(("W" if access == 20 else "R", src, addr, size, pc, value))
            return True

        self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_buf, None, BUF, BUF + 0x1000)
        lo, hi = self.SENTINEL_BASE, self.SENTINEL_BASE + self.SENTINEL_SPAN
        for p in range(lo, hi, PAGE):
            if p not in self.mapped:
                self.uc.mem_map(p, PAGE); self.mapped.add(p)
        self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_nested, None, lo, hi)
        self.uc.reg_write(A.UC_ARM64_REG_X20, BUF)
        self.uc.reg_write(A.UC_ARM64_REG_X19, 0)
        self.uc.reg_write(A.UC_ARM64_REG_X28, index)
        self.uc.reg_write(A.UC_ARM64_REG_SP, STK + 0x8000)
        try:
            self.uc.emu_start(disp, 0, count=max_insns)
            stop = "count"
        except UcError as e:
            stop = str(e).split(" (")[0]
        return {"reads": reads, "writes": writes, "nested": nested, "stop": stop}

    def warm_qsee(self, max_insns=2_000_000):
        """Run EL3 cold-init through the eret into QSEE and on to its S-EL1 park,
        so the syscall handlers see the QSEE globals/context cold-init set up.
        Requires the machine to have been built with into_qsee=True (the eret
        continuation and _on_pstate hooks are installed at construction)."""
        assert self.into_qsee, "build TzLift(into_qsee=True) before warm_qsee()"
        return self.run(max_insns=max_insns)

    def install_fake_task(self, lo, hi, perm=0xFFFFFFFFFFFFFFFF, task=0x46000000):
        """Synthesise a current-task object so the shared gate `0x8658850c` accepts
        a pointer in [lo, hi). The gate reads the task at `[0x86615000+0x6e0]` and
        checks the pointer against a window table at task+0x278 via `0x865884a8`:
        each 0x28-byte entry holds base(+0x8), size(+0x10), perm(+0x18); a pointer
        passes if perm matches and base <= ptr, ptr+size <= base+size. One entry
        covering [lo, hi) with all perms lets gated handlers proceed past the gate
        so `--audit-syscalls` can exercise their post-gate bodies."""
        self._map(task, 0x1000)
        base = task + 0x278
        self.uc.mem_write(base + 0x08, struct.pack("<Q", lo))
        self.uc.mem_write(base + 0x10, struct.pack("<Q", hi - lo))
        self.uc.mem_write(base + 0x18, struct.pack("<Q", perm))
        self._map(0x86615000, 0x1000)
        self.uc.mem_write(0x86615000 + 0x6E0, struct.pack("<Q", task))

    def probe_syscall(self, selector, disp=QSEE_SYSCALL_DISP, max_insns=80000):
        """Enter the QSEE syscall dispatcher with w0=selector and x1 pointing at a
        sentinel-filled argument block, on an already-warmed machine. Report which
        arg-block offsets the handler reads/writes and every nested dereference of a
        caller-supplied (sentinel) value, tagged R/W. A nested dereference means the
        handler followed an attacker-controlled arg word as a pointer; the question
        is then whether it did so before or behind the shared gate 0x8658850c.

        Floor, not proof: handlers reached in the parked state take whichever branch
        the current QSEE globals select, so this maps what is reachable, not the whole
        structure. Re-seeds the buffer and registers each call so a sweep can reuse
        one warmed machine."""
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        BUF, STK = 0x44000000, 0x50000000
        for base, size in ((BUF, 0x1000), (STK, 0x10000)):
            if (base & ~0xFFF) not in self.mapped:
                self._map(base, size)
        for off in range(0, 0x200, 8):
            self.uc.mem_write(BUF + off, struct.pack("<Q", self._sentinel(off)))
        reads, writes, nested = [], [], []
        self._syscall_sink = (reads, writes, nested)   # hooks append here

        if not self._syscall_hooks:
            def on_buf(uc, access, addr, size, value, user):
                rd, wr, _ = self._syscall_sink
                if BUF <= addr < BUF + 0x1000:
                    (wr if access == 20 else rd).append((addr - BUF, size, value))
                return True

            def on_nested(uc, access, addr, size, value, user):
                src = (addr >> 8) & 0xFFF
                pc = uc.reg_read(A.UC_ARM64_REG_PC)
                self._syscall_sink[2].append(
                    ("W" if access == 20 else "R", src, addr, size, pc, value))
                return True

            self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_buf, None,
                             BUF, BUF + 0x1000)
            lo, hi = self.SENTINEL_BASE, self.SENTINEL_BASE + self.SENTINEL_SPAN
            for p in range(lo, hi, PAGE):
                if p not in self.mapped:
                    self.uc.mem_map(p, PAGE); self.mapped.add(p)
            self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_nested, None, lo, hi)
            self._syscall_hooks = True
        self.uc.reg_write(A.UC_ARM64_REG_X0, selector & 0xFFFFFFFF)
        self.uc.reg_write(A.UC_ARM64_REG_X1, BUF)
        self.uc.reg_write(A.UC_ARM64_REG_X19, BUF)
        self.uc.reg_write(A.UC_ARM64_REG_SP, STK + 0x8000)
        try:
            self.uc.emu_start(disp, 0, count=max_insns)
            stop = "count"
        except UcError as e:
            stop = str(e).split(" (")[0]
        return {"reads": reads, "writes": writes, "nested": nested, "stop": stop}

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
        if self.apcs_log:
            cmds = ", ".join(f"{c:#x}@{pc:#x}" for pc, c in self.apcs_log)
            print(f"\nAPCS handshake commands answered ({len(self.apcs_log)}): {cmds}")
        if self.handoff:
            h = self.handoff
            print(f"\nEL3 -> S-EL1 handoff (eret at {HANDOFF_ERET:#x}):")
            print(f"  ELR_EL3 = {h['elr_el3']:#x}   SPSR_EL3 = {h['spsr_el3']:#x}")
            print(f"  x0={h['x0']:#x} x1={h['x1']:#x} x2={h['x2']:#x} x3={h['x3']:#x}")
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


def audit_dispatch(path, lo=0x00, hi=0x38, max_insns=60000, warm=False):
    """Sweep the whole EL3 dispatch table (handler indices lo..hi), one fresh machine
    per index, and print each handler's x20 structure footprint plus any nested
    dereference of an attacker-controlled buffer value (R = read-from, W = write-to).
    A handler that only reads [x20]/[x20+8] and writes a constant back to [x20] is the
    benign SMC return-ABI shape; flags mark the ones that do more. warm=True runs EL3
    cold-init to the S-EL1 handoff before each handler so state-dependent (gated) paths
    are exercised."""
    kind = "warm (post-cold-init)" if warm else "cold-handler"
    print(f"== EL3 dispatch-table x20 audit ({path}) ==")
    print(f"   table VA 0x86508350, indices {lo:#x}..{hi:#x}; {kind} probe\n")
    print(f"{'idx':>4} {'handler':>10}  {'x20 reads':<34} {'x20 writes':<14} {'nested(R/W)':<12} flags")
    interesting = []
    for idx in range(lo, hi + 1):
        lift = TzLift(path)
        tgt = struct.unpack("<Q", lift.uc.mem_read(0x86508350 + idx * 8, 8))[0]
        r = lift.probe_handler(idx, max_insns=max_insns, warm=warm)
        roff = sorted({o for o, _, _ in r["reads"]})
        woff = sorted({o for o, _, _ in r["writes"]})
        nr = sum(1 for n in r["nested"] if n[0] == "R")
        nw = sum(1 for n in r["nested"] if n[0] == "W")
        flags = []
        if nw:
            flags.append("WRITE-THROUGH-CALLER-PTR")   # candidate arbitrary write
        if nr:
            flags.append("reads-caller-ptr")
        if any(o not in (0, 8) for o in woff):
            flags.append("writes-nonreturn-slot")
        tag = " ".join(flags)
        if tag:
            interesting.append((idx, tgt, tag, nr, nw))
        rs = ",".join(hex(o) for o in roff) or "-"
        ws = ",".join(hex(o) for o in woff) or "-"
        print(f"{idx:>#4x} {tgt:>#10x}  {rs:<34} {ws:<14} {nr}/{nw:<10} {tag}")
    print("\n-- handlers that do more than compare-and-return --")
    for idx, tgt, tag, nr, nw in interesting:
        print(f"  idx {idx:#04x} -> {tgt:#x}: {tag} (nested reads={nr}, writes={nw})")
    if not any(nw for *_, nw in interesting):
        print("  No handler WROTE through a caller-controlled pointer in this probe"
              "\n  (consistent with the data-flow-is-TZ->EL1 finding; write paths are gated).")
    return interesting


def audit_syscalls(path, max_insns=80000, warm_insns=2_000_000):
    """Warm one machine into the QSEE S-EL1 park, then enter the QSEE syscall
    dispatcher for every real selector with a sentinel-filled arg block. Report, per
    selector, how many arg words the handler dereferenced as pointers (nested R/W) --
    the signal for a handler that follows a caller value as an address. The shared
    gate 0x8658850c rejects when the current-task window is unset, so in the parked
    state most handlers bail at the gate; a selector that dereferences a sentinel
    anyway did so *before* the gate and is the one to read by hand."""
    print(f"== QSEE S-EL1 syscall sweep ({path}) ==")
    lift = TzLift(path, into_qsee=True)
    stop = lift.warm_qsee(max_insns=warm_insns)
    pc = lift.uc.reg_read(A.UC_ARM64_REG_PC)
    print(f"   warmed into QSEE: stop={stop!r} pc={pc:#x}"
          f"{' (park)' if pc == QSEE_PARK else ''}")
    # Arm a current-task object whose permitted window covers the sentinel span, so
    # gated handlers pass the gate 0x8658850c on a sentinel pointer and run their
    # post-gate bodies (lifts the parked-state "floor"; see attack_surface_map.md).
    lift.install_fake_task(TzLift.SENTINEL_BASE,
                           TzLift.SENTINEL_BASE + TzLift.SENTINEL_SPAN)
    print("   armed a current-task object (gate window = sentinel span)\n")
    # Enumerate real selectors from both jump tables (skip the default/error target,
    # taken as the value that recurs most across a table).
    selectors = []
    for base, bias, n in (QSEE_TABLE2, QSEE_TABLE1):
        ents = [struct.unpack("<Q", lift.uc.mem_read(base + i * 8, 8))[0] for i in range(n)]
        default = max(set(ents), key=ents.count)
        for i, tgt in enumerate(ents):
            # dispatcher indexes table[w0 + bias]; the selector is thus i - bias
            # (negative), passed in w0 as a 32-bit value.
            if tgt != default:
                selectors.append(((i - bias) & 0xFFFFFFFF, tgt))
    print(f"   {len(selectors)} real selectors across both tables\n")
    print(f"{'sel':>8} {'handler':>12}  {'arg reads':<26} {'nested R/W':<10} flag")
    flagged = []
    for sel, tgt in selectors:
        signed = sel - 0x100000000 if sel >= 0x80000000 else sel
        r = lift.probe_syscall(sel, max_insns=max_insns)
        roff = sorted({o for o, _, _ in r["reads"]})
        nr = sum(1 for n in r["nested"] if n[0] == "R")
        nw = sum(1 for n in r["nested"] if n[0] == "W")
        flag = ""
        if nw:
            flag = "WRITE-THROUGH-ARG-PTR"
        elif nr:
            flag = "reads-arg-as-ptr"
        if flag:
            flagged.append((signed, tgt, nr, nw, sorted({n[1] for n in r["nested"]})))
        rs = ",".join(hex(o) for o in roff[:8]) or "-"
        print(f"{signed:>8} {tgt:>#12x}  {rs:<26} {nr}/{nw:<8} {flag}")
    print("\n-- selectors that dereferenced a caller arg as a pointer --")
    if not flagged:
        print("  None. Every reached handler either validated via the gate / a handle"
              "\n  lookup first, or only read scalar arg words (floor: parked-state paths).")
    for sel, tgt, nr, nw, srcs in flagged:
        where = ",".join(f"+{s:#x}" for s in srcs)
        print(f"  sel {sel:#x} -> {tgt:#x}: nested R={nr} W={nw} via arg words {where}")
    return flagged


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("image", nargs="?", default="dumps/tz.mbn")
    ap.add_argument("--max-insns", type=int, default=200000)
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--mmio-fill", type=lambda s: int(s, 0), default=None,
                    help="byte to back new MMIO read pages with, e.g. 0xff to pass poll loops")
    ap.add_argument("--no-apcs", action="store_true",
                    help="disable the APCS cold-init handshake model (TZ will stall at it)")
    ap.add_argument("--x0", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--x30", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--dispatch", type=lambda s: int(s, 0), default=None,
                    help="jump straight to the x20 dispatcher with this w28 index and test x20 deref")
    ap.add_argument("--into-qsee", action="store_true",
                    help="continue through the EL3->S-EL1 eret into the QSEE body")
    ap.add_argument("--audit-dispatch", action="store_true",
                    help="sweep the whole EL3 dispatch table and map each handler's "
                         "x20 (caller-pointer) footprint, flagging nested dereferences")
    ap.add_argument("--audit-dispatch-warm", action="store_true",
                    help="like --audit-dispatch, but run EL3 cold-init to the S-EL1 handoff "
                         "before each handler so state-dependent (gated) paths are exercised")
    ap.add_argument("--audit-syscalls", action="store_true",
                    help="warm into the QSEE S-EL1 park, then sweep every real QSEE syscall "
                         "selector with a sentinel arg block and flag handlers that "
                         "dereference a caller arg as a pointer")
    args = ap.parse_args()
    if args.audit_dispatch or args.audit_dispatch_warm:
        audit_dispatch(args.image,
                       max_insns=args.max_insns if args.max_insns != 200000 else 60000,
                       warm=args.audit_dispatch_warm)
        return 0
    if args.audit_syscalls:
        audit_syscalls(args.image,
                       max_insns=args.max_insns if args.max_insns != 200000 else 80000)
        return 0
    lift = TzLift(args.image, trace=args.trace, mmio_fill=args.mmio_fill,
                  apcs=not args.no_apcs, into_qsee=args.into_qsee)
    if args.dispatch is not None:
        lift.exercise_dispatcher(args.dispatch, max_insns=args.max_insns)
        return 0
    stop = lift.run(max_insns=args.max_insns, x0=args.x0, x30=args.x30)
    lift.report(stop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
