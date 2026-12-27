#!/usr/bin/env python3
"""Measure what Unicorn 2.x's AArch64 backend actually models for EL3 execution.

Context: FINDINGS question #4 — before forking the PBL harness to AArch64 to run
tz.mbn at its EL3 entry (0x86500000), find out empirically which EL3 facilities
Unicorn implements, which fault, and which silently no-op. tz.mbn is NOT needed:
every test here uses synthetic code and the documented MSM8953 register values
(vbar_el3 = 0x86504000, SCR_EL3 = 0xE00) only as realistic sentinels.

Output: a report on stdout (the deliverable); progress/errors on stderr.
Run: .venv/bin/python harness/el3_probe.py
Deps: unicorn==2.1.4, keystone-engine (assembling the guest stubs).
"""
import sys
import struct

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn import arm64_const as A
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN

KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)

# System-register encodings (op0, op1, crn, crm, op2); Unicorn CP_REG wants
# the tuple ordered (crn, crm, op0, op1, op2[, value]).
SYSREG = {
    "CurrentEL": (3, 0, 4, 2, 2),   # architecturally read-only
    "SCR_EL3":   (3, 6, 1, 1, 0),
    "SCTLR_EL3": (3, 6, 1, 0, 0),
    "TTBR0_EL3": (3, 6, 2, 0, 0),
    "TCR_EL3":   (3, 6, 2, 0, 2),
    "MAIR_EL3":  (3, 6, 10, 2, 0),
    "CPTR_EL3":  (3, 6, 1, 1, 2),
    "SPSR_EL3":  (3, 6, 4, 0, 0),
    "VBAR_EL3":  (3, 6, 12, 0, 0),
}


def cp_tuple(name, value=None):
    op0, op1, crn, crm, op2 = SYSREG[name]
    t = (crn, crm, op0, op1, op2)
    return t + (value,) if value is not None else t


def log(*a):
    print("[probe]", *a, file=sys.stderr)


class Report:
    def __init__(self):
        self.rows = []

    def add(self, section, name, verdict, detail=""):
        self.rows.append((section, name, verdict, detail))
        print(f"  {verdict:9} {name:22} {detail}")

    def section(self, title):
        print(f"\n== {title} ==")

    def summary(self):
        print("\n== summary ==")
        from collections import Counter
        c = Counter(v for _, _, v, _ in self.rows)
        for k in ("OK", "MISMATCH", "NOOP", "FAULT", "UNSUP", "INFO"):
            if c.get(k):
                print(f"  {k}: {c[k]}")


def new_uc(cpu_max=True):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    if cpu_max:
        try:
            uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        except Exception as e:
            log("cpu model set failed:", e)
    return uc


def read_currentel(uc):
    v = uc.reg_read(A.UC_ARM64_REG_CP_REG, cp_tuple("CurrentEL"))
    return (v >> 2) & 3, v


# ---------------------------------------------------------------------------

def probe_reset_el(rep):
    rep.section("A. reset exception level (default start state)")
    uc = new_uc()
    el, raw = read_currentel(uc)
    rep.add("A", "CurrentEL@reset", "INFO", f"EL{el} (raw CurrentEL={raw:#x})")
    # Can we force a higher EL by writing PSTATE / CurrentEL from the host API?
    for way, fn in (
        ("PSTATE=EL3h", lambda: uc.reg_write(A.UC_ARM64_REG_PSTATE, 0x3CD)),
        ("CP_REG CurrentEL:=3", lambda: uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("CurrentEL", 3 << 2))),
    ):
        u2 = new_uc()
        try:
            fn2 = (lambda u: (lambda: u.reg_write(A.UC_ARM64_REG_PSTATE, 0x3CD)))(u2) if "PSTATE" in way \
                else (lambda u: (lambda: u.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("CurrentEL", 3 << 2))))(u2)
            fn2()
            el2, raw2 = read_currentel(u2)
            verdict = "OK" if el2 == 3 else "NOOP"
            rep.add("A", f"force {way}", verdict, f"-> EL{el2} (raw={raw2:#x})")
        except UcError as e:
            rep.add("A", f"force {way}", "FAULT", str(e))


def probe_named_regs(rep):
    rep.section("B. named EL3 register round-trip (host API surface)")
    uc = new_uc()
    named = {
        "VBAR_EL3": A.UC_ARM64_REG_VBAR_EL3,
        "ELR_EL3":  A.UC_ARM64_REG_ELR_EL3,
        "ESR_EL3":  A.UC_ARM64_REG_ESR_EL3,
        "FAR_EL3":  A.UC_ARM64_REG_FAR_EL3,
        "SP_EL3":   A.UC_ARM64_REG_SP_EL3,
    }
    sentinel = 0x8650400000001234
    for name, rid in named.items():
        try:
            uc.reg_write(rid, sentinel)
            got = uc.reg_read(rid)
            rep.add("B", name, "OK" if got == sentinel else "MISMATCH", f"wrote {sentinel:#x} read {got:#x}")
        except UcError as e:
            rep.add("B", name, "FAULT", str(e))


def probe_cp_regs(rep):
    rep.section("C. CP_REG EL3 sysreg round-trip (generic accessor)")
    uc = new_uc()
    sentinels = {
        "SCR_EL3": 0xE00, "SCTLR_EL3": 0x30C50830, "TTBR0_EL3": 0x40000000,
        "TCR_EL3": 0x80803520, "MAIR_EL3": 0x44FF0400, "CPTR_EL3": 0x0,
        "SPSR_EL3": 0x3C5, "VBAR_EL3": 0x86504000, "CurrentEL": 3 << 2,
    }
    for name, val in sentinels.items():
        try:
            uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple(name, val))
            got = uc.reg_read(A.UC_ARM64_REG_CP_REG, cp_tuple(name))
            note = ""
            if got == val:
                v = "OK"
            elif name == "SCR_EL3" and got == (val | 0x30):
                v, note = "OK", "(RES1 bits 4,5 forced -- faithful)"
            elif name == "CurrentEL":
                v = "INFO"  # architecturally RO; mismatch is expected/allowed
            else:
                v = "NOOP" if got == 0 else "MISMATCH"
            rep.add("C", name, v, f"wrote {val:#x} read {got:#x} {note}")
        except UcError as e:
            rep.add("C", name, "FAULT", str(e))


CODE = 0x86500000
STACK = 0x90000000


def run_stub(uc, asm, count=None):
    code, _ = KS.asm(asm, CODE)
    blob = bytes(code)
    uc.mem_write(CODE, blob)
    end = CODE + len(blob)
    uc.emu_start(CODE, end, count=(count or 0))
    return end


def _guest_currentel(backdoor):
    """Execute a single `mrs x0, CurrentEL` and return the EL the GUEST sees."""
    uc = new_uc()
    uc.mem_map(CODE & ~0xFFF, 0x4000)
    if backdoor:
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("CurrentEL", 3 << 2))
    run_stub(uc, "mrs x0, CurrentEL", count=1)
    return (uc.reg_read(A.UC_ARM64_REG_X0) >> 2) & 3


def probe_guest_msr(rep):
    rep.section("D. execution EL vs. CurrentEL backdoor (the decisive test)")
    # Does the guest actually execute at the EL the CP_REG backdoor reports?
    try:
        el_default = _guest_currentel(False)
        rep.add("D", "guest mrs CurrentEL (plain)", "INFO", f"guest sees EL{el_default}")
    except UcError as e:
        rep.add("D", "guest mrs CurrentEL (plain)", "FAULT", str(e))
        el_default = None
    try:
        el_backdoor = _guest_currentel(True)
        # If the backdoor truly raised the execution EL the guest should read EL3.
        verdict = "OK" if el_backdoor == 3 else "NOOP"
        rep.add("D", "guest mrs CurrentEL (backdoor)", verdict,
                f"guest sees EL{el_backdoor} after host CP_REG CurrentEL:=3")
    except UcError as e:
        rep.add("D", "guest mrs CurrentEL (backdoor)", "FAULT", str(e))
    # Now the actual EL3-privileged write, from backdoored state.
    uc = new_uc()
    uc.mem_map(CODE & ~0xFFF, 0x4000)
    try:
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("CurrentEL", 3 << 2))
    except UcError:
        pass
    try:
        run_stub(uc, "movz x1, #0xE00; msr scr_el3, x1; mrs x2, scr_el3")
        x2 = uc.reg_read(A.UC_ARM64_REG_X2)
        rep.add("D", "guest msr/mrs scr_el3", "OK" if x2 == 0xE30 else ("NOOP" if x2 == 0 else "MISMATCH"),
                f"x2(scr_el3)={x2:#x} (expect 0xe30 w/ RES1)")
    except UcError as e:
        rep.add("D", "guest msr scr_el3", "FAULT", f"{e} -- privileged instr illegal at execution EL")


def probe_mmu(rep):
    rep.section("E. EL3 MMU: translate a VA via TTBR0_EL3/TCR_EL3/SCTLR_EL3.M")
    uc = new_uc()
    # Physical layout: code page, a page-table region, and a data page we will
    # map to a DIFFERENT virtual address to prove translation actually happened.
    PT = 0x40000000           # page-table base (phys)
    DATA_PA = 0x41000000      # physical data page
    DATA_VA = 0x50000000      # virtual address we map onto DATA_PA
    for base, size in ((CODE & ~0xFFF, 0x4000), (PT, 0x10000), (DATA_PA, 0x1000)):
        uc.mem_map(base, size)
    uc.mem_write(DATA_PA, struct.pack("<Q", 0xCAFEF00DD00D))
    # Build a 3-level 4KB-granule table mapping:
    #  - identity map the code page (so fetch still works with MMU on)
    #  - map DATA_VA -> DATA_PA
    # For a probe, use a single L1 block map (1GB) identity for code, plus a
    # separate 1GB block for DATA_VA. Block descriptor: addr | 0x401 (AF, block).
    def block(pa):
        return (pa & ~0x3FFFFFFF) | (1 << 10) | 0x1  # AF=1, block entry at L1
    # T0SZ=25 -> 39-bit VA, 4KB granule -> first lookup level is L1 (1GB blocks).
    # TTBR0 points DIRECTLY at the L1 block table; no L0 (that earlier indirection
    # was a bug -- it implied a 48-bit regime the TCR does not select).
    l1b = PT
    def l1_index(va):
        return (va >> 30) & 0x1FF
    uc.mem_write(l1b + 8 * l1_index(CODE), struct.pack("<Q", block(CODE)))
    uc.mem_write(l1b + 8 * l1_index(DATA_VA), struct.pack("<Q", block(DATA_PA)))
    try:
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("CurrentEL", 3 << 2))
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("MAIR_EL3", 0x44FF0400))
        # TCR_EL3: T0SZ=25 (39-bit VA), 4KB granule, inner/outer WB
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("TCR_EL3", (25) | (1 << 8) | (1 << 10) | (0 << 14)))
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("TTBR0_EL3", l1b))
        # enable: SCTLR_EL3.M=1 (bit0), C=1(bit2), I=1(bit12)
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("SCTLR_EL3", 0x1005))
    except UcError as e:
        rep.add("E", "program MMU regs", "FAULT", str(e))
        return
    rep.add("E", "program MMU regs", "OK", "TTBR0/TCR/MAIR/SCTLR.M written")
    # Now execute a load from DATA_VA; if translation works we read 0xCAFEF00DD00D.
    try:
        run_stub(uc, f"movz x0, #{DATA_VA & 0xFFFF}; movk x0, #{(DATA_VA>>16)&0xFFFF}, lsl #16; ldr x1, [x0]")
        x1 = uc.reg_read(A.UC_ARM64_REG_X1)
        rep.add("E", "load via mapped VA", "OK" if x1 == 0xCAFEF00DD00D else "MISMATCH",
                f"[{DATA_VA:#x}] -> {x1:#x} (expect 0xcafef00dd00d)")
    except UcError as e:
        rep.add("E", "load via mapped VA", "FAULT", str(e))


def probe_mmu_el1(rep):
    rep.section("E2. EL1 MMU positive-control (translation at the EL Unicorn runs)")
    uc = new_uc()
    PT = 0x40000000
    DATA_PA = 0x41000000
    DATA_VA = 0x50000000
    for base, size in ((CODE & ~0xFFF, 0x4000), (PT, 0x10000), (DATA_PA, 0x1000)):
        uc.mem_map(base, size)
    uc.mem_write(DATA_PA, struct.pack("<Q", 0xCAFEF00DD00D))
    def block(pa):
        return (pa & ~0x3FFFFFFF) | (1 << 10) | 0x1
    def l1_index(va):
        return (va >> 30) & 0x1FF
    uc.mem_write(PT + 8 * l1_index(CODE), struct.pack("<Q", block(CODE)))
    uc.mem_write(PT + 8 * l1_index(DATA_VA), struct.pack("<Q", block(DATA_PA)))
    try:
        uc.reg_write(A.UC_ARM64_REG_MAIR_EL1, 0x44FF0400)
        uc.reg_write(A.UC_ARM64_REG_TTBR0_EL1, PT)
        # TCR_EL1: T0SZ=25, 4KB granule
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple_el1_tcr(25))
        # SCTLR_EL1.M|C|I
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple_el1_sctlr(0x1005))
        run_stub(uc, f"movz x0, #{DATA_VA & 0xFFFF}; movk x0, #{(DATA_VA>>16)&0xFFFF}, lsl #16; ldr x1, [x0]")
        x1 = uc.reg_read(A.UC_ARM64_REG_X1)
        rep.add("E2", "EL1 load via mapped VA", "OK" if x1 == 0xCAFEF00DD00D else "MISMATCH",
                f"[{DATA_VA:#x}] -> {x1:#x}")
    except UcError as e:
        rep.add("E2", "EL1 MMU", "FAULT", str(e))


# EL1 TCR/SCTLR encodings for the generic accessor
def cp_tuple_el1_tcr(t0sz):
    val = t0sz | (1 << 8) | (1 << 10)
    return (2, 0, 3, 0, 2, val)   # TCR_EL1: crn=2 crm=0 op0=3 op1=0 op2=2


def cp_tuple_el1_sctlr(val):
    return (1, 0, 3, 0, 0, val)   # SCTLR_EL1: crn=1 crm=0 op0=3 op1=0 op2=0


def probe_eret(rep):
    rep.section("F. eret EL3 -> EL1")
    uc = new_uc()
    uc.mem_map(CODE & ~0xFFF, 0x4000)
    EL1_TARGET = CODE + 0x800
    # landing stub at EL1 target: just a nop we can single-step onto
    land, _ = KS.asm("mrs x9, CurrentEL; nop", EL1_TARGET)
    uc.mem_write(EL1_TARGET, bytes(land))
    try:
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("CurrentEL", 3 << 2))
        uc.reg_write(A.UC_ARM64_REG_ELR_EL3, EL1_TARGET)
        # SPSR_EL3.M = 0b0101 (EL1h); DAIF set
        uc.reg_write(A.UC_ARM64_REG_CP_REG, cp_tuple("SPSR_EL3", 0x3C5))
    except UcError as e:
        rep.add("F", "setup eret state", "FAULT", str(e))
        return
    try:
        run_stub(uc, "eret", count=1)
        el, raw = read_currentel(uc)
        pc = uc.reg_read(A.UC_ARM64_REG_PC)
        rep.add("F", "eret -> lower EL", "OK" if el == 1 else ("NOOP" if el == 3 else "INFO"),
                f"after eret: EL{el}, pc={pc:#x} (ELR target {EL1_TARGET:#x})")
    except UcError as e:
        pc = uc.reg_read(A.UC_ARM64_REG_PC)
        rep.add("F", "eret", "FAULT", f"{e}; pc landed {pc:#x} (ELR target was {EL1_TARGET:#x})")


def probe_exception_delivery(rep):
    rep.section("G. exception delivery: SMC vectoring through VBAR_EL3")
    uc = new_uc()
    uc.mem_map(CODE & ~0xFFF, 0x8000)
    VBAR = CODE + 0x4000
    uc.reg_write(A.UC_ARM64_REG_VBAR_EL3, VBAR)
    # put a marker instruction at VBAR+0x400 (sync lower-EL AArch64 vector)
    vec, _ = KS.asm("movz x11, #0xBEEF", VBAR + 0x400)
    uc.mem_write(VBAR + 0x400, bytes(vec))
    hits = {"intr": 0, "last_pc": 0}

    def hook_intr(uc_, intno, user):
        hits["intr"] += 1
        hits["last_pc"] = uc_.reg_read(A.UC_ARM64_REG_PC)
        uc_.emu_stop()

    def hook_code(uc_, addr, size, user):
        hits["last_pc"] = addr

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.hook_add(UC_HOOK_CODE, hook_code)
    try:
        code, _ = KS.asm("smc #0", CODE)
        uc.mem_write(CODE, bytes(code))
        try:
            uc.emu_start(CODE, CODE + 4, count=3)
        except UcError as e:
            hits["err"] = str(e)
        x11 = uc.reg_read(A.UC_ARM64_REG_X11)
        if x11 == 0xBEEF:
            rep.add("G", "smc -> VBAR+0x400", "OK", "vectored to EL3 handler (x11=0xbeef)")
        elif hits["intr"]:
            rep.add("G", "smc delivery", "UNSUP",
                    f"trapped to UC_HOOK_INTR instead of vectoring (pc={hits['last_pc']:#x})")
        else:
            rep.add("G", "smc delivery", "INFO",
                    f"no vector, no intr; err={hits.get('err','-')} last_pc={hits['last_pc']:#x}")
    except UcError as e:
        rep.add("G", "smc", "FAULT", str(e))


def probe_smc_lift(rep):
    rep.section("H. SMC-lift feasibility (service in hook, resume at EL1)")
    # The recommended strategy: run handler logic at EL1 and emulate the EL3
    # monitor in Python. Prove the cycle works -- catch SMC, read SMCCC args,
    # write a result, resume -- with a synthetic stub (no tz.mbn needed).
    uc = new_uc()
    uc.mem_map(CODE & ~0xFFF, 0x4000)
    # x0=func-id, x1=arg; smc; then x2 = x0 (the monitor's result) + 1
    code, _ = KS.asm("movz x0, #0x55; movz x1, #0xAA; smc #0; add x2, x0, #1", CODE)
    blob = bytes(code)
    uc.mem_write(CODE, blob)
    end = CODE + len(blob)
    state = {"serviced": 0, "args": None, "stopped_at": 0}

    def on_intr(uc_, intno, user):
        pc = uc_.reg_read(A.UC_ARM64_REG_PC)
        # Unicorn fires the hook with PC already advanced one instruction past
        # the SMC, so the trapping instruction is at pc-4.
        prev = bytes(uc_.mem_read(pc - 4, 4))
        if prev == b"\x03\x00\x00\xd4":  # smc #0
            state["args"] = (uc_.reg_read(A.UC_ARM64_REG_X0), uc_.reg_read(A.UC_ARM64_REG_X1))
            state["serviced"] += 1
            state["stopped_at"] = pc
        uc_.emu_stop()

    uc.hook_add(UC_HOOK_INTR, on_intr)
    try:
        pc = CODE
        # outer loop: run, service any SMC, resume (PC is already past the smc)
        for _ in range(4):
            uc.emu_start(pc, end)
            pc = uc.reg_read(A.UC_ARM64_REG_PC)
            if state["serviced"] == 1 and pc == state["stopped_at"]:
                # monitor computes a result from the args and writes it to x0
                fid, arg = state["args"]
                uc.reg_write(A.UC_ARM64_REG_X0, 0x1000 + fid)  # synthetic result
                state["stopped_at"] = -1  # consume so we don't re-enter
                continue
            break
        x2 = uc.reg_read(A.UC_ARM64_REG_X2)
        ok = state["serviced"] == 1 and state["args"] == (0x55, 0xAA) and x2 == 0x1000 + 0x55 + 1
        rep.add("H", "SMC serviced + resumed", "OK" if ok else "MISMATCH",
                f"args={state['args']} result->x0, post-resume x2={x2:#x} (expect {0x1000+0x55+1:#x})")
    except UcError as e:
        rep.add("H", "SMC lift", "FAULT", str(e))


def main():
    import unicorn
    print("Unicorn EL3 feasibility probe")
    print(f"unicorn {unicorn.__version__}  cpu-model MAX")
    rep = Report()
    for fn in (probe_reset_el, probe_named_regs, probe_cp_regs, probe_guest_msr,
               probe_mmu, probe_mmu_el1, probe_eret, probe_exception_delivery,
               probe_smc_lift):
        try:
            fn(rep)
        except Exception as e:
            log(f"{fn.__name__} crashed:", repr(e))
            rep.add(fn.__name__, "<crashed>", "FAULT", repr(e))
    rep.summary()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
