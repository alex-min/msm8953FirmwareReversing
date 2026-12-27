"""The end-of-run report."""

from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

from .address_map import CTX_ADDR, CTX_FATAL_OFF, RAM_EVENT_LOG_FN, ROM_BASE, ROM_SIZE
from .output import hexdump, log, words


def print_report(uc, state, args, models, md):
    _header(state, args)
    _pbl_log(state)
    _milestones(state)
    _auto_mapped(state)
    _models(models)
    _context(uc)
    for spec in args.peek:
        addr_s, len_s = spec.split(":")
        try:
            hexdump(uc, int(addr_s, 0), int(len_s, 0))
        except Exception as exc:
            log(f"(peek {spec} failed: {exc})")
    _stack(uc, state, md)


def _section(title):
    log(f"{title:<22}:")


def _row(text):
    log(f"    {text}")


def _header(state, args):
    log("\n=== result ===")
    log(f"instructions executed : {state.n}")
    log(f"final PC              : {state.pc_final:#010x}")
    log(f"final SP (current mode): {state.sp_final:#010x}")
    log(f"stop reason           : {state.stop or 'emulator returned'}")


def _pbl_log(state):
    entries = state.pbl_log
    if not entries:
        return
    log(f"PBL event log ({len(entries)} writes to {RAM_EVENT_LOG_FN:#x}, in order):")
    base = lambda e: e.file.split("/")[-1]
    _row("files: " + ", ".join(sorted({e.file for e in entries})))
    by_file = {}
    for e in entries:
        by_file.setdefault(base(e), []).append(e.code)
    for name, codes in by_file.items():
        uniq = sorted(set(codes))
        shown = " ".join(f"{c:#x}" for c in uniq[:40])
        _row(f"{name:<22} {len(codes):>5} writes, codes {len(uniq)}: {shown}{' ...' if len(uniq) > 40 else ''}")
    for label, part in (("first 12", entries[:12]), ("last 12", entries[12:][-12:] if len(entries) > 12 else [])):
        if part:
            start = 0 if label == "first 12" else len(entries) - len(part)
            _row(f"{label}:")
            for i, e in enumerate(part, start):
                _row(f"  {i:>3} {base(e):<22} code={e.code:#05x} arg={e.arg:#010x} line={e.line:#x}")


def _milestones(state):
    _section("milestones reached")
    if not state.milestones:
        _row("none")
    for addr, name in state.milestones:
        _row(f"{addr:#010x}  {name}")


def _auto_mapped(state):
    if not state.unmapped:
        return
    _section("regions auto-mapped")
    for key, val in sorted(state.unmapped.items(), key=lambda kv: kv[0] if isinstance(kv[0], int) else (kv[0][0], 1)):
        if isinstance(key, int):
            _row(f"{key:#010x}  ({val} fault(s))")
        else:
            _row(f"{key[0]:#010x}  FAILED: {val}")


def _models(models):
    rows = [(addr, hits, what) for m in models for addr, hits, what in m.describe()]
    if not rows:
        return
    log("peripheral models    :")
    for addr, hits, what in sorted(rows):
        _row(f"{addr:#010x}  ({hits} write(s), {what})")


def _context(uc):
    """The PBL context struct (get_ctx -> 0x0021863c) as it looks at the stop."""
    try:
        vals = words(uc, CTX_ADDR, 0x78 // 4)
    except Exception as exc:
        log(f"(ctx dump failed: {exc})")
        return
    log(f"context struct at {CTX_ADDR:#010x}:")
    for i, v in enumerate(vals):
        off = 4 * i
        mark = "  <-- MMU-active guard: 1 = MMU on (adds scrub in crash arm)" if off == CTX_FATAL_OFF else ""
        _row(f"+0x{off:02x} = 0x{v:08x}{mark}")


def _stack(uc, state, md):
    """Return addresses in ROM on the current stack -- a cheap backtrace (this
    image keeps no reliable frame pointers)."""
    _section("stack return addresses")
    walked = 0
    try:
        for off in range(0, 0x80, 4):
            (word,) = words(uc, state.sp_final + off, 1)
            if ROM_BASE <= word < ROM_BASE + ROM_SIZE:
                _row(f"[sp+{off:#04x}] {word:#010x}")
                walked += 1
            if walked >= 8:
                break
    except Exception as exc:
        _row(f"(stack walk failed: {exc})")
    if not walked:
        _row("none")
    log("last 40 PCs           :")
    _row(" ".join(f"{p:#x}" for p in state.prev_pcs))
    # What the last instruction looked like, to diagnose a stall.
    if state.prev_pcs:
        at = state.prev_pcs[-1]
        try:
            ins = next(md.disasm(bytes(uc.mem_read(at, 8)), at), None)
        except Exception:
            ins = None
        if ins:
            log(f"at final PC           : {ins.mnemonic} {ins.op_str}")
