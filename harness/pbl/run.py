"""Run state and the Unicorn hooks that instrument a run."""

from collections import deque, namedtuple

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from unicorn import (
    UC_HOOK_CODE,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
)
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,  # DACR (c1,c0,2); Unicorn exposes no SCTLR/TTBR0
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_SP,
)

from .address_map import (
    HANG_LOOPS,
    MILESTONES,
    RAM_BASE,
    RAM_EVENT_LOG_FN,
    RAM_SIZE,
    ROM_ALIAS,
    ROM_BASE,
    ROM_SIZE,
    ROM_TAIL_START,
)
from .devices import ACCESS_KIND
from .model import Model
from .output import cstr, log

# `until` must differ from the entry PC or Unicorn returns at once. It never
# matches anyway: PC is 32-bit, so the budget comes solely from count=.
NEVER = 0xFFFFFFFFFFFFFFFF


def _page_offset(spec):
    """`b0`, `0xb0` and `176` all mean the same page offset."""
    try:
        return int(spec, 0) & 0xFFF
    except ValueError:
        return int(spec, 16) & 0xFFF

# Registers shown by --trace-range and --break, in output order.
TRACE_REGS = (
    ("r0", UC_ARM_REG_R0),
    ("r1", UC_ARM_REG_R1),
    ("r2", UC_ARM_REG_R2),
    ("sp", UC_ARM_REG_SP),
    ("lr", UC_ARM_REG_LR),
    ("r8", UC_ARM_REG_R8),
    ("r9", UC_ARM_REG_R9),
    ("r10", UC_ARM_REG_R10),
)

PblLogEntry = namedtuple("PblLogEntry", "file code arg line caller")


class RunState:
    """Everything the hooks learn about one run."""

    def __init__(self):
        self.n = 0  # instructions executed
        self.stop = None  # why emulation ended (None = emulator returned on its own)
        self.last_pc = None
        self.stall = 0
        self.prev_pcs = deque(maxlen=40)
        self.mapcount = 0
        self.milestones = []  # (pc, name), first visit only, in order
        self.unmapped = {}  # page -> fault count; (page, "error") -> message
        self.pbl_log = []  # PblLogEntry, in order
        self.first_ram_exec = None  # (pc, lr, sp, preceding pcs)
        self.first_rom_tail_exec = None

    def stop_with(self, uc, reason):
        if self.stop is None:
            self.stop = reason
        uc.emu_stop()


def _regs(uc, regs=TRACE_REGS):
    return " ".join(f"{name}={uc.reg_read(reg):#010x}" for name, reg in regs)


def _preceding(state):
    return "      preceding PCs: " + " ".join(f"{p:#x}" for p in state.prev_pcs)


class Instrumentation:
    """Hooks installed on one machine. Construct with the parsed args, then
    call install(). The per-instruction hook is always on because it carries
    the instruction budget, hang detection and milestone logging."""

    def __init__(self, args, state, models):
        self.args = args
        self.state = state
        self.models = list(models)
        # Only models that actually override before_instruction need a boundary
        # callback; the rest would just no-op once per guest instruction.
        self.boundary_models = [
            m for m in self.models
            if type(m).before_instruction is not Model.before_instruction
        ]
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md.detail = True
        self.trace_range = self._parse_trace_range(args.trace_range)
        # Address sets for the optional diagnostic hooks.
        self.flush_tb_addrs = {int(a, 0) for a in args.flush_tb}
        self.watch_addrs = {int(a, 0) for a in args.watch}
        # Offset-only watch: catch every write whose page offset matches, for
        # flags whose owning object is not known statically (e.g. ctx+0xb0).
        self.watch_off = _page_offset(args.watch_off) if args.watch_off else None
        self.break_addrs = {int(a, 0) for a in args.breakp}
        self.watch_hits = 0
        self.watch_limit = 200

    @staticmethod
    def _parse_trace_range(spec):
        if not spec:
            return None
        lo_s, hi_s = spec.split(":")
        return int(lo_s, 0), int(hi_s, 0)

    def install(self, uc):
        uc.hook_add(UC_HOOK_CODE, self.on_code)
        uc.hook_add(
            UC_HOOK_MEM_UNMAPPED
            | UC_HOOK_MEM_READ_UNMAPPED
            | UC_HOOK_MEM_WRITE_UNMAPPED
            | UC_HOOK_MEM_FETCH_UNMAPPED,
            self.on_unmapped,
        )
        for m in self.models:
            m.bind_run(self.state)
            m.install(uc)
        if not self.args.no_pbl_log:
            uc.hook_add(UC_HOOK_CODE, self.on_pbl_log, begin=RAM_EVENT_LOG_FN, end=RAM_EVENT_LOG_FN)
        if self.flush_tb_addrs:
            uc.hook_add(UC_HOOK_CODE, self.on_flush_tb)
        if self.watch_addrs or self.watch_off is not None:
            uc.hook_add(UC_HOOK_MEM_WRITE, self.on_watch_write)
        if self.break_addrs:
            uc.hook_add(UC_HOOK_CODE, self.on_break)

    # --- per instruction ----------------------------------------------------
    def on_code(self, uc, address, size, _user):
        st = self.state
        st.n += 1
        for m in self.boundary_models:
            if m.pending:
                m.before_instruction(uc)
        self._note_pc(address)
        self._note_first_leaves(uc, address)
        if self.args.full_trace:
            for ins in self.md.disasm(uc.mem_read(address, min(size, 8)), address):
                log(f"    {address:#010x}: {ins.mnemonic} {ins.op_str}")
        if self.trace_range and self.trace_range[0] <= address <= self.trace_range[1]:
            log(f"  [{st.n:>7}] {address:#010x} pc={uc.reg_read(UC_ARM_REG_PC):#010x} {_regs(uc)}")
        if address in HANG_LOOPS:
            st.stop_with(uc, f"reached hang loop at {address:#x}")
            return
        if address == st.last_pc:
            st.stall += 1
            if st.stall >= 8:
                st.stop_with(uc, f"PC stuck at {address:#x}")
                return
        else:
            st.stall = 0
        st.last_pc = address
        st.prev_pcs.append(address)
        if st.n >= self.args.steps:
            st.stop_with(uc, f"instruction budget {self.args.steps} exhausted")

    def _note_pc(self, address):
        st = self.state
        if address in MILESTONES and not (st.milestones and st.milestones[-1][0] == address):
            st.milestones.append((address, MILESTONES[address]))
            log(f"  [{st.n:>7}] MILESTONE {address:#010x}  {MILESTONES[address]}")

    def _note_first_leaves(self, uc, address):
        """First time execution leaves ROM, or reaches the ROM tail: say how."""
        st = self.state
        if ROM_ALIAS <= address < ROM_BASE + ROM_SIZE:
            return
        if address >= ROM_TAIL_START:
            if st.first_rom_tail_exec is None:
                st.first_rom_tail_exec = address
                log(f"  [{st.n:>7}] FIRST EXEC IN ROM TAIL at {address:#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x}")
                log(_preceding(st))
        elif st.first_ram_exec is None:
            st.first_ram_exec = address
            log(f"  [{st.n:>7}] FIRST EXEC IN RAM at {address:#010x} lr={uc.reg_read(UC_ARM_REG_LR):#010x} sp={uc.reg_read(UC_ARM_REG_SP):#010x}")
            log(_preceding(st))

    # --- the PBL's own event log -------------------------------------------
    # The PBL has no UART driver (module list from its strings: pbl_auth,
    # pbl_error_handler, pbl_flash_sdcc, pbl_flash, pbl_hw_init, pbl_mc,
    # pbl_ram_init, pbl_sahara, pbl_elf_loader, pbl_timer). Its only "console"
    # is the 5-entry RAM event ring written by 0x103e8c(file, code, arg, line),
    # so the harness taps the writer instead of a serial port.
    def on_pbl_log(self, uc, address, size, _user):
        r = uc.reg_read
        entry = PblLogEntry(cstr(uc, r(UC_ARM_REG_R0)), r(UC_ARM_REG_R1), r(UC_ARM_REG_R2), r(UC_ARM_REG_R3), r(UC_ARM_REG_LR))
        self.state.pbl_log.append(entry)
        if not self.args.quiet_log:
            log(f"  [{self.state.n:>7}] PBL-LOG {entry.file:<30} code={entry.code:#05x} arg={entry.arg:#010x} line={entry.line:#x} (from {entry.caller:#010x})")

    # --- diagnostics -------------------------------------------------------
    def on_flush_tb(self, uc, address, size, _user):
        # Drop Unicorn's translated-code cache when ADDR is about to execute, so
        # the next fetch is re-translated from current memory.
        if address in self.flush_tb_addrs:
            log(f"  [{self.state.n:>7}] FLUSH-TB at {address:#010x}")
            uc.ctl_flush_tb()

    def on_watch_write(self, uc, access, address, size, value, _user):
        hit = address in self.watch_addrs
        if not hit and self.watch_off is not None:
            # Page-offset match, RAM only: peripheral writes share offsets.
            hit = RAM_BASE <= address < RAM_BASE + RAM_SIZE and (address & 0xFFF) == self.watch_off
        if not hit:
            return
        self.watch_hits += 1
        if self.watch_hits > self.watch_limit:
            if self.watch_hits == self.watch_limit + 1:
                log(f"  [{self.state.n:>7}] watch hits over {self.watch_limit}, silenced")
            return
        log(f"  [{self.state.n:>7}] WRITE {address:#010x} <= {value:#010x} (size {size}) at pc {uc.reg_read(UC_ARM_REG_PC):#010x}")

    def on_break(self, uc, address, size, _user):
        if address in self.break_addrs:
            cpsr = uc.reg_read(UC_ARM_REG_CPSR)
            raw = bytes(uc.mem_read(address, 4)).hex()
            log(
                f"  [{self.state.n:>7}] BREAK {address:#010x} {_regs(uc)} r4={uc.reg_read(UC_ARM_REG_R4):#010x} "
                f"cpsr={cpsr:#010x} T={cpsr >> 5 & 1} bytes={raw} dacr={uc.reg_read(UC_ARM_REG_C1_C0_2):#010x}"
            )

    # --- memory faults -----------------------------------------------------
    def on_unmapped(self, uc, access, address, size, value, _user):
        """Map the faulting page on demand (execution-only for fetches) so the
        run doubles as a discovery pass for regions the static map missed."""
        st = self.state
        kind = ACCESS_KIND.get(access, f"access{access}")
        prot = UC_PROT_READ | UC_PROT_EXEC if kind == "fetch" else UC_PROT_ALL
        first = address & ~0xFFF
        last = (address + size - 1) & ~0xFFF
        # Map exactly the faulting page(s); skip any that already exist, so a
        # fault next to a pre-seeded region is filled instead of failing on overlap.
        mapped, failed = [], None
        for page in range(first, last + 0x1000, 0x1000):
            try:
                uc.mem_map(page, 0x1000, prot)
                mapped.append(page)
            except Exception as exc:  # already mapped
                failed = str(exc)
        pc = uc.reg_read(UC_ARM_REG_PC)
        if not mapped:
            st.unmapped[(first, "error")] = failed
            log(f"  [{st.n:>7}] AUTO-MAP FAILED {first:#010x}..{last + 0x1000:#010x} ({kind}) at {address:#010x} size {size} value {value:#x} from pc {pc:#010x}: {failed}")
            return False
        for page in mapped:
            st.unmapped[page] = st.unmapped.get(page, 0) + 1
        if not self.args.quiet_maps:
            log(f"  [{st.n:>7}] auto-mapped {first:#010x}+{last - first + 0x1000:#x} ({kind}) at {address:#010x} from pc {pc:#010x}")
        st.mapcount += 1
        if self.args.max_map and st.mapcount >= self.args.max_map:
            st.stop_with(uc, f"auto-map limit {self.args.max_map} reached (wild access)")
        return True
