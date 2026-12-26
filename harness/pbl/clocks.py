"""A clock-controller model built from the Linux driver's own layout.

Semantics come from the kernel's generic Qualcomm clock code:

  clk-branch.h / clk-branch.c
      CBCR: CLOCK_ENABLE = bit 0, CLK_OFF = bit 31. An enabled, settled branch
      reads CLK_OFF = 0; a disabled one reads CLK_OFF = 1.
  clk-rcg2.c (update_config, clk_rcg2_is_enabled)
      CMD_RCGR (+0x0): UPDATE = bit 0 -- software sets it, hardware clears it
      once CFG/M/N/D have been taken; ROOT_EN = bit 1; ROOT_OFF = bit 31.
      CFG_RCGR +0x4, M +0x8, N +0xc, D +0x10.

That is exactly the handshake the PBL drives (wait_for_bit at 0x117310): for a
branch it writes |1 and waits for bit 31 to clear; for a generator it writes
|1 to CMD_RCGR and waits for bit 0 to clear. A model built from these rules
replaces the per-register stubs.

The address -> name table is parsed from the kernel's board driver
(`gcc-msm8953.c`: `.halt_reg`/`.enable_reg` of every `clk_branch`, `.cmd_rcgr`
of every `clk_rcg2`). The kernel lists offsets relative to the controller
base, so the same parser serves any `gcc-*.c`. Registers the kernel driver
does not list can be declared with `add_branch` / `add_rcg`; the PBL's own
enable-and-wait sequence is the evidence for those.
"""

import re
import struct
from pathlib import Path

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from .model import Model

CLK_ENABLE = 1 << 0
CLK_OFF = 1 << 31
CMD_UPDATE = 1 << 0
CMD_ROOT_EN = 1 << 1
CMD_ROOT_OFF = 1 << 31
RCG_REGS = {"cmd": 0x0, "cfg": 0x4, "m": 0x8, "n": 0xC, "d": 0x10}

_BRANCH = re.compile(r"struct clk_branch\s+(\w+)\s*=\s*\{(.*?)\n\};", re.S)
_RCG = re.compile(r"struct clk_rcg2\s+(\w+)\s*=\s*\{(.*?)\n\};", re.S)
_OFF = r"0x([0-9a-fA-F]+)"


def _offset(block, field):
    m = re.search(r"\." + field + r"\s*=\s*" + _OFF, block)
    return int(m.group(1), 16) if m else None


def parse_kernel_driver(path):
    """Return (branches, generators) as {offset: name} taken from a `gcc-*.c`."""
    text = Path(path).read_text()
    branches, generators = {}, {}
    for name, body in _BRANCH.findall(text):
        off = _offset(body, "halt_reg")
        if off is None:
            off = _offset(body, "enable_reg")
        if off is not None:
            branches[off] = name
    for name, body in _RCG.findall(text):
        off = _offset(body, "cmd_rcgr")
        if off is not None:
            generators[off] = name
    return branches, generators


class ClockController(Model):
    """One clock controller (e.g. GCC at 0x01800000) simulated in Unicorn."""

    def __init__(self, base, name="clk"):
        self.base = base
        self.name = name
        self.branches = {}  # CBCR address -> name
        self.rcgs = {}  # CMD_RCGR address -> name
        self.hits = {}  # address -> write count
        self._pending = set()
        self._trace = []  # (kind, address, name, value) per modelled write

    # --- layout ------------------------------------------------------------
    def load_kernel_driver(self, path):
        """Add every branch and generator the board driver declares."""
        branches, generators = parse_kernel_driver(path)
        self.branches.update({self.base + o: n for o, n in branches.items()})
        self.rcgs.update({self.base + o: n for o, n in generators.items()})
        return len(branches), len(generators)

    def add_branch(self, address, name):
        self.branches[address] = name

    def add_rcg(self, address, name):
        self.rcgs[address] = name

    # --- naming ------------------------------------------------------------
    def label(self, address):
        """`name+offset` for any register inside a modelled clock, else None."""
        if address in self.branches:
            return self.branches[address]
        for cmd, name in self.rcgs.items():
            for reg, off in RCG_REGS.items():
                if address == cmd + off:
                    return f"{name}.{reg}" if reg != "cmd" else name
        return None

    # --- simulation --------------------------------------------------------
    def settle(self, uc, address):
        """Make the stored word reflect the hardware rules."""
        cur = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
        if address in self.branches:
            new = (cur & ~CLK_OFF) | (0 if cur & CLK_ENABLE else CLK_OFF)
        elif address in self.rcgs:
            new = cur & ~CMD_UPDATE  # the update has been applied
            new = (new & ~CMD_ROOT_OFF) | (0 if new & CMD_ROOT_EN else CMD_ROOT_OFF)
        else:
            return
        if new != cur:
            uc.mem_write(address, struct.pack("<I", new))

    def _on_write(self, uc, access, address, size, value, _user):
        if address in self.branches or address in self.rcgs:
            self.hits[address] = self.hits.get(address, 0) + 1
            self._trace.append((address, value))
            self._pending.add(address)

    def _on_read(self, uc, access, address, size, value, _user):
        # Repair lazily too, in case a word was seeded or poked from the host.
        if address in self.branches or address in self.rcgs:
            self.settle(uc, address)

    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read)

    def before_instruction(self, uc):
        # The write hook runs before the store lands; settle it at the next
        # instruction boundary, i.e. before any later load can observe it.
        for a in self._pending:
            self.settle(uc, a)
        self._pending.clear()

    def describe(self):
        for addr in sorted(self.hits):
            yield addr, self.hits[addr], f"{self.label(addr)} ({self.name})"
