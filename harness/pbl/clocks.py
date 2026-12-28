"""A clock-controller model built from the Linux driver's own layout.

Semantics come from the kernel's generic Qualcomm clock code:

  clk-branch.h / clk-branch.c
      CBCR: CLOCK_ENABLE = bit 0, CLK_OFF = bit 31. An enabled, settled branch
      reads CLK_OFF = 0; a disabled one reads CLK_OFF = 1.
      A *voted* branch (`halt_check = BRANCH_HALT_VOTED` with a separate
      `clkr.enable_reg` + `clkr.enable_mask`) is enabled by writing that shared
      enable register instead, and only its `halt_reg` bit 31 is read back --
      bit 0 of the halt register is never written for it, so enabled-ness has
      to be taken from the enable register's mask bit.
  clk-rcg2.c (update_config, clk_rcg2_is_enabled)
      CMD_RCGR (+0x0): UPDATE = bit 0 -- software sets it, hardware clears it
      once CFG/M/N/D have been taken; ROOT_EN = bit 1; ROOT_OFF = bit 31.
      CFG_RCGR +0x4, M +0x8, N +0xc, D +0x10.

That is exactly the handshake the PBL drives (wait_for_bit at 0x117310): for a
branch it writes |1 and waits for bit 31 to clear; for a generator it writes |1
to CMD_RCGR and waits for bit 0 to clear. A model built from these rules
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

from unicorn import UcError, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from .model import Model


def _read32(uc, address):
    """A 32-bit read that treats an unmapped page as all-zero (reset value).

    `settle()` runs inside hooks, where `uc.mem_read` raises instead of
    tripping the harness's on-demand page mapper -- so a shared enable
    register whose page the PBL has not touched yet must read as 0.
    """
    try:
        return struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
    except UcError:
        return 0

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


def _enable_mask(block):
    """The bit a branch's `clkr.enable_mask` sets in its shared enable reg."""
    m = re.search(r"\.enable_mask\s*=\s*BIT\((\d+)\)", block)
    if m:
        return 1 << int(m.group(1))
    m = re.search(r"\.enable_mask\s*=\s*" + _OFF, block)
    if m:
        return int(m.group(1), 16)
    return CLK_ENABLE


def parse_kernel_driver(path):
    """Return (branches, generators, enables) as {offset: ...} from a `gcc-*.c`.

    `enables` maps a shared enable register's offset to the branches it turns
    on: [(halt offset, mask, name), ...]. A branch listed there is a voted one:
    the kernel writes `clkr.enable_reg` with `clkr.enable_mask` and then reads
    `halt_reg` bit 31 for CLK_OFF, so bit 0 of the halt register is not its
    enable bit.
    """
    text = Path(path).read_text()
    branches, generators, enables = {}, {}, {}
    for name, body in _BRANCH.findall(text):
        off = _offset(body, "halt_reg")
        if off is None:
            off = _offset(body, "enable_reg")
        if off is None:
            continue
        branches[off] = name
        en = _offset(body, "enable_reg")
        if en is not None and en != off:
            enables.setdefault(en, []).append((off, _enable_mask(body), name))
    for name, body in _RCG.findall(text):
        off = _offset(body, "cmd_rcgr")
        if off is not None:
            generators[off] = name
    return branches, generators, enables


class ClockController(Model):
    """One clock controller (e.g. GCC at 0x01800000) simulated in Unicorn."""

    def __init__(self, base, name="clk"):
        self.base = base
        self.name = name
        self.branches = {}  # CBCR address -> name
        self.rcgs = {}  # CMD_RCGR address -> name
        self.enable_of = {}  # CBCR address -> (shared enable address, mask)
        self.enable_map = {}  # shared enable address -> [(CBCR address, mask)]
        self.hits = {}  # address -> write count
        self._pending = set()
        self._trace = []  # (kind, address, name, value) per modelled write

    # --- layout ------------------------------------------------------------
    def load_kernel_driver(self, path):
        """Add every branch and generator the board driver declares."""
        branches, generators, enables = parse_kernel_driver(path)
        self.branches.update({self.base + o: n for o, n in branches.items()})
        self.rcgs.update({self.base + o: n for o, n in generators.items()})
        for off, entries in enables.items():
            en = self.base + off
            for halt_off, mask, _name in entries:
                halt = self.base + halt_off
                self.enable_of[halt] = (en, mask)
                self.enable_map.setdefault(en, []).append((halt, mask))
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
        if address in self.enable_map:
            names = [self.branches.get(h, "?") for h, _ in self.enable_map[address]]
            if len(names) <= 3:
                return ", ".join(names) + " enable"
            return f"{names[0]} +{len(names) - 1} more enable"
        return None

    # --- simulation --------------------------------------------------------
    def settle(self, uc, address):
        """Make the stored word reflect the hardware rules."""
        cur = _read32(uc, address)
        if address in self.branches:
            src = self.enable_of.get(address)
            if src is None:
                on = bool(cur & CLK_ENABLE)
            else:
                # Voted branch: the enable bit lives in a shared register, so
                # this halt register's own bit 0 never gets written.
                en, mask = src
                on = bool(_read32(uc, en) & mask)
            new = (cur & ~CLK_OFF) | (0 if on else CLK_OFF)
        elif address in self.rcgs:
            new = cur & ~CMD_UPDATE  # the update has been applied
            new = (new & ~CMD_ROOT_OFF) | (0 if new & CMD_ROOT_EN else CMD_ROOT_OFF)
        else:
            return
        if new != cur:
            try:
                uc.mem_write(address, struct.pack("<I", new))
            except UcError:
                pass  # status page not mapped yet; a later read repairs it

    def _on_write(self, uc, access, address, size, value, _user):
        if address in self.branches or address in self.rcgs:
            self.hits[address] = self.hits.get(address, 0) + 1
            self._trace.append((address, value))
            self._pending.add(address)
            self.pending = True
        elif address in self.enable_map:
            # A shared enable register: settle every status register it feeds.
            # This hook runs before the store lands, so defer to the next
            # instruction boundary -- by then a read back sees `value`.
            self.hits[address] = self.hits.get(address, 0) + 1
            self._trace.append((address, value))
            for halt, _mask in self.enable_map[address]:
                self._pending.add(halt)
            self.pending = True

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
        self.pending = False

    def describe(self):
        for addr in sorted(self.hits):
            yield addr, self.hits[addr], f"{self.label(addr)} ({self.name})"
