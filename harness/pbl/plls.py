"""PLL model: make the PBL's lock-poll on GPLL0 succeed.

`FUN_00116c00` (0x116c00) programs a `clk_alpha_pll` and then waits for it to
lock:

    puVar6[1..4] = L / ALPHA / ALPHA_U / USER_CTL      (0x04 / 08 / 0c / 10)
    *enable |= 1                                        (GCC_PLL_EN)
    while (*status & 0x40000000) == 0:  ... timeout -> return 0

A `return 0` there is fatal: `FUN_00117104` short-circuits on it, `pbl_sahara.c`
logs `0xde`, and the crash-dump path wipes RAM before the USB stack is ever
entered.

The two bits it waits for are the kernel's own names, from
`drivers/clk/qcom/clk-alpha-pll.c`:

    #define PLL_ACTIVE_FLAG   BIT(30)
    #define PLL_LOCK_DET      BIT(31)

and the enable register is `gpll0_early.clkr.enable_reg = 0x45000`,
`enable_mask = BIT(0)` in `gcc-msm8953.c`. So: once GPLL0 is enabled its status
word reports ACTIVE|LOCK, which is what real silicon does.

The status word the PBL polls is at the PLL's **offset 0**, not the
`PLL_OFF_STATUS = 0x24` Linux reads -- the kernel never touches offset 0 of an
alpha PLL, so this is a register the driver does not model. Observed from the
ROM: `str` of 0x200000 / 0x318000 / 0x118000 to `0x01821000` at 0x116d10/18/20,
then `ldr` + `tst #0x40000000` at 0x116d48.
"""

import re
import struct
from pathlib import Path

from unicorn import UC_HOOK_MEM_WRITE, UcError

from .model import Model

PLL_ACTIVE_FLAG = 1 << 30
PLL_LOCK_DET = 1 << 31
LOCK_BITS = PLL_ACTIVE_FLAG | PLL_LOCK_DET
STATUS_OFF = 0x0  # where this PBL polls for lock

_PLL = re.compile(r"struct clk_alpha_pll\s+(\w+)\s*=\s*\{(.*?)\n\};", re.S)
_BIT = re.compile(r"BIT\((\d+)\)")


def _hex(block, field):
    m = re.search(r"\." + field + r"\s*=\s*0x([0-9a-fA-F]+)", block)
    return int(m.group(1), 16) if m else None


def parse_kernel_driver(path):
    """Return {pll offset: (name, enable offset, enable mask)} from a `gcc-*.c`."""
    text = Path(path).read_text()
    out = {}
    for name, body in _PLL.findall(text):
        off = _hex(body, "offset")
        if off is None:
            continue
        en = _hex(body, "enable_reg")
        m = _BIT.search(body[body.find("enable_mask"):]) if "enable_mask" in body else None
        if en is None or m is None:
            continue
        out[off] = (name, en, 1 << int(m.group(1)))
    return out


class AlphaPlls(Model):
    """Alpha PLLs of one controller, reported as locked once enabled."""

    name = "pll"

    def __init__(self, base):
        self.base = base
        self.plls = {}  # pll address -> (name, enable address, enable mask)
        self.enables = {}  # enable address -> mask of every PLL it gates
        self.shadow = {}  # pll address -> last word the guest stored to status
        self.hits = {}  # pll address -> number of status writes observed
        self._dirty = set()  # plls whose status word needs re-deriving

    # --- layout ------------------------------------------------------------
    def load_kernel_driver(self, path):
        """Add every alpha PLL the board driver declares."""
        n = 0
        for off, (pname, en_off, mask) in parse_kernel_driver(path).items():
            self.add(self.base + off, pname, self.base + en_off, mask)
            n += 1
        return n

    def add(self, address, name, enable_address, enable_mask):
        self.plls[address] = (name, enable_address, enable_mask)
        self.enables[enable_address] = self.enables.get(enable_address, 0) | enable_mask

    def label(self, address):
        if address in self.plls:
            return f"{self.plls[address][0]}.status"
        for pll, (pname, _, _) in self.plls.items():
            if address == pll + STATUS_OFF:
                return f"{pname}.status"
        return None

    # --- simulation --------------------------------------------------------
    def settle(self, uc, address):
        """Re-derive the status word: locked iff this PLL's enable bit is set.

        Returns False while either register is still unmapped, so the caller
        retries at the next instruction boundary instead of dropping it.
        """
        name, enable_address, mask = self.plls[address]
        try:
            cur = struct.unpack("<I", bytes(uc.mem_read(address + STATUS_OFF, 4)))[0]
        except UcError:
            # Several PLLs share one enable register; a PLL whose status block
            # was never touched this run is simply not in play.
            return True
        try:
            enable = struct.unpack("<I", bytes(uc.mem_read(enable_address, 4)))[0]
        except UcError:
            return False  # enable register not mapped yet: retry next boundary
        new = self.shadow.get(address, 0) | (LOCK_BITS if enable & mask else 0)
        if cur != new:
            uc.mem_write(address + STATUS_OFF, struct.pack("<I", new))
        return True

    def _on_write(self, uc, access, address, size, value, _user):
        if address in self.enables:
            # Enabling a PLL is what makes it lock: re-derive every PLL it gates.
            for pll, (_, enable_address, _) in self.plls.items():
                if enable_address == address:
                    self._dirty.add(pll)
            self.pending = True
            return
        for pll in self.plls:
            if address == pll + STATUS_OFF:
                self.shadow[pll] = value & 0xFFFFFFFF
                self.hits[pll] = self.hits.get(pll, 0) + 1
                self._dirty.add(pll)
                self.pending = True
                return

    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)

    def before_instruction(self, uc):
        # The write hook runs before the store lands; settle at the next
        # instruction boundary so the following load sees the new state.
        for pll in list(self._dirty):
            if self.settle(uc, pll):
                self._dirty.discard(pll)
        # settle() returns False while a register is still unmapped; keep the
        # boundary callback armed until every dirty PLL has actually settled.
        self.pending = bool(self._dirty)

    def describe(self):
        for addr in sorted(self.hits):
            name, enable_address, _ = self.plls[addr]
            yield addr, self.hits[addr], f"{name}.status ({self.name}, enable {enable_address:#x})"
