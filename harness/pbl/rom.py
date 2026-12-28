"""The BootROM is read-only: writes into it must vanish, not fault.

`FUN_0011643c` (0x11643c) is reached with a **null register block** from the
third descriptor in `FUN_00117104` (`add r0, sp, #0x30` -- that slot is zeroed
at 0x117140 and never written again). It therefore does:

    r3 = *param_1 = 0
    r4 = *r3          ; reads ROM[0]   = 0xea000022
    str r1, [r3+4]    ; write ROM[4]
    *r3 |= 1          ; write ROM[0]
    if ((*r3 & 1) == 0) return 1;      ; else poll 1000 times -> return 0

So the poll reads ROM[0] again. Its value 0xea000022 has bit0 clear, which is
"not busy" -- but only if the `*r3 |= 1` write was **dropped**. If it had
landed, bit0 would read back set, the loop would exhaust its 1000 retries and
`FUN_0011643c` would return 0, taking `FUN_00117104` down with it and leaving
`pbl_sahara.c` logging 0xde.

That is only consistent with one hardware behaviour: the BootROM block accepts
reads and ignores writes. Mapping it UC_PROT_READ|UC_PROT_EXEC instead makes
Unicorn raise UC_ERR_WRITE_PROT and kill the run -- a harness artifact, the
same class as the FCSEIDR ghost walk.

So: map the ROM writable and restore it after every instruction that stored
into it, which is exactly "the write had no effect".
"""

from unicorn import UC_HOOK_MEM_WRITE

from .address_map import ROM_ALIAS, ROM_BASE, ROM_SIZE
from .model import Model


class RomGuard(Model):
    """Let stores into the BootROM complete, then put the bytes back."""

    name = "rom"

    def __init__(self):
        self.ranges = [(ROM_ALIAS, ROM_ALIAS + ROM_SIZE), (ROM_BASE, ROM_BASE + ROM_SIZE)]
        self.pristine = {}  # base -> original image bytes
        self._dirty = set()  # bases whose image must be restored
        self.hits = {}  # address -> count of dropped writes

    def install(self, uc):
        for base, _ in self.ranges:
            self.pristine[base] = bytes(uc.mem_read(base, ROM_SIZE))
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)

    def _on_write(self, uc, access, address, size, value, _user):
        for base, _ in self.ranges:
            if base <= address < base + ROM_SIZE:
                self.hits[address] = self.hits.get(address, 0) + 1
                self._dirty.add(base)
                self.pending = True
                return

    def before_instruction(self, uc):
        # The write hook runs before the store lands; undo it at the next
        # instruction boundary, i.e. before anything can observe the new bytes.
        for base in self._dirty:
            uc.mem_write(base, self.pristine[base])
        self._dirty.clear()
        self.pending = False

    def describe(self):
        for addr in sorted(self.hits):
            yield addr, self.hits[addr], f"dropped write to ROM ({self.name})"
