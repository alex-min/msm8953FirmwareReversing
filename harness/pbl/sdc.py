"""Model of Qualcomm's legacy SDC (eMMC/SD) controller plus a card behind it.

The PBL drives the controller through the register table at 0x10d29c, one
0x3c-byte table per controller:

    +0x00 MCICLOCK   +0x04 POWER      +0x08 ARGUMENT   +0x0C COMMAND
    +0x10 RESPCMD    +0x14 RESPONSE0  +0x24 DATATIMER  +0x28 DATALENGTH
    +0x2C DATACTRL   +0x34 STATUS     +0x38 CLEAR      +0x400 RX FIFO window

(This is the ARM PL180 "MMCI" layout with Qualcomm's later registers; the
kernel drives this hardware through SDHCI instead, so the PBL driver is the
reference for which bits matter.)

What the PBL's driver (0x108d74 command, 0x1099ec data) relies on:

  COMMAND write      -> STATUS gets CMDREND (0x40); the response then pops
                        word by word from RESPONSE0 (one address, re-read)
  STATUS 0x40        command complete with a response
  STATUS 0x04        command timeout, 0x01 CRC error (ignored for CMD1)
  STATUS 0x200000    receive FIFO has data; FIFO is read 32 bytes at a time
  CLEAR              write-1-to-clear; the driver then waits until
                        STATUS & 0x018007FF == 0 ("idle")
  DATACTRL 0x93      512-byte blocks, direction = card->host, enabled
  DATALENGTH         byte count of the pending transfer

Unicorn fires hooks before an access completes, so everything here is
recorded in the hook and applied at the next instruction boundary
(before_instruction), before any later load can observe it.
"""

import os
import struct

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from .model import Model

# STATUS bits (names as in the PL180 / Linux mmci driver)
ST_CMDCRCFAIL = 1 << 0
ST_DATACRCFAIL = 1 << 1
ST_CMDTIMEOUT = 1 << 2
ST_CMDREND = 1 << 6
ST_CMDSENT = 1 << 7
ST_RXFIFOHALFFULL = 1 << 21
TRACE = bool(os.environ.get("PBL_SDC_TRACE"))  # log every controller write
NAMES = {0x00: "CLK", 0x04: "POWER", 0x08: "ARG", 0x0C: "CMD", 0x24: "DATATIMER", 0x28: "DATALEN", 0x2C: "DATACTRL", 0x38: "CLEAR"}
ST_BUSY = 1 << 23  # card busy line (R1b wait): the driver waits to see this, then clears it
IDLE_MASK = 0x018007FF  # STATUS must have none of these set when idle
ERROR_MASK = 0x2A

R_CMD, R_ARG, R_RESP0, R_DATATIMER, R_DATALEN, R_DATACTRL, R_STATUS, R_CLEAR = (
    0x0C, 0x08, 0x14, 0x24, 0x28, 0x2C, 0x34, 0x38,
)
FIFO = 0x400
FIFO_WINDOW = 0x200

R1 = 1   # 48-bit response: card status
R2 = 4   # 136-bit response: CID / CSD (4 words)
R3 = 2   # OCR
BUSY = 1 << 31  # response flag: wait for card to leave programming state

# Card states ( bits 12:9 of the R1 status )
ST_STDBY = 3 << 9
ST_TRAN = 4 << 9
READY_FOR_DATA = 1 << 8

BLOCK = 512


class EmmcImage:
    """Block backend for the card: a raw image file, or a synthesised disk.

    Either way the disk carries a complete GPT -- primary header (LBA 1),
    128-entry array (LBA 2..33), backup array and backup header at the last
    LBA -- because the PBL validates both headers (0x10967c is called for LBA 1
    and again for the device's last LBA) before it trusts an entry. The entry
    it boots from is the one with `type_guid`; its content comes from `path`
    at the same offsets if a file is given, else reads as zeros.
    """

    ENTRIES = 128
    ENTRY_SIZE = 128
    SECTORS_PER_ENTRY_BLOCK = 8

    def __init__(self, path=None, type_guid=None, sectors=0x1000000, first_lba=0x8000, last_lba=0x80FF, parts=()):
        if sectors < 64:
            raise ValueError("disk too small for a GPT")
        self.type_guid = type_guid
        self.sectors = sectors
        self.first_lba, self.last_lba = first_lba, last_lba
        self.raw = open(path, "rb").read() if path else b""
        # (lba, bytes) placed on top of everything except the GPT
        self.parts = [(int(l, 0), open(f, "rb").read()) for f, l in parts]
        n = self.ENTRIES * self.ENTRY_SIZE // BLOCK
        self._prim_entries = 2
        self._first_usable = 2 + n
        self._last_usable = sectors - 1 - n - 1
        self._bak_entries = sectors - 1 - n

    @staticmethod
    def _crc32(data):
        import zlib

        return zlib.crc32(data) & 0xFFFFFFFF

    def _entries(self):
        out = bytearray()
        for i in range(self.ENTRIES):
            e = bytearray(self.ENTRY_SIZE)
            if i == 0 and self.type_guid:
                e[0:16] = self.type_guid
                e[16:32] = bytes(range(16))
                struct.pack_into("<QQ", e, 32, self.first_lba, self.last_lba)
                e[56:128] = "xbl".encode("utf-16le").ljust(72, b"\x00")
            out += e
        return bytes(out)

    def _header(self, my_lba, alt_lba, entries_lba, first_usable, last_usable, entries):
        h = bytearray(92)
        h[0:8] = b"EFI PART"
        struct.pack_into("<II", h, 8, 0x00010000, 92)
        struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, first_usable, last_usable)
        h[56:72] = bytes.fromhex("0123456789abcdef0123456789abcdef")
        struct.pack_into("<QIII", h, 72, entries_lba, self.ENTRIES, self.ENTRY_SIZE, self._crc32(entries))
        struct.pack_into("<I", h, 16, self._crc32(bytes(h)))
        return bytes(h).ljust(BLOCK, b"\x00")

    def _special(self, lba):
        """GPT blocks, or None for an ordinary data block."""
        last = self.sectors - 1
        entries = self._entries()
        n = len(entries) // BLOCK
        if lba == 1:
            return self._header(1, last, self._prim_entries, self._first_usable, self._last_usable, entries)
        if lba == last:
            return self._header(last, 1, self._bak_entries, self._first_usable, self._last_usable, entries)
        if self._prim_entries <= lba < self._prim_entries + n or self._bak_entries <= lba < self._bak_entries + n:
            off = (lba - self._prim_entries) % n
            return entries[off * BLOCK : (off + 1) * BLOCK]
        return None

    def read(self, lba, size):
        """`size` bytes starting at block `lba`."""
        out = bytearray()
        while len(out) < size:
            data = self._special(lba)
            if data is None:
                data = self.raw[lba * BLOCK : lba * BLOCK + BLOCK]
                for start, blob in self.parts:
                    off = (lba - start) * BLOCK
                    if 0 <= off < len(blob):
                        data = blob[off : off + BLOCK]
            out += data.ljust(BLOCK, b"\x00")
            lba += 1
        return bytes(out[:size])


class EmmcCard:
    """Answers commands the way a sector-addressed eMMC does."""

    OCR = 0xC0FF8080  # power-up done | sector addressing | 2.7-3.6 V (what CMD1 asks for)
    CID = (0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00)
    CSD = (0x90010E32, 0x0F0F00AA, 0x10204080, 0x8000A000)  # CSD_STRUCTURE=2, spec 4.x
    # SEC_COUNT at [215:212] (512-byte sectors) is what the PBL takes as the
    # device size (0x104c3c); PARTITION_ACCESS [177] = 0 -> boot from the user area.
    EXT_CSD = bytes(212) + struct.pack("<I", 0x1000000) + bytes(BLOCK - 216)

    def __init__(self, image):
        self.image = image
        self.rca = 2
        self.state = 0  # idle

    def _r1(self, extra=0):
        return [self.state | READY_FOR_DATA | extra]

    def command(self, cmd, arg, data_len):
        """Return (response words, has_busy_flag, data bytes or None)."""
        if cmd == 0:  # GO_IDLE_STATE
            self.state = 0
            return [], False, None
        if cmd == 1:  # SEND_OP_COND
            self.state = 1
            return [self.OCR], False, None
        if cmd == 2:  # ALL_SEND_CID
            self.state = ST_STDBY
            return list(self.CID), False, None
        if cmd == 3:  # SET_RELATIVE_ADDR
            self.rca = arg >> 16
            return [((arg >> 16) << 16) | ((self.state | READY_FOR_DATA) >> 8 & 0xFF) | 0x5], False, None
        if cmd == 6:  # SWITCH (eMMC)
            return self._r1(), True, None
        if cmd == 7:  # SELECT_CARD
            self.state = ST_TRAN
            return self._r1(), False, None
        if cmd == 8:  # SEND_EXT_CSD
            return self._r1(), False, self.EXT_CSD[:data_len or BLOCK]
        if cmd == 9:  # SEND_CSD
            return list(self.CSD), False, None
        if cmd == 12:  # STOP_TRANSMISSION
            return self._r1(), False, None
        if cmd == 13:  # SEND_STATUS
            return self._r1(), False, None
        if cmd == 16:  # SET_BLOCKLEN
            return self._r1(), False, None
        if cmd in (17, 18):  # READ_SINGLE_BLOCK / READ_MULTIPLE_BLOCK
            return self._r1(), False, self.image.read(arg, data_len)
        if cmd in (24, 25):  # WRITE_SINGLE_BLOCK / WRITE_MULTIPLE_BLOCK: accept, ignore
            return self._r1(), False, None
        # Anything else: no response -> the driver sees a command timeout.
        return None, False, None


class SdcController(Model):
    def __init__(self, base, name, image=None, type_guid=None):
        self.base = base
        self.name = name
        self.card = EmmcCard(image or EmmcImage(type_guid=type_guid))
        self.regs = {}  # offset -> last value written
        self.status = 0
        self.resp = []  # words still to be popped from RESPONSE0
        self.data = b""  # bytes still to be delivered through the FIFO
        self.log = []  # (cmd, arg, data_len, "ok"|"timeout") per command
        self._pending_writes = []  # (offset, value)
        self._resp_reads = 0
        self._fifo_bytes_read = 0
        self._fifo_armed = False
        self._present = False  # the page is auto-mapped on the driver's first access

    # --- hooks ---------------------------------------------------------------
    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write, begin=self.base, end=self.base + 0xFFF)
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read, begin=self.base, end=self.base + 0xFFF)

    def _on_write(self, uc, access, address, size, value, _user):
        self._present = True
        self.pending = True  # latched: the controller settles at every boundary now
        if size == 4:
            self._pending_writes.append((address - self.base, value & 0xFFFFFFFF))

    def _on_read(self, uc, access, address, size, value, _user):
        self._present = True
        self.pending = True
        off = address - self.base
        if off == R_RESP0:
            self._resp_reads += 1
        elif FIFO <= off < FIFO + FIFO_WINDOW:
            self._fifo_bytes_read += size

    def before_instruction(self, uc):
        if not self._present and not self._pending_writes:
            return
        writes, self._pending_writes = self._pending_writes, []
        for off, value in writes:
            self._apply(uc, off, value)
        if self._resp_reads:
            for _ in range(self._resp_reads):
                if self.resp:
                    self.resp.pop(0)
            word = self.resp[0] if self.resp else 0
            uc.mem_write(self.base + R_RESP0, struct.pack("<I", word))
            self._resp_reads = 0
        if self._fifo_bytes_read:
            self.data = self.data[self._fifo_bytes_read :]
            self._fifo_bytes_read = 0
            self._fill_fifo(uc)
        self._write_status(uc)

    # --- behaviour -----------------------------------------------------------
    def _apply(self, uc, off, value):
        if TRACE:
            print(f"    sdc {self.name}: {NAMES.get(off, hex(off)):<9} <- {value:#010x}", flush=True)
        if off == 0x00:
            # MCICLOCK bit 7: the init at 0x104254 sets it and waits for the
            # controller to clear it (0x8000 ticks max); nothing else reads it.
            value &= ~(1 << 7)
            uc.mem_write(self.base + off, struct.pack("<I", value))
        self.regs[off] = value
        if off == R_CMD:
            self._command(uc, value)
        elif off == R_CLEAR:
            self.status &= ~value
        elif off == R_DATACTRL and not value & 1:
            # transfer ended by the driver: drop anything undelivered
            self.data = b""
            self._fifo_armed = False
            self.status &= ~ST_RXFIFOHALFFULL

    def _command(self, uc, value):
        cmd = value & 0x3F
        arg = self.regs.get(R_ARG, 0)
        ctrl = self.regs.get(R_DATACTRL, 0)
        data_len = self.regs.get(R_DATALEN, 0) if ctrl & 1 else 0
        resp, busy, data = self.card.command(cmd, arg, data_len)
        self.log.append((cmd, arg, data_len, "ok" if resp is not None else "timeout"))
        if resp is None:
            self.status |= ST_CMDTIMEOUT
            return
        self.resp = list(resp)
        self.status |= ST_CMDSENT | ST_CMDREND
        if value & 0x800:
            # "wait for busy" commands: report the busy line once; the driver
            # clears it (CLEAR 0x800000) and moves on.
            self.status |= ST_BUSY
        # R1b: the response already carries READY_FOR_DATA, so there is nothing
        # further to wait for.
        uc.mem_write(self.base + R_RESP0, struct.pack("<I", self.resp[0] if self.resp else 0))
        if data:
            self.data = bytes(data)
            self._fifo_armed = True
            self._fill_fifo(uc)

    def _fill_fifo(self, uc):
        if not self._fifo_armed:
            return
        chunk = self.data[:FIFO_WINDOW].ljust(FIFO_WINDOW, b"\x00")
        uc.mem_write(self.base + FIFO, chunk)
        if self.data:
            self.status |= ST_RXFIFOHALFFULL
        else:
            self._fifo_armed = False
            self.status &= ~ST_RXFIFOHALFFULL

    def _write_status(self, uc):
        uc.mem_write(self.base + R_STATUS, struct.pack("<I", self.status))

    # --- reporting -----------------------------------------------------------
    @property
    def commands(self):
        return [c for c, _, _, _ in self.log]

    def describe(self):
        if not self.log:
            return
        yield self.base, len(self.log), f"{self.name}: {len(self.log)} commands, last " + ", ".join(
            f"CMD{c}(arg {a:#x})" for c, a, _, _ in self.log[-4:]
        )
