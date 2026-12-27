"""Model of the MSM8953 Crypto Engine (CE) as the PBL's ROM driver drives it.

The PBL authenticates SBL1 by hashing it with the hardware CE (register block at
0x0073a000, the Qualcomm "qce v5" layout -- see ../linux/drivers/crypto/qce/
regs-v5.h). Without this device the crypto init at 0x100f40 reads CRYPTO_VERSION as
0, fails the "major == 5" check (returns 3), the hash routine 0x10b3d0 returns 6,
pbl_auth.c logs code 0x97, and the PBL drops to Sahara instead of booting SBL1.

What the ROM driver does (confirmed by tracing):

  * init (0x100f40) reads CRYPTO_VERSION (+0x000) and requires major (bits 31:24)
    == 5.
Each segment is programmed then streamed:
      +0x310..+0x32c AUTH_IV0..7   running SHA-256 state (big-endian words)
      +0x300         AUTH_SEG_CFG   AUTH_ALG=SHA(1), AUTH_SIZE=SHA256(1),
                                    AUTH_LAST=bit16, AUTH_FIRST=bit17
      +0x304         AUTH_SEG_SIZE  bytes in this segment (0x40, 0x100, ...)
      +0x120         GOPROC         = 1 latches the segment and starts it
      +0x010         CRYPTO_DATA_IN the segment's bytes, streamed word by word
    GOPROC comes first; the driver then streams AUTH_SEG_SIZE bytes through the FIFO
    (the feed loop at 0x100488 polls CRYPTO_STATUS +0x100 bit 2 for FIFO space), and
    reads the updated state back from AUTH_IV for the next segment. AUTH_BYTECNT
    (+0x390) stays 0, so the total length for the AUTH_LAST padding is tracked here.

The model runs the real SHA-256 compression per segment into the AUTH_IV registers,
chaining the state across GOs and appending the length padding on AUTH_LAST. The
digest the driver reads back then matches the hash stored in the signed image, so the
authentication memcmp (0x10aaf0) succeeds. 0x0073a000 is a block shared with early
init (which reads +0x104 and +0x310+ before any crypto); only the specific crypto
registers are modelled, everything else stays plain RAM.
"""

import struct

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

from .model import Model

CE_BASE = 0x0073A000
R_VERSION = 0x000
R_DATA_IN = 0x010
R_STATUS = 0x100
R_AUTH_SEG_CFG = 0x300
R_AUTH_SEG_SIZE = 0x304
R_AUTH_IV0 = 0x310
R_GOPROC = 0x120

AUTH_LAST = 1 << 16
CE_VERSION_MAJOR5 = 0x05000000  # bits 31:24 == 5
# bit0 error (keep clear), bit1 op-done (0x100508), bit2 FIFO-ready (0x100488),
# bits 13:10 GO-done (0x10060c). Reporting all keeps every crypto poll moving.
STATUS_READY = 0x00003C06

SHA256_INIT = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
               0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)

_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _sha256_block(state, block):
    """One SHA-256 compression: state is 8 ints, block is 64 bytes."""
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & 0xFFFFFFFF & g)
        t1 = (h + S1 + ch + _K[i] + w[i]) & 0xFFFFFFFF
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def _pad(total_len):
    """SHA-256 padding for a message of total_len bytes."""
    pad = b"\x80"
    pad += b"\x00" * ((56 - (total_len + 1) % 64) % 64)
    pad += struct.pack(">Q", total_len * 8)
    return pad


def _u32(uc, addr):
    return struct.unpack("<I", uc.mem_read(addr, 4))[0]


class CryptoEngine(Model):
    name = "crypto"

    def __init__(self):
        self.fifo = bytearray()  # CRYPTO_DATA_IN words fed since the current GO
        self.seg = None          # bytes expected this segment (None = no op pending)
        self.state = None        # running SHA-256 state (8 ints)
        self.last = False        # AUTH_LAST set for this segment
        self.total = 0           # message bytes hashed so far (BYTECNT reads 0)
        self.blocks = 0          # segments serviced, for the report

    def install(self, uc):
        uc.hook_add(UC_HOOK_MEM_READ, self._on_read, begin=CE_BASE, end=CE_BASE + 0xFFF)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write, begin=CE_BASE, end=CE_BASE + 0xFFF)

    def _on_read(self, uc, access, address, size, value, _user):
        off = address - CE_BASE
        if off == R_VERSION:
            uc.mem_write(CE_BASE + R_VERSION, struct.pack("<I", CE_VERSION_MAJOR5))
        elif off == R_STATUS:
            uc.mem_write(CE_BASE + R_STATUS, struct.pack("<I", STATUS_READY))

    def _on_write(self, uc, access, address, size, value, _user):
        # The driver programs AUTH_IV/CFG/SEG_SIZE, writes GO, *then* streams the
        # segment's bytes through the FIFO; a segment finishes when SEG_SIZE bytes
        # have arrived. SHA state chains across GOs through the AUTH_IV registers.
        off = address - CE_BASE
        if off == R_GOPROC and value & 1:
            cfg = _u32(uc, CE_BASE + R_AUTH_SEG_CFG)
            self.seg = _u32(uc, CE_BASE + R_AUTH_SEG_SIZE)
            self.last = bool(cfg & AUTH_LAST)
            self.state = [int.from_bytes(uc.mem_read(CE_BASE + R_AUTH_IV0 + 4 * i, 4), "big")
                          for i in range(8)]
            if self.state == list(SHA256_INIT):
                self.total = 0  # AUTH_IV reset to the SHA-256 constants starts a new hash
            self.fifo.clear()
        elif off == R_DATA_IN and self.seg is not None:
            self.fifo += struct.pack("<I", value & 0xFFFFFFFF)
            if len(self.fifo) >= self.seg:
                self._finish(uc)

    def _finish(self, uc):
        """A segment's bytes are in: compress them into the running state."""
        data = bytes(self.fifo[:self.seg])
        self.total += self.seg
        if self.last:
            data += _pad(self.total)  # hardware appends the length padding on AUTH_LAST
        for i in range(0, len(data) - len(data) % 64, 64):
            self.state = _sha256_block(self.state, data[i:i + 64])
        for i in range(8):
            uc.mem_write(CE_BASE + R_AUTH_IV0 + 4 * i, self.state[i].to_bytes(4, "big"))
        self.seg = None
        self.blocks += 1

    def describe(self):
        if self.blocks:
            yield CE_BASE, self.blocks, f"crypto: SHA-256 served {self.blocks} GO operations"
