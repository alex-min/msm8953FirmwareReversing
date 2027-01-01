#!/usr/bin/env python3
"""Build a raw GPT eMMC image from the stock MSM8953 firmware .mbn files.

SBL1 locates each image it loads by the partition *type* GUID, memcmp'd against
a table in its DATA segment (0x0805ec75). The PBL locates SBL1 by the xbl type
GUID. This builder lays those partitions out in a compact real GPT disk so the
QEMU machine's SDC model can serve them from the file (qemu/sdc.h, file-backed
mode). The .mbn inputs are OEM-copyrighted; the output image is firmware-derived
and gitignored (dumps/*.img) -- never commit it.

Type GUIDs are stored as the raw 16 bytes SBL1 compares (not canonical
mixed-endian), so the comparison matches byte-for-byte.
"""
import struct
import sys
import zlib
from pathlib import Path

SECTOR = 512
DUMPS = Path(__file__).resolve().parent.parent / "dumps"
OUT = DUMPS / "emmc.img"

# Raw 16-byte type GUIDs, exactly as SBL1 holds them (little-endian bytes of the
# canonical form). xbl is what the PBL searches for; the rest are SBL1's image
# GUID array at 0x0805ec75, in array order.
def raw_guid(canon):
    f = canon.split("-")
    b = struct.pack("<IHH", int(f[0], 16), int(f[1], 16), int(f[2], 16))
    b += bytes.fromhex(f[3]) + bytes.fromhex(f[4])
    return b

XBL = raw_guid("DEA0BA2C-CBDD-4805-B4F9-F428251C3E98")
SBL1_GUIDS = [
    raw_guid(g) for g in [
        "A053AA7F-40B8-4B1C-BA08-2F68AC71A4F4",  # [0] first image SBL1 loads
        "098DF793-D712-413D-9D4E-89D711772228",  # [1]
        "20A0C19C-286A-42FA-9CE7-F64C3226A794",  # [2]
        "A19F205F-CCD8-4B6D-8F1E-2D9BC24CFFB1",  # [3]
        "66C9B323-F7FC-48B6-BF96-6F32E335A428",  # [4]
        "5AF80809-AABB-4943-9168-CDFC38742598",  # [5]
        "303E6AC3-AF15-4C54-9E9B-D9A8FBECF401",  # [6]
        "11406F35-1173-4869-807B-27DF71802812",  # [7]
        "E6E98DA2-E22A-4D12-AB33-169E7DEAA507",  # [8]
        "F65D4B16-343D-4E25-AAFC-BE99B6556A6D",  # [9]
        "82ACC91F-357C-4A68-9C8F-689E1B1A23A1",  # [10]
    ]
]

# Partitions to place: (name, raw type GUID, source .mbn or None for empty).
# GUID->image names confirmed via gdisk's type database (sgdisk -L). SBL1 loads
# QSEE(tz) first (its descriptor points at SBL1_GUIDS[0]); the rest of the array
# are partitions SBL1's partition manager may access. aboot's type GUID is NOT
# in SBL1's array, so it gets its own well-known APPSBL entry.
# devcfg's real type GUID is SBL1_GUIDS[9], not [5]: the image-load descriptors in
# SBL1's data (0x0805e1a0..) each point at their type GUID via field +0x38, and the
# DEVCFG descriptor (0x0805e204) points at SBL1_GUIDS[9] (0x0805ed05) -- verified
# together with QSEE->[0], RPM->[1], APDP->[8] (all confirmed by the cert SW_IDs:
# devcfg.mbn=5 matches DEVCFG descriptor +0x10=5). keymaster is NOT in SBL1's
# descriptor table (TZ/QSEE loads it later), so [5] is the best remaining slot for
# it. Empty partitions still give SBL1 a GPT entry.
# Synthesised CDT (Configuration Data Table). boot_config_data_table_init
# (sbl1 0x08026fb4) reads 0x36 bytes from offset 0 of the cdt partition into a
# RAM buffer and gates on exactly two things: a "CDT\0" magic (LE32 0x00544443)
# at offset 0, and a LE16 field at offset 0xe that must be nonzero and < 0x400
# (its zero/too-big path logs "Error: CDT is not programmed" at
# boot_config_emmc.c:157). When that field is <= 0xe the per-block parse loop is
# skipped entirely, so a header-only CDT with the stock platform id (11) passes
# cleanly. The real DDR CDB is moot here (DDR init is stubbed in the machine),
# so no config blocks are emitted. Offsets 4/6/0xa carry version 3 and the two
# CDB offsets for faithfulness; only magic and 0xe are read by this SBL1.
def make_cdt():
    b = bytearray(0x36)
    b[0:4] = b"CDT\x00"              # magic
    struct.pack_into("<H", b, 0x04, 3)      # version 3
    struct.pack_into("<I", b, 0x06, 0x0e)   # cdb1 (platform) offset
    struct.pack_into("<I", b, 0x0a, 0x0e)   # cdb2 (ddr) offset
    struct.pack_into("<H", b, 0x0e, 11)     # platform id 11 (<=0xe: loop skipped)
    return bytes(b)


ABOOT = raw_guid("400FFDCD-22E0-47E7-9A23-F16ED9382388")  # Android APPSBL
PARTS = [
    ("xbl",    XBL,            "sbl1.mbn"),           # SBL1
    ("tz",     SBL1_GUIDS[0],  "tz.mbn"),             # QSEE/tz  (loaded first)
    ("rpm",    SBL1_GUIDS[1],  "rpm.mbn"),            # RPM
    ("ddr",    SBL1_GUIDS[2],  None),                 # DDR
    ("cdt",    SBL1_GUIDS[3],  make_cdt()),           # CDT (synthesised)
    ("ramdump",SBL1_GUIDS[4],  None),                 # RAM dump
    ("km",     SBL1_GUIDS[5],  "keymaster64.mbn"),    # [5]: best remaining guess
    ("sec",    SBL1_GUIDS[6],  None),                 # SEC
    ("dpo",    SBL1_GUIDS[7],  None),                 # DPO
    ("apdp",   SBL1_GUIDS[8],  None),                 # APDP
    ("devcfg", SBL1_GUIDS[9],  "devcfg.mbn"),         # [9]: confirmed by descriptor +0x38
    ("misc1",  SBL1_GUIDS[10], None),                 # misc 1
    ("aboot",  ABOOT,          "emmc_appsboot.mbn"),  # APPSBL
]

N_ENTRIES = 128
ENTRY_SIZE = 128
ENTRY_SECTORS = (N_ENTRIES * ENTRY_SIZE + SECTOR - 1) // SECTOR  # 32
DISK_GUID = bytes(range(16))  # fixed, arbitrary


def uniq_guid(i):
    return (b"MSM8953EMMC\x00\x00\x00\x00\x00")[:12] + struct.pack("<I", i)


def build():
    # Lay out partition data starting after the primary GPT (LBA 2+entries).
    data_start = 2 + ENTRY_SECTORS  # LBA 34
    blobs = []
    lba = data_start
    entries = bytearray(N_ENTRIES * ENTRY_SIZE)
    for i, (name, tguid, src) in enumerate(PARTS):
        if isinstance(src, (bytes, bytearray)):
            raw = bytes(src)
        elif src:
            raw = (DUMPS / src).read_bytes()
        else:
            raw = b""
        nsec = max(1, (len(raw) + SECTOR - 1) // SECTOR)
        first = lba
        last = lba + nsec - 1
        e = tguid + uniq_guid(i) + struct.pack("<QQQ", first, last, 0)
        e += name.encode("utf-16-le").ljust(72, b"\x00")[:72]
        entries[i * ENTRY_SIZE:(i + 1) * ENTRY_SIZE] = e
        blobs.append((first, raw))
        lba += nsec

    content_end = lba  # first free LBA after all partition data
    # Disk: content + backup entries (ENTRY_SECTORS) + backup header (1), rounded
    # up with headroom so the layout is obviously valid.
    total = content_end + ENTRY_SECTORS + 1 + 64
    total = (total + 0xFFF) & ~0xFFF  # round to 2 MiB
    last_lba = total - 1

    img = bytearray(total * SECTOR)

    # Protective MBR at LBA 0.
    mbr = bytearray(SECTOR)
    mbr[0x1FE:0x200] = b"\x55\xAA"
    part = bytearray(16)
    part[4] = 0xEE
    sz = min(total - 1, 0xFFFFFFFF)
    part[8:12] = struct.pack("<I", 1)
    part[12:16] = struct.pack("<I", sz)
    mbr[0x1BE:0x1CE] = part
    img[0:SECTOR] = mbr

    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def header(my_lba, alt_lba, entry_lba, first_usable, last_usable):
        h = bytearray(92)
        h[0:8] = b"EFI PART"
        struct.pack_into("<I", h, 8, 0x00010000)
        struct.pack_into("<I", h, 12, 92)
        struct.pack_into("<I", h, 24, my_lba)
        struct.pack_into("<I", h, 32, alt_lba)
        struct.pack_into("<Q", h, 40, first_usable)
        struct.pack_into("<Q", h, 48, last_usable)
        h[56:72] = DISK_GUID
        struct.pack_into("<Q", h, 72, entry_lba)
        struct.pack_into("<I", h, 80, N_ENTRIES)
        struct.pack_into("<I", h, 84, ENTRY_SIZE)
        struct.pack_into("<I", h, 88, entries_crc)
        crc = zlib.crc32(h) & 0xFFFFFFFF
        struct.pack_into("<I", h, 16, crc)
        return bytes(h).ljust(SECTOR, b"\x00")

    first_usable = data_start
    last_usable = last_lba - 1 - ENTRY_SECTORS
    back_entry_lba = last_usable + 1

    img[1 * SECTOR:2 * SECTOR] = header(1, last_lba, 2, first_usable, last_usable)
    img[2 * SECTOR:2 * SECTOR + len(entries)] = entries
    img[back_entry_lba * SECTOR:back_entry_lba * SECTOR + len(entries)] = entries
    img[last_lba * SECTOR:(last_lba + 1) * SECTOR] = header(
        last_lba, 1, back_entry_lba, first_usable, last_usable)

    for first, raw in blobs:
        img[first * SECTOR:first * SECTOR + len(raw)] = raw

    OUT.write_bytes(img)
    print(f"wrote {OUT} ({total} sectors = {total*SECTOR} bytes, "
          f"content ends LBA {content_end})", file=sys.stderr)
    for i, (name, tguid, src) in enumerate(PARTS):
        first, raw = blobs[i]
        label = "(synth)" if isinstance(src, (bytes, bytearray)) else (src or "(empty)")
        print(f"  {name:7s} LBA {first:6d}  {len(raw):8d} B  {label}",
              file=sys.stderr)
    print(f"DISK_SECTORS = {total}", file=sys.stderr)


if __name__ == "__main__":
    build()
