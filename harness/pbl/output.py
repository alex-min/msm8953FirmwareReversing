"""Console output helpers shared by the hooks and the report."""

import struct


def log(msg):
    print(msg, flush=True)


def cstr(uc, address, limit=48):
    """Read a NUL-terminated ASCII string from guest memory ('' on fault)."""
    if not address:
        return ""
    out = bytearray()
    try:
        while len(out) < limit:
            b = uc.mem_read(address + len(out), 1)[0]
            if b == 0:
                break
            out.append(b)
    except Exception:
        pass
    return out.decode("ascii", "replace")


def hexdump(uc, address, length, title=None):
    """Log `length` bytes at `address` 16 per line."""
    blob = bytes(uc.mem_read(address, length))
    log(f"{title or 'peek'} {address:#010x} ({length:#x} bytes):")
    for off in range(0, length, 16):
        chunk = blob[off : off + 16]
        log(f"    {address + off:#010x}: " + " ".join(f"{b:02x}" for b in chunk))


def words(uc, address, count):
    """Return `count` little-endian words starting at `address`."""
    blob = bytes(uc.mem_read(address, 4 * count))
    return struct.unpack(f"<{count}I", blob)
