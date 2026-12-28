# aboot/appsboot fastboot attack surface

~research #aboot #appsboot #fastboot #attack-surface #msm8953

Static map of the fastboot command surface in `emmc_appsboot.mbn` (LK/aboot). This is the
bootloader's **unauthenticated USB-input** surface: a host on the USB cable reaches every handler
below by sending the command string, with an attacker-controlled download buffer and size. No
exploit is claimed here — this is a surface inventory, evidence-backed from the binary, to be read
alongside [[Fastboot handler ABI]] and the device-delivery note `flash_delivery_paths.md`.

> [!note]
> `emmc_appsboot.mbn` is OEM-copyrighted and local-only (gitignored). Only addresses, the command
> table and control-flow structure are recorded here — never image bytes or extracted content.

## Image layout

`harness/mbn.py` parses it: the main code LOAD is **VA `0x8f600000`** (file offset `0x8000`,
`0xa059c` bytes), a small data LOAD at `0x8f688000`, and the MBN header hash segment at
`0x8f68727c`. Code is **ARM (A32)**, not Thumb (clean `push {...,lr}` prologues decode only as ARM).

## Fastboot command table

A static `{name_ptr, handler_ptr}` table (stride 8) at **`0x8f672188`**, terminated by a null
name. Recovered names and handlers:

| command | handler | note |
|---|---|---|
| `flash:` | `0x8f633c70` | writes the download buffer to a named partition; sparse-image path |
| `erase:` | `0x8f63248c` | erases a named partition |
| `boot` | `0x8f634030` | boots the downloaded image (boot-image header parse) |
| `continue` | `0x8f631554` | |
| `reboot` | `0x8f62da50` | |
| `reboot-bootloader` | `0x8f62da98` | |
| `oem unlock` | `0x8f631c20` | clears the lock bit (TZ/devinfo interaction) |
| `oem lock` | `0x8f631bc0` | sets the lock bit |
| `oem ddrsorting` | `0x8f62de80` | |
| `oem device-info` | `0x8f62d90c` | prints lock/verify state |
| `preflash` | `0x8f62d8cc` | |
| `oem enable-charger-screen` | `0x8f631838` | (name truncated in the string table) |
| `oem disable-charger-screen` | `0x8f631890` | |
| `oem off-mode-charge` | `0x8f6318e8` | |
| `oem select-display-panel` | `0x8f6319d8` | takes a panel-name argument |
| `set_active` | `0x8f62dd2c` | A/B slot select |
| `oem edl` | `0x8f62df08` | enters EDL (Sahara) download mode from fastboot |
| `aboot` | `0x8f66a4f4` | `flash:`-target / image-type handler |
| `tz` | `0x8f6749c0` | |
| `sdi` | `0x8f66a4dc` | |
| `xbl` | `0x8f6749cc` | |
| `pmic` | `0x8f674604` | |
| `devinfo` | `0x8f6739ac` | |

## Fastboot handler ABI

Handlers follow the LK convention `handler(const char *arg, void *data, unsigned sz)`:
`r0` = the command argument (the text after the registered prefix, e.g. the partition name after
`flash:`), `r1` = the download buffer (attacker-controlled contents), `r2` = the download size
(attacker-chosen, bounded by the `download:` step). The `flash:` entry `0x8f633c70` opens
`push {r4,r5,r6,r7,lr}` then `r5=arg, r7=data, r6=sz` and calls a helper `0x8f62aa6c` before
branching on its result.

## High-value targets (for a later memory-safety pass)

> [!caution]
> These are ranked by where untrusted size/length drives memory operations; none is a confirmed
> bug. Reading the decompiler is not enough — any finding must be confirmed against instructions
> (see `AGENTS.md`, "Ghidra decompilation has misled before").

1. **`flash:` `0x8f633c70`** — the sparse-image path (strings `sparse` at `0x8f673cac`+) parses
   chunk headers and counts from the download buffer; classic integer-overflow / oversized-chunk
   territory. The size `r2` and in-band sparse header fields are both attacker-controlled.
2. **`boot` `0x8f634030`** — parses a boot-image header (page size, kernel/ramdisk sizes) from the
   download buffer before relocating/jumping; header arithmetic on attacker fields.
3. **`oem unlock` `0x8f631c20` / `oem lock` `0x8f631bc0`** — the lock-state transition and its
   persistence (devinfo partition) and any TZ call; a logic flaw here is a secure-boot bypass, not
   a memory bug.
4. **`oem edl` `0x8f62df08`** — a fastboot→EDL pivot worth cross-referencing with
   `flash_delivery_paths.md`.

## Memory-safety pass — first results

Instruction-level reads of the two prime targets (capstone, A32):

### `flash:` → sparse writer `0x8f632a94` — hardened

`flash:` (`0x8f633c70`) checks a stack cookie and dispatches via `0x8f62aa6c` to `0x8f633310`,
which reads the download buffer's first word and compares it to the sparse magic **`0xed26ff3a`**
(built at `0x8f633474`) and to the meta-image magic `0xce1ad63c`; the sparse branch calls the
writer `0x8f632a94`. That writer is **bounds-checked**, carrying the post-CVE sparse mitigations:

- rejects `size <= 0x1b` (smaller than the 28-byte file header);
- `total_blks` (hdr `+0xc`) must be nonzero and 4-aligned;
- `total_blks * block_size` is computed with a **64-bit** `umull` (`0x8f632b0c`) and compared
  **64-bit** against the partition size (`blo` bail at `0x8f632b18`) — no 32-bit truncation;
- each chunk header is bounds-checked against an **end-of-buffer pointer** (`data+size`, kept at
  `[sp,#0x30]`) before it is read (`bhi 0x8f633024` at `0x8f632b64` / `0x8f632b98`);
- `chunk_sz * block_size` is again a 64-bit `umull` compared 64-bit (`0x8f632bb4`).

No integer-overflow or missing-bound was found in the sparse header/chunk arithmetic. This path
is **not** a soft target on this build.

### `boot` `0x8f634030` — size-gated; boot-image header arithmetic is the open target

Rejects `size <= 3` (`cmp r6,#3; bhi`), then parses the boot image header from the download
buffer: `kernel_size = [data+8]`, and computes a load address `base + kernel_size`
(`add sb, r2, r3` at `0x8f6340f4`, `base` from global `[0x8f6bb094]`). Whether the subsequent
copy/relocation bounds `kernel_size` / `ramdisk_size` / `second_size` against the load region is
the classic boot-image overflow question and needs the continuation (past `0x8f6340f4`) read
against instructions.

> [!caution]
> The sparse result is a verified negative (hardened). The `boot` header arithmetic is **not yet
> cleared** — it is the live target for the next pass, along with the `download:` max-size bound
> and `oem unlock`'s TZ/`scm` interaction.

## Next steps

- Continue the `boot` handler past `0x8f6340f4`: confirm `kernel/ramdisk/second` size bounds
  against the load region.
- Map the `download:` handler's max-size check (the bound on `r2`).
- Trace `oem unlock` into any `scm`/SMC call to TZ.
