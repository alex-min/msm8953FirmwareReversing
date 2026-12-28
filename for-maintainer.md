# For the maintainer — device-side data requests

You have the physical sakura (Redmi 6 Pro, MSM8953). I'm working off-device from the
firmware images and the Unicorn harness, and I've hit a few questions that only the real
phone can settle. This file lists what would help, most useful first, with the exact capture
steps and a clear risk label on each. Nothing here is required all at once — even item 1
alone unblocks the current wall.

Context for each ask lives in `docs/FINDINGS.md`; the current SBL1 wall is the subsection
**"Corrected: `Error code 8` is not an SPMI bus timeout — it is a missing resource-id"**.

> All images are OEM-copyrighted and gitignored (`*.mbn`, `*.bin`). Keep every dump **local** —
> drop them in `dumps/`, don't commit them. A plain text/log paste is fine to share directly.

---

> **Update (2026-12-28):** the SBL1 `pm_device_init` wall is now understood and turns out to be an
> **off-device harness gap**, so items 1–2 below are no longer blockers for it (they're still a
> nice cross-check). Root cause: the abort is SBL1's *generic* code 8; the real failure is a
> device-config property-handle retrieval (`PMIC: Initialization failed hProp_target handle
> retrieval!`) because the `devcfg` config blob isn't mapped in emulation — and `dumps/devcfg.mbn`
> is already in the repo. The remaining high-value device-only ask is **item 3 (EDL/Firehose)**.

## 1. Real SBL1 UART boot log  —  risk: NONE (read-only), nice cross-check

**Why:** In emulation the boot aborts in `pm_device_init` (`Error code 8 ...`). I've since traced
this to a device-config handle retrieval that fails only because the harness doesn't map the config
blob — not a hardware-specific condition. A real SBL1 UART log would still be a nice confirmation
that the phone sails past `pm_device_init` (it must, since it boots), but it's no longer needed to
unblock the analysis.

**How:** sakura's SBL1 console is BLSP1_UART1 (`serial@78af000`). Capture the raw boot log from
power-on through the kernel handoff:

- Easiest if you have a UART break-out (the 3-pin / headphone-jack UART on these Xiaomi units,
  typically **115200 8N1**): `cat /dev/ttyUSB0` (or `screen /dev/ttyUSB0 115200`) while booting.
- Paste the full text, from `Format: Log Type ...` onward. The lines I care about are everything
  after `SBL1, Start` — especially whether `pm_device_init, Start` is followed by more progress
  lines or by an error.

If you can only get it one way, this is the ask that matters most.

---

## 2. Live PMIC / SPMI peripheral map from the booted kernel  —  risk: NONE, now optional

**Why:** Confirms which PM8953 peripherals actually exist on this unit, their SID / PPID / type,
and the SPMI PPID→APID enumeration. That directly tells me which resource id 0 maps to and whether
it's present — i.e. whether I should model its ID-block read as TYPE `0x51` or leave it absent.
Concretely: the SBL1 registration loop skips resource id 0 because its ID-block read (peripheral
**address `0x0000`**, i.e. the *first* peripheral / SID 0) returns a TYPE byte that is not `0x51`
in the harness, where every other peripheral (`0x0102`) reads `0x51`. So the single fact I most
need from this dump is: **is there a PMIC peripheral at SID 0 / the first PPID, and what is its
`PERPH_TYPE` (register `0x04`)?** (An off-device A/B test showed that registering id 0 alone does
*not* clear the error — a later PMIC register *write* to a peripheral the harness hasn't enumerated
is what actually fails. So this map is less about a quick fix and more about getting the true
peripheral/APID set so the harness models the right ones. Item 1, the UART log, is still the
higher-value ask: it tells me whether `pm_device_init` even completes on the real phone.)

**How (as root on the running phone — `sudo su`, password `1`):**

```sh
# SPMI bus + PMIC devices
ls -l /sys/bus/spmi/devices/
cat /sys/bus/spmi/devices/*/modalias 2>/dev/null

# regmap dumps for each PMIC sub-device (register map = the peripheral set)
ls /sys/kernel/debug/regmap/
for d in /sys/kernel/debug/regmap/*/; do
  echo "=== $d ==="; cat "$d/name" 2>/dev/null
done

# full device tree as the kernel sees it (has the spmi@200f000 children, reg/PPID)
dtc -I fs -O dts /sys/firmware/devicetree/base 2>/dev/null | sed -n '/spmi@200f000/,/};/p'
# (or just tar up /sys/firmware/devicetree/base and send it)
```

Paste the output, or `tar czf /tmp/dt.tgz /sys/firmware/devicetree/base` and send `dt.tgz`.
If `dtc` isn't installed, the raw `devicetree/base` tarball is just as good.

---

## 3. EDL / Firehose read-back verification  —  risk: LOW–MODERATE, optional

**Why:** `docs/flash_delivery_paths.md` shows the sakura Firehose programmer
(`prog_emmc_firehose_8953_ddr.mbn`, in-repo) exposes unauthenticated `peek`/`poke` — an arbitrary
physical read/write primitive. The **read** side is in the repo; I'd like it confirmed on your
exact unit, and the **write** side (that a `poke` actually changes a value) proven once.

> **Risk:** entering EDL (`9008`) and running a programmer is the normal flashing path, so entering
> it and *reading* is low-risk. A `poke` **writes device memory** — only to the scratch address I
> specify below, which is a RAM scratch region, never a partition or fuse. Please don't run any
> write you're not comfortable with. Nothing here flashes a partition.

**How (your call entirely — read-only sub-step first):**

- Confirm the unit enumerates as `05c6:9008` in EDL and the in-repo programmer loads.
- **Read check (safe):** `peek` a few bytes at a known address and compare to the existing
  `/dev/mem` dump you already took. Tell me the address you dumped from and I'll give you the exact
  `peek` command + expected bytes so it's a clean byte-for-byte match.
- **Write check (optional, scratch RAM only):** a single `poke` of a known value to a scratch DDR
  address, then `peek` it back to show it changed. I'll specify a safe scratch address and the
  exact command pair before you run anything.

If you'd rather not touch EDL at all, skip this — it's a "nice to confirm", not a blocker.

---

## 4. Already have — no action needed

For completeness, these are in `dumps/` and verified (SHA-256 byte-identical to stock sakura):
`sbl1.mbn`, `tz.mbn`, `emmc_appsboot.mbn`, `rpm.mbn`, `devcfg.mbn`, `keymaster64.mbn`,
`qfprom.bin` (fuse dump), `msm8953.bootrom.bin` (PBL). I don't need these re-pulled.

---

## What I'll do with each

- **Item 1** decides whether the id-0 resource gap is a harness model gap or real-device behaviour,
  and unblocks the SBL1 boot-to-handoff emulation.
- **Item 2** gives the ground-truth PMIC peripheral map so any model addition is evidence-backed
  (no guessed register values — see the "no-ducktaping" rule in `AGENTS.md`).
- **Item 3** turns the Firehose peek/poke lead from "proven in decompile" into "proven on this
  device", which is the one remaining step that could upgrade it toward a real primitive.
