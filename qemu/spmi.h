/*
 * SPMI PMIC arbiter + PM8953 register responder, enough for SBL1's
 * pm_device_init. Ports and extends harness/pbl/spmi.py + pm8953.py: rather
 * than patch the ROM read helpers at their return (the Unicorn trick, which a
 * QEMU machine cannot do), this models the arbiter transaction so the PMIC
 * reads return real values natively.
 *
 * Layout (observed from SBL1, confirmed against the kernel spmi-pmic-arb v5):
 *   core   0x0200a000..          config; APID->PPID map at 0x0200f800 + 4*apid
 *   chnls  0x02400000 + 0x8000*apid   write channels
 *   obsrvr 0x02c00000 + 0x8000*apid   read (observer) channels
 * Per channel: CMD +0x00, STATUS +0x08, WDATA0 +0x10, RDATA0 +0x18, RDATA1 +0x1c.
 * CMD (fmt_cmd_v2) = (opc<<27) | ((reg & 0xff)<<4) | (bc & 7); bc = bytes-1.
 *
 * pm_device_init enumerates peripherals: it programs CHNL[apid] = periph<<17 |
 * 0x100, then reads reg 0x02 (4 bytes: the ID block, PERPH_TYPE at reg 0x04 =
 * byte 2). A zero read means "no peripheral" and the enumeration eventually
 * aborts with "Error code 8 at boot_error_handler.c Line 555". The responder
 * answers those reads from a (periph,reg)->value map so the enumeration finds
 * live peripherals. Values come from SBL1's own compares (e.g. PERPH_TYPE 0x51
 * at 0x08041a10), discovered incrementally with the UART console as the oracle.
 *
 * PBL_SPMI_TRACE=1 logs every arbiter access.
 * This header is #included by qemu/msm8953.c.
 */

#define ARB_CORE_BASE    0x0200a000u
#define ARB_MAP_BASE     0x0200f800u   /* CHNL[n] APID->PPID map */
#define ARB_CHNLS_BASE   0x02400000u
#define ARB_OBSRVR_BASE  0x02c00000u
#define ARB_CHAN_STRIDE  0x8000
#define ARB_REGION_SIZE  0x00800000u   /* covers 256 channels per region */
#define ARB_MAX_APID     256           /* SBL1's SMBCHG probe sweeps up to apid 153 */

#define ARB_CMD    0x00
#define ARB_STATUS 0x08
#define ARB_WDATA0 0x10
#define ARB_RDATA0 0x18
#define ARB_RDATA1 0x1c
#define ARB_STATUS_DONE 0x1  /* bit0 DONE, no error */

typedef struct {
    uint32_t ppid[ARB_MAX_APID];      /* CHNL[apid] map value SBL1 programmed */
    uint8_t  last_reg[ARB_MAX_APID];  /* reg byte of the last CMD per channel */
    uint32_t rdata[ARB_MAX_APID];     /* data the last read produced */
    uint32_t wdata[ARB_MAX_APID];     /* WDATA0 staged for the next write CMD */
    uint8_t  wvalid[ARB_MAX_APID];    /* WDATA0 written since the last CMD */
    uint8_t  bc[ARB_MAX_APID];        /* byte count-1 of the last CMD */
    uint32_t p70_fifo[512];           /* periph 0x70 write(0x48)/read(0x4c) FIFO */
    int      p70_head, p70_tail;
} Arb;

static Arb arb_state;

/*
 * Register writeback store, keyed by (sid<<16)|(periph<<8)|reg. SBL1's SMBCHG
 * charger init (pm_app_smbchg.c, 0x803fc64) programs PMI8940 rails and then
 * reads registers back to verify; an arbiter that drops written data and reads 0
 * fails that verify and pm_device_init returns 0x2f (fatal at sbl1_hw.c:724).
 * Persisting written bytes -- a faithful PMIC-register model -- lets the readback
 * match. Reads overlay the store on top of the pm_reg defaults.
 */
#define REG_STORE_MAX 8192
static struct { uint32_t key; uint8_t val; } reg_store[REG_STORE_MAX];
static int reg_store_n;

static int reg_store_find(uint32_t key)
{
    for (int i = 0; i < reg_store_n; i++) {
        if (reg_store[i].key == key) {
            return i;
        }
    }
    return -1;
}

static void reg_store_put(uint32_t key, uint8_t val)
{
    int i = reg_store_find(key);
    if (i < 0) {
        if (reg_store_n >= REG_STORE_MAX) {
            return;
        }
        i = reg_store_n++;
        reg_store[i].key = key;
    }
    reg_store[i].val = val;
}

/*
 * PMIC register responder, keyed by (SID, addr) where addr = periph<<8 | reg.
 * Topology and values from SBL1's own compare instructions (ported from the
 * upstream harness pm8953.py); PMIC_TYPE 0x51 and the revid layout (REV3=0x102,
 * REV4=0x103, TYPE=0x104, SUBTYPE=0x105) agree with the kernel
 * drivers/mfd/qcom-spmi-pmic.c:
 *   SID 0  PM8953  : TYPE 0x51, SUBTYPE 0x16 (device switch 0x08041500)
 *   SID 2  PMI8940 : TYPE 0x51, SUBTYPE 0x11 (0x08041548), reg 0x160 == 0x40
 *   (any)  0x0804  == 0x01 (periph 8 reg 4, cmp at 0x0803e3c2)
 *   SID 0/2 0x7004 == 0x16 (pm_driver_init 0x0803dd74, cmp at 0x0803ddd8)
 * SID >= 4 is absent: reads return 0 so PERPH_TYPE != 0x51 and the enumeration
 * loop (0x080419c0) skips them -- serving a valid revid for every SID created
 * phantom PMICs and tripped the code-8 abort.
 *
 * SID and peripheral are decoded natively from the APID->PPID map SBL1 programs
 * at ARB_MAP_BASE: ppid = (map >> 8) & 0xfff, sid = ppid >> 8, periph = ppid.
 * This replaces the Unicorn harness's read-helper return patch, which a QEMU
 * machine cannot do.
 */
#define PM_TYPE_VALUE   0x51

/*
 * Chip SUBTYPE per SID. A PMIC spans two USIDs reporting the same revid:
 * PM8953 (main) on SID 0/1, PMI8950 (the "PMI", charger/USB) on SID 2/3.
 * SID >= 4 is absent.
 */
static uint8_t pm_subtype(uint32_t sid)
{
    if (sid <= 1) return 0x16;   /* PM8953  */
    if (sid <= 3) return 0x11;   /* PMI8950 */
    return 0;
}

/* Value for a (sid, addr=periph<<8|reg) read; 0 for unmapped / absent SIDs. */
static uint32_t pm_reg(uint32_t sid, uint32_t addr)
{
    uint32_t periph = (addr >> 8) & 0xff;
    uint32_t reg = addr & 0xff;

    /*
     * Revid peripheral (periph 0x01), bytes {DIG_MINOR, DIG_MAJOR, ANA_MINOR,
     * ANA_MAJOR, TYPE=0x51, SUBTYPE} at regs 0x00..0x05 (kernel qcom-spmi-pmic
     * PMIC_TYPE=0x104, PMIC_SUBTYPE=0x105). SBL1 reads it as a 4-byte word at
     * reg 0x02 (enum 0x080419c0) and as single TYPE/SUBTYPE bytes (0x04/0x05,
     * the USB PMI-detect path that otherwise logs "usb:No PMI"). A word read at
     * reg R returns bytes [R..R+3].
     */
    if (periph == 0x01 && reg <= 0x05) {
        uint8_t st = pm_subtype(sid);
        if (st) {
            uint8_t blk[9] = { 0, 0, 0, 0, PM_TYPE_VALUE, st, 0, 0, 0 };
            return blk[reg] | (blk[reg + 1] << 8) |
                   (blk[reg + 2] << 16) | (blk[reg + 3] << 24);
        }
    }
    /*
     * PMI8950 SMBCHG charger peripheral (base 0x1000). The charger probe
     * (0x08041740) reads 7 bytes from reg 0, requires PERPH_TYPE (reg 0x04) != 0
     * and PERPH_SUBTYPE (reg 0x05) != reg 0x06, then dispatches on PERPH_TYPE
     * (tbb at 0x0803ea78). PERPH_TYPE 0x02 with SUBTYPE not in {0x20,0x60} routes
     * (0x0803eafe) to the USB/charger resource registration 0x08040a1c, which
     * populates the resource table (0x0806fd64) entry the USB PMI-detect path
     * reads (table[1]) and clears the "charger module absent" / "usb:No PMI"
     * walls. Only this one peripheral is needed; the other SMBCHG blocks
     * (OTG/BAT_IF/USB_CHGPTH/...) can stay absent -- SBL1 then reports
     * "NO Battery Detected" and boots to HLOS as charger-connected. A word read
     * at reg R returns bytes [R..R+3] of {0,0,0,0, TYPE, SUBTYPE, 0, 0}.
     */
    if (sid == 2 || sid == 3) {
        uint32_t p = (addr >> 8) & 0xff;
        uint32_t r = addr & 0xff;
        if (p == 0x10 && r <= 0x07) {
            uint8_t blk[11] = { 0, 0, 0, 0, 0x02, 0x01, 0, 0, 0, 0, 0 };
            return blk[r] | (blk[r + 1] << 8) |
                   (blk[r + 2] << 16) | (blk[r + 3] << 24);
        }
        /*
         * USB_CHGPTH (periph 0x13) status at reg 0x0d. SBL1's USB-present detect
         * 0x08040e2c reads it and decodes bits[5:3] into a USB state; its caller
         * loop 0x08044618 spins until that state == 1. Report bits[5:3] = 001
         * (USB present) so the loop exits instead of polling forever.
         */
        if (p == 0x13 && r == 0x0d) {
            return 0x08;
        }
    }
    switch ((sid << 16) | addr) {
    case (2u << 16) | 0x0160: return 0x40;            /* PMI8950 variant  */
    case (0u << 16) | 0x7004: return 0x16;            /* pm_driver_init   */
    case (2u << 16) | 0x7004: return 0x16;
    default: break;
    }
    if (addr == 0x0804) {
        return 0x01;  /* periph 8 reg 4, any SID */
    }
    if (getenv("PBL_PM_UNMAPPED")) {
        fprintf(stderr, "pm_reg UNMAPPED sid=%u periph=%#x reg=%#x (addr=%#06x)\n",
                sid, (addr >> 8) & 0xff, addr & 0xff, addr);
    }
    return 0;
}

static void arb_trace(const char *rw, hwaddr addr, uint32_t val)
{
    if (getenv("PBL_SPMI_TRACE")) {
        fprintf(stderr, "arb %s %08x %c %08x\n", rw, (uint32_t)addr,
                rw[0] == 'R' ? '=' : '<', val);
    }
}

/* opaque encodes the region base (core/chnls/obsrvr). */
static uint64_t arb_read(void *opaque, hwaddr off, unsigned size)
{
    hwaddr base = (hwaddr)(uintptr_t)opaque;
    hwaddr addr = base + off;
    uint32_t v = 0;

    if (base == ARB_CHNLS_BASE || base == ARB_OBSRVR_BASE) {
        uint32_t apid = off / ARB_CHAN_STRIDE;
        uint32_t reg = off % ARB_CHAN_STRIDE;
        if (reg == ARB_STATUS) {
            /* STATUS bit0 set = channel ready / transaction DONE. The transaction
             * helper (0x08017bd8) proceeds to issue only when bit0 is set (else it
             * returns "not ready", which the caller reports as "SPMI bus busy"),
             * and the completion poll (0x0804e55c) wants bit0 set, bits 1-3 clear.
             * An instant-completion arbiter holds it high. */
            v = ARB_STATUS_DONE;
        } else if ((reg == ARB_RDATA0 || reg == ARB_RDATA1) && apid < ARB_MAX_APID) {
            uint32_t ppid = (arb_state.ppid[apid] >> 8) & 0xfff;
            uint32_t sid = (ppid >> 8) & 0xf;
            uint32_t periph = ppid & 0xff;
            uint32_t r0 = arb_state.last_reg[apid] + (reg == ARB_RDATA1 ? 4 : 0);
            if (reg == ARB_RDATA0 && periph == 0x70 && (r0 & 0xff) == 0x4c) {
                /* periph 0x70 FIFO read port: pop what reg 0x48 queued, so the
                 * charger's write-all-then-read-all verify (0x803e258) matches. */
                if (arb_state.p70_head != arb_state.p70_tail) {
                    v = arb_state.p70_fifo[arb_state.p70_head];
                    arb_state.p70_head = (arb_state.p70_head + 1) % 512;
                }
                arb_state.rdata[apid] = v;
                arb_trace("R", addr, v);
                return v;
            }
            v = pm_reg(sid, (periph << 8) | (r0 & 0xff));
            for (int b = 0; b < 4; b++) {  /* overlay any written-back bytes */
                uint32_t key = (sid << 16) | (periph << 8) | ((r0 + b) & 0xff);
                int i = reg_store_find(key);
                if (i >= 0) {
                    v = (v & ~(0xffu << (8 * b))) | ((uint32_t)reg_store[i].val << (8 * b));
                }
            }
            if (reg == ARB_RDATA0) {
                arb_state.rdata[apid] = v;
            }
        }
    }
    arb_trace("R", addr, v);
    return v;
}

static void arb_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    hwaddr base = (hwaddr)(uintptr_t)opaque;
    hwaddr addr = base + off;
    uint32_t v = (uint32_t)val;

    if (base == ARB_CORE_BASE) {
        uint32_t coff = addr - ARB_MAP_BASE;
        if (addr >= ARB_MAP_BASE && coff / 4 < ARB_MAX_APID) {
            arb_state.ppid[coff / 4] = v;  /* CHNL[n] map entry */
        }
    } else if (base == ARB_CHNLS_BASE || base == ARB_OBSRVR_BASE) {
        uint32_t apid = off / ARB_CHAN_STRIDE;
        uint32_t reg = off % ARB_CHAN_STRIDE;
        if (reg == ARB_WDATA0 && apid < ARB_MAX_APID) {
            arb_state.wdata[apid] = v;       /* staged write payload */
            arb_state.wvalid[apid] = 1;
        } else if (reg == ARB_CMD && apid < ARB_MAX_APID) {
            arb_state.last_reg[apid] = (v >> 4) & 0xff;  /* fmt_cmd_v2 reg byte */
            arb_state.bc[apid] = v & 7;                  /* byte count - 1 */
            if (arb_state.wvalid[apid]) {
                /* A write CMD (WDATA0 staged): persist the bytes so a later
                 * readback returns what was written. */
                uint32_t ppid = (arb_state.ppid[apid] >> 8) & 0xfff;
                uint32_t sid = (ppid >> 8) & 0xf;
                uint32_t periph = ppid & 0xff;
                uint32_t r0 = (v >> 4) & 0xff;
                if (periph == 0x70 && r0 == 0x48) {
                    /* FIFO write port: queue the word for the reg 0x4c read side. */
                    int nt = (arb_state.p70_tail + 1) % 512;
                    if (nt != arb_state.p70_head) {
                        arb_state.p70_fifo[arb_state.p70_tail] = arb_state.wdata[apid];
                        arb_state.p70_tail = nt;
                    }
                } else {
                    for (int b = 0; b <= (int)(v & 7); b++) {
                        reg_store_put((sid << 16) | (periph << 8) | ((r0 + b) & 0xff),
                                      (arb_state.wdata[apid] >> (8 * b)) & 0xff);
                    }
                }
                arb_state.wvalid[apid] = 0;
            }
        }
    }
    arb_trace("W", addr, v);
}

static const MemoryRegionOps arb_ops = {
    .read = arb_read,
    .write = arb_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void arb_region(MemoryRegion *sysmem, hwaddr base, uint32_t size,
                       const char *name)
{
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_io(mr, NULL, &arb_ops, (void *)(uintptr_t)base, name, size);
    memory_region_add_subregion(sysmem, base, mr);  /* over the catch-all */
}

static void spmi_create(MemoryRegion *sysmem)
{
    memset(&arb_state, 0, sizeof(arb_state));
    arb_region(sysmem, ARB_CORE_BASE, 0x6000, "msm8953.spmi.core");
    arb_region(sysmem, ARB_CHNLS_BASE, ARB_REGION_SIZE, "msm8953.spmi.chnls");
    arb_region(sysmem, ARB_OBSRVR_BASE, ARB_REGION_SIZE, "msm8953.spmi.obsrvr");
}
