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
#define ARB_REGION_SIZE  0x00200000u   /* covers 64 channels per region */
#define ARB_MAX_APID     64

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
} Arb;

static Arb arb_state;

/* PM8953 register responder: value for a (periph, reg) read. `periph` is the
 * index SBL1 encodes in the map (CHNL>>17); `reg` is the CMD register byte.
 * Returns the little-endian word RDATA0 should hold (up to 4 bytes). */
static uint32_t pm8953_value(uint32_t periph, uint8_t reg)
{
    /* The (periph, reg) -> value table is the remaining research: SBL1's
     * pm_device_init enumerates the PMIC peripherals and gates on specific
     * register values (e.g. PERPH_TYPE at reg 0x04). Returning a uniform
     * PERPH_TYPE=0x51 for every peripheral makes the enumeration "see" devices
     * but does NOT clear the code-8 abort (verified) -- the abort is gated on a
     * specific PMIC read feeding the flag at 0x08070b70+0xc (check 0x080071e4),
     * whose bits 0/1 must be set. Until that read is identified, answer 0 so the
     * arbiter is honest; the transaction model above is correct and ready to
     * serve real values once the table is known. See FINDINGS. */
    (void)periph;
    (void)reg;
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
            v = ARB_STATUS_DONE;
        } else if (reg == ARB_RDATA0 && apid < ARB_MAX_APID) {
            uint32_t periph = (arb_state.ppid[apid] >> 17) & 0xff;
            v = pm8953_value(periph, arb_state.last_reg[apid]);
            arb_state.rdata[apid] = v;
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
        if (reg == ARB_CMD && apid < ARB_MAX_APID) {
            arb_state.last_reg[apid] = (v >> 4) & 0xff;  /* fmt_cmd_v2 reg byte */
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
