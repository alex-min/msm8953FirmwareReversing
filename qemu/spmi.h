/*
 * SPMI PMIC-arbiter transaction status, enough for SBL1's pm_device_init.
 * Ported from harness/pbl/spmi.py.
 *
 * SBL1 talks to the PMIC over the SPMI arbiter (spmi@200f000) at a unified base
 * 0x02000000, reaching channel blocks at +0x400000 (chnls) and +0xc00000
 * (obsrvr); within a block the transaction STATUS is at +0x8, bit0 = DONE. The
 * pre-issue check 0x08017c6c and the completion poll 0x0804e55c both require
 * bit0 set, so a zero-backed arbiter reports "SPMI bus busy" (error code 8 ->
 * boot_error_handler). This models a cooperative arbiter that completes every
 * transaction immediately: STATUS reads DONE with no error. PMIC read data is
 * left zero (answered by the PM8953 model).
 *
 * This header is #included by qemu/msm8953.c.
 */

#define SPMI_CHNLS_BASE  0x02400000u
#define SPMI_OBSRVR_BASE 0x02c00000u
#define SPMI_REGION_SIZE 0x00800000u
#define SPMI_BLOCK       0x1000
#define SPMI_R_STATUS    0x8
#define SPMI_STATUS_DONE 0x1  /* bit0 DONE, no error (bits 1..3 clear) */

static uint64_t spmi_read(void *opaque, hwaddr off, unsigned size)
{
    if ((off & (SPMI_BLOCK - 1)) == SPMI_R_STATUS) {
        return SPMI_STATUS_DONE;
    }
    return 0;  /* read data stays 0 -> surfaced by the PM8953 model */
}

static void spmi_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    /* Arbiter CMD/WDATA writes are accepted and dropped: the STATUS read above
     * is all the transaction path needs to proceed. */
}

static const MemoryRegionOps spmi_ops = {
    .read = spmi_read,
    .write = spmi_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void spmi_create(MemoryRegion *sysmem)
{
    static const hwaddr bases[] = { SPMI_CHNLS_BASE, SPMI_OBSRVR_BASE };
    for (size_t i = 0; i < ARRAY_SIZE(bases); i++) {
        MemoryRegion *mr = g_new(MemoryRegion, 1);
        memory_region_init_io(mr, NULL, &spmi_ops, NULL,
                              i == 0 ? "msm8953.spmi.chnls" : "msm8953.spmi.obsrvr",
                              SPMI_REGION_SIZE);
        memory_region_add_subregion(sysmem, bases[i], mr);  /* over the catch-all */
    }
}
