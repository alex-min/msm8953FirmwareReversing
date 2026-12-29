/*
 * Free-running timer frame used by SBL1's busy-wait delays (ported from
 * harness/pbl/timer.py). SBL1 spins on a monotonic counter at 0x0b021000 to
 * implement delays: the loop at sbl1 0x0802738e reads the counter every
 * iteration and loops until `now - start >= delay` (delay = ms * 0x4b00, a
 * 19.2 MHz tick). Nothing else advances the counter, so without this model
 * every such delay spins forever.
 *
 * The harness derived the tick from the instruction counter; QEMU (TCG, no
 * icount) has no cheap per-instruction hook, so the counter is derived from the
 * virtual clock at the real 19.2 MHz GPT rate, with a monotonic floor so a
 * one-shot timestamp read and a tight busy-wait both see time advance. During a
 * busy loop the vCPU runs and virtual time advances, so delays elapse in
 * roughly their real (short) duration.
 *
 * 0x0b021000 is the APCS timer region (0x0b000000-0x0b200000); the PBL used a
 * different frame at 0x0b120000 (modelled by STUB_OR in msm8953.c). Only the
 * counter words are served here, so nothing else in the region is disturbed.
 *
 * This header is #included by qemu/msm8953.c.
 */

#define TIMER_BASE   0x0b021000u
#define TIMER_WINDOW 0x1000
#define TIMER_HZ     19200000ull   /* GPT frequency the delay maths assumes */

typedef struct {
    uint64_t last;  /* monotonic floor: the counter never goes backwards */
} Timer;

static uint64_t sbl_timer_now(Timer *t)
{
    uint64_t ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t ticks = ns / (1000000000ull / TIMER_HZ);  /* ns -> 19.2 MHz ticks */
    if (ticks <= t->last) {
        ticks = t->last + 1;  /* guarantee forward progress per read */
    }
    t->last = ticks;
    return ticks;
}

static uint64_t sbl_timer_read(void *opaque, hwaddr off, unsigned size)
{
    Timer *t = opaque;
    uint64_t v = sbl_timer_now(t);
    if (off == 0x04) {
        return (uint32_t)(v >> 32);  /* counter high word */
    }
    if (off == 0x00) {
        return (uint32_t)v;          /* counter low word (the loop reads this) */
    }
    return 0;
}

static void sbl_timer_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    /* The counter is read-only; control registers elsewhere in the frame are
     * not modelled (the PBL/SBL1 only read the count). */
}

static const MemoryRegionOps sbl_timer_ops = {
    .read = sbl_timer_read,
    .write = sbl_timer_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void sbl_timer_create(MemoryRegion *sysmem)
{
    Timer *t = g_new0(Timer, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_io(mr, NULL, &sbl_timer_ops, t, "msm8953.timer", TIMER_WINDOW);
    memory_region_add_subregion(sysmem, TIMER_BASE, mr);  /* over the catch-all */
}
