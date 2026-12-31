/*
 * Free-running timer frame used by SBL1's busy-wait delays (ported from
 * harness/pbl/timer.py). SBL1 spins on a monotonic counter at 0x0b021000 to
 * implement delays: the loop at sbl1 0x0802738e reads the counter every
 * iteration and loops until `now - start >= delay` (delay = ms * 0x4b00, a
 * 19.2 MHz tick). Nothing else advances the counter, so without this model
 * every such delay spins forever.
 *
 * The harness derived the tick from the instruction counter; QEMU (TCG, no
 * icount) has no cheap per-instruction hook. Deriving the counter from the
 * virtual clock made the boot non-deterministic under gdb: a breakpoint stall
 * advances QEMU_CLOCK_VIRTUAL (wall-clock) while the vCPU is frozen, so the next
 * read jumps far ahead and delay/timeout maths behaves differently than at full
 * speed. The counter is therefore advanced purely per read (a fixed step each
 * read), which is fully deterministic and independent of gdb timing, matching
 * the harness's instruction-counter model. PBL_TIMER_STEP overrides the step.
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
    uint64_t last;  /* monotonic counter: advances a fixed step per read */
    uint64_t step;  /* ticks added per read (PBL_TIMER_STEP, default 0x100) */
} Timer;

static uint64_t sbl_timer_now(Timer *t)
{
    if (!t->step) {
        const char *s = getenv("PBL_TIMER_STEP");
        t->step = s ? (uint64_t)strtoull(s, NULL, 0) : 0x100;
        if (!t->step) {
            t->step = 0x100;
        }
    }
    t->last += t->step;
    return t->last;
}

static uint64_t sbl_timer_read(void *opaque, hwaddr off, unsigned size)
{
    Timer *t = opaque;
    uint64_t v = sbl_timer_now(t);
    if (getenv("PBL_TIMER_TRACE")) {
        static unsigned long n;
        if ((n++ & 0xfffff) == 0) {
            fprintf(stderr, "[TIMER] read #%lu off=0x%x -> count=0x%llx\n",
                    n, (unsigned)off, (unsigned long long)v);
        }
    }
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

/* QSEE (S-EL1) cold-init busy-waits on a separate QTIMER frame at 0x0b024000
 * (delay loop at tz 0x865b30b0: `now - start >= ticks`), so that frame needs
 * the same free-running counter as SBL1's 0x0b021000. */
#define TIMER2_BASE  0x0b024000u

static void sbl_timer_create(MemoryRegion *sysmem)
{
    Timer *t = g_new0(Timer, 1);
    MemoryRegion *mr = g_new(MemoryRegion, 1);
    memory_region_init_io(mr, NULL, &sbl_timer_ops, t, "msm8953.timer", TIMER_WINDOW);
    memory_region_add_subregion(sysmem, TIMER_BASE, mr);  /* over the catch-all */

    Timer *t2 = g_new0(Timer, 1);
    MemoryRegion *mr2 = g_new(MemoryRegion, 1);
    memory_region_init_io(mr2, NULL, &sbl_timer_ops, t2, "msm8953.timer2",
                          TIMER_WINDOW);
    memory_region_add_subregion(sysmem, TIMER2_BASE, mr2);
}
