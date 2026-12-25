/* vmm_pic.h -- the 8259 pair and channel 0 of the 8254, as the monitor has always had them: moved here whole so that a host test can
 * compile them (src/test/vmm_pic_unit).  Included once, by vmm_monitor.c, which provides rdtsc, tsc_hz, ioapic_irq and u_irq4. */
#ifndef VMM_PIC_H
#define VMM_PIC_H

/* ---- the 8259 pair: the master is real (IRQ0 timer, IRQ4 COM1); the slave only remembers what the kernel writes ---- */
struct pic {
	uint8_t irr, isr, imr, base, icw, ocw3_isr;
	int ic4;
};
static struct pic pic0, pic1;
static uint8_t line_prev;

static void
pic_line(unsigned irq, int level)
{
	if (irq == 4 && level)
		u_irq4++;
	ioapic_irq(irq == 0 ? 2 : irq, level);					/* the same line, on the I/O APIC (the PIT is on pin 2) */
#ifdef MUT_PIC_LEVEL
	if (level)
#else
	if (level && !(line_prev & (1u << irq)))
#endif
		pic0.irr |= (uint8_t)(1u << irq);			/* edge-triggered */
	if (level)
		line_prev |= (uint8_t)(1u << irq);
	else
		line_prev &= (uint8_t)~(1u << irq);
}

static int
pic_pending(void)
{
	uint8_t req = pic0.irr & (uint8_t)~pic0.imr;

	for (unsigned i = 0; i < 8; i++) {
#ifndef MUT_PIC_NO_PRIORITY
		if (pic0.isr & (1u << i))
			return -1;
#endif					/* an equal or higher priority interrupt is in service */
		if (req & (1u << i))
			return pic0.base + (int)i;
	}
	return -1;
}

static void
pic_taken(int vec)
{
	unsigned irq = (unsigned)(vec - pic0.base);

	pic0.irr &= (uint8_t)~(1u << irq);
	pic0.isr |= (uint8_t)(1u << irq);
}

static void
pic_write(struct pic *p, int a0, uint8_t v)
{
	if (!a0) {
		if (v & 0x10) {						/* ICW1 */
			p->icw = 2;
			p->ic4 = v & 1;
			p->imr = 0;
			p->isr = p->irr = 0;
		} else if (v & 0x08) {					/* OCW3 */
			if ((v & 3) >= 2)
				p->ocw3_isr = v & 1;
		} else if ((v & 0xE0) == 0x20) {			/* non-specific EOI */
			for (unsigned i = 0; i < 8; i++)
				if (p->isr & (1u << i)) {
					p->isr &= (uint8_t)~(1u << i);
					break;
				}
		} else if ((v & 0xE0) == 0x60) {			/* specific EOI */
			p->isr &= (uint8_t)~(1u << (v & 7));
		}
		return;
	}
	if (p->icw == 2) {
		p->base = v & 0xF8;
		p->icw = 3;
	} else if (p->icw == 3) {
		p->icw = p->ic4 ? 4 : 0;
	} else if (p->icw == 4) {
		p->icw = 0;
	} else {
		p->imr = v;
	}
}

/* ---- the 8254 PIT, channel 0 only (the others read as an idle counter) ---- */
#define PIT_HZ	1193182ULL
static struct {
	uint32_t reload;
	int access, mode, hi_next, running;
	int rd_hi, latched;					/* a two-byte read is at its high byte; a latch command is waiting to be read */
	uint64_t next_fire, period;
	uint16_t latch;
	uint8_t lo;
} pit;

static void
pit_start(uint32_t count)
{
	pit.reload = count ? count : 65536;
	pit.period = (uint64_t)pit.reload * tsc_hz / PIT_HZ;
	pit.next_fire = rdtsc() + pit.period;
	pit.running = 1;
}

static void
pit_poll(void)
{
	uint64_t now;

	if (!pit.running)
		return;
	now = rdtsc();
	if (now < pit.next_fire)
		return;
	pic_line(0, 1);
	pic_line(0, 0);
#ifdef MUT_PIT_ONESHOT_REPEATS
	if (1) {
#else
	if (pit.mode == 2 || pit.mode == 3) {
#endif
		pit.next_fire += pit.period;
		if (pit.next_fire < now)				/* far behind: do not fire a burst */
			pit.next_fire = now + pit.period;
	} else {
		pit.running = 0;
	}
}

/* what is left of the count, as the chip's 16 bits; 0 once the deadline has passed and nobody has polled yet */
static uint32_t
pit_count(void)
{
	uint64_t now = rdtsc();

#ifdef MUT_PIT_LATE_WRAPS
	return pit.running ? (uint32_t)((pit.next_fire - now) * PIT_HZ / tsc_hz) & 0xFFFF : 0;
#else
	if (!pit.running || now >= pit.next_fire)
		return 0;
	return (uint32_t)((pit.next_fire - now) * PIT_HZ / tsc_hz) & 0xFFFF;
#endif
}

/* the control word (port 0x43), when it names channel 0 */
static void
pit_ctl(uint8_t v)
{
#ifndef MUT_PIT_LATCH_REPROGRAMS
	if (((v >> 4) & 3) == 0) {				/* access 0 is not a mode: it is the latch command, and it leaves the programming alone */
		if (!pit.latched) {				/* a second latch before the first is read changes nothing */
			pit.latch = (uint16_t)pit_count();
			pit.latched = 1;
		}
		return;
	}
#endif
	pit.access = (int)(v >> 4) & 3;
	pit.mode = (int)(v >> 1) & 7;
	pit.hi_next = 0;
	pit.rd_hi = 0;
	pit.latched = 0;
	if (pit.mode >= 6)
		pit.mode -= 4;
}

/* a byte of the count (port 0x40): low, high, or low then high, as the control word said */
static void
pit_data(uint32_t v)
{
	if (pit.access == 1) {
		pit_start(v & 0xFF);
	} else if (pit.access == 2) {
		pit_start((v & 0xFF) << 8);
	} else if (pit.access == 3) {
		if (!pit.hi_next) {
			pit.lo = (uint8_t)v;
			pit.hi_next = 1;
		} else {
			pit.hi_next = 0;
			pit_start(pit.lo | ((v & 0xFF) << 8));
		}
	}
}

/* port 0x40 read: what is left of the count, in the bytes the control word asked for.  Without a latch each byte is read live, as on
 * the chip: the two halves of a low-then-high read can belong to different counts, which is what the latch command is for */
static uint32_t
pit_read(void)
{
	uint32_t c = pit.latched ? pit.latch : pit_count();

#ifdef MUT_PIT_READ_LOW_ONLY
	pit.latched = 0;
	return c & 0xFF;
#else
	if (pit.access == 3 && !pit.rd_hi) {
		pit.rd_hi = 1;
		return c & 0xFF;
	}
	pit.rd_hi = 0;
	pit.latched = 0;
	return pit.access == 1 ? c & 0xFF : c >> 8;		/* low only, or the high byte: of a pair, or alone */
#endif
}

/* ports 0x20/0x21 and 0xA0/0xA1 read */
static uint32_t
pic_read(uint32_t port)
{
	if (port >= 0x20 && port <= 0x21)
		return port == 0x20 ? (pic0.ocw3_isr ? pic0.isr : pic0.irr) : pic0.imr;
	return port == 0xA0 ? 0 : pic1.imr;
}

#endif
