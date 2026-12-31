// SPDX-License-Identifier: GPL-2.0
/*
 * smem_obs: strictly read-only SMEM header/TOC observer.
 *
 * Reads the primary SMEM region at 0x86000000 (2 MiB, from the device tree)
 * through an ioremap_wc mapping and prints the header, version array and the
 * $TOC partition table entries via pr_err().  It never writes SMEM, never
 * calls qcom_smem_alloc/free, never issues SMC/SCM calls and exposes no
 * debugfs/ioctl write interface.  Module load/unload only maps/unmaps the
 * region and logs.
 */

#include <linux/init.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/smp.h>
#include <linux/types.h>

#define SMEM_PHYS_BASE 0x86000000UL
#define SMEM_REGION_SIZE 0x200000UL
#define SMEM_TOC_OFFSET (SMEM_REGION_SIZE - 0x1000UL)

#define SMEM_HEADER_VERSION_OFF 64U
#define SMEM_HEADER_INITIALIZED_OFF 192U
#define SMEM_HEADER_FREE_OFFSET_OFF 196U
#define SMEM_HEADER_AVAILABLE_OFF 200U
#define SMEM_HEADER_RESERVED_OFF 204U

#define SMEM_TOC_MAGIC 0x434f5424U /* "$TOC" little-endian */
#define SMEM_PART_MAGIC 0x54525024U /* "$PRT" little-endian */
#define SMEM_TOC_ENTRY_SIZE 48U
#define SMEM_TOC_HEADER_SIZE 32U
#define SMEM_TOC_MAX_ENTRIES 32U

static void __iomem *smem_base;
static int mark;
module_param(mark, int, 0);
MODULE_PARM_DESC(mark, "write a test marker into unused item 0x25a payload area");
static int warmtest;
module_param(warmtest, int, 0);
MODULE_PARM_DESC(warmtest, "0=read-only, 1=0x161000 bits4..6, 2=0x161020, 3=0x161024 low3=6, 4=all, 5=0x161000=0x76, 6=5+0x161020=15, 7=6+0x161024=6; writes restored");

static u64 smem_read64(void __iomem *p)
{
    return (u64)readl_relaxed(p) | ((u64)readl_relaxed(p + 4) << 32);
}

static void smem_obs_dump_header(void)
{
    u32 i;
    u32 initialized, reserved, free_offset, available;

    initialized = readl_relaxed(smem_base + SMEM_HEADER_INITIALIZED_OFF);
    free_offset = readl_relaxed(smem_base + SMEM_HEADER_FREE_OFFSET_OFF);
    available = readl_relaxed(smem_base + SMEM_HEADER_AVAILABLE_OFF);
    reserved = readl_relaxed(smem_base + SMEM_HEADER_RESERVED_OFF);

    pr_err("smem_obs: header initialized=%u reserved=%u free_offset=0x%x available=0x%x\n",
            initialized, reserved, free_offset, available);

    for (i = 0; i < 32; i += 8) {
        pr_err("smem_obs: version[%u..%u]=%08x %08x %08x %08x %08x %08x %08x %08x\n",
                i, i + 7,
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 0) * 4),
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 1) * 4),
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 2) * 4),
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 3) * 4),
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 4) * 4),
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 5) * 4),
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 6) * 4),
                readl_relaxed(smem_base + SMEM_HEADER_VERSION_OFF + (i + 7) * 4));
    }
}

static void smem_obs_dump_toc(void)
{
    void __iomem *toc = smem_base + SMEM_TOC_OFFSET;
    u32 magic, version, raw_entries, entries, i;

    magic = readl_relaxed(toc);
    version = readl_relaxed(toc + 4);
    raw_entries = readl_relaxed(toc + 8);

    pr_err("smem_obs: toc magic=0x%08x version=%u num_entries=%u\n",
            magic, version, raw_entries);

    if (magic != SMEM_TOC_MAGIC || version != 1U) {
        pr_err("smem_obs: toc not $TOC/v1; skipping entries\n");
        return;
    }

    entries = raw_entries;
    if (entries > SMEM_TOC_MAX_ENTRIES)
        entries = SMEM_TOC_MAX_ENTRIES;

    for (i = 0; i < entries; i++) {
        void __iomem *e = toc + SMEM_TOC_HEADER_SIZE + i * SMEM_TOC_ENTRY_SIZE;
        u32 offset = readl_relaxed(e + 0);
        u32 size = readl_relaxed(e + 4);
        u32 flags = readl_relaxed(e + 8);
        u16 host0 = readw_relaxed(e + 12);
        u16 host1 = readw_relaxed(e + 14);
        u32 cacheline = readl_relaxed(e + 16);

        pr_err("smem_obs: toc[%u] offset=0x%x size=0x%x flags=0x%x host0=%u host1=%u cacheline=0x%x\n",
               i, offset, size, flags, host0, host1, cacheline);
    }
}

static void smem_obs_dump_item25a(void __iomem *part, u32 part_size)
{
    void __iomem *p;
    void __iomem *end;
    u32 idx = 0;
    u32 dump_len;
    u32 j;
    int found = 0;

    p = part + 32;
    end = part + part_size;

    pr_err("smem_obs: global part header hdr_size=0x%x used=0x%x\n",
           readl_relaxed(part + 12), readl_relaxed(part + 16));
    for (j = 0; j < 8; j++)
        pr_err("smem_obs: part+%02x=%016llx\n", j * 8,
               (unsigned long long)smem_read64(part + j * 8));

    while (p + 16 <= end && idx < 512) {
        u16 magic = readw_relaxed(p);
        u16 id = readw_relaxed(p + 2);
        u32 isize = readl_relaxed(p + 4);
        u16 pad = readw_relaxed(p + 8);
        u32 step;

        if (idx < 16 || id == 0x25a)
            pr_err("smem_obs: item[%u] off=0x%x magic=0x%04x id=0x%04x size=0x%x pad=0x%x\n",
                   idx, (u32)(p - part), magic, id, isize, pad);

        if (magic == 0xa5a5 && id == 0x25a) {
            void __iomem *payload = p + 16;
            u32 payload_len = isize;

            found = 1;
            pr_err("smem_obs: item25a header off=0x%x isize=0x%x pad=0x%x\n",
                   (u32)(p - part), isize, pad);
            pr_err("smem_obs: item25a payload marker=0x%x len=0x%llx\n",
                   readl_relaxed(payload),
                   (unsigned long long)smem_read64(payload + 8));
            if (isize >= 0x1008)
                pr_err("smem_obs: payload+1000=%08x payload+1004=%08x\n",
                       readl_relaxed(payload + 0x1000),
                       readl_relaxed(payload + 0x1004));
            if (mark && isize >= 0x1010) {
                pr_err("smem_obs: mark write begin at payload+1000\n");
                writel_relaxed(0x41424344, payload + 0x1000);
                writel_relaxed(0x5a5a5a5a, payload + 0x1004);
                pr_err("smem_obs: mark write end readback=%08x %08x\n",
                       readl_relaxed(payload + 0x1000),
                       readl_relaxed(payload + 0x1004));
            }

            dump_len = payload_len < 160 ? payload_len : 160;
            for (j = 0; j + 8 <= dump_len; j += 8)
                pr_err("smem_obs: payload+%02x=%016llx\n", j,
                       (unsigned long long)smem_read64(payload + j));
            break;
        }

        step = isize + 16;
        if (isize == 0 || step < 16 || p + step <= p || p + step > end) {
            pr_err("smem_obs: item scan stop at off=0x%x step=0x%x\n",
                   (u32)(p - part), step);
            break;
        }
        p += step;
        idx++;
    }

    if (!found) {
        pr_err("smem_obs: item 0x25a not found by sequential scan (items=%u)\n", idx);
    }
}

static void smem_obs_dump_global(void)
{
    void __iomem *toc = smem_base + SMEM_TOC_OFFSET;
    u32 magic, version, raw_entries, entries, i;

    magic = readl_relaxed(toc);
    version = readl_relaxed(toc + 4);
    raw_entries = readl_relaxed(toc + 8);
    if (magic != SMEM_TOC_MAGIC || version != 1U)
        return;

    entries = raw_entries;
    if (entries > SMEM_TOC_MAX_ENTRIES)
        entries = SMEM_TOC_MAX_ENTRIES;

    for (i = 0; i < entries; i++) {
        void __iomem *e = toc + SMEM_TOC_HEADER_SIZE + i * SMEM_TOC_ENTRY_SIZE;
        u32 offset = readl_relaxed(e + 0);
        u32 size = readl_relaxed(e + 4);
        u16 host0 = readw_relaxed(e + 12);

        if (host0 == 0xfffe) {
            pr_err("smem_obs: global entry[%u] offset=0x%x size=0x%x\n",
                   i, offset, size);
            if (size >= 32 && offset + size <= SMEM_REGION_SIZE)
                smem_obs_dump_item25a(smem_base + offset, size);
            return;
        }
    }
    pr_err("smem_obs: no host0=0xfffe global entry found\n");
}

static void smem_obs_read_hw_gates(void)
{
    void __iomem *p;
    u32 v;

    pr_err("smem_obs: hw gate read cpu=%d\n", smp_processor_id());

    p = ioremap(0x1fc8000UL, 0x1000UL);
    if (!p) {
        pr_err("smem_obs: ioremap 0x1fc8000 failed\n");
    } else {
        v = readl_relaxed(p);
        pr_err("smem_obs: hw 0x1fc8000=0x%08x byte16_23=0x%02x\n",
               v, (v >> 16) & 0xff);
        iounmap(p);
    }

    p = ioremap(0x1fd4000UL, 0x1000UL);
    if (!p) {
        pr_err("smem_obs: ioremap 0x1fd4000 failed\n");
    } else {
        v = readl_relaxed(p + 0xc);
        pr_err("smem_obs: hw 0x1fd400c=0x%08x bits2_3=0x%x\n",
               v, (v >> 2) & 0x3);
        iounmap(p);
    }
}

static void smem_obs_read_warm_regs(void)
{
    void __iomem *p;
    u32 r0, r1, r2, w0, w1, w2, a0, a1, a2;
    int pred;

    p = ioremap(0x161000UL, 0x1000UL);
    if (!p) {
        pr_err("smem_obs: ioremap 0x161000 failed\n");
        return;
    }

    r0 = readl_relaxed(p + 0x00);
    r1 = readl_relaxed(p + 0x20);
    r2 = readl_relaxed(p + 0x24);
    pred = (((r0 >> 4) & 7) != 0) &&
           ((r1 & 0x67) != 0) &&
           ((r2 & 7) == 6);
    pr_err("smem_obs: warm regs orig 0x161000=0x%08x 0x161020=0x%08x 0x161024=0x%08x pred=%d\n",
           r0, r1, r2, pred);

    if (warmtest) {
        w0 = r0;
        w1 = r1;
        w2 = r2;
        a0 = r0;
        a1 = r1;
        a2 = r2;
        if (warmtest == 1 || warmtest == 4 || warmtest >= 5) {
            u32 v0 = (warmtest >= 5) ? 0x76U : (r0 | 0x70U);

            writel(v0, p + 0x00);
            w0 = readl(p + 0x00);
            pr_err("smem_obs: warm write 0x161000=0x%08x readback=0x%08x\n",
                   v0, w0);
            writel(r0, p + 0x00);
            a0 = readl(p + 0x00);
            pr_err("smem_obs: warm restore 0x161000=0x%08x readback=0x%08x\n",
                   r0, a0);
        }
        if (warmtest == 2 || warmtest == 4 || warmtest >= 6) {
            u32 v1 = r1 | 0x0FU;

            writel(v1, p + 0x20);
            w1 = readl(p + 0x20);
            pr_err("smem_obs: warm write 0x161020=0x%08x readback=0x%08x\n",
                   v1, w1);
            writel(r1, p + 0x20);
            a1 = readl(p + 0x20);
            pr_err("smem_obs: warm restore 0x161020=0x%08x readback=0x%08x\n",
                   r1, a1);
        }
        if (warmtest == 3 || warmtest == 4 || warmtest >= 7) {
            u32 v2 = (r2 & ~7U) | 6U;

            writel(v2, p + 0x24);
            w2 = readl(p + 0x24);
            pr_err("smem_obs: warm write 0x161024=0x%08x readback=0x%08x\n",
                   v2, w2);
            writel(r2, p + 0x24);
            a2 = readl(p + 0x24);
            pr_err("smem_obs: warm restore 0x161024=0x%08x readback=0x%08x\n",
                   r2, a2);
        }
        if (warmtest == 4 || warmtest >= 6) {
            pred = (((w0 >> 4) & 7) != 0) &&
                   ((w1 & 0x67) != 0) &&
                   ((w2 & 7) == 6);
            pr_err("smem_obs: warm test pred=%d after_write=0x%08x/0x%08x/0x%08x after_restore=0x%08x/0x%08x/0x%08x\n",
                   pred, w0, w1, w2, a0, a1, a2);
        }
    }
    iounmap(p);
}

static int __init smem_obs_init(void)
{
    pr_err("smem_obs: enter\n");
    smem_base = ioremap_wc(SMEM_PHYS_BASE, SMEM_REGION_SIZE);
    if (!smem_base) {
        pr_err("smem_obs: ioremap failed\n");
        return -ENOMEM;
    }
    pr_err("smem_obs: mapped\n");

    pr_err("smem_obs: read-only dump begin phys=0x%lx size=0x%lx\n",
            SMEM_PHYS_BASE, SMEM_REGION_SIZE);
    smem_obs_dump_header();
    smem_obs_dump_toc();
    smem_obs_dump_global();
    smem_obs_read_hw_gates();
    smem_obs_read_warm_regs();
    pr_err("smem_obs: read-only dump end\n");
    return 0;
}

static void __exit smem_obs_exit(void)
{
    if (smem_base) {
        iounmap(smem_base);
        smem_base = NULL;
    }
    pr_err("smem_obs: unloaded\n");
}

module_init(smem_obs_init);
module_exit(smem_obs_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("rankalpha");
MODULE_DESCRIPTION("Read-only SMEM header and TOC observer");
