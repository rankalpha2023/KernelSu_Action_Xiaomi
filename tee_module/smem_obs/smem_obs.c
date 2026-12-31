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
        void __iomem *part;
        u32 part_magic, part_host0, part_host1, part_size, free_uncached, free_cached;

        pr_err("smem_obs: toc[%u] offset=0x%x size=0x%x flags=0x%x host0=%u host1=%u cacheline=0x%x\n",
                i, offset, size, flags, host0, host1, cacheline);

        if (offset == 0U || size == 0U)
            continue;
        if ((offset & 0xfffU) != 0U || offset > SMEM_REGION_SIZE - 0x20U)
            continue;

        part = smem_base + offset;
        part_magic = readl_relaxed(part);
        part_host0 = readw_relaxed(part + 4);
        part_host1 = readw_relaxed(part + 6);
        part_size = readl_relaxed(part + 8);
        free_uncached = readl_relaxed(part + 12);
        free_cached = readl_relaxed(part + 16);

        pr_err("smem_obs: part[%u] magic=0x%08x host0=%u host1=%u size=0x%x free_uncached=0x%x free_cached=0x%x\n",
                i, part_magic, part_host0, part_host1, part_size,
                free_uncached, free_cached);
    }
}

static int __init smem_obs_init(void)
{
    smem_base = ioremap_wc(SMEM_PHYS_BASE, SMEM_REGION_SIZE);
    if (!smem_base) {
        pr_err("smem_obs: ioremap failed\n");
        return -ENOMEM;
    }

    pr_err("smem_obs: read-only dump begin phys=0x%lx size=0x%lx\n",
            SMEM_PHYS_BASE, SMEM_REGION_SIZE);
    smem_obs_dump_header();
    smem_obs_dump_toc();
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
