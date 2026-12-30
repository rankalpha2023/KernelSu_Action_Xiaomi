// SPDX-License-Identifier: GPL-2.0
/*
 * l2_pp.c - physically contiguous buffer for cross-core L2 Prime+Probe
 *
 * /dev/l2_pp:
 *   L2PP_IOC_ALLOC  - allocate a contiguous buffer (alloc_pages, largest
 *                     order that succeeds <= requested size), returns the
 *                     physical base and actual size.
 *   L2PP_IOC_FREE   - free the buffer.
 *   L2PP_IOC_INFO   - phys base / size.
 *   mmap            - map the buffer (cached) into user space.
 *
 * The buffer is normal cached memory; user space uses the physical base to
 * compute L2 set indices ((phys >> 6) & (nsets - 1)) and to build eviction
 * sets.  The module is unloadable; the buffer is freed on unload.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/ioctl.h>
#include <linux/mutex.h>
#include <linux/io.h>
#include <linux/gfp.h>

#define L2PP_MAGIC 0x9b

struct l2pp_alloc_arg {
	u64 size;	/* in: requested size */
	u64 phys;	/* out: physical base */
	u64 size_out;	/* out: actual size (power of two pages) */
	u32 order;	/* out: allocation order */
	u32 pad;
};

struct l2pp_info_arg {
	u64 phys;
	u64 size;
};

#define L2PP_IOC_ALLOC	_IOWR(L2PP_MAGIC, 1, struct l2pp_alloc_arg)
#define L2PP_IOC_FREE	_IO(L2PP_MAGIC, 2)
#define L2PP_IOC_INFO	_IOR(L2PP_MAGIC, 3, struct l2pp_info_arg)

#define L2PP_MAX_ORDER	10	/* 4MB on 4K pages */

static DEFINE_MUTEX(l2pp_lock);
static struct page *l2pp_pages;
static unsigned int l2pp_order;
static u64 l2pp_size;
static u64 l2pp_phys;

static int l2pp_mmap(struct file *f, struct vm_area_struct *vma)
{
	unsigned long sz = vma->vm_end - vma->vm_start;
	unsigned long npages, i;
	int ret;

	if (vma->vm_pgoff != 0)
		return -EINVAL;
	mutex_lock(&l2pp_lock);
	if (!l2pp_pages || sz > l2pp_size) {
		mutex_unlock(&l2pp_lock);
		return -EINVAL;
	}
	npages = sz >> PAGE_SHIFT;
	for (i = 0; i < npages; i++) {
		ret = vm_insert_page(vma, vma->vm_start + (i << PAGE_SHIFT),
				     l2pp_pages + i);
		if (ret) {
			mutex_unlock(&l2pp_lock);
			return ret;
		}
	}
	vma->vm_flags |= VM_DONTEXPAND;
	mutex_unlock(&l2pp_lock);
	return 0;
}

static long l2pp_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	long ret = 0;

	switch (cmd) {
	case L2PP_IOC_ALLOC: {
		struct l2pp_alloc_arg a;
		unsigned int order;
		u64 size;

		if (copy_from_user(&a, uarg, sizeof(a)))
			return -EFAULT;
		if (a.size < PAGE_SIZE)
			return -EINVAL;

		mutex_lock(&l2pp_lock);
		if (l2pp_pages) {
			mutex_unlock(&l2pp_lock);
			return -EBUSY;
		}
		order = get_order(a.size);
		if (order > L2PP_MAX_ORDER)
			order = L2PP_MAX_ORDER;
		for (;;) {
			l2pp_pages = alloc_pages(GFP_KERNEL | __GFP_ZERO |
						 __GFP_COMP, order);
			if (l2pp_pages || order == 0)
				break;
			order--;
		}
		if (!l2pp_pages) {
			mutex_unlock(&l2pp_lock);
			return -ENOMEM;
		}
		l2pp_order = order;
		size = PAGE_SIZE << order;
		l2pp_size = size;
		l2pp_phys = page_to_phys(l2pp_pages);
		mutex_unlock(&l2pp_lock);

		a.phys = l2pp_phys;
		a.size_out = size;
		a.order = order;
		if (copy_to_user(uarg, &a, sizeof(a))) {
			mutex_lock(&l2pp_lock);
			if (l2pp_pages) {
				__free_pages(l2pp_pages, l2pp_order);
				l2pp_pages = NULL;
				l2pp_size = 0;
				l2pp_phys = 0;
			}
			mutex_unlock(&l2pp_lock);
			return -EFAULT;
		}
		break;
	}
	case L2PP_IOC_FREE:
		mutex_lock(&l2pp_lock);
		if (l2pp_pages) {
			__free_pages(l2pp_pages, l2pp_order);
			l2pp_pages = NULL;
			l2pp_size = 0;
			l2pp_phys = 0;
		}
		mutex_unlock(&l2pp_lock);
		ret = 0;
		break;
	case L2PP_IOC_INFO: {
		struct l2pp_info_arg a;

		mutex_lock(&l2pp_lock);
		a.phys = l2pp_phys;
		a.size = l2pp_size;
		mutex_unlock(&l2pp_lock);
		if (copy_to_user(uarg, &a, sizeof(a)))
			ret = -EFAULT;
		break;
	}
	default:
		ret = -ENOTTY;
	}
	return ret;
}

static const struct file_operations l2pp_fops = {
	.owner = THIS_MODULE,
	.mmap = l2pp_mmap,
	.unlocked_ioctl = l2pp_ioctl,
};

static struct miscdevice l2pp_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "l2_pp",
	.fops = &l2pp_fops,
};

static int __init l2pp_init(void)
{
	int ret = misc_register(&l2pp_misc);

	if (ret)
		return ret;
	pr_info("l2_pp: loaded\n");
	return 0;
}

static void __exit l2pp_exit(void)
{
	misc_deregister(&l2pp_misc);
	mutex_lock(&l2pp_lock);
	if (l2pp_pages) {
		__free_pages(l2pp_pages, l2pp_order);
		l2pp_pages = NULL;
	}
	mutex_unlock(&l2pp_lock);
	pr_info("l2_pp: unloaded\n");
}

module_init(l2pp_init);
module_exit(l2pp_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("contiguous buffer for cross-core L2 Prime+Probe");
