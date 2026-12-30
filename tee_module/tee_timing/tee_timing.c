// SPDX-License-Identifier: GPL-2.0
/*
 * tee_timing.c - TEE timing micro-benchmarks for sdm660 (lavender, 4.19)
 *
 * Two experiments (all timings are raw cntvct_el0 ticks; user space converts
 * with cntfrq from TT_IOC_INFO):
 *
 *  A) TT_IOC_PING: IPI delivery latency from the calling CPU to a target
 *     CPU.  The callback only reads cntvct_el0 (minimal work), so
 *     "entry - send" isolates the IPI delivery path (idle vs QSEE/TEE
 *     concurrent).  Compare with the cachegrab probes_collect path whose
 *     handler takes ~34us for 256 sets.
 *
 *  B) TT_IOC_KM_RUN: run a KeyMaster ECDSA-P256 GenerateKey/Begin/Finish
 *     sequence from the kernel and time each Begin/Finish with
 *     cntvct_el0:
 *       mode 0: around qseecom_send_command() (exported kernel API)
 *       mode 1: around scm_call2(TZ_APP_QSAPP_SEND_DATA) (exported SCM API)
 *       mode 2: around a raw SMC64 with a hand-built extra-arg buffer
 *               (IRQs/preemption disabled around the SMC instruction)
 *
 * The module is unloadable; the TA handle is shut down on unload.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/smp.h>
#include <linux/cpumask.h>
#include <linux/ioctl.h>
#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/preempt.h>
#include <linux/irqflags.h>
#include <linux/sched.h>
#include <soc/qcom/scm.h>

/* Kernel-side qseecom API (drivers/misc/qseecom_kernel.h, not exported as a
 * header in the module include path; keep the layout in sync). */
struct tt_qseecom_handle {
	void *dev;
	unsigned char *sbuf;
	u32 sbuf_len;
};

extern int qseecom_start_app(struct tt_qseecom_handle **handle,
			     char *app_name, u32 size);
extern int qseecom_shutdown_app(struct tt_qseecom_handle **handle);
extern int qseecom_send_command(struct tt_qseecom_handle *handle,
				void *send_buf, u32 sbuf_len,
				void *resp_buf, u32 rbuf_len);

#define TT_IOC_MAGIC 0x9a

struct tt_ping_arg {
	u32 cpu;
	u32 count;
	u64 __user *out;	/* count * 2 ticks: [deliver, total] */
};

struct tt_km_arg {
	u32 count;
	u32 mode;		/* 0=qseecom, 1=scm_call2, 2=raw smc */
	u64 __user *out;	/* count * 2 ticks: [begin, finish] */
};

struct tt_info_arg {
	u64 cntfrq;
	u32 loaded;
	u32 app_id;
};

#define TT_IOC_PING	_IOWR(TT_IOC_MAGIC, 1, struct tt_ping_arg)
#define TT_IOC_KM_RUN	_IOWR(TT_IOC_MAGIC, 2, struct tt_km_arg)
#define TT_IOC_KM_STOP	_IO(TT_IOC_MAGIC, 3)
#define TT_IOC_INFO	_IOR(TT_IOC_MAGIC, 4, struct tt_info_arg)

#define TT_KM_SBUF_SIZE	0xa000
#define TT_MAX_COUNT	4096

/* TZ_APP_QSAPP_SEND_DATA (TZ_OWNER_TZ_APPS=48, placeholder svc=0, fn=1) */
#define TT_QSAPP_SEND_DATA_ID	0x30000001
/* 5 args: VAL, BUF_RW, VAL, BUF_RW, VAL -> nargs=5, types 0,2,0,2,0 */
#define TT_QSAPP_SEND_DATA_ARGINFO	0x885
#define TT_SMC64_MASK		0x40000000
#define TT_EXTRA_ARGS_OFF	0x9f80	/* inside handle->sbuf, 64B aligned */

static inline u64 tt_cntvct(void)
{
	u64 v;

	asm volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v));
	return v;
}

static inline u64 tt_cntfrq(void)
{
	u64 v;

	asm volatile("mrs %0, cntfrq_el0" : "=r"(v));
	return v;
}

static inline void tt_put32(u8 *p, u32 v)
{
	memcpy(p, &v, 4);
}

static inline void tt_put64(u8 *p, u64 v)
{
	memcpy(p, &v, 8);
}

static inline u32 tt_get32(const u8 *p)
{
	u32 v;

	memcpy(&v, p, 4);
	return v;
}

static inline u64 tt_get64(const u8 *p)
{
	u64 v;

	memcpy(&v, p, 8);
	return v;
}

/* ------------------------------------------------------------------ */
/* A) IPI delivery latency                                            */
/* ------------------------------------------------------------------ */

struct tt_ping_slot {
	u64 t_entry;
};

static void tt_ping_cb(void *info)
{
	struct tt_ping_slot *s = info;

	s->t_entry = tt_cntvct();
}

static long tt_ioctl_ping(struct tt_ping_arg *arg)
{
	struct tt_ping_slot slot;
	u64 *out;
	u64 t0, t1;
	u32 i;
	long ret = 0;

	if (arg->count == 0 || arg->count > TT_MAX_COUNT)
		return -EINVAL;
	if (arg->cpu >= nr_cpu_ids || !cpu_online(arg->cpu))
		return -EINVAL;
	if (arg->cpu == raw_smp_processor_id())
		return -EINVAL;

	out = kcalloc((size_t)arg->count * 2, sizeof(u64), GFP_KERNEL);
	if (!out)
		return -ENOMEM;

	for (i = 0; i < arg->count; i++) {
		slot.t_entry = 0;
		t0 = tt_cntvct();
		ret = smp_call_function_single(arg->cpu, tt_ping_cb, &slot, 1);
		t1 = tt_cntvct();
		if (ret) {
			ret = -EIO;
			break;
		}
		out[i * 2] = slot.t_entry - t0;
		out[i * 2 + 1] = t1 - t0;
	}

	if (ret == 0) {
		if (copy_to_user(arg->out, out,
				 (size_t)arg->count * 2 * sizeof(u64)))
			ret = -EFAULT;
	}
	kfree(out);
	return ret;
}

/* ------------------------------------------------------------------ */
/* B) KeyMaster timing                                                */
/* ------------------------------------------------------------------ */

static DEFINE_MUTEX(tt_lock);
static struct tt_qseecom_handle *tt_handle;
static u32 tt_app_id;
static u32 tt_keyblob_len;
static u8 tt_keyblob[1024];
static char tt_app_name[] = "keymaster64";

/* KeyMaster request builders (same layout as the userland probes). */
static u32 tt_build_genkey(u8 *buf)
{
	u8 *p = buf + 12;

	tt_put32(p, 0x30000003); p += 4; tt_put64(p, 256); p += 8;
	tt_put32(p, 0x10000002); p += 4; tt_put64(p, 3); p += 8;
	tt_put32(p, 0x1000000a); p += 4; tt_put64(p, 1); p += 8;
	tt_put32(p, 0x20000001); p += 4; tt_put64(p, 2); p += 8;
	tt_put32(p, 0x20000001); p += 4; tt_put64(p, 3); p += 8;
	tt_put32(p, 0x20000005); p += 4; tt_put64(p, 4); p += 8;
	tt_put32(p, 0x700001f7); p += 4; tt_put64(p, 1); p += 8;
	tt_put32(buf, 0x108);
	tt_put32(buf + 4, 12);
	tt_put32(buf + 8, 7);
	return (u32)(p - buf);
}

static u32 tt_build_finish(u8 *buf, u64 hd)
{
	u8 *r = buf + 36;
	u32 io;

	tt_put32(r, 0x900003ea); r += 4; tt_put32(r, 12); r += 4;
	tt_put32(r, 69); r += 4;
	memset(r, 0, 69); r += 69;
	io = (u32)(r - buf);
	{
		u8 msg[32];
		int i;

		for (i = 0; i < 32; i++)
			msg[i] = (u8)i;
		memcpy(r, msg, 32);
		r += 32;
	}
	tt_put32(buf, 0x112);
	tt_put64(buf + 4, hd);
	tt_put32(buf + 12, 36);
	tt_put32(buf + 16, 1);
	tt_put32(buf + 20, io);
	tt_put32(buf + 24, 32);
	tt_put32(buf + 28, 0);
	tt_put32(buf + 32, 0);
	return (u32)(r - buf);
}

/* Raw SMC64 with 5 arguments (args[3], args[4] in an extra arg buffer). */
static noinline int tt_raw_smc(u64 fnid, u64 arginfo, u64 a0, u64 a1, u64 a2,
			       u64 extra_pa, u64 *r0, u64 *r1, u64 *r2,
			       u64 *r3)
{
	register u64 x0 asm("x0") = fnid;
	register u64 x1 asm("x1") = arginfo;
	register u64 x2 asm("x2") = a0;
	register u64 x3 asm("x3") = a1;
	register u64 x4 asm("x4") = a2;
	register u64 x5 asm("x5") = extra_pa;
	register u64 x6 asm("x6") = 0;

	asm volatile(
		"smc #0\n"
		: "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5),
		  "+r"(x6)
		:
		: "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
		  "x16", "x17", "memory");

	*r0 = x0;
	*r1 = x1;
	*r2 = x2;
	*r3 = x3;
	return 0;
}

/*
 * The qseecom kernel handle's ->dev points to struct qseecom_dev_handle:
 *   enum qseecom_client_handle_type type;   // 4 bytes
 *   union { struct qseecom_client_handle client; ... };  // 8-byte aligned
 *   struct qseecom_client_handle { u32 app_id; ... };
 * so app_id sits at offset 8 of the dev struct.
 */
static u32 tt_get_app_id(void)
{
	if (!tt_handle || !tt_handle->dev)
		return 0;
	return *(u32 *)((char *)tt_handle->dev + 8);
}

/* client.sb_virt at dev+40, client.sb_phys at dev+48 (64-bit layout). */
static phys_addr_t tt_sbuf_phys(void *p)
{
	u8 *sb_virt = *(u8 **)((char *)tt_handle->dev + 40);
	phys_addr_t sb_phys = *(phys_addr_t *)((char *)tt_handle->dev + 48);
	size_t sb_len = *(size_t *)((char *)tt_handle->dev + 56);

	if ((u8 *)p < sb_virt || (u8 *)p >= sb_virt + sb_len) {
		pr_warn("tee_timing: %p out of shared buffer range\n", p);
		return 0;
	}
	return sb_phys + (phys_addr_t)((u8 *)p - sb_virt);
}

static int tt_ta_start(void)
{
	int ret;

	if (tt_handle)
		return 0;
	ret = qseecom_start_app(&tt_handle, tt_app_name, TT_KM_SBUF_SIZE);
	if (ret) {
		tt_handle = NULL;
		return ret;
	}
	if (!tt_handle->sbuf || tt_handle->sbuf_len < TT_KM_SBUF_SIZE) {
		qseecom_shutdown_app(&tt_handle);
		tt_handle = NULL;
		return -EINVAL;
	}
	return 0;
}

static void tt_ta_stop(void)
{
	if (tt_handle) {
		int ret = qseecom_shutdown_app(&tt_handle);

		if (ret)
			pr_warn("tee_timing: qseecom_shutdown_app failed %d\n",
				ret);
	}
	tt_handle = NULL;
	tt_app_id = 0;
	tt_keyblob_len = 0;
}

/* Send one KeyMaster request and time it.  Returns 0 on success. */
static int tt_send(u8 *req, u32 req_len, u8 *resp, u32 resp_len, u32 mode,
		   u64 *ticks)
{
	u64 t0, t1;
	int ret;

	if (mode == 0) {
		t0 = tt_cntvct();
		ret = qseecom_send_command(tt_handle, req, req_len, resp,
					   resp_len);
		t1 = tt_cntvct();
	} else if (mode == 1) {
		struct scm_desc desc = {0};

		desc.arginfo = TT_QSAPP_SEND_DATA_ARGINFO;
		desc.args[0] = tt_app_id;
		desc.args[1] = tt_sbuf_phys(req);
		desc.args[2] = req_len;
		desc.args[3] = tt_sbuf_phys(resp);
		desc.args[4] = resp_len;
		if (!desc.args[1] || !desc.args[3])
			return -EINVAL;
		t0 = tt_cntvct();
		ret = scm_call2(TT_QSAPP_SEND_DATA_ID, &desc);
		t1 = tt_cntvct();
		if (!ret)
			ret = (int)desc.ret[0];
	} else {
		u8 *extra = tt_handle->sbuf + TT_EXTRA_ARGS_OFF;
		u64 *ea = (u64 *)extra;
		u64 r0 = 0, r1 = 0, r2 = 0, r3 = 0;
		unsigned long flags;
		u32 maxlen = TT_EXTRA_ARGS_OFF -
			     (u32)(resp - tt_handle->sbuf);

		if (resp_len > maxlen)
			resp_len = maxlen;
		ea[0] = tt_sbuf_phys(resp);
		if (!ea[0] || !tt_sbuf_phys(req) || !tt_sbuf_phys(extra))
			return -EINVAL;
		ea[1] = resp_len;
		ea[2] = 0;
		ea[3] = 0;
		ea[4] = 0;
		ea[5] = 0;
		ea[6] = 0;

		local_irq_save(flags);
		preempt_disable();
		t0 = tt_cntvct();
		do {
			tt_raw_smc(TT_QSAPP_SEND_DATA_ID | TT_SMC64_MASK,
				   TT_QSAPP_SEND_DATA_ARGINFO, tt_app_id,
				   tt_sbuf_phys(req), req_len,
				   tt_sbuf_phys(extra), &r0, &r1, &r2, &r3);
		} while (r0 == 1);
		t1 = tt_cntvct();
		preempt_enable();
		local_irq_restore(flags);
		ret = (int)r0;
		if (!ret)
			ret = (int)r1;
	}

	*ticks = t1 - t0;
	return ret;
}

static long tt_ioctl_km_run(struct tt_km_arg *arg)
{
	u8 *buf;
	u8 *resp;
	u32 rl, ro;
	u64 *out = NULL;
	u64 ticks;
	u32 i;
	int ret;

	if (arg->count == 0 || arg->count > TT_MAX_COUNT)
		return -EINVAL;
	if (arg->mode > 2)
		return -EINVAL;

	mutex_lock(&tt_lock);
	ret = tt_ta_start();
	if (ret)
		goto out;

	if (arg->mode == 1 || arg->mode == 2) {
		tt_app_id = tt_get_app_id();
		if (!tt_app_id) {
			ret = -EINVAL;
			goto out;
		}
	}

	out = kcalloc((size_t)arg->count * 2, sizeof(u64), GFP_KERNEL);
	if (!out) {
		ret = -ENOMEM;
		goto out;
	}

	buf = tt_handle->sbuf;

	/* GenerateKey once (always through qseecom_send_command). */
	memset(buf, 0, 0x400);
	rl = tt_build_genkey(buf);
	ro = (rl + 7) & ~3u;
	resp = buf + ro;
	ret = tt_send(buf, rl, resp, TT_KM_SBUF_SIZE - ro, 0, &ticks);
	if (ret) {
		pr_err("tee_timing: GenerateKey failed %d\n", ret);
		ret = -EIO;
		goto out;
	}
	if (tt_get32(resp) != 0) {
		ret = -EIO;
		goto out;
	}
	tt_keyblob_len = tt_get32(resp + 12);
	{
		u32 boff = tt_get32(resp + 8);

		if (tt_keyblob_len == 0 ||
		    tt_keyblob_len > sizeof(tt_keyblob) ||
		    boff > TT_KM_SBUF_SIZE - ro ||
		    tt_keyblob_len > TT_KM_SBUF_SIZE - ro - boff) {
			ret = -EINVAL;
			goto out;
		}
		memcpy(tt_keyblob, resp + boff, tt_keyblob_len);
	}

	for (i = 0; i < arg->count; i++) {
		u64 hd, tb, tf;
		u8 *q;

		/* Begin: keyblob at buf+24, params after it. */
		memset(buf, 0, 0x400);
		memcpy(buf + 24, tt_keyblob, tt_keyblob_len);
		q = buf + 24 + tt_keyblob_len;
		tt_put32(q, 0x10000002); q += 4; tt_put64(q, 3); q += 8;
		tt_put32(q, 0x20000005); q += 4; tt_put64(q, 4); q += 8;
		tt_put32(q, 0x900003ea); q += 4; tt_put32(q, 36); q += 4;
		tt_put32(q, 69); q += 4;
		memset(q, 0, 69); q += 69;
		rl = (u32)(q - buf);
		tt_put32(buf, 0x10f);
		tt_put32(buf + 4, 2);
		tt_put32(buf + 8, 24);
		tt_put32(buf + 12, tt_keyblob_len);
		tt_put32(buf + 16, 24 + tt_keyblob_len);
		tt_put32(buf + 20, 3);

		ro = (rl + 7) & ~3u;
		resp = buf + ro;
		ret = tt_send(buf, rl, resp, TT_KM_SBUF_SIZE - ro, arg->mode,
			      &tb);
		if (ret) {
			pr_err("tee_timing: Begin failed %d\n", ret);
			ret = -EIO;
			break;
		}
		if (tt_get32(resp) != 0) {
			ret = -EIO;
			break;
		}
		hd = tt_get64(resp + 8);

		/* Finish. */
		memset(buf, 0, 0x400);
		rl = tt_build_finish(buf, hd);
		ro = (rl + 7) & ~3u;
		resp = buf + ro;
		ret = tt_send(buf, rl, resp, TT_KM_SBUF_SIZE - ro, arg->mode,
			      &tf);
		if (ret) {
			pr_err("tee_timing: Finish failed %d\n", ret);
			ret = -EIO;
			break;
		}
		if (tt_get32(resp) != 0) {
			ret = -EIO;
			break;
		}
		out[i * 2] = tb;
		out[i * 2 + 1] = tf;
	}

	if (ret == 0 && copy_to_user(arg->out, out,
				     (size_t)arg->count * 2 * sizeof(u64)))
		ret = -EFAULT;
out:
	kfree(out);
	mutex_unlock(&tt_lock);
	return ret;
}

static long tt_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	long ret;

	switch (cmd) {
	case TT_IOC_PING: {
		struct tt_ping_arg a;

		if (copy_from_user(&a, uarg, sizeof(a)))
			return -EFAULT;
		return tt_ioctl_ping(&a);
	}
	case TT_IOC_KM_RUN: {
		struct tt_km_arg a;

		if (copy_from_user(&a, uarg, sizeof(a)))
			return -EFAULT;
		return tt_ioctl_km_run(&a);
	}
	case TT_IOC_KM_STOP:
		mutex_lock(&tt_lock);
		tt_ta_stop();
		mutex_unlock(&tt_lock);
		return 0;
	case TT_IOC_INFO: {
		struct tt_info_arg a = {0};

		mutex_lock(&tt_lock);
		a.cntfrq = tt_cntfrq();
		a.loaded = tt_handle ? 1 : 0;
		a.app_id = tt_app_id;
		mutex_unlock(&tt_lock);
		if (copy_to_user(uarg, &a, sizeof(a)))
			return -EFAULT;
		return 0;
	}
	default:
		ret = -ENOTTY;
	}
	return ret;
}

static const struct file_operations tt_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = tt_ioctl,
};

static struct miscdevice tt_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "tee_timing",
	.fops = &tt_fops,
};

static int __init tt_init(void)
{
	int ret;

	ret = misc_register(&tt_misc);
	if (ret)
		return ret;
	pr_info("tee_timing: loaded\n");
	return 0;
}

static void __exit tt_exit(void)
{
	misc_deregister(&tt_misc);
	mutex_lock(&tt_lock);
	tt_ta_stop();
	mutex_unlock(&tt_lock);
	pr_info("tee_timing: unloaded\n");
}

module_init(tt_init);
module_exit(tt_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("TEE timing micro-benchmarks (IPI latency + KeyMaster SMC)");
