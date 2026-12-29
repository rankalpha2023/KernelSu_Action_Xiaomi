#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/version.h>

static int __init tee_probe_init(void)
{
    pr_info("tee_probe: hello from module, kernel=%s, vermagic=%s\n",
            UTS_RELEASE, VERMAGIC_STRING);
    return 0;
}

static void __exit tee_probe_exit(void)
{
    pr_info("tee_probe: bye\n");
}

module_init(tee_probe_init);
module_exit(tee_probe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("minimal TEE probe test module");
