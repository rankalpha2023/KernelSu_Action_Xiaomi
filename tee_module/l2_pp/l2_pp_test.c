// SPDX-License-Identifier: GPL-2.0
/*
 * l2_pp_test.c - userspace driver for /dev/l2_pp (cross-core L2 Prime+Probe)
 *
 * Modes:
 *   geom <mb>        : pointer-chase latency across working-set sizes (L2 size)
 *   evict <mb>       : try candidate strides; find which evicts a target line
 *   autolock <mb> <stride_kb> <count>
 *                    : victim (CPU4) reload timing while attacker (CPU5)
 *                      accesses the eviction set (cross-core eviction test)
 *
 * Timing uses clock_gettime(CLOCK_MONOTONIC) (vDSO, ~20-30ns overhead per
 * call on this device), so the absolute numbers include that overhead; use
 * relative comparisons.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sched.h>
#include <pthread.h>
#include <time.h>

#define L2PP_MAGIC 0x9b
struct l2pp_alloc_arg { uint64_t size, phys, size_out; uint32_t order, pad; };
struct l2pp_info_arg { uint64_t phys, size; };
#define L2PP_IOC_ALLOC _IOWR(L2PP_MAGIC, 1, struct l2pp_alloc_arg)
#define L2PP_IOC_FREE  _IO(L2PP_MAGIC, 2)
#define L2PP_IOC_INFO  _IOR(L2PP_MAGIC, 3, struct l2pp_info_arg)

static inline uint64_t now_ns(void){
    struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*1000000000ULL + t.tv_nsec;
}
static void pin_cpu(int cpu){
    cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu,&s);
    if (sched_setaffinity(0,sizeof(s),&s)) perror("affinity");
}
static size_t gcd_u(size_t a, size_t b){ while (b){ size_t t=a%b; a=b; b=t; } return a; }

/* true pointer-chase over a buffer with `stride` (no sequential prefetch) */
static double chase_ns(uint8_t *buf, size_t bytes, size_t stride, int iters)
{
    size_t n = bytes / stride;
    size_t *next;
    size_t i, cur = 0, A;
    volatile uint8_t sink = 0;
    uint64_t t0, t1;

    if (n < 4) return -1;
    next = malloc(n * sizeof(size_t));
    if (!next) return -1;
    for (A = 3; A < n; A += 2) if (gcd_u(A, n) == 1) break;
    if (A >= n) A = 1;
    for (i = 0; i < n; i++) next[i] = (i * A + (n / 3 + 1)) % n;
    /* warm-up */
    for (i = 0; i < n; i++) cur = next[cur];
    t0 = now_ns();
    for (int it = 0; it < iters; it++) {
        for (i = 0; i < n; i++) {
            cur = next[cur];
            sink ^= buf[cur * stride];
        }
    }
    t1 = now_ns();
    (void)sink;
    free(next);
    return (double)(t1 - t0) / ((double)iters * n);
}

static int do_geom(int fd, uint8_t *buf, uint64_t phys, size_t size){
    size_t sizes[] = {64*1024, 128*1024, 256*1024, 512*1024, 1024*1024, 2*1024*1024, 4*1024*1024};
    (void)fd; (void)phys;
    for (size_t k=0;k<sizeof(sizes)/sizeof(sizes[0]);k++){
        if (sizes[k] > size) break;
        double ns = chase_ns(buf, sizes[k], 64, 50);
        printf("ws=%zuKB stride=64B per_access=%.2fns (pointer-chase, clock_gettime overhead included)\n",
               sizes[k]/1024, ns);
    }
    return 0;
}

static uint64_t reload_ns(volatile uint8_t *p){
    uint64_t t0 = now_ns();
    volatile uint8_t v = *p;
    uint64_t t1 = now_ns();
    (void)v;
    return t1-t0;
}

/* candidate eviction: access N addresses at a stride, then time target reload */
static void evict_probe(uint8_t *buf, size_t size, size_t stride, int n){
    volatile uint8_t *target = (volatile uint8_t*)buf;
    volatile uint8_t *cand[64];
    int nc = n>64?64:n;
    for (int i=0;i<nc;i++){
        size_t off = (size_t)(i+1)*stride;
        if (off >= size) { nc = i; break; }
        cand[i] = (volatile uint8_t*)(buf+off);
    }
    if (nc < 2) return;
    (void)*target;
    uint64_t sum_after=0, sum_no=0;
    int trials=200;
    for (int t=0;t<trials;t++){
        (void)*target;
        uint64_t a = reload_ns(target);
        (void)*target;
        for (int i=0;i<nc;i++) (void)*cand[i];
        uint64_t b = reload_ns(target);
        sum_no += a; sum_after += b;
    }
    printf("stride=%zu nc=%d reload_no=%llu ns reload_after=%llu ns (baseline/no-eviction vs after candidate access)\n",
           stride, nc,
           (unsigned long long)(sum_no/trials),
           (unsigned long long)(sum_after/trials));
}

static volatile int stop_flag;
static uint8_t *g_buf; static size_t g_size; static size_t g_stride; static int g_nc;
static volatile uint64_t g_victim_sum; static volatile int g_victim_n;

static void *victim_thread(void *arg){
    (void)arg;
    pin_cpu(4);
    volatile uint8_t *target = (volatile uint8_t*)g_buf;
    uint64_t sum=0; int n=0;
    while (!stop_flag){
        sum += reload_ns(target);
        n++;
    }
    g_victim_sum = sum; g_victim_n = n;
    return NULL;
}

int main(int argc, char **argv){
    setvbuf(stdout,NULL,_IONBF,0);
    const char *mode = argc>1?argv[1]:"geom";
    int mb = argc>2?atoi(argv[2]):2;
    size_t stride = argc>3?(size_t)atoi(argv[3])*1024:4096;
    int nc = argc>4?atoi(argv[4]):16;

    int fd = open("/dev/l2_pp", O_RDWR);
    if (fd<0){ perror("open"); return 1; }
    struct l2pp_alloc_arg a; memset(&a,0,sizeof(a));
    a.size = (uint64_t)mb*1024*1024;
    if (ioctl(fd, L2PP_IOC_ALLOC, &a)){ perror("alloc"); close(fd); return 1; }
    printf("alloc size=%llu phys=0x%llx order=%u\n",
           (unsigned long long)a.size_out,(unsigned long long)a.phys,a.order);
    uint8_t *buf = mmap(NULL, a.size_out, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf==MAP_FAILED){ perror("mmap"); ioctl(fd, L2PP_IOC_FREE); close(fd); return 1; }
    memset(buf, 0x5a, a.size_out);

    if (!strcmp(mode,"geom")){
        do_geom(fd, buf, a.phys, a.size_out);
    } else if (!strcmp(mode,"evict")){
        size_t strides[] = {64,128,256,512,1024,2048,4096,8192,16384,32768,65536};
        for (size_t i=0;i<sizeof(strides)/sizeof(strides[0]);i++)
            evict_probe(buf, a.size_out, strides[i], 32);
    } else if (!strcmp(mode,"autolock")){
        /* clamp nc so that (nc)*stride stays inside the buffer */
        if (stride == 0 || stride >= a.size_out) { printf("bad stride\n"); goto out; }
        if ((size_t)nc > (a.size_out / stride) - 1) nc = (int)(a.size_out / stride) - 1;
        if (nc < 1) { printf("bad count\n"); goto out; }
        g_buf=buf; g_size=a.size_out; g_stride=stride; g_nc=nc;
        pin_cpu(5);
        pthread_t th;
        if (pthread_create(&th,NULL,victim_thread,NULL)) { perror("pthread_create"); goto out; }
        usleep(100000);
        volatile uint8_t *target = (volatile uint8_t*)buf;
        uint64_t t0=now_ns();
        for (int i=0;i<200000;i++){
            (void)*target;
            for (int j=0;j<nc;j++) (void)*(volatile uint8_t*)(buf+(size_t)(j+1)*stride);
        }
        uint64_t t1=now_ns();
        stop_flag=1; pthread_join(th,NULL);
        printf("attacker loop %.1fms nc=%d stride=%zu; victim avg reload=%llu ns n=%d\n",
               (t1-t0)/1e6, nc, stride,
               (unsigned long long)(g_victim_n?g_victim_sum/g_victim_n:0), g_victim_n);
    } else {
        printf("unknown mode\n");
    }
out:
    munmap(buf, a.size_out);
    ioctl(fd, L2PP_IOC_FREE);
    close(fd);
    return 0;
}
