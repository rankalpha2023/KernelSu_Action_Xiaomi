#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sched.h>
#include <time.h>

#define TT_IOC_MAGIC 0x9a
struct tt_ping_arg { uint32_t cpu; uint32_t count; uint64_t *out; };
struct tt_km_arg { uint32_t count; uint32_t mode; uint64_t *out; };
struct tt_info_arg { uint64_t cntfrq; uint32_t loaded; uint32_t app_id; };
#define TT_IOC_PING  _IOWR(TT_IOC_MAGIC, 1, struct tt_ping_arg)
#define TT_IOC_KM_RUN _IOWR(TT_IOC_MAGIC, 2, struct tt_km_arg)
#define TT_IOC_KM_STOP _IO(TT_IOC_MAGIC, 3)
#define TT_IOC_INFO  _IOR(TT_IOC_MAGIC, 4, struct tt_info_arg)

static int cmpu64(const void *a, const void *b){ uint64_t x=*(const uint64_t*)a, y=*(const uint64_t*)b; return x<y?-1:x>y?1:0; }
static void stats(const char *name, uint64_t *v, int n, double frq){
    qsort(v, n, sizeof(uint64_t), cmpu64);
    double mean=0; for(int i=0;i<n;i++) mean+=v[i]; mean/=n;
    double var=0; for(int i=0;i<n;i++){ double d=v[i]-mean; var+=d*d; } var/=n;
    printf("%s: n=%d med=%.2f us mean=%.2f us stdev=%.2f us min=%.2f max=%.2f\n",
        name, n, v[n/2]/frq*1e6, mean/frq*1e6, __builtin_sqrt(var)/frq*1e6,
        v[0]/frq*1e6, v[n-1]/frq*1e6);
}

int main(int argc, char **argv){
    setvbuf(stdout,NULL,_IONBF,0);
    const char *mode = argc>1?argv[1]:"ping";
    int cpu = argc>2?atoi(argv[2]):4;
    int count = argc>3?atoi(argv[3]):200;
    int kmmode = argc>4?atoi(argv[4]):0;
    int fd = open("/dev/tee_timing", O_RDWR);
    if(fd<0){ perror("open"); return 1; }
    struct tt_info_arg info; memset(&info,0,sizeof(info));
    if(ioctl(fd, TT_IOC_INFO, &info)!=0){ perror("info"); return 1; }
    double frq = (double)info.cntfrq;
    printf("cntfrq=%.0f loaded=%u app_id=0x%x\n", frq, info.loaded, info.app_id);
    uint64_t *out = calloc((size_t)count*2, sizeof(uint64_t));
    if(!strcmp(mode,"ping")){
        cpu_set_t set; CPU_ZERO(&set); CPU_SET(7,&set);
        if(sched_setaffinity(0,sizeof(set),&set)!=0) perror("affinity");
        struct tt_ping_arg a = { .cpu=(uint32_t)cpu, .count=(uint32_t)count, .out=out };
        if(ioctl(fd, TT_IOC_PING, &a)!=0){ perror("ping"); return 1; }
        uint64_t *d=malloc(count*8), *t=malloc(count*8);
        for(int i=0;i<count;i++){ d[i]=out[i*2]; t[i]=out[i*2+1]; }
        stats("deliver", d, count, frq); stats("total", t, count, frq);
    } else {
        struct tt_km_arg a = { .count=(uint32_t)count, .mode=(uint32_t)kmmode, .out=out };
        if(ioctl(fd, TT_IOC_KM_RUN, &a)!=0){ perror("km_run"); return 1; }
        uint64_t *b=malloc(count*8), *f=malloc(count*8);
        for(int i=0;i<count;i++){ b[i]=out[i*2]; f[i]=out[i*2+1]; }
        stats("begin", b, count, frq); stats("finish", f, count, frq);
        ioctl(fd, TT_IOC_KM_STOP);
    }
    close(fd);
    return 0;
}
