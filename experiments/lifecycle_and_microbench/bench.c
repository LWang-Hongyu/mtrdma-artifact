#include <infiniband/verbs.h>
#include <pthread.h>
#include <stdlib.h>
#include <assert.h>
#include <time.h>
#include <stdio.h>
#include <string.h>
static pthread_barrier_t bar;
static struct ibv_pd *pd;
static int ops;
static double now(void){struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec*1e-9;}
static long pair_fail;
static void *worker(void *x){
 void *p=aligned_alloc(4096,4096);assert(p);memset(p,1,4096);
 pthread_barrier_wait(&bar);
 for(int i=0;i<ops;i++){
 struct ibv_mr *m=ibv_reg_mr(pd,p,4096,IBV_ACCESS_LOCAL_WRITE);
 if(!m||ibv_dereg_mr(m)){__sync_fetch_and_add(&pair_fail,1);continue;}
 }
 free(p);return NULL;
}
int main(int argc,char**argv){
 int n=atoi(argv[1]);ops=atoi(argv[2]);assert(n>0&&n<=32&&ops>0);
 struct ibv_device **ds=ibv_get_device_list(NULL);assert(ds);
 for(int i=0;ds[i];i++)if(!strcmp(ibv_get_device_name(ds[i]),"mlx5_2"))pd=ibv_alloc_pd(ibv_open_device(ds[i]));
 assert(pd);pthread_t th[32];pthread_barrier_init(&bar,NULL,n+1);
 for(int i=0;i<n;i++)assert(!pthread_create(th+i,NULL,worker,NULL));
 double t=now();pthread_barrier_wait(&bar);
 for(int i=0;i<n;i++)pthread_join(th[i],NULL);
 long total=(long)n*ops;
 printf("%s,%d,%d,%.1f\n",getenv("LD_PRELOAD")?"unified":"native",n,ops,n*ops/(now()-t));
 printf("PAIR_FAIL,%ld,%.6f\n",pair_fail,pair_fail/(double)total);
 struct ibv_context *ctx=pd->context;ibv_dealloc_pd(pd);ibv_close_device(ctx);ibv_free_device_list(ds);
}
