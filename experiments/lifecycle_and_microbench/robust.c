#include "shm/shared_memory_tenant.h"
#include <assert.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
int main(void){
 assert(!tenant_shm_init());
 tenant_shared_memory_t *s=tenant_shm_get_ptr();
 tenant_info_t *t=&s->tenants[1];
 assert(t->status==TENANT_STATUS_ACTIVE);
 pid_t child=fork(); assert(child>=0);
 if(!child){
   tenant_lock(s,1);
   t->usage.qp_count++; t->usage.qp_inflight_count++;
   t->usage.mr_count++; t->usage.mr_inflight_count++;
   t->usage.memory_used+=4096; t->usage.mr_inflight_bytes+=4096;
   kill(getpid(),SIGKILL); _exit(2);
 }
 int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
 tenant_lock(s,1); unsigned long seq=t->accounting_sequence; tenant_unlock(s,1);
 assert(tenant_try_allocate_qp(1));
 assert(tenant_reconcile_resource_usage(1,0,0,0,0,0,seq)==-2);
 assert(!tenant_rollback_qp_allocation(1));
 assert(tenant_try_allocate_mr(1,4096)); assert(!tenant_rollback_mr_allocation(1,4096));
 tenant_resource_usage_t u=t->usage;
 assert(!(u.qp_count||u.qp_inflight_count||u.mr_count||u.mr_inflight_count||u.memory_used||u.mr_inflight_bytes));
 puts("A,1,SIGKILL,stale=-2,qp=0,mr=0,bytes=0");
}
