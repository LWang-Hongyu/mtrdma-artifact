#define main daemon_main
#include "tenant_manager_daemon.c"
#undef main
#include <assert.h>
int main(void){
 mtrdma_binding_entry_t a={.pid=33333,.tenant_id=1,.start_time=101},b=a;
 b.start_time=202;
 pending_add(&a);pending_add(&a);pending_add(&b);
 int i=pending_find(a.pid,101),j=pending_find(b.pid,202);
 assert(i>=0&&j>=0&&i!=j&&pending_find(a.pid,303)<0);
 pending_reclaims[i].first_seen-=301;
 pending_warn_timeouts();assert(pending_reclaims[i].timeout_warned&&pending_reclaims[i].active);
 pending_remove(i);assert(pending_find(a.pid,101)<0&&pending_find(b.pid,202)==j);
 puts("pending_timeout_retained,pid_reuse_isolated");
}
