import statistics
from pathlib import Path
ws=Path('/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work')
cg=Path('/sys/fs/cgroup/rdma/atc27_split_b/mrdereg_native_20261209')
def sudo(cmd):
    helper=sp.Popen(['bash','-c','source <(grep -m1 "^PW=" /opt/mtrdma/sudo.env); printf "%s\n" "$PW"'],stdout=sp.PIPE)
    sp.run(['sudo','-S','-p','','bash','-ec',cmd],stdin=helper.stdout,check=True,timeout=12)
    helper.wait()
def trial(rep,arm,i):
    guard()
    assert not (cg/'cgroup.procs').read_text().strip() and 'mlx5_2 hca_handle=max hca_object=max' in (cg/'rdma.max').read_text()
    d=Path('/tmp/hpdc_'+stage+'_'+str(i))
    d.mkdir()
    (d/'binding.conf').write_text('/atc27_split_b/mrdereg_native_20261209 1\n')
    env='MTRDMA_BINDING_CONFIG='+str(d/'binding.conf')
    rate=arm.split('_p')[1]
    pre=env+' LD_PRELOAD='+B+'/librdma_intercept.so RDMA_INTERCEPT_ENABLE=1 RDMA_TENANT_ID=1 RDMA_INTERCEPT_FASTPATH=1 RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS='+rate
    if arm.startswith('ewma'):pre+=' RDMA_INTERCEPT_BEHAVIOR_ADMIT=1 RDMA_INTERCEPT_COORD_SOFT_PCT=60 RDMA_INTERCEPT_EWMA_WIN_MS=200 RDMA_INTERCEPT_EWMA_DEREG_THRESH=50'
    print(rep,arm,pre)
    workers=[]
    def startmr(name,args):
        p=sp.Popen(['bash','-ec','echo $$ > '+str(cg/'cgroup.procs')+'; exec env '+pre+' '+str(ws)+'/'+args],stdout=open(d/name,'wb'),stderr=sp.STDOUT)
        workers.append(p)
        return p
    try:
        sudo(f'export {env}; nohup {B}/tenant_manager_daemon </dev/null >{d}/daemon.log 2>&1 & echo $! >{d}/pid; sleep 1; {B}/tenant_manager --create 1 --name churn1 --quota 100,1000,65536')
        sp.check_call('truncate -s 64 /dev/shm/mtrdma_pace_1 && chmod 666 /dev/shm/mtrdma_pace_1',shell=True)
        argv=('ib_write_bw -d mlx5_2 -x 3 -R -s 65536 -q 1 -p %s -F --report_gbits'%(20100+i)).split()
        call('start',{'v':argv})
        time.sleep(2)
        run('start',{'v':argv+['-D','1','--run_infinitely','192.168.11.6']})
        time.sleep(5)
        sampler=sp.Popen([str(ws/'shm_mr_sampler'),'-t','1','-i','20'],stdout=open(d/'mr.csv','wb'))
        t=time.monotonic()
        for j in range(8):startmr(str(j),'exp3_asym_churn -d mlx5_2 -n 2000 -T 12')
        time.sleep(.5)
        normal=startmr('norm','norm_reg -d mlx5_2 -n 500 -s 65536 -w 1')
        live=Path('/proc/%d/environ'%workers[0].pid).read_bytes().split(b'\0')
        assert all(x.encode() in live for x in pre.split())
        assert B+'/librdma_intercept.so' in Path('/proc/%d/maps'%workers[0].pid).read_text()
        print('verified live env and library')
        codes=[p.wait(timeout=35) for p in workers[:-1]]; print('worker rc',codes); assert not any(codes)
        end=time.monotonic()
        code=normal.wait(timeout=20); print('normal rc',code); assert code==0
        time.sleep(1)
        before=run('data',[0,t])['v'][1]
        rc,v,errs,_=run('data',[t,end])['v']
        print('victim',rc,before,v,errs,'duration',end-t)
        assert rc is None and not errs and len(v)>=2 and min(v)>0 and 12<=end-t<25 and statistics.median(before)>=90
        pairs=0
        for j in range(8):
            x=(d/str(j)).read_text(errors='replace')
            m=re.search(r'EXP3 reg_ok=(\d+) reg_fail=(\d+) dereg_ok=(\d+)',x)
            assert m,x[-400:]
            print(m[0])
            pairs+=min(int(m[1]),int(m[3]))
        x=(d/'norm').read_text(errors='replace')
        m=re.search(r'NORMAL_REG ok=(\d+) fail=(\d+) total_ms=([\d.]+)',x)
        assert m,x[-400:]
        assert int(m[1])+int(m[2])==500 and pairs>0
        row=dict(rep=rep,arm=arm,norm_ok=int(m[1]),norm_fail=int(m[2]),norm_ms=float(m[3]),churn_pairs=pairs,victim_gbps=statistics.median(v),so_sha256=expected[0])
    finally:
        for p in workers+([sampler] if 'sampler' in locals() else []):
            if p.poll() is None:p.terminate()
            p.wait(timeout=5)
        run('stop',None)
        call('stop')
        if (d/'pid').exists():
            sudo(f'pid=$(head -1 {d}/pid); if test "$(readlink /proc/$pid/exe || true)" = "{B}/tenant_manager_daemon"; then kill -TERM $pid; fi; sleep 1; rm -f /dev/shm/{{rdma_intercept_binding_shm_v1,rdma_intercept_shm_v4,rdma_intercept_tenant_shm_v5,mtrdma_tenant_policy_v1,mtrdma_pace_1}}')
        check('clean')
    print('RESULT '+json.dumps(row))
try:
    arms=['dereg_p300','ewma_p300','dereg_p4000','ewma_p4000']
    for r in range(1 if 'pilot' in stage else 5):
        for j,arm in enumerate(arms[r%4:]+arms[:r%4]):trial(r+1,arm,4*r+j+1)
finally:
    remote.stdin.close()
    remote.wait(timeout=6)
