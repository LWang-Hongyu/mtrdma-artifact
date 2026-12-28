import statistics
from pathlib import Path
base='/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work/'
cg='/sys/fs/cgroup/rdma/husky512test'
d='/tmp/husky512test'
init="""
mkdir -m755 "$d"
mkdir "$cg"
chown why "$cg/cgroup.procs"
"""
mtsetup=setup[setup.index('echo \'/husky'):].replace('33,4096,65536','33,500,65536')+"""
mkdir "${cg}_arrival"
chown why "${cg}_arrival/cgroup.procs"
./tenant_manager --create 62 --name arrival --quota 2,500,65536
"""
mtsetup=mtsetup.replace('nohup',"""echo '/husky512test_arrival 62' >> "$MTRDMA_BINDING_CONFIG"
nohup""")
def trial(rep,arm):
    guard()
    mt=arm=='mtrdma'
    kernel=arm=='rdma_cgroup'
    try:
        admin(init+('echo "mlx5_2 hca_handle=max hca_object=1200" > "$cg/rdma.max"; grep mlx5_2 "$cg/rdma.max"' if kernel else mtsetup if mt else ''))
        if mt:
            sp.check_call(ssh+['truncate -s 64 /dev/shm/mtrdma_pace_61 && chmod 666 /dev/shm/mtrdma_pace_61'])
        env='MTRDMA_BINDING_CONFIG='+d+'/binding.conf LD_PRELOAD='+B+'/librdma_intercept.so RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_FASTPATH=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 RDMA_TENANT_ID='
        def wrap(argv,arr=False):
            group=cg+('_arrival' if arr and mt else '')
            prefix=(env+('62' if arr else '61 RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300')+' ') if mt else ''
            return ['bash','-ec','echo $$ > '+group+'/cgroup.procs; exec env '+prefix+'"$@"','job']+argv
        launch('')
        time.sleep(3)
        status=launch('read',mt)
        if mt:assert re.search(r'QP:\s+33 / 33',status)
        time.sleep(6)
        print('pre MR',sp.check_output(ssh+['grep mlx5_2 '+cg+'/rdma.current'],text=True))
        call('start',{'m'+str(j):wrap([root+'/exp3_asym_churn','-d','mlx5_2','-n','125','-T','12']) for j in range(8)})
        sp.check_call(ssh+["cd "+root+"; for i in {1..150}; do if test $(ls ready.* 2>/dev/null | wc -l) = 8; then touch go; exit 0; fi; sleep .02; done; exit 92"])
        a=call('mark')
        w=wire()
        time.sleep(.5)
        call('start',{'n':wrap([root+'/norm_reg','-d','mlx5_2','-n','500','-s','65536','-w','1'],True)})
        print('arrival offset',call('mark')-a)
        print('during MR',sp.check_output(ssh+['grep mlx5_2 '+cg+'/rdma.current'],text=True))
        time.sleep(max(0,12-(time.monotonic()-w[0])))
        z=wire()
        b=call('mark')
        time.sleep(2)
        data=call('data',[a,b])
        print(json.dumps(data))
        def result(k,pattern):
            rc,_,_,logs=data.pop(k)
            assert not any('Failed to open log file' in x for _,x in logs),k
            m=re.search(pattern,' '.join(x for _,x in logs))
            assert rc==0 and m,(k,rc,logs[-2:])
            return m
        n=result('n',r'NORMAL_REG ok=(\d+) fail=(\d+) total_ms=([\d.]+)')
        assert int(n[1])+int(n[2])==500
        pairs=0
        for j in range(8):
            m=result('m'+str(j),r'EXP3 reg_ok=(\d+) reg_fail=(\d+) dereg_ok=(\d+) elapsed_s=([\d.]+)')
            assert int(m[1])==int(m[3]) and float(m[4])>=12
            pairs+=int(m[3])
        assert pairs>0
        sp.check_call(ssh+['cd '+root+' && rm -f go ready.*'])
        validate(admin('./tenant_manager --status 61') if mt else '',data,mt)
        victim=data['3001'][1]
        assert len(victim)>=2
        row=dict(rep=rep,arm=arm,victim_gbps=statistics.mean(victim),rx_phy_gbps=(z[1]-w[1])*8e-9/(z[0]-w[0]),qp_admitted_procs=sum(bool(v[1]) for v in data.values())-1,mr_churn_pairs=pairs,arrival_ok=int(n[1]),arrival_ms=float(n[3]),so_sha256=expected[0])
        print('wire',w,z)
    finally:
        run('stop',None)
        call('stop')
        admin(('rmdir "${cg}_arrival" 2>/dev/null || true\n' if mt else '')+teardown)
        check('clean')
    print('RESULT '+json.dumps(row))
try:
    guard()
    root='/tmp/hpdc_'+stage+'_bins'
    sp.check_call(ssh+['mkdir '+root])
    for name in ['norm_reg','exp3_asym_churn']:
        raw=Path(base+name).read_bytes()
        sp.run(ssh+['cat > '+root+'/'+name+' && chmod 700 '+root+'/'+name],input=raw,check=True)
        assert sp.check_output(ssh+['sha256sum '+root+'/'+name],text=True).split()[0]==hashlib.sha256(raw).hexdigest()
    src=Path(base+'exp3_asym_churn.c').read_text()
    barrier=r"""
    char ready[512];
    snprintf(ready,sizeof(ready),"%s/ready.%d","ROOT",getpid());
    FILE *flag=fopen(ready,"w");
    if(!flag) return 90;
    fclose(flag);
    for(int i=0;access("ROOT/go",F_OK);i++){if(i>10000)return 91;usleep(1000);}
    """.replace('ROOT',root)
    assert src.count('double t0 = now_s();')==1
    src=src.replace('double t0 = now_s();',barrier+'double t0 = now_s();')
    sp.run(ssh+['cd '+root+' && cat > sync.c && gcc -O2 sync.c -o exp3_asym_churn -libverbs && sha256sum sync.c exp3_asym_churn'],input=src.encode(),check=True)
    arms=['native' ,'rdma_cgroup','mtrdma']
    for r in range(1 if 'pilot' in stage else 5):
        for arm in arms[r%3:]+arms[:r%3]:trial(r+1,arm)
finally:
    remote.stdin.close()
    remote.wait(timeout=6)
