import os,sys,subprocess as sp,json,time,base64,re,shlex,pathlib
agent=r"""
import sys,os,fcntl,subprocess as sp,re,json,time,threading,signal
lock=open('/tmp/mtrdma_exp.lock','a')
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
procs={}
lines={}
def clean():
    ps=sp.check_output(['ps','-eo','stat=,comm='],text=True)
    active=[x for x in ps.splitlines() if not x.startswith('Z') and re.fullmatch(r'ib_.*_(bw|lat)|tenant_manager.*|attacker_churn|exp3_asym_churn|norm_reg|shm_mr_sampler|working_set|brpc-client|server|nvmf_tgt|spdk_nvme_perf|daos_server|daos_engine|daos_agent|daos_perf|hg_test_bulk',x.split()[1])]
    return [active,[x for x in os.listdir('/dev/shm') if x.startswith(('mtrdma_','rdma_intercept_'))]]
def pump(k,p):
    for x in p.stdout:
        lines[k].append((time.monotonic(),x.strip()))
def stop():
    for p in procs.values():
        if p.poll() is None: p.terminate()
    for p in procs.values():
        try:p.wait(timeout=3)
        except sp.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL)
            p.wait()
    procs.clear()
def run(cmd,args):
    if cmd=='clean':return clean()
    if cmd=='stop':stop();return clean()
    if cmd=='start':
        for k,argv in args.items():
            lines[k]=[]
            if argv[0]=='cap':
                argv=['bash','-c','echo $$ > /sys/fs/cgroup/rdma/husky512test/cgroup.procs || exit 73; exec env MTRDMA_BINDING_CONFIG=/tmp/husky512test/binding.conf LD_PRELOAD=/opt/mtrdma/deploy_final_20261220/librdma_intercept.so:$LD_PRELOAD RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 RDMA_TENANT_ID=61 "$@"','cap']+argv[1:]
            p=procs[k]=sp.Popen(['timeout','-k','2','95','stdbuf','-oL','-eL']+argv,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,start_new_session=True)
            threading.Thread(target=pump,args=(k,p),daemon=True).start()
    if cmd=='mark':return time.monotonic()
    if cmd=='data':
        a,b=args
        out={}
        for k,p in procs.items():
            rows=list(lines[k])
            errs=[x for _,x in rows if re.search(r'fail|error|timed out|timeout|unable|cannot',x,re.I) and 'QP Timeout' not in x]
            vals=[float(x.split()[3]) for t,x in rows if a<t<b and re.match(r'^(512|65536)\s+\d+\s+[\d.]+\s+[\d.]+',x)]
            out[k]=[p.poll(),vals,errs[:3],rows[:14]+rows[-14:]]
        return out
"""
exec(agent)
def wire():
    t=time.monotonic()
    s=sp.check_output(['ethtool','-S','ens8f1'],text=True)
    return [(t+time.monotonic())/2]+[int(re.search(r'\b'+k+r':\s*(\d+)',s)[1]) for k in ('rx_bytes_phy','rx_prio0_bytes','tx_bytes_phy')]
remote=sp.Popen(['ssh','-oBatchMode=yes','-oConnectTimeout=5','192.0.2.11',"""python3 -u -c 'import base64;exec(base64.b64decode("%s"))'"""%base64.b64encode((agent+"""
try:
    for msg in sys.stdin:
        print(json.dumps(run(*json.loads(msg))))
finally:stop()
""").encode()).decode()],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
def call(cmd,args=None):
    print(json.dumps([cmd,args]),file=remote.stdin,flush=True)
    return json.loads(remote.stdout.readline())
def check(cmd):
    l=run(cmd,None)
    r=call(cmd)
    print(cmd,'.53',l,'.51',r,flush=True)
    assert l==r==[[],[]]
import hashlib,shlex
B='/opt/mtrdma/deploy_final_20261220'
expected=['ceda4efadfaf6a39959fb44c6be45f2cfff440810145246e07d39f00b482b56d','a35cbccf4a0fb69fffdfd07d63eb01fde052f12716d519367e3181f59fb93883','f02854a5c6af019d6c3e184540f7748a5eda1bfc15185c8ed159254b8d711cf0','cb7720409c7f0608fa0acb99a9e3f2c808f3c1df1d1465f5a09cbe3e35a04983']
ssh=['ssh','-oBatchMode=yes','192.0.2.11']
def verify():
    hashes=sp.check_output(ssh+['cd '+B+' && sha256sum librdma_intercept.so libdlsym_hook.so tenant_manager tenant_manager_daemon'],text=True)
    print(hashes,flush=True)
    assert [x.split()[0] for x in hashes.splitlines()]==expected
def admin(body):
    cmd="""set -eu
cd /opt/mtrdma/deploy_final_20261220
d=/tmp/husky512test
cg=/sys/fs/cgroup/rdma/husky512test
export MTRDMA_BINDING_CONFIG=$d/binding.conf
"""+body
    helper=sp.Popen(['bash','-c','source <(grep -m1 "^PW=" /opt/mtrdma/sudo.env); printf "%s\n" "$PW"'],stdout=sp.PIPE)
    r=sp.run(ssh+['sudo -S -p "" bash -c '+shlex.quote(cmd)],stdin=helper.stdout,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,timeout=14)
    helper.wait()
    print(r.stdout,flush=True)
    assert r.returncode==0
    return r.stdout
setup="""
mkdir -m755 "$d"
mkdir "$cg"
chown why "$cg/cgroup.procs"
echo '/husky512test 61' > "$MTRDMA_BINDING_CONFIG"
nohup "$PWD/tenant_manager_daemon" </dev/null >"$d/daemon.log" 2>&1 &
echo $! > "$d/pid"
sleep 1
kill -0 "$(head -1 "$d/pid")" || { tail "$d/daemon.log";exit 1; }
./tenant_manager --create 61 --name husky_bg --quota 33,4096,65536
"""
teardown="""
echo live_bg_after_stop=$(wc -l < "$cg/cgroup.procs")
if test -f "$d/pid"; then
 pid=$(head -1 "$d/pid")
 if test "$(readlink /proc/$pid/exe || true)" = "$PWD/tenant_manager_daemon"; then kill -TERM "$pid"; fi
 sleep 1
 if kill -0 "$pid" 2>/dev/null && test "$(ps -p "$pid" -o stat= | cut -c1)" != Z; then exit 92; fi
 tail -8 "$d/daemon.log"
 rm -f /dev/shm/{rdma_intercept_binding_shm_v1,rdma_intercept_shm_v4,rdma_intercept_tenant_shm_v5,mtrdma_tenant_policy_v1,mtrdma_pace_61}
fi
rmdir "$cg"
rm -f "$d"/{pid,binding.conf,daemon.log}
rmdir "$d"
"""
def launch(verb,cap=False):
    path='attacker/Cache/Cache-QPC_ib_'+verb+'_bw.sh' if verb else 'victim/large_bw_ib_write_bw.sh'
    src=pathlib.Path('/opt/mtrdma/rdma-bench/test2-isolation/scripts/tests',path).read_text()
    lo,hi=(4001,4016) if verb else (3001,3001)
    jobs=[]
    for host in ('53','51'):
        line=next(x for x in src.splitlines() if '197.'+host+' ' in x)
        assert '{%d..%d}'%(lo,hi) in line
        argv=line.split('do ')[1].split('>')[0].replace('mlx5_1','mlx5_2').replace('192.11.11.108','192.168.11.8')
        print(host,argv,flush=True)
        jobs.append({str(i):shlex.split(argv.replace('$i',str(i))) for i in range(lo,hi+1)})
    run('start',jobs[0])
    time.sleep(1)
    if cap:
        j={k:['cap']+v for k,v in jobs[1].items()}
        call('start',{'4001':j.pop('4001')})
        time.sleep(2)
        status=admin('./tenant_manager --status 61')
        call('start',j)
        return status
    call('start',jobs[1])
def finish(cap):
    try:
        run('stop',None)
        call('stop')
    finally:
        if cap:admin(teardown)
        check('clean')
def validate(status,data,cap):
    allowed=['3001']+(['4001'] if cap else [str(k) for k in range(4001,4017)])
    assert len(data)==17
    for k,(rc,vals,errs,rows) in data.items():
        if k in allowed:
            assert rc is None and vals and min(vals)>0 and not errs,(k,rc,vals,errs)
        else:
            reason=' '.join(x for _,x in rows)
            assert rc==1 and not vals and re.search('create.*QP.*(Operation not permitted|Permission denied)',reason,re.I),(k,rc,reason[-350:])
    if cap:
        assert re.search(r'QP:\s+33 / 33',status)
        assert re.search(r'Total QP Creates:\s+33\b',status)
        live=sp.check_output(ssh+['cat /sys/fs/cgroup/rdma/husky512test/cgroup.procs'],text=True).split()
        print('live bg pids',live,flush=True)
        assert len(live)==1
def guard():
    check('clean')
    verify()
    assert sp.call(ssh+['test ! -e /tmp/husky512test && test ! -e /sys/fs/cgroup/rdma/husky512test && test ! -e /tmp/mtrdma_register.sock'])==0
def sanity():
    guard()
    try:
        admin(setup)
        launch('')
        s=launch('read',True)
        time.sleep(9)
        t=admin('./tenant_manager --status 61')
        data=call('data',[0,1e12])
        print(json.dumps(data),flush=True)
        validate(t,data,True)
        assert re.search(r'QP:\s+33 / 33',s)
    finally:finish(True)
    print('SANITY PASS',flush=True)
def window(rep,arm,phase,cap=False):
    time.sleep(8)
    a=call('mark')
    w=wire()
    time.sleep(16)
    z=wire()
    b=call('mark')
    client=call('data',[a,b])
    server=run('data',[w[0],z[0]])
    print(json.dumps(dict(client=client,server=server)),flush=True)
    if phase=='concurrent':
        status=admin('./tenant_manager --status 61') if cap else ''
        validate(status,client,cap)
    else:assert len(client)==1
    avg={}
    for k,(rc,vals,errs,rows) in client.items():
        if rc is not None:continue
        assert len(vals)>=2 and min(vals)>0 and not errs
        assert server[k][0] is None and not server[k][2]
        avg[k]=sum(vals)/len(vals)
    assert '3001' in avg
    row=dict(rep=rep,arm=arm,phase=phase,primary_write=avg['3001'],bg_sum=sum(avg.values())-avg['3001'],app_total=sum(avg.values()),admitted_bg_procs=len(avg)-1,qp_denied=len(client)-len(avg),lib_sha256=expected[0] if cap else '',start=w[0],end=z[0],client_start=a,client_end=b)
    for i,key in enumerate(['rx_phy','rx_prio0','tx_phy'],1):
        row[key]=(z[i]-w[i])*8e-9/(z[0]-w[0])
        row[key+'_bytes_start']=w[i]
        row[key+'_bytes_end']=z[i]
    print('ROW '+json.dumps(row),flush=True)
def formal():
    for r in range(5):
        arms=['read_512qp','send_512qp','write_512qp','read_512qp_cap']
        for arm in arms[r%4:]+arms[:r%4]:
            guard()
            cap=arm.endswith('_cap')
            try:
                if cap:admin(setup)
                launch('')
                window(r+1,arm,'baseline')
                status=launch(arm.split('_')[0],cap)
                if cap:assert re.search(r'QP:\s+33 / 33',status)
                window(r+1,arm,'concurrent',cap)
            finally:finish(cap)
if __name__=='__main__':
    try:
        sanity()
        formal()
    finally:
        remote.stdin.close()
        assert remote.wait(timeout=6)==0
