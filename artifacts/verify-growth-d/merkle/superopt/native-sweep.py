#!/usr/bin/env python3
"""Independent scalar calibration and coverage checks for native linear sweep.

No third-party Python package is needed. Only already registered pure scalar
specification functions are loaded via AST, without executing their imports.
"""
import argparse,ast,hashlib,itertools,json,math,os,platform,random,subprocess,sys,tempfile,time
from pathlib import Path
HERE=Path(__file__).resolve().parent

def function(path,name):
    node=next(n for n in ast.parse(path.read_text()).body if isinstance(n,ast.FunctionDef) and n.name==name)
    module=ast.Module(body=[node],type_ignores=[]);ns={};exec(compile(module,str(path),'exec'),ns);return ns[name]
known=function(HERE/'search.py','known');concrete=function(HERE/'local-linear.py','concrete')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(argv,stdout_path,stderr_path,input_data=None):
    start=time.monotonic()
    with stdout_path.open('wb') as stdout,stderr_path.open('wb') as stderr:
        p=subprocess.Popen(list(map(str,argv)),stdin=subprocess.PIPE if input_data is not None else None,stdout=stdout,stderr=stderr)
        if input_data is not None:p.stdin.write(input_data);p.stdin.close()
        _,status,usage=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    return {'argv':list(map(str,argv)),'exit':p.returncode,'wall_s':time.monotonic()-start,'cpu_s':usage.ru_utime+usage.ru_stime,'peak_rss_kib':usage.ru_maxrss}

def scalar_rows(program,root):
    rows=[0]*32
    for column in range(32):
        word=concrete(program,root,1<<column)
        for bit in range(32):rows[bit]|=((word>>bit)&1)<<column
    return rows

def calibrate(binary,out,sigma):
    rng=random.Random(0x6c696e656172);cases=[]
    programs=[]
    for rot in [(2,13,22),(6,11,25)]:
        p=known(rot);programs += [('known',p,8),('degraded',p[:-1],7)]
    for i in range(200):
        p=[]
        for k in range(6):
            op=rng.randrange(7);a=rng.randrange(k+2);b=rng.randrange(k+2);sh=0 if op==6 else rng.randrange(32 if op>=3 else 64);p.append((op,a,b,sh))
        programs.append(('random',p,rng.randrange(8)))
    maps=[]
    for index,(kind,p,root) in enumerate(programs):
        data=f'{len(p)} {root}\n'+''.join(' '.join(map(str,row))+'\n' for row in p)
        r=subprocess.run([str(binary),'eval'],input=data,text=True,capture_output=True,check=True)
        observed=json.loads(r.stdout);expected=scalar_rows(p,root)
        assert len(observed)==32 and all(type(v)==int and 0<=v<2**32 for v in observed)
        assert observed==expected,(index,observed,expected)
        maps.append(observed)
        cases.append({'index':index,'kind':kind,'program':p,'output_node':root,'observed_map_sha256':hashlib.sha256(json.dumps(observed).encode()).hexdigest()})
    assert maps[0]!=maps[1] and maps[2]!=maps[3]
    row=run([binary,'search',str(sigma),'0','2'],out/'calibration-cells.jsonl',out/'calibration-cells.stderr');assert row['exit']==0,row
    native=[json.loads(line) for line in (out/'calibration-cells.jsonl').read_text().splitlines()]
    prior=json.loads((HERE/f'local{sigma}-two/receipt.json').read_text())['result']['cells']
    key=lambda r:(r['deleted_instruction'],r['replacement_node'],tuple(r['mutated_positions']))
    pending={key(r):r for r in prior};assert len(native)==len(prior)==len(pending)
    for r in native:
        p=pending.pop(key(r))
        for field in ['immediate_domains','program_instances','matching']:assert r[field]==p[field],(field,r,p)
    assert not pending and not (out/'calibration-cells.stderr').read_text()
    return {'scalar_calibration_cases':cases,'known_seven_accepted':2,'degraded_six_rejected':2,'random_dags':200,'basis_inputs_per_dag':32,'python_cell_comparison':{'cells':len(native),'program_instances':sum(r['program_instances'] for r in native),'prior_receipt_sha256':sha(HERE/f'local{sigma}-two/receipt.json')},'cell_command':row}

def coverage(rows,sigma,minimum,maximum):
    prior=known([(2,13,22),(6,11,25)][sigma]);expected={}
    for deleted in range(7):
        base=[o for i,o in enumerate(prior) if i!=deleted]
        positions=[i for i,(op,*_) in enumerate(base) if op!=6]
        for replacement in range(deleted+2):
            for count in range(minimum,maximum+1):
                for pos in itertools.combinations(positions,count):
                    domains=[32 if base[i][0]>=3 else 64 for i in pos]
                    expected[(deleted,replacement,pos)]=(domains,math.prod(domains))
    assert len(rows)==len(expected)
    for row in rows:
        key=(row['deleted_instruction'],row['replacement_node'],tuple(row['mutated_positions']))
        domains,count=expected.pop(key)
        assert row['immediate_domains']==domains and row['program_instances']==count,row
        assert type(row['matching'])==int and 0<=row['matching']<=count,row
    assert not expected

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--sigma',type=int,choices=[0,1],required=True);ap.add_argument('--minimum',type=int,default=3);ap.add_argument('--maximum',type=int,default=4);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();assert 0<=a.minimum<=a.maximum<=4;a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=False)
    binary=a.out/'linear-sweep'
    compile_run=run(['c++','-O3','-std=c++17',HERE/'linear-sweep.cpp','-o',binary],a.out/'compile.log',a.out/'compile.stderr');assert compile_run['exit']==0,compile_run
    registration={'scope':'finite local deletion/rewire neighborhood, exact3/4 shift-mutation cells; allu32 represented as32x32 linear maps; no universal lower bound','sigma':a.sigma,'minimum_mutations':a.minimum,'maximum_mutations':a.maximum,'duplicate_policy':'program instances across overlapping cells, not unique programs','native_source_sha256':sha(HERE/'linear-sweep.cpp'),'driver_sha256':sha(Path(__file__)),'binary_sha256':sha(binary),'compiler_version':subprocess.check_output(['c++','--version'],text=True),'python':sys.version,'host':platform.uname()._asdict(),'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip(),'compile':compile_run}
    (a.out/'registration.json').write_text(json.dumps(registration,indent=2)+'\n')
    calibration=calibrate(binary,a.out,a.sigma);(a.out/'calibration.json').write_text(json.dumps(calibration,indent=2)+'\n');print('NATIVE_LINEAR_CALIBRATION_PASS known7=2 broken6=2 random=200 python_cells=317',flush=True)
    command=run([binary,'search',str(a.sigma),str(a.minimum),str(a.maximum)],a.out/'cells.jsonl',a.out/'search.stderr');assert command['exit']==0,command
    rows=[json.loads(line) for line in (a.out/'cells.jsonl').read_text().splitlines()];coverage(rows,a.sigma,a.minimum,a.maximum)
    matches=sum(r['matching'] for r in rows)
    report={**registration,'calibration':{'known_seven_accepted':2,'degraded_six_rejected':2,'random_dags':200,'basis_inputs_per_dag':32,'cells':317},'command':command,'cells':rows,'status':'LOCAL_PROPOSAL_REQUIRES_SMT' if matches else 'FINITE_LOCAL_NULL','program_instances':sum(r['program_instances'] for r in rows),'matches':matches,'cells_sha256':sha(a.out/'cells.jsonl'),'calibration_sha256':sha(a.out/'calibration.json')}
    (a.out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'NATIVE_LOCAL_SEARCH status={report["status"]} sigma={a.sigma} cells={len(rows)} program_instances={report["program_instances"]} matches={matches} universal_feasibility=UNKNOWN',flush=True)
