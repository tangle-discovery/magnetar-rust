#!/usr/bin/env python3
"""Uncovered six-op linear templates: one shifted opcode changed, all shifts.

Retains the single-deletion/rewire topology. Any match is only a proposal until
SMT and compiled full guest validation pass. No universal lower bound.
"""
import argparse,hashlib,json,math,platform,runpy,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
base=runpy.run_path(str(HERE/'native-sweep.py'))
run=base['run'];sha=base['sha'];known=base['known'];calibrate=base['calibrate']

def coverage(rows,sigma):
    original=known([(2,13,22),(6,11,25)][sigma]);expected={}
    for deleted in range(7):
        ops=[o for i,o in enumerate(original) if i!=deleted]
        positions=[i for i,(op,*_) in enumerate(ops) if op!=6]
        for replacement in range(deleted+2):
            for changed in positions:
                for opcode in range(6):
                    if opcode==ops[changed][0]:continue
                    domains=[32 if (opcode if i==changed else ops[i][0])>=3 else 64 for i in positions]
                    expected[(deleted,replacement,changed,opcode,tuple(positions))]=(domains,math.prod(domains))
    assert len(rows)==len(expected)
    for r in rows:
        k=(r['deleted_instruction'],r['replacement_node'],r['changed_opcode_position'],r['new_opcode'],tuple(r['mutated_positions']))
        domains,count=expected.pop(k)
        assert r['immediate_domains']==domains and r['program_instances']==count,r
        assert type(r['matching'])==int and 0<=r['matching']<=count,r
    assert not expected

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--sigma',type=int,choices=[0,1],required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=False)
    binary=a.out/'linear-opcode-sweep'
    compile_run=run(['c++','-O3','-std=c++17',HERE/'linear-opcode-sweep.cpp','-o',binary],a.out/'compile.log',a.out/'compile.stderr');assert compile_run['exit']==0,compile_run
    registration={'scope':'finite single-deletion/one-prior-node rewiring neighborhood with exactly one remaining shift opcode changed to another slli/srli/srai/srliw/slliw/sraiw, and all legal shift-immediate assignments','sigma':a.sigma,'remaining_xor_wiring':'unchanged except rewiring the removed node','opcode_variation':'one existing unary op replaced by one of other five, no XOR change','duplicate_policy':'program instances across cells, not unique programs','native_source_sha256':sha(HERE/'linear-opcode-sweep.cpp'),'driver_sha256':sha(Path(__file__)),'base_driver_sha256':sha(HERE/'native-sweep.py'),'binary_sha256':sha(binary),'compiler_version':subprocess.check_output(['c++','--version'],text=True),'python':sys.version,'host':platform.uname()._asdict(),'compile':compile_run,'universal_feasibility':'UNKNOWN'}
    (a.out/'registration.json').write_text(json.dumps(registration,indent=2)+'\n')
    calibration=calibrate(binary,a.out,a.sigma);(a.out/'calibration.json').write_text(json.dumps(calibration,indent=2)+'\n');print('NATIVE_OPCODE_CALIBRATION_PASS known7=2 broken6=2 random=200 python_cells=317',flush=True)
    command=run([binary,'search',str(a.sigma),'0','4','1'],a.out/'cells.jsonl',a.out/'search.stderr');assert command['exit']==0,command
    rows=[json.loads(line) for line in (a.out/'cells.jsonl').read_text().splitlines()];coverage(rows,a.sigma)
    matches=sum(r['matching'] for r in rows)
    report={**registration,'calibration':{'known_seven':2,'degraded_six':2,'random_dags':200,'basis_inputs_per_dag':32,'prior_cells':317},'command':command,'cells':rows,'status':'LOCAL_PROPOSAL_REQUIRES_SMT' if matches else 'FINITE_LOCAL_NULL','program_instances':sum(r['program_instances'] for r in rows),'matches':matches,'cells_sha256':sha(a.out/'cells.jsonl'),'calibration_sha256':sha(a.out/'calibration.json')}
    (a.out/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'OPCODE_LOCAL_SEARCH status={report["status"]} sigma={a.sigma} cells={len(rows)} program_instances={report["program_instances"]} matches={matches} universal_feasibility=UNKNOWN',flush=True)
