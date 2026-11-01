#!/usr/bin/env python3
"""Materialize compact coverage data from immutable completed search receipts."""
import datetime,hashlib,json,subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
columns=['deleted_instruction','replacement_node','changed_opcode_position','new_opcode','mutated_positions','immediate_domains','program_instances','matching']
arms=[]
for sigma in range(2):
    path=HERE/f'opcode{sigma}/receipt.json';x=json.loads(path.read_text())
    assert x['status']=='FINITE_LOCAL_NULL' and x['matches']==0
    compact={'kind':'evidence','scope':x['scope'],'sigma':sigma,'columns':columns,'rows':[[r[k] for k in columns] for r in x['cells']],'program_instances':x['program_instances'],'matches':x['matches'],'source_receipt_sha256':sha(path),'native_source_sha256':x['native_source_sha256'],'driver_sha256':x['driver_sha256'],'base_driver_sha256':x['base_driver_sha256'],'binary_sha256':x['binary_sha256'],'calibration_sha256':x['calibration_sha256'],'command':x['command'],'status':x['status'],'universal_feasibility':'UNKNOWN'}
    target=HERE/f'opcode{sigma}-compact.json';target.write_text(json.dumps(compact,separators=(',',':'))+'\n')
    old=json.loads((HERE/f'local{sigma}-two/receipt.json').read_text())['result'];wide=json.loads((HERE/f'native{sigma}-wide/receipt.json').read_text())
    arms.append({'sigma':sigma,'single_deletion_unchanged_opcodes':{'cells':len(old['cells'])+len(wide['cells']),'instances':old['program_instances']+wide['program_instances']},'one_shift_opcode_changed':{'cells':len(x['cells']),'instances':x['program_instances']},'combined_instances':old['program_instances']+wide['program_instances']+x['program_instances'],'combined_cells':len(old['cells'])+len(wide['cells'])+len(x['cells']),'hits':0,'scope':'only registered deletion/rewire families; instances overlap, not unique programs','opcode_arm_resources':x['command'],'compact_certificate_sha256':sha(target)})
framework_base=subprocess.check_output(['git','rev-parse','017746a9'],cwd=ROOT,text=True).strip()
unchanged=subprocess.run(['git','diff','--quiet',framework_base,'HEAD','--','crates','guests','scripts','magnetar.json','Cargo.toml','Cargo.lock'],cwd=ROOT).returncode==0
assert unchanged
trace=json.loads((HERE/'trace-discriminator.json').read_text())
summary={'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'kind':'evidence','outcome':'scoped finite nulls; no new guest gain','arms':arms,'broad_six_op_smt':'UNKNOWN timeouts; no candidates or UNSAT verdict','best_guest_commit':'83f9d03f5d2e609b6cda2fabd46c2b0ecf785e6b','best_guest_elf_sha256':sha(HERE.parent/'representation/round8-shared.elf'),'best_guest_retired':[17376,17378],'strict4096fit':False,'universal_feasibility':'UNKNOWN','literal_status':'Merkle retired=18278-18280; strict4096fit=FAIL; universal_feasibility=UNKNOWN','incumbent_elf_sha256':sha(HERE.parent/'resume/fused.elf'),'framework_source_base':framework_base,'framework_unchanged':unchanged,'trace_route_selection':trace,'next_route':'joint SHA round/state/message dataflow and arithmetic reuse, rather than more isolated sigma-neighborhood sweeps; current isolated kernel savings cannot close the strict4096 deficit','calibration':'all known7/degraded6 controls and200 random DAGs×32 basis inputs; native/Python317 cells match; compiled guest injector independently matches10 QEMU/native/hashlib seeds','pending_at_checkpoint':['knowledge_record#6','#7','#8','#10','#11','knowledge_read#9'],'no_tool_failure':'deferred Knowledge operations are not failed and not retried','scientific_completion_submitted':False}
(HERE/'frontier-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps({'sigma_instances':[a['combined_instances'] for a in arms],'sigma_cells':[a['combined_cells'] for a in arms],'best_guest':summary['best_guest_retired'],'strict4096fit':False,'universal_feasibility':'UNKNOWN'}))
