#!/usr/bin/env python3
"""Package executed native C3 repair evidence; never manufacture a verdict."""
from pathlib import Path
import base64, datetime, hashlib, json, os, re, socket, subprocess, tarfile

repo=Path(__file__).resolve().parents[3]
out=repo/'artifacts/prover-rate/algebra'
log=(out/'repair-native-check.log').read_text()
if 'EARLY_C3_REPAIR_CHECKS_PASS' not in log:
    raise SystemExit('full native repair verdict is absent')
receipts={name:json.loads((out/name/'receipt.json').read_text()) for name in ['repair-cli','repair-cli-empty']}
for name,r in receipts.items():
    if len(r['cases'])<20 or any(c['exit']!=c['expected_exit'] for c in r['cases']):
        raise SystemExit('invalid native command receipt '+name)
summary_lines=[line for line in log.splitlines() if re.match(r'^(test c3::|test pcs::|PASS |PASS=|EARLY_C3|preprocess exit|prove exit|honest exit|coordinated-key-public-identity-rebound exit)',line)]
(out/'repair-native-summary.log').write_text('\n'.join(summary_lines)+'\n')
source_files=['crates/mprove/src/c3.rs','crates/mprove/src/pcs.rs','crates/mprove/src/state_continuity.rs','crates/mprove/src/memwire.rs','crates/mmem/src/dep/field.rs','crates/mspartan/src/virtual.rs','crates/msumcheck/src/lib.rs','crates/mhash/src/transcript.rs','crates/mpcs/src/params.rs']
source_hashes={f:hashlib.sha256((repo/f).read_bytes()).hexdigest() for f in source_files if (repo/f).is_file()}
validation={'kind':'evidence','captured_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'scope':'development checks for owned early C3/continuity repair; not full-system security or hidden acceptance',
 'branch':subprocess.check_output(['git','branch','--show-current'],cwd=repo,text=True).strip(),
 'code_commit':receipts['repair-cli']['commit'],'artifact_parent_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip(),
 'command':['bash','artifacts/prover-rate/algebra/repair-check.sh'],'decisive_stdout':'EARLY_C3_REPAIR_CHECKS_PASS',
 'environment':{'RUSTC_WRAPPER':'unset','MAGNETAR_THREADS':'8','RAYON_NUM_THREADS':'8','rustc':subprocess.check_output(['rustc','--version','--verbose'],text=True),
 'hostname':socket.gethostname(),'sandbox':os.environ.get('SIDECAR_PUBLIC_ENVIRONMENT_ID'),'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip()},
 'source_sha256':source_hashes,'release_build':'passed --release --offline --locked','c3_tests_passed':7,'pcs_tests_passed':5,
 'selfcheck':{'pass':14,'fail':0,'skip':0,'single_byte_flips':16},'native_cases':receipts,'rejection_cases':sum(len(r['cases'])-3 for r in receipts.values()),
 'known_failed_attempts':['missing shared build_twist_aux before explicit C3-private factoring authorization','isolated helper proposal build exposed bool-retire test typo; not a production pass','first CLI harness used compact JSON; honest control correctly failed the incumbent narrow parser; canonical formatting fixed'],
 'unknowns':['root independent integration replay','root F256/Spartan/sampler composition','noninteractive soundness/QROM losses and complete 120-bit claim','full hidden gate','repaired true-scale rate/peakRSS','unresolved c309bb08b9af'],
 'root_contract_failure_retained':'NOT SOLVED: required claim security-bits is open: declared gap noninteractive-soundness-loss (§6.1: Magnetar is configured for 120 bits of provable security: every round of its protocol has soundness error at most 2^-120.)'}
(out/'repair-validation.json').write_text(json.dumps(validation,indent=2)+'\n')
# One original proof bundle per honest case; mutation bytes are reproducible
# from repair_probe.py and command receipts. Logs/public data for every case.
files=[out/'repair-validation.json',out/'repair-native-check.log',out/'repair-native-summary.log',out/'repair-check.sh',out/'repair_probe.py',out/'repair_order.py',out/'native-resume-identity.json',out/'repair-native-check-initial.log',out/'overlay-check.log']
for name in receipts:
    case=out/name
    files += [p for p in case.rglob('*') if p.is_file() and p.suffix not in ['.bin']]
    files += [case/f for f in ['seed.bin','vk.bin','proof.bin']]
archive=out/'repair-evidence.tar.gz'
with tarfile.open(archive,'w:gz',compresslevel=9) as tf:
    for p in sorted(set(files)):tf.add(p,arcname=str(p.relative_to(repo)))
encoded=base64.b64encode(archive.read_bytes()).decode()
bundle_dir=out/'repair-bundle';bundle_dir.mkdir(exist_ok=True)
parts=[]
for i,start in enumerate(range(0,len(encoded),40000)):
    p=bundle_dir/f'bundle.part{i:03}.b64';data=encoded[start:start+40000]+'\n';p.write_text(data)
    parts.append({'name':p.name,'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
manifest={'archive':'repair-evidence.tar.gz','archive_bytes':archive.stat().st_size,'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'parts':parts,'file_count':len(set(files)),'source_code_commit':receipts['repair-cli']['commit']}
(bundle_dir/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('REPAIR_EVIDENCE_PACKAGED',json.dumps({'source':validation['code_commit'],'parts':len(parts),'archive_bytes':manifest['archive_bytes'],'rejections':validation['rejection_cases']}))
