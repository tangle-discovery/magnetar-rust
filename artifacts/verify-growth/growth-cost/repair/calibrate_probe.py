#!/usr/bin/env python3
"""Known-bad calibration: fresh attack ruler MUST fail against old production C3."""
import hashlib,json,pathlib,resource,shutil,subprocess,sys
HERE=pathlib.Path(__file__).resolve().parent;BASE=HERE.parent
sys.path.insert(0,str(BASE));from landlock import restrict
jail=HERE/'calibration-jail';jail.mkdir(exist_ok=True)
for src,dst in [(BASE/'baseline/vk.bin','vk.bin'),(HERE/'baseline-fresh-public.json','public.json'),(HERE/'baseline-fresh-proof.bin','proof.bin')]:shutil.copy2(src,jail/dst)
binary=HERE/'fresh_probe_baseline'
argv=[str(binary),'vk.bin','public.json','proof.bin','mutant.bin']
def pre():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    restrict(jail,binary,BASE/'baseline/program.elf')
r=subprocess.run(argv,cwd=jail,capture_output=True,preexec_fn=pre)
(HERE/'fresh-probe-calibration.stdout').write_bytes(r.stdout);(HERE/'fresh-probe-calibration.stderr').write_bytes(r.stderr)
assert r.returncode!=0 and b'FRESH_VS_PREKNOWN_CHALLENGE honest=true' in r.stdout and b'accepted=true' in r.stdout,(r.returncode,r.stdout,r.stderr)
assert b'PROGRAM_READ_DENIED' in r.stderr
sha=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
row={'production_source':'029e43bcc983da04005b29b2bae1dbf0cdec6ed7','framing_helper_source':'3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d','argv':argv,'cwd':str(jail),'exit':r.returncode,'probe_source_sha256':sha(HERE/'fresh_probe.rs'),'probe_binary_sha256':sha(binary),'hashes':{p.name:sha(p) for p in jail.iterdir() if p.is_file()},'stdout_sha256':sha(HERE/'fresh-probe-calibration.stdout'),'stderr_sha256':sha(HERE/'fresh-probe-calibration.stderr'),'interpretation':'positive known-bad calibration; old production C3 accepts fresh-format mutation and the new ruler refuses it; repaired C3 integration still pending'}
(HERE/'fresh-probe-calibration.json').write_text(json.dumps(row,indent=2)+'\n')
print('FRESH_ATTACK_CANARY_REPRODUCED_PROGRAM_READ_DENIED')
