#!/usr/bin/env python3
"""Capture this worker's own native/source identity, without credentials."""
from pathlib import Path
import datetime,hashlib,json,os,platform,subprocess
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def cmd(argv):return subprocess.check_output(argv,cwd=ROOT,text=True).strip()
profile=Path('/home/agent/inputs/profile-examples/codex.json')
receipt=json.loads((Path('/home/agent/workspace/.codex/sessions')/'retained-session-f7fd3c1923943a56a2294a712a0a89e9782d5328ab1f918ee46b55c7b7a05bf8.json').read_text())
paths=[ROOT/'Cargo.toml',ROOT/'Cargo.lock',ROOT/'.cargo/config.toml',ROOT/'crates/mprove/src/c3.rs',ROOT/'guests/src/common/mod.rs']
paths+=list((ROOT/'guests/src/sha256-merkle-path').iterdir())
paths+=[p for p in HERE.glob('*.py')]+[HERE/'build.sh']
obj=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),source_commit=cmd(['git','rev-parse','HEAD']),crates_tree=cmd(['git','rev-parse','HEAD:crates']),
  branch=cmd(['git','branch','--show-current']),push_refspec=cmd(['git','config','--get-all','remote.origin.push']),
  c3_domain=next(s for s in (ROOT/'crates/mprove/src/c3.rs').read_text().splitlines() if 'pub const C3_TRANSCRIPT:' in s),
  inherited_source_classification=json.loads(Path('/home/agent/inputs/merkle-source-classification.json').read_text()),
  historical_report='artifacts/verify-growth-d/merkle/joint-round/native-binding.json retained unchanged; no-v5 assertion corrected by inherited_source_classification',
  compiler=cmd(['rustc','--version','--verbose']),compiler_sha256=sha(Path(cmd(['rustc','--print','sysroot']))/'bin/rustc'),
  declared_profile=json.loads(profile.read_text())['model'],effective_profile_receipt='UNKNOWN',materialization_digest='UNKNOWN',
  own_native_session=receipt,own_runtime_checkpoint=json.loads(Path('/home/agent/.agent-runtime-checkpoint').read_text()),physical_continuity='UNKNOWN',
  mounted_receipts=[json.loads(p.read_text()) for p in sorted(Path('/home/agent/.sandbox-profile-mounts').glob('*.json'))],
  hardware=platform.uname()._asdict(),lscpu=cmd(['lscpu']),affinity=sorted(os.sched_getaffinity(0)),cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(),
  parameters=json.loads((ROOT/'magnetar.json').read_text())['parameters'],
  binaries={name:sha(ROOT/'target/release'/name) for name in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun','normalize']},
  files={str(p.relative_to(ROOT)):sha(p) for p in paths if p.is_file()},
  scope='Fresh current-source native binding; not a cross-source ratio, full ladder, hardware normalization or isolated timing claim. No descendants or worker polling.')
(HERE/'native-binding.json').write_text(json.dumps(obj,indent=2)+'\n')
print('MERKLE_DIFFERENTIAL_BINDING_CAPTURED')
