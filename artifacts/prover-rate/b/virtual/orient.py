#!/usr/bin/env python3
"""Capture this leaf's provenance and recover the explicitly inherited source."""
import hashlib, json, os, pathlib, platform, shutil, subprocess
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[4]
OUT = ROOT / 'artifacts/prover-rate/b/virtual'
SOURCE = 'ce1f621a6144fde29ab8d860290effbf56fdc507'
def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args])

mounts = ['skills/research-director/SKILL.md', 'skills/be-ambitious/SKILL.md',
          'skills/profile-authoring/SKILL.md', 'inputs/commission.md',
          'inputs/previous.md', 'inputs/claims.json', 'inputs/profile-examples/codex.json',
          'review/plan.md']
hashes = {}
for rel in mounts:
    source = pathlib.Path('/home/agent') / rel
    target = OUT / 'canonical' / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    data = source.read_bytes()
    hashes[rel] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
sessions = list((ROOT.parent / '.codex/sessions').glob('*.json'))
session = json.loads(sessions[0].read_text()) if sessions else None
receipt = {'utc': datetime.now(timezone.utc).isoformat(), 'runtime_role': 's0:s1',
           'run': 'magnetar-rust-sandbox-20261101b',
           'sandbox': 'sandbox-92d5fe0215eb', 'hostname': platform.node(),
           'branch': git('branch', '--show-current').decode().strip(),
           'incumbent': git('rev-parse', 'HEAD').decode().strip(),
           'inherited_source': SOURCE, 'native_session': session,
           'declared_profile': json.loads((OUT/'canonical/inputs/profile-examples/codex.json').read_text())['model'],
           'actual_model_route': 'UNKNOWN beyond configured Codex subscription model',
           'native_action': 'functions.exec -> exec_command in current sandbox',
           'canonical_bytes': hashes, 'security_bits': 0,
           'failed_routes': [{'argv': ['rustc','--version'], 'exit':127,
                              'error':'/bin/bash: line 1: rustc: command not found',
                              'next':'install local pinned rustup 1.90.0'},
                             {'tool':'knowledge_read', 'args':[{'pageId':'inputs-commission'},
                              {'pageId':'inputs-previous'}, {'pageId':'inputs-claims'},
                              {'pageId':'magnetar-rust-sandbox-work-prover-rate-b-virtual'}],
                              'error':'no response before interrupted orchestration cell 4',
                              'next':'read actual mounts at /home/agent; retry publication separately'}]}
(OUT/'identity.json').write_text(json.dumps(receipt, indent=2)+'\n')
for rel in ['crates/mprove/src/virtual_discharge.rs','crates/mprove/src/virtual_pullback.rs',
            'crates/mprove/src/memwire256.rs','crates/mprove/src/memwire_stages256.rs',
            'crates/mprove/examples/virtual-consumer-probe.rs',
            'crates/mprove/examples/virtual-trace-probe.rs',
            'crates/mprove/examples/virtual-vs-probe.rs']:
    target = ROOT / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(git('show', SOURCE+':'+rel))
lib = ROOT/'crates/mprove/src/lib.rs'
text = lib.read_text()
for mod in ['virtual_discharge','virtual_pullback']:
    if f'pub mod {mod};' not in text:
        text += f'\npub mod {mod};\n'
lib.write_text(text)
(OUT/'c3-original.sha256').write_text(hashlib.sha256((ROOT/'crates/mprove/src/c3.rs').read_bytes()).hexdigest()+'\n')
print('RECOVERED inherited consumer source; C3 unchanged; security_bits=0')
