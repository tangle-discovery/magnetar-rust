#!/usr/bin/env python3
"""Compile the independent Shout contract instrument against this checkout.

Run from any directory: python3 repo/artifacts/proof-size-d/shout/run.py
The workspace must already pass cargo build --release --offline --locked.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    env = dict(os.environ)
    env['RUSTC_WRAPPER'] = ''  # sandbox default refers to absent sccache
    rustc = shutil.which('rustc') or '/opt/cache/cargo/bin/rustc'
    target = Path(env.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
    argv = [rustc, '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
            '-L', 'dependency=' + str(target / 'release/deps')]
    for name in ['mprove', 'mfield', 'mhash', 'mpoly', 'mspartan', 'marith', 'mvm', 'mpcs', 'msumcheck']:
        argv += ['--extern', name + '=' + str(target / ('release/lib' + name + '.rlib'))]
    argv += [str(HERE / 'contract.rs'), '-o', str(HERE / 'contract')]
    commands = []
    for name, cmd in [('compile', argv), ('contract', [str(HERE / 'contract')])]:
        started = time.monotonic()
        proc = subprocess.run(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (HERE / (name + '.log')).write_bytes(proc.stdout)
        commands.append({'argv': cmd, 'exit': proc.returncode, 'elapsed_s': time.monotonic()-started})
        if proc.returncode:
            print(proc.stdout.decode(errors='replace'))
            raise SystemExit(proc.returncode)
    report = (HERE / 'contract.log').read_text()
    required = ['LOCAL_EXACT_ONE_PASS honest=16 reject=48', 'COMMON_PCS_HONEST_PASS',
                'COMMON_PCS_REJECT changed_consumer_value', 'COMMON_PCS_REJECT changed_consumer_point',
                'COMMON_PCS_REJECT changed_consumer_code', 'ROM_PCS_REJECT changed_lookup_value changed_preprocessed_table',
                'DIAGNOSTIC_VIRTUAL_BRIDGE_PASS honest=accept recomputed_false_endpoint=reject production_integration=no',
                'SHOUT_D_COMPOSITION_CONTRACT_PASS']
    assert all(x in report for x in required)
    # Output calibration: incomplete or verdict-only transcripts earn no receipt.
    assert not all(x in 'SHOUT_D_COMPOSITION_CONTRACT_PASS\n' for x in required)
    assert not all(x in report.replace(required[1], '') for x in required)
    files = ['contract.rs', 'endpoint_bridge.rs', 'run.py', 'contract', 'contract.log', 'compile.log']
    source = ['crates/mprove/src/shout_stage.rs', 'crates/mprove/src/memstages.rs',
              'crates/mprove/src/pcs.rs', 'crates/mprove/src/c3.rs',
              'crates/mprove/src/protocol3.rs', 'crates/mspartan/src/virtual.rs',
              'crates/marith/src/layout.rs', 'crates/mhash/src/transcript.rs',
              'crates/msumcheck/src/compact.rs', 'crates/mfield/src/tower256.rs']
    receipt = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
               'nativeSandboxID': 'sandbox-fe6434786a4f', 'platform': platform.platform(),
               'compiler': subprocess.check_output([rustc, '-Vv'], text=True),
               'commands': commands, 'files': {f: sha(HERE/f) for f in files},
               'production_sources': {f: sha(ROOT/f) for f in source},
               'libraries': {n: sha(target/('release/lib'+n+'.rlib')) for n in ['mprove','mfield','mhash','mpoly','mspartan','marith','mvm','mpcs','msumcheck']},
               'workload': 'synthetic Boolean Shout: lt1/la2,width2 exhaustive masks; common PCS lt1/la2,width218,28 committed segments plus OHF; diagnostic uncommitted Fetch endpoint bridge',
               'seed': 'transcript domains shout-d-local-0..3 and shout-d-common-pcs-contract; deterministic tables in contract.rs',
               'ELF': 'none: synthetic algebra contract; separate native current-binding receipt uses fibonacci.elf',
               'cycles': 'two synthetic Boolean cycle rows; no retired RV64I instruction claim',
               'security': 'established full system 0, target120; diagnostic bridge not integrated in C3',
               'cpuinfo': Path('/proc/cpuinfo').read_text().split('\n\n')[0],
               'quota': {p: Path(p).read_text() for p in ['/sys/fs/cgroup/cpu.max','/sys/fs/cgroup/memory.max','/sys/fs/cgroup/cpuset.cpus.effective'] if Path(p).exists()}}
    (HERE/'receipt.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print(report, end='')
    print('SHOUT_D_RECEIPT_PASS')


if __name__ == '__main__':
    main()
