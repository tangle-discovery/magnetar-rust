---
kind: evidence
---
# artifacts/prover-rate/d/virtual/engine-s6/paired-vs.py

Source `84ce12f0`; sha256 `d08c04a1a4f58ed5a03bd30ed3e966d1fb140be63230931bf6f0984cd27fb532`. This is checked partial source; root retains integration authority.

```python
#!/usr/bin/env python3
"""Serial matched native VS-stage comparison, with proof/claim byte equality."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(a, b):
    for field in ['requested_cycles', 'retired', 'nonhalted_virtual_rows', 'padded_rows',
                  'log_t', 'witness_columns', 'a_rom', 'vs_bytes', 'claim_count']:
        assert a['data'][field] == b['data'][field], field
    assert a['data']['log_t'] == 16
    assert a['data']['rejection_controls'] == b['data']['rejection_controls'] == 4
    for ext in ['.vs.bin', '.claims.bin']:
        assert Path(a['prefix'] + ext).read_bytes() == Path(b['prefix'] + ext).read_bytes(), ext


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--pairs', type=int, default=3)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--candidate', type=Path)
    args = parser.parse_args()
    assert args.pairs > 0
    repo = Path(__file__).resolve().parents[5]
    out = args.out.resolve()
    assert out.is_relative_to(repo / 'artifacts/prover-rate/d/virtual')
    out.mkdir(parents=True, exist_ok=False)
    base = repo / 'artifacts/prover-rate/d/virtual/engine-s6'
    binaries = {
        'baseline': (args.baseline or base / 'bench-baseline').resolve(),
        'candidate': (args.candidate or base / 'bench-candidate').resolve(),
    }
    program = repo / 'guests/scale/bin/fibonacci-scale.e16.elf'
    seed = base / 'input.bin'
    env = os.environ.copy()
    for name in list(env):
        if name.startswith('MAGNETAR_'):
            env.pop(name)
    env['MAGNETAR_THREADS'] = '8'
    observations = []

    def run(name, kind):
        prefix = str(out / name)
        argv = [str(binaries[kind]), str(program), str(seed), '65536', prefix]
        started = time.monotonic()
        with (out / (name + '.log')).open('w') as log:
            proc = subprocess.Popen(argv, cwd=repo, env=env, stdout=log, stderr=subprocess.STDOUT)
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        row = {'name': name, 'kind': kind, 'prefix': prefix, 'argv': argv, 'exit': proc.returncode,
               'process_wall_seconds': time.monotonic() - started, 'process_user_seconds': usage.ru_utime,
               'process_system_seconds': usage.ru_stime, 'process_peak_rss_kib': usage.ru_maxrss}
        observations.append(row)
        (out / 'commands.json').write_text(json.dumps(observations, indent=2) + '\n')
        assert proc.returncode == 0, row
        row['data'] = json.loads(Path(prefix + '.json').read_text())
        assert 0 < row['data']['prove_vs_seconds'] < row['process_wall_seconds']
        row['vs_sha256'] = sha(Path(prefix + '.vs.bin'))
        row['claims_sha256'] = sha(Path(prefix + '.claims.bin'))
        return row

    warm = [run('warm-baseline', 'baseline'), run('warm-candidate', 'candidate')]
    compare(*warm)
    pairs = []
    for i in range(args.pairs):
        order = ['baseline', 'candidate'] if i % 2 == 0 else ['candidate', 'baseline']
        result = {kind: run(str(i) + '-' + kind, kind) for kind in order}
        compare(result['baseline'], result['candidate'])
        pairs.append(result)
    b = statistics.median(p['baseline']['data']['prove_vs_seconds'] for p in pairs)
    c = statistics.median(p['candidate']['data']['prove_vs_seconds'] for p in pairs)
    # Degraded measurement/control: a claimed shape mismatch must be refused.
    bad = dict(warm[1], data=dict(warm[1]['data'], log_t=15))
    try:
        compare(warm[0], bad)
    except AssertionError:
        canary = True
    else:
        raise AssertionError('comparison calibration accepted mismatched geometry')
    report = {'native_hostname': platform.node(), 'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
              'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(), 'threads': 8,
              'program': str(program), 'program_sha256': sha(program), 'input_sha256': sha(seed),
              'binary_sha256': {k: sha(binaries[k]) for k in ['baseline', 'candidate']},
              'source_sha256': {str(p.relative_to(repo)): sha(p) for p in sorted((repo / 'crates/mspartan/src').glob('*.rs'))},
              'source_parent': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
              'source_diff_sha256': hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD'], cwd=repo)).hexdigest(),
              'warmups': warm, 'pairs': pairs, 'baseline_median_vs_seconds': b,
              'candidate_median_vs_seconds': c, 'local_vs_ratio': b / c, 'geometry_canary_rejected': canary,
              'scope': 'same-host uninstrumented native VS wall only; process CPU/RSS includes build and rejection checks; no full-prover/paper-rate/independent speedup claim; fullbits0'}
    (out / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    print('MATCHED_VS_BYTES_AND_CLAIMS_PASS pairs=' + str(args.pairs))
    print('LOCAL_VS_DIAGNOSTIC baseline_median=' + str(b) + ' candidate_median=' + str(c) + ' ratio=' + str(b / c))


if __name__ == '__main__':
    main()
```
