#!/usr/bin/env python3
"""Current-source genuine-trace ladder; resumable, no implicit e20 proving.

Proof creation runs once per rung; verifier metrics are one warmup and three
new native processes on the SAME proof. An additional native repeat=4 call
records warm in-process wall times, with process CPU/RSS kept separately.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

from jail import restrict

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / 'target/release'
SEED = HERE / 'seed.bin'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def measure(label, argv, folder, *, cwd=ROOT, jailed=False, repeats=1, expected=0):
    argv = list(map(str, argv))
    environment = os.environ.copy()
    environment.update(MAGNETAR_THREADS='6', MAGNETAR_VERIFY_REPEAT=str(repeats))
    environment.pop('MAGNETAR_TIMING', None)
    forbidden = [ROOT / 'Cargo.toml'] + list((ROOT / 'guests').glob('*.elf'))
    forbidden += list((ROOT / 'guests/scale/bin').glob('*.elf'))
    before = {f: Path('/sys/fs/cgroup', f).read_text() for f in ['cpu.stat', 'cpu.pressure']}
    start = time.monotonic_ns()
    with (folder / (label + '.log')).open('w') as log:
        proc = subprocess.Popen(argv, cwd=cwd, env=environment, stdout=log,
            stderr=subprocess.STDOUT,
            preexec_fn=(lambda: restrict(cwd, forbidden)) if jailed else None)
        _, status, ru = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
    elapsed = (time.monotonic_ns() - start) / 1e9
    receipt = dict(label=label, argv=argv, cwd=str(cwd), exit=proc.returncode,
        wall_seconds=elapsed, cpu_user_seconds=ru.ru_utime, cpu_system_seconds=ru.ru_stime,
        cpu_seconds=ru.ru_utime + ru.ru_stime, maxrss_bytes=ru.ru_maxrss * 1024,
        voluntary_switches=ru.ru_nvcsw, involuntary_switches=ru.ru_nivcsw,
        jail='Landlock read/execute allowlist; every source/guest open checked EACCES' if jailed else None,
        cgroup_before=before,
        cgroup_after={f: Path('/sys/fs/cgroup', f).read_text() for f in before})
    with (folder / 'commands.jsonl').open('a') as stream:
        stream.write(json.dumps(receipt) + '\n')
    write(folder / (label + '.json'), receipt)
    if expected == 0:
        assert proc.returncode == 0, receipt
    else:
        assert proc.returncode > 0, receipt
        assert 'REJECT' in (folder / (label + '.log')).read_text(), receipt
    return receipt


def compile_trace():
    argv = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
            '-L', 'dependency=' + str(BIN / 'deps')]
    for name in ['mprove', 'mvm']:
        argv += ['--extern', name + '=' + str(BIN / ('lib' + name + '.rlib'))]
    argv += [HERE / 'trace.rs', '-o', HERE / 'trace']
    measure('compile-trace', argv, HERE)


def run_rung(k, reuse=None):
    out = HERE / ('e' + str(k))
    out.mkdir(exist_ok=True)
    elf = ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf'
    requested = 1 << k
    measure('trace', [HERE / 'trace', elf, SEED, requested], out)
    trace = json.loads((out / 'trace.log').read_text())
    if not (out / 'proof.bin').exists():
        if reuse:
            for name in ['proof.bin', 'public.json', 'vk.bin']:
                shutil.copyfile(reuse / name, out / name)
            write(out / 'reused.json', dict(source=str(reuse),
                  expected_source=json.loads((HERE / 'identity.json').read_text())['source_commit'],
                  expected_elf=sha(elf), expected_seed=SEED.read_bytes().hex()))
        else:
            assert k != 20, 'e20 creation requires settled external owner; use --reuse20'
            measure('preprocess', [BIN / 'magnetar-preprocess', '--program', elf,
                    '--vk', out / 'vk.bin'], out)
            measure('prove', [BIN / 'magnetar-prove', '--program', elf, '--input', SEED,
                    '--cycles', requested, '--proof', out / 'proof.bin',
                    '--public', out / 'public.json'], out)
    public = json.loads((out / 'public.json').read_text())
    assert public['input'] == SEED.read_bytes().hex()
    assert public['output'] == trace['output_hex']
    jail = out / 'jail'
    jail.mkdir(exist_ok=True)
    for name in ['proof.bin', 'public.json', 'vk.bin']:
        shutil.copyfile(out / name, jail / name)
    shutil.copyfile(BIN / 'magnetar-verify', jail / 'magnetar-verify')
    (jail / 'magnetar-verify').chmod(0o755)
    assert sha(jail / 'magnetar-verify') == sha(BIN / 'magnetar-verify')
    assert (out / 'vk.bin').stat().st_size <= 4096

    def verify(label, *, proof='proof.bin', instance='public.json', key='vk.bin',
               cycles=requested, expected=0, repeats=1):
        return measure(label, [jail / 'magnetar-verify', '--vk', key, '--cycles', cycles,
                '--proof', proof, '--public', instance], out, cwd=jail, jailed=True,
                expected=expected, repeats=repeats)

    verify('honest-warmup')
    trials = [verify(f'honest-trial-{i}') for i in range(1, 4)]
    warm = verify('honest-inprocess', repeats=4)
    warm_times = [float(x) for x in re.findall(r'run \d/4 ([0-9.]+) ms ACCEPT',
                                             (out / 'honest-inprocess.log').read_text())]
    assert len(warm_times) == 4
    proof = bytearray((jail / 'proof.bin').read_bytes())
    proof[len(proof) // 2] ^= 1
    (jail / 'modified.proof').write_bytes(proof)
    rejects = [verify('reject-proof', proof='modified.proof', expected=1)]
    for field in ['input', 'output', 'program']:
        wrong = public.copy()
        value = wrong[field]
        wrong[field] = ('0' if value[0] != '0' else '1') + value[1:]
        write(jail / ('wrong-' + field + '.json'), wrong)
        rejects.append(verify('reject-' + field, instance='wrong-' + field + '.json', expected=1))
    measure('other-key', [BIN / 'magnetar-preprocess', '--program',
            ROOT / 'guests/hot-cell-increment.elf', '--vk', jail / 'other.vk'], out)
    assert (jail / 'other.vk').read_bytes() != (jail / 'vk.bin').read_bytes()
    rejects.append(verify('reject-key', key='other.vk', expected=1))
    rejects.append(verify('reject-request', cycles=requested + 1, expected=1))
    medians = {field: statistics.median([t[field] for t in trials])
               for field in ['wall_seconds', 'cpu_seconds', 'maxrss_bytes']}
    result = dict(point=k, trace=trace, proof_bytes=(out / 'proof.bin').stat().st_size,
        vk_bytes=(out / 'vk.bin').stat().st_size, honest='ACCEPT', rejection='REJECT_ALL_SIX',
        medians=medians, warm_inprocess_wall_ms=warm_times,
        warm_inprocess_median3_ms=statistics.median(warm_times[1:]),
        source_commit=json.loads((HERE / 'identity.json').read_text())['source_commit'],
        hashes={str(p.relative_to(ROOT)): sha(p) for p in [elf, SEED, out / 'proof.bin',
            out / 'public.json', out / 'vk.bin', BIN / 'magnetar-prove', BIN / 'magnetar-verify',
            BIN / 'magnetar-preprocess', HERE / 'trace.rs', HERE / 'run.py', HERE / 'jail.py']})
    write(out / 'result.json', result)
    print(f'LADDER_RUNG_PASS e{k} retired={trace["retired"]}; T={trace["T"]}; '
          f'halted_rows={trace["halted_rows"]}; honest=ACCEPT; rejection=REJECT_ALL_SIX', flush=True)


def summary():
    results = [json.loads(p.read_text()) for p in sorted(HERE.glob('e*/result.json'))]
    result = dict(rungs=results, status='UNKNOWN', explanation=
        'Current-source true-trace verifier growth: UNKNOWN until both honest and rejection receipts complete.')
    if len(results) == 5 and [r['point'] for r in results] == [12, 14, 16, 18, 20]:
        low, high = results[0], results[-1]
        growth = {key: high['medians'][key] / low['medians'][key]
                  for key in ['wall_seconds', 'cpu_seconds', 'maxrss_bytes']}
        growth['warm_inprocess_wall'] = high['warm_inprocess_median3_ms'] / low['warm_inprocess_median3_ms']
        growth['committed_trace'] = high['trace']['T'] / low['trace']['T']
        growth['retired_instructions'] = high['trace']['retired'] / low['trace']['retired']
        growth['active_rows'] = high['trace']['active_rows'] / low['trace']['active_rows']
        growth['proof_per_4x'] = [b['proof_bytes'] / a['proof_bytes'] for a,b in zip(results, results[1:])]
        result.update(growth=growth, status='CHECKED_BUCKET_LADDER' if
            growth['wall_seconds'] <= 8 and all(x <= 2 for x in growth['proof_per_4x']) else 'FAIL')
        result['explanation'] = ('Ratios bind to committed T and disclosed occupancy; exact256x retired '
                                 'or active execution claim remains UNKNOWN unless measured ratio is256.')
    write(HERE / 'summary.json', result)
    print('LADDER_SUMMARY ' + result['status'], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--points', type=int, nargs='*', default=[12, 14, 16, 18])
    parser.add_argument('--reuse20', type=Path)
    parser.add_argument('--summary-only', action='store_true')
    args = parser.parse_args()
    if not args.summary_only:
        compile_trace()
        for k in args.points:
            assert k in [12, 14, 16, 18, 20]
            run_rung(k, args.reuse20.resolve() if k == 20 and args.reuse20 else None)
    summary()


if __name__ == '__main__':
    main()
