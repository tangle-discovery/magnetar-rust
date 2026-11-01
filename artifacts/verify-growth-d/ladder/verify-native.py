#!/usr/bin/env python3
"""Verifier-only rerun, with a tiny native Landlock launcher and wait4 accounting.

Each proof has one excluded native process warmup and three timed native trials.
Warm in-process compute wall times are supplementary and have no per-call CPU
or RSS claim. Whole-process CPU/RSS includes the native launcher and verifier.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import statistics
import subprocess
from run import HERE, ROOT, BIN, SEED, measure, sha, write


def run(k):
    rung = HERE / f'e{k}'
    out = rung / 'native'
    out.mkdir(exist_ok=True)
    jail = out / 'jail'
    jail.mkdir(exist_ok=True)
    elf = ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf'
    for name in ['proof.bin', 'public.json', 'vk.bin']:
        shutil.copyfile(rung / name, jail / name)
    shutil.copyfile(BIN / 'magnetar-verify', jail / 'magnetar-verify')
    (jail / 'magnetar-verify').chmod(0o755)
    requested = 1 << k
    public = json.loads((rung / 'public.json').read_text())
    assert public['input'] == SEED.read_bytes().hex()
    assert public['program'] == sha(elf)

    def verify(label, *, key='vk.bin', proof='proof.bin', instance='public.json', cycles=requested,
               expected=0, repeats=1):
        receipt = measure(label, [HERE / 'jail-native', jail, elf, ROOT / 'Cargo.toml',
            jail / 'magnetar-verify', '--vk', key, '--cycles', cycles, '--proof', proof,
            '--public', instance], out, cwd=jail, repeats=repeats, expected=expected)
        assert 'LANDLOCK_ABI=4; guest=EACCES; source=EACCES' in (out / (label + '.log')).read_text()
        return receipt

    verify('honest-warmup')
    trials = [verify(f'honest-trial-{i}') for i in range(1, 4)]
    verify('honest-inprocess', repeats=4)
    warm = [float(x) for x in re.findall(r'run \d/4 ([0-9.]+) ms ACCEPT',
                                        (out / 'honest-inprocess.log').read_text())]
    assert len(warm) == 4
    proof = bytearray((rung / 'proof.bin').read_bytes())
    proof[len(proof) // 2] ^= 1
    (jail / 'modified.proof').write_bytes(proof)
    rejects = [verify('reject-proof', proof='modified.proof', expected=1)]
    for field in ['program', 'input', 'output']:
        wrong = public.copy()
        value = wrong[field]
        wrong[field] = ('0' if value[0] != '0' else '1') + value[1:]
        write(jail / ('wrong-' + field + '.json'), wrong)
        rejects.append(verify('reject-' + field, instance='wrong-' + field + '.json', expected=1))
    measure('other-key', [BIN / 'magnetar-preprocess', '--program', ROOT / 'guests/hot-cell-increment.elf',
            '--vk', jail / 'other.vk'], out)
    rejects.append(verify('reject-key', key='other.vk', expected=1))
    rejects.append(verify('reject-request', cycles=requested + 1, expected=1))
    assert (rung / 'vk.bin').stat().st_size <= 4096
    trace = json.loads((rung / 'trace.log').read_text())
    assert trace['output_hex'] == public['output']
    paths = [HERE / 'identity.json', HERE / 'verify-native.py', HERE / 'jail.rs', HERE / 'jail-native',
             HERE / 'trace.rs', elf, SEED, BIN / 'magnetar-preprocess', BIN / 'magnetar-prove',
             BIN / 'magnetar-verify', rung / 'vk.bin', rung / 'proof.bin', rung / 'public.json']
    result = dict(point=k, trace=trace, proof_bytes=(rung / 'proof.bin').stat().st_size,
        vk_bytes=(rung / 'vk.bin').stat().st_size, honest='ACCEPT', rejection='REJECT_ALL_SIX',
        median3={f: statistics.median(t[f] for t in trials)
                 for f in ['wall_seconds', 'cpu_seconds', 'maxrss_bytes']},
        warm_inprocess_ms=warm, warm_inprocess_median3_ms=statistics.median(warm[1:]),
        accounting='wait4 lifetime wall/CPU/maxRSS of tiny native launcher exec verifier; all trials same proof',
        program_absence='Landlock ABI4 kernel read/execute allowlist; original ELF and source EACCES every trial',
        source_commit=json.loads((HERE / 'identity.json').read_text())['source_commit'],
        hashes={str(p.relative_to(ROOT)): sha(p) for p in paths})
    write(out / 'result.json', result)
    print(f'NATIVE_LADDER_RUNG_PASS e{k} proof={result["proof_bytes"]} '
          f'wall={result["median3"]["wall_seconds"]} cpu={result["median3"]["cpu_seconds"]} '
          f'rss={result["median3"]["maxrss_bytes"]}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--points', type=int, nargs='+', default=[12, 14, 16, 18])
    args = parser.parse_args()
    for k in args.points:
        assert k in [12, 14, 16, 18, 20]
        run(k)


if __name__ == '__main__':
    main()
