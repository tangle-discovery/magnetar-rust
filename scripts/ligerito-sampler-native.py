#!/usr/bin/env python3
"""Native sampler compatibility and C3 rejection checks; no security-bit verdict."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--control-bin', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--worker', default='UNKNOWN', help='actual Runtime actor for this execution')
    ap.add_argument('--sandbox', default='UNKNOWN', help='platform-confirmed sandbox for this execution')
    args = ap.parse_args()
    repo, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(range(32)))
    guest = repo / 'guests/scale/bin/fibonacci-scale.e12.elf'
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    receipt = dict(source=subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip(),
                   sandbox=args.sandbox, worker=args.worker,
                   hostname=platform.node(), guest_sha256=sha(guest), seed_sha256=sha(seed),
                   checks=[], arms={}, composed_security='UNKNOWN')

    def save():
        (out / 'native-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')

    def run(name, argv, accepts=True):
        argv = list(map(str, argv))
        start = time.perf_counter()
        with (out / (name + '.log')).open('w') as log:
            p = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, timeout=300,
                               env={**os.environ, 'MAGNETAR_THREADS': '2'})
        receipt['checks'].append(dict(name=name, argv=argv, exit=p.returncode,
                                      elapsed_s=time.perf_counter() - start))
        save()
        assert (p.returncode == 0) == accepts, name

    for arm, bins in [('control', args.control_bin.resolve()), ('patched', repo / 'target/release')]:
        dest = out / arm
        dest.mkdir(exist_ok=True)
        vk, proof, public = [dest / s for s in ['vk.bin', 'proof.bin', 'public.json']]
        receipt['arms'][arm] = dict(binary_sha256={b: sha(bins / b) for b in
            ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']})
        run(arm + '-preprocess', [bins / 'magnetar-preprocess', '--program', guest, '--vk', vk])
        run(arm + '-prove', [bins / 'magnetar-prove', '--program', guest, '--input', seed,
                             '--cycles', '4096', '--proof', proof, '--public', public])
        run(arm + '-verify', [bins / 'magnetar-verify', '--vk', vk, '--cycles', '4096',
                              '--proof', proof, '--public', public])
        receipt['arms'][arm].update(proof_bytes=proof.stat().st_size, proof_sha256=sha(proof),
                                    vk_sha256=sha(vk), public_sha256=sha(public),
                                    log_trace=int.from_bytes(proof.read_bytes()[8:12], 'little'))
        save()
    for name in ['vk.bin', 'proof.bin', 'public.json']:
        assert (out / 'control' / name).read_bytes() == (out / 'patched' / name).read_bytes(), name
    receipt['legacy_native_byte_identity'] = True
    dest = out / 'patched'
    vk, proof, public = [dest / s for s in ['vk.bin', 'proof.bin', 'public.json']]
    verifier = repo / 'target/release/magnetar-verify'
    def verify(name, proof_arg=proof, public_arg=public, vk_arg=vk):
        run(name, [verifier, '--vk', vk_arg, '--cycles', '4096', '--proof', proof_arg,
                   '--public', public_arg], accepts=False)
    for i, pos in enumerate([0, len(proof.read_bytes()) // 2, len(proof.read_bytes()) - 1]):
        data = bytearray(proof.read_bytes())
        data[pos] ^= 1
        bad = dest / ('flip-' + str(i) + '.bin')
        bad.write_bytes(data)
        verify('byteflip-' + str(i), proof_arg=bad)
    data = json.loads(public.read_text())
    output = bytearray.fromhex(data['output'])
    assert output
    output[0] ^= 1
    data['output'] = output.hex()
    wrong = dest / 'wrong-output.json'
    wrong.write_text(json.dumps(data))
    verify('wrong-output', public_arg=wrong)
    vk2 = dest / 'vk-other.bin'
    run('cross-preprocess', [repo / 'target/release/magnetar-preprocess', '--program',
                              repo / 'guests/hot-cell-increment.elf', '--vk', vk2])
    verify('cross-key', vk_arg=vk2)
    save()
    print('NATIVE_LEGACY_BYTE_IDENTITY_OK HONEST_OK REJECTION_5_OK fullsecurity=UNKNOWN')


if __name__ == '__main__':
    main()
