#!/usr/bin/env python3
"""Real jailed CLI honesty, corruption and codec-calibration receipts.

Usage: proof-size-native-probes.py REPO PROOF VK PUBLIC CYCLES OTHER_ELF OUT
Does not submit an official gate and does not certify soundness.
"""
import hashlib
import json
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if len(sys.argv) != 8:
        raise SystemExit(__doc__)
    repo, proof, vk, public = map(lambda x: pathlib.Path(x).resolve(), sys.argv[1:5])
    cycles = int(sys.argv[5])
    other, out = map(lambda x: pathlib.Path(x).resolve(), sys.argv[6:])
    binary = repo/'target/release/magnetar-verify'
    inspector = repo/'target/release/magnetar-proof-anatomy'
    result = dict(scope='native CLI probes; official gate and composed security separate',
                  proof_sha256=digest(proof), proof_bytes=proof.stat().st_size,
                  vk_sha256=digest(vk), vk_bytes=vk.stat().st_size,
                  public_sha256=digest(public), requested_cycles=cycles,
                  binaries={p.name:digest(p) for p in (binary, inspector)}, probes=[])
    if result['vk_bytes'] > 4096:
        raise ValueError('vk exceeds 4096 bytes')
    with tempfile.TemporaryDirectory(prefix='magnetar-size-jail-') as tmp:
        jail = pathlib.Path(tmp)
        for src, name in ((proof, 'proof.bin'), (vk, 'vk.bin'), (public, 'public.json')):
            shutil.copyfile(src, jail/name)
        # No ELF is placed in the verifier's cwd.
        def check(label, p='proof.bin', k='vk.bin', pub='public.json', accept=False):
            argv = [str(binary), '--vk', k, '--cycles', str(cycles), '--proof', p, '--public', pub]
            start = time.perf_counter_ns()
            run = subprocess.run(argv, cwd=jail, capture_output=True, timeout=180)
            elapsed = (time.perf_counter_ns()-start)/1e6
            row = dict(probe=label, argv=argv, exit=run.returncode, wall_ms=elapsed,
                       stdout=run.stdout.decode(errors='replace'), stderr=run.stderr.decode(errors='replace'))
            result['probes'].append(row)
            if (run.returncode == 0) != accept:
                raise ValueError(f'unexpected verifier decision: {label}: {row}')
            if not accept and run.returncode != 1:
                raise ValueError(f'not a clean rejection: {label}: {row}')
            return elapsed
        check('honest_warmup', accept=True)
        result['verify_wall_ms_runs'] = [check(f'honest_{i}', accept=True) for i in range(5)]
        result['verify_wall_ms_median'] = statistics.median(result['verify_wall_ms_runs'])
        data = proof.read_bytes()
        positions = sorted({int(i*(len(data)-1)/16) for i in range(17)})
        for pos in positions:
            bad = bytearray(data)
            bad[pos] ^= 1
            (jail/'bad.bin').write_bytes(bad)
            check(f'byteflip_{pos}', p='bad.bin')
        for n in (0, 15, 16, len(data)//2, len(data)-1):
            (jail/'bad.bin').write_bytes(data[:n])
            check(f'truncated_{n}', p='bad.bin')
        (jail/'bad.bin').write_bytes(data+b'\0')
        check('trailing_byte', p='bad.bin')
        bad_public = json.loads(public.read_text())
        output = bytearray.fromhex(bad_public['output'])
        if output:
            output[0] ^= 1
        else:
            output.append(1)
        bad_public['output'] = output.hex()
        # Keep the delivered JSON parser's exact whitespace format.
        (jail/'bad-public.json').write_text(json.dumps(bad_public)+'\n')
        check('wrong_output', pub='bad-public.json')
        prep = [str(repo/'target/release/magnetar-preprocess'), '--program', str(other), '--vk', str(jail/'other-vk.bin')]
        subprocess.run(prep, check=True, capture_output=True, timeout=180)
        result['other_elf_sha256'] = digest(other)
        check('cross_key', k='other-vk.bin')
        # Native inspector must accept the complete real proof and refuse
        # degraded envelopes; its verdict is distinct from verification.
        inspect = [str(inspector), 'proof.bin', 'vk.bin', 'public.json']
        good = subprocess.run(inspect, cwd=jail, capture_output=True, timeout=180)
        if good.returncode != 0:
            raise ValueError(f'inspector rejects honest proof: {good.stderr}')
        result['native_anatomy'] = json.loads(good.stdout)
        degraded = [data[:n] for n in (0, 15, 16, len(data)//2, len(data)-1)]
        degraded += [data+b'\0', data+bytes(4), data[:16]+b'\xff'*4+data[20:]]
        # Nonzero upper half of first embedded Twist element.
        bad = bytearray(data)
        vs_len = int.from_bytes(data[16:20], 'little')
        bad[16+4+vs_len+4+16] ^= 1
        degraded.append(bytes(bad))
        for n, bad in enumerate(degraded):
            (jail/'bad.bin').write_bytes(bad)
            run = subprocess.run([str(inspector), 'bad.bin', 'vk.bin', 'public.json'], cwd=jail, capture_output=True, timeout=180)
            if run.returncode != 1:
                raise ValueError(f'inspector accepted/crashed on degraded input {n}: {run.returncode}')
        result['native_inspector_degraded_rejected'] = len(degraded)
    result['verdict'] = 'NATIVE_PROBES_PASS'
    out.write_text(json.dumps(result, indent=2)+'\n')
    print(f"NATIVE_PROBES_PASS proof_bytes={result['proof_bytes']} vk_bytes={result['vk_bytes']} verify_ms={result['verify_wall_ms_median']:.3f}")


if __name__ == '__main__':
    main()
