#!/usr/bin/env python3
"""Local native public-instance, exact-input and canonical-wire controls."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--phase', choices=['before', 'after'], required=True)
    a = p.parse_args()
    root = Path(__file__).resolve().parents[3]
    dest = a.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    bins = root / 'target/release'
    guest = root / 'guests/fibonacci.elf'
    seed = bytes(range(32))
    (dest / 'input.bin').write_bytes(seed)
    rows = []

    def run(label, argv, accept):
        start = time.monotonic()
        cmd = [str(x) for x in argv]
        result = subprocess.run(cmd, cwd=dest, capture_output=True, text=True)
        (dest / (label + '.log')).write_text(result.stdout + result.stderr)
        row = dict(label=label, argv=cmd, cwd=str(dest), exit=result.returncode,
                   expected_accept=accept, matched=(result.returncode == 0 if accept else result.returncode > 0),
                   wall_seconds=time.monotonic() - start)
        rows.append(row)
        print(label, 'exit=' + str(result.returncode), 'matched=' + str(row['matched']), flush=True)
        return result

    def prove(label, inp):
        return run(label, [bins / 'magnetar-prove', '--program', guest,
                   '--input', inp, '--cycles', '4096', '--proof', dest / (label + '.proof'),
                   '--public', dest / (label + '.json')], label == 'honest-prove')

    run('preprocess', [bins / 'magnetar-preprocess', '--program', guest, '--vk', dest / 'vk.bin'], True)
    prove('honest-prove', dest / 'input.bin')
    public = json.loads((dest / 'honest-prove.json').read_text())
    # Independently compute the commissioned Fibonacci output from the exact seed.
    x, y = int.from_bytes(seed[8:16], 'little'), int.from_bytes(seed[16:24], 'little')
    for _ in range(16 + (seed[0] & 31)):
        x, y = y, (x + y) % (1 << 64)
    assert public['input'] == seed.hex() and public['output'] == x.to_bytes(8, 'little').hex()
    assert (dest / 'vk.bin').stat().st_size <= 4096

    def verify(label, text=None, accept=False, vk='vk.bin', proof='honest-prove.proof', cycles=4096):
        pub = dest / (label + '.json')
        pub.write_text(json.dumps(public) if text is None else text)
        return run(label, [bins / 'magnetar-verify', '--vk', dest / vk, '--cycles', str(cycles),
                          '--proof', dest / proof, '--public', pub], accept)

    normal = json.dumps(public)
    verify('honest-verify', accept=True)
    verify('compact-valid', json.dumps(public, separators=(',', ':')), True)
    verify('reordered-valid', json.dumps(dict(reversed(list(public.items()))), indent=2), True)
    verify('extra-valid', normal[:-1] + ', "metadata": {"cases": [1, true, null, "\\u2603"]}}', True)
    verify('escaped-key-valid', normal.replace('"input"', '"\\u0069nput"'), True)
    verify('no-object', normal[1:-1])
    verify('trailing-junk', normal + ' not-json')
    verify('second-object', normal + normal)
    for field in ['input', 'output', 'program']:
        changed = dict(public)
        changed[field] = ('1' if public[field][0] != '1' else '2') + public[field][1:]
        verify('wrong-' + field, json.dumps(changed))
        duplicate = normal[:-1] + ', ' + json.dumps(field) + ': ' + json.dumps(changed[field]) + '}'
        assert json.loads(duplicate)[field] != public[field]
        verify('duplicate-' + field, duplicate)
    verify('duplicate-escaped-input', normal[:-1] + ', "\\u0069nput": "' + 'ff' * 32 + '"}')
    verify('trailing-comma', normal[:-1] + ',}')
    for n in [0, 1, 31, 33]:
        inp = dest / f'input-{n}.bin'
        inp.write_bytes(bytes(n))
        prove('input-length-' + str(n), inp)
    for cycles in [0, 4095, 4097]:
        verify('cycles-' + str(cycles), cycles=cycles)
    run('other-key', [bins / 'magnetar-preprocess', '--program', root / 'guests/stream-copy.elf',
                      '--vk', dest / 'other.vk'], True)
    verify('cross-key', vk='other.vk')
    proof = (dest / 'honest-prove.proof').read_bytes()
    for label, data in [('proof-trailing', proof + b'\0'), ('proof-truncated', proof[:-1]),
                        ('proof-version', proof[:4] + (0xffffffff).to_bytes(4, 'little') + proof[8:]),
                        ('proof-section-length', proof[:16] + b'\xff' * 4 + proof[20:])]:
        (dest / (label + '.proof')).write_bytes(data)
        verify(label, proof=label + '.proof')
    key = (dest / 'vk.bin').read_bytes()
    for label, data in [('vk-trailing', key + b'\0'), ('vk-truncated', key[:-1]),
                        ('vk-flags', key[:10] + b'\x80' + key[11:])]:
        (dest / (label + '.bin')).write_bytes(data)
        verify(label, vk=label + '.bin')
    receipt = dict(phase=a.phase, source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
                   source_status=subprocess.check_output(['git', 'status', '--short'], cwd=root, text=True),
                   seed_hex=seed.hex(), uname=platform.uname()._asdict(), cases=rows,
                   binary_hashes={n: digest(bins / n) for n in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']},
                   guest_hashes={n: digest(root / 'guests' / (n + '.elf')) for n in ['fibonacci', 'stream-copy']},
                   source_hashes={n: digest(root / n) for n in ['crates/mprove/src/wire.rs', 'crates/mprove/src/c3.rs',
                       'crates/mprove/src/lib.rs', 'crates/mprove/src/public_json.rs',
                       'crates/mprove/src/bin/magnetar-prove.rs', 'crates/mprove/src/bin/magnetar-verify.rs'] if (root / n).exists()},
                   driver_sha256=digest(Path(__file__)),
                   hashes={str(x.relative_to(dest)): digest(x) for x in dest.iterdir() if x.is_file()},
                   scope='Local defensive native controls; program absent from cwd; no OS jail or hidden acceptance claim')
    for name, path in [('cpuinfo', '/proc/cpuinfo'), ('cpu_max', '/sys/fs/cgroup/cpu.max'),
                       ('memory_max', '/sys/fs/cgroup/memory.max'), ('cpuset', '/sys/fs/cgroup/cpuset.cpus.effective')]:
        receipt[name] = Path(path).read_text()
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    misses = [r['label'] for r in rows if not r['matched']]
    print('NATIVE_PUBLIC_CONTROLS', len(rows), 'MISMATCHES', len(misses), ','.join(misses), flush=True)
    if a.phase == 'after':
        assert not misses, misses
        print('CURRENT_NATIVE_PUBLIC_BINDING_PASS', flush=True)


if __name__ == '__main__':
    main()
