#!/usr/bin/env python3
"""Fresh native prove -> MCP1 -> exact legacy bytes -> native verify probes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time
import audit


ROOT = Path(__file__).resolve().parents[3]
ARM = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked_run(argv, dest, label, expected=0, env=None):
    argv = list(map(str, argv))
    start = time.monotonic()
    with (dest/(label+'.stdout')).open('wb') as out, (dest/(label+'.stderr')).open('wb') as err:
        proc = subprocess.Popen(argv, stdout=out, stderr=err, cwd=ROOT, env=env)
        pid, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        assert pid == proc.pid
    receipt = dict(argv=argv, exit=proc.returncode, wall_s=time.monotonic()-start,
                   cpu_user_s=usage.ru_utime, cpu_system_s=usage.ru_stime,
                   maxrss_kib=usage.ru_maxrss,
                   resource_scope='wait4 direct child process, including threads; no stage-local claim')
    (dest/(label+'.receipt.json')).write_text(json.dumps(receipt, indent=2)+'\n')
    if expected == 0:
        assert proc.returncode == 0, f'{label} failed: {(dest/(label+".stderr")).read_text()}'
    else:
        assert proc.returncode > 0, f'{label} must explicitly reject, got {proc.returncode}'
        assert 'REJECT' in (dest/(label+'.stderr')).read_text(), f'{label} lacks rejection message'
    return receipt


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--parser', type=Path, required=True)
    p.add_argument('--trace', type=Path, required=True)
    p.add_argument('--shape', choices=['fib12', 'fib20', 'tape12'], required=True)
    p.add_argument('--attempt', default='1')
    p.add_argument('--seed-hex', help='exact 32-byte seed for matched-input reruns; omitted draws fresh OS randomness')
    a = p.parse_args()
    assert a.attempt.isalnum()
    dest = ARM/'artifacts'/('own-'+a.shape+'-'+a.attempt)
    dest.mkdir(parents=True, exist_ok=False)
    shape, cycles = {'fib12': ('fibonacci-scale.e12.elf', 4096),
                     'fib20': ('fibonacci-scale.e20.elf', 1048576),
                     'tape12': ('tapeflood-scale.e12.elf', 4096)}[a.shape]
    elf = ROOT/'guests/scale/bin'/shape
    seed = bytes.fromhex(a.seed_hex) if a.seed_hex else os.urandom(32)
    assert len(seed) == 32
    (dest/'seed.bin').write_bytes(seed)
    binpath = ROOT/'target/release'
    environment = os.environ.copy()
    environment['MAGNETAR_THREADS'] = '8'
    info = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                runtime_tree=subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip(),
                source_original='a19cd9f', workload=shape, cycles=cycles,
                build_argv=['cargo', 'build', '--release', '--offline', '--locked'],
                build_environment={'RUSTC_WRAPPER': '', 'PATH_prepend': '/home/agent/.cargo/bin'},
                execution_environment={'MAGNETAR_THREADS': '8'},
                seed_hex=seed.hex(), seed_sha256=sha(dest/'seed.bin'), elf_sha256=sha(elf),
                hardware=dict(platform=platform.platform(), machine=platform.machine(),
                              cpu_model=next(x.split(':', 1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),
                              affinity=sorted(os.sched_getaffinity(0)),
                              cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                              memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip()),
                binaries={x: sha(binpath/x) for x in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify', 'rvrun']},
                codec_sha256=sha(ARM/'artifacts/mcp-codec'),
                security=dict(queries=149, rate='1/8', composed_bits='UNKNOWN; inherited K128/order/ROM-QROM gaps unchanged'),
                actual_cost='UNKNOWN', full_gate='UNKNOWN', dispute_c309bb08b9af='OPEN')
    (dest/'binding.json').write_text(json.dumps(info, indent=2)+'\n')
    def run(argv, label, expected=0):
        receipt = checked_run(argv, dest, label, expected, environment)
        if label in ['native-verify', 'decoded-verify']:
            assert 'ACCEPT' in (dest/(label+'.stderr')).read_text(), 'exit zero alone is not acceptance'
        return receipt
    run([binpath/'magnetar-preprocess', '--program', elf, '--vk', dest/'vk.bin'], 'preprocess')
    run([a.trace.resolve(), elf, dest/'seed.bin', str(cycles)], 'trace')
    run([binpath/'rvrun', elf, (dest/'seed.bin').read_bytes().hex(), '--cycles', cycles], 'reference')
    run([binpath/'magnetar-prove', '--program', elf, '--input', dest/'seed.bin', '--cycles', cycles,
         '--proof', dest/'proof.bin', '--public', dest/'public.json'], 'prove')
    def verify(proof=dest/'proof.bin', public=dest/'public.json', vk=dest/'vk.bin'):
        return [binpath/'magnetar-verify', '--vk', vk, '--cycles', cycles, '--proof', proof, '--public', public]
    run(verify(), 'native-verify')
    summary = audit.run(a.parser.resolve(), ARM/'artifacts/mcp-codec', dest/'proof.bin', dest/'vk.bin',
                        dest/'public.json', dest/'codec', True)
    run(verify(proof=dest/'codec/decoded.bin'), 'decoded-verify')
    # Native tamper traverses the complete encode/decode transport too.
    raw = bytearray((dest/'proof.bin').read_bytes()); raw[-1] ^= 1
    (dest/'native-tampered.bin').write_bytes(raw)
    run([ARM/'artifacts/mcp-codec', 'encode', dest/'native-tampered.bin', dest/'codec/plan.txt', dest/'native-tampered.mcp'], 'tamper-encode')
    run([ARM/'artifacts/mcp-codec', 'decode', dest/'native-tampered.mcp', dest/'tamper-decoded.bin'], 'tamper-decode')
    assert (dest/'tamper-decoded.bin').read_bytes() == raw
    run(verify(proof=dest/'tamper-decoded.bin'), 'tamper-reject', 1)
    # Change an inline authentication digest in MCP1, keeping a valid envelope.
    compressed = bytearray((dest/'codec/proof.mcp').read_bytes())
    off = 12
    for block in summary['blocks']:
        if block['mode'] == 3:
            masklen = (block['raw_bytes']//32+7)//8
            compressed[off+10+masklen] ^= 1
            break
        off += 10+block['payload_bytes']
    else:
        raise AssertionError('no common-path block')
    (dest/'digest-tampered.mcp').write_bytes(compressed)
    run([ARM/'artifacts/mcp-codec', 'decode', dest/'digest-tampered.mcp', dest/'digest-tampered.bin'], 'digest-tamper-decode')
    assert (dest/'digest-tampered.bin').read_bytes() != (dest/'proof.bin').read_bytes()
    run(verify(proof=dest/'digest-tampered.bin'), 'digest-tamper-reject', 1)
    instance = json.loads((dest/'public.json').read_text())
    assert instance['input'] == seed.hex() and instance['program']
    out = bytearray.fromhex(instance['output']); assert out; out[0] ^= 1
    instance['output'] = out.hex()
    (dest/'bad-public.json').write_text(json.dumps(instance)+'\n')
    run(verify(public=dest/'bad-public.json', proof=dest/'codec/decoded.bin'), 'wrong-output-reject', 1)
    run([binpath/'magnetar-preprocess', '--program', ROOT/'guests/stream-copy.elf', '--vk', dest/'other-vk.bin'], 'other-preprocess')
    assert (dest/'other-vk.bin').read_bytes() != (dest/'vk.bin').read_bytes()
    run(verify(vk=dest/'other-vk.bin', proof=dest/'codec/decoded.bin'), 'crosskey-reject', 1)
    # Jailed by working directory: verifier receives only public/key/proof paths;
    # absence of program from argv is checked; no stronger filesystem jail claimed.
    trace = json.loads((dest/'trace.stdout').read_text())
    reference = (dest/'reference.stdout').read_text().strip()
    assert reference == json.loads((dest/'public.json').read_text())['output']
    assert trace['padded_T'] == summary['padded_T']
    info.update(proof_sha256=sha(dest/'proof.bin'), proof_bytes=summary['native_bytes'],
                transport_bytes=summary['candidate_transport_bytes'], bytes_saved=summary['bytes_saved'],
                decoded_sha256=sha(dest/'codec/decoded.bin'), trace=trace,
                independent_reference='UNKNOWN; native rvrun is same-code reference only',
                checked='exact-byte-roundtrip; Python/Rust codec equality; native honest and tamper/digest/output/crosskey rejection')
    (dest/'binding.json').write_text(json.dumps(info, indent=2)+'\n')
    print(f'FRESH_PIPELINE_PASS {a.shape} native={summary["native_bytes"]} transport={summary["candidate_transport_bytes"]} saved={summary["bytes_saved"]}')


if __name__ == '__main__':
    main()
