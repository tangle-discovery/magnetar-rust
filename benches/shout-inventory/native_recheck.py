#!/usr/bin/env python3
"""Fresh native controls on the current root plus preserved SHS1 source.

Only one small execution is proved. The before proof is LOSSLESSLY RESTORED
from it and verified by the exact baseline native binary, not called a fresh
baseline performance measurement. The inactive inventory changes no native
proof bytes. Completed c69/e16/e20 benchmarks are not repeated or relabeled.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import struct
import subprocess


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def module(path):
    spec = importlib.util.spec_from_file_location('shout_compare', path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def invoke(argv, directory, label):
    run = subprocess.run([str(x) for x in argv], capture_output=True)
    (directory / (label + '.stdout')).write_bytes(run.stdout)
    (directory / (label + '.stderr')).write_bytes(run.stderr)
    assert run.returncode == 0, (argv, run.returncode, run.stderr.decode(errors='replace'))
    return run.stdout


def expand(raw, compare):
    parts = []
    pos = 16
    for i in range(11):
        size, = struct.unpack_from('<I', raw, pos)
        section = raw[pos+4:pos+4+size]
        if i == 9:
            legacy = bytearray(struct.pack('<I', 2))
            for rounds, finals in compare.shout(section):
                block = bytearray(struct.pack('<I', len(rounds)))
                for coeffs in rounds:
                    block.extend(struct.pack('<I', len(coeffs)))
                    block.extend(b''.join(coeffs))
                block.extend(struct.pack('<I', len(finals)))
                block.extend(b''.join(finals))
                legacy.extend(struct.pack('<I', len(block)))
                legacy.extend(block)
            section = bytes(legacy)
        parts.append(struct.pack('<I', len(section)) + section)
        pos += 4 + size
    assert pos == len(raw)
    return raw[:16] + b''.join(parts)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=Path('benches/shout-inventory/native'))
    ap.add_argument('--bin-dir', type=Path, default=Path('target/release'))
    ap.add_argument('--baseline-bin-dir', type=Path, default=Path('target/shout-baseline/release'))
    ap.add_argument('--program', type=Path, default=Path('guests/fibonacci.elf'))
    args = ap.parse_args()
    out, bins, baseline, program = [p.resolve() for p in [args.out, args.bin_dir, args.baseline_bin_dir, args.program]]
    out.mkdir(parents=True, exist_ok=True)
    after, before = out / 'after', out / 'before-restored'
    after.mkdir(exist_ok=True); before.mkdir(exist_ok=True)
    (after / 'input.bin').write_bytes(bytes(range(32)))
    commands = [
        [bins/'magnetar-preprocess', '--program', program, '--vk', after/'vk.bin'],
        [bins/'magnetar-prove', '--program', program, '--input', after/'input.bin', '--cycles', '4096',
         '--proof', after/'proof.bin', '--public', after/'public.json'],
        [bins/'examples/proof_anatomy_e', after/'vk.bin', after/'proof.bin', after/'public.json', '4096'],
    ]
    for i, command in enumerate(commands):
        data = invoke(command, after, ['preprocess', 'prove', 'anatomy'][i])
        if i == 2: (after/'anatomy.json').write_bytes(data)
    compare = module(Path('benches/shout-e/compare.py'))
    raw = (after/'proof.bin').read_bytes()
    restored = expand(raw, compare)
    (before/'proof.bin').write_bytes(restored)
    for name in ['vk.bin', 'input.bin', 'public.json']:
        (before/name).write_bytes((after/name).read_bytes())
    command = [baseline/'examples/proof_anatomy_e', before/'vk.bin', before/'proof.bin', before/'public.json', '4096']
    commands.append(command)
    (before/'anatomy.json').write_bytes(invoke(command, before, 'anatomy'))
    a, b, report_a, report_b, sections = compare.frozen_compare(before, after)
    checks = compare.controls(after, bins, report_b)
    payload = dict(status='SHOUT_INVENTORY_NATIVE_CONTROLS_PASS',
        source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        baseline_source=subprocess.check_output(['git','-C','benches/shout-inventory/baseline','rev-parse','HEAD'],text=True).strip(),
        baseline_method='exact lossless restoration, accepted by baseline native verifier; no baseline timing claim',
        inventory_activation=False, native_inventory_delta_bytes=0,
        before=report_a, after=report_b, sections=sections, controls=checks,
        commands=[[str(x) for x in row] for row in commands],
        program_sha256=sha(program.read_bytes()), input_sha256=sha(bytes(range(32))),
        script_sha256=sha(Path(__file__).read_bytes()),
        binaries={str(path.relative_to(bins)):sha(path.read_bytes()) for path in
            [bins/'magnetar-preprocess',bins/'magnetar-prove',bins/'magnetar-verify',bins/'examples/proof_anatomy_e']},
        baseline_binaries={str(path.relative_to(baseline)):sha(path.read_bytes()) for path in
            [baseline/'magnetar-verify',baseline/'examples/proof_anatomy_e']},
        host=dict(hostname=platform.node(), kernel=platform.release(), affinity=sorted(os.sched_getaffinity(0)),
            cpu=Path('/proc/cpuinfo').read_text().split('model name\t: ',1)[1].split('\n',1)[0],
            cpu_quota=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
            memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip()),
        assumptions_before='fullF256 reductions; early Boolean common OHF; keyed ROM; total PCS/extraction/proximity/Fiat-Shamir premises conditional',
        assumptions_after='identical for native lossless codec; inactive inventory/index bridge adds no native reduction or byte delta',
        conditional_bits_per_level=123.68117478509545, established_system_bits=0)
    payload['host_sha256'] = sha(json.dumps(payload['host'],sort_keys=True).encode())
    (out/'certificate.json').write_text(json.dumps(payload,indent=2,allow_nan=False)+'\n')
    print('SHOUT_INVENTORY_NATIVE_CONTROLS_PASS', len(a), '->', len(b),
          'key_B='+str(report_b['key_bytes']), 'public_B='+str(report_b['public_bytes']),
          'inactive_inventory_delta_B=0')


if __name__ == '__main__':
    main()
