#!/usr/bin/env python3
"""Independent halt-boundary and official-QEMU checks of recovered guest ELFs."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / 'artifacts/verify-growth/recovery-a'
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i'))
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i/frozen'))
from qemu_abi import elf, execute, engine_path, engine_env
from models import MODELS


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    spec = importlib.util.spec_from_file_location('corrected', ROOT / 'artifacts/reference-rv64i/corrected/rvref.py')
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    old_source = OUT / 'rvrun-before.rs'
    old_source.write_bytes(subprocess.check_output(['git', 'show', 'e51a5ba:guests/tools/normalize/src/bin/rvrun.rs'], cwd=ROOT))
    old_binary = ROOT / 'target/recovery-rvrun-before'
    compile_argv = ['rustc', '--edition=2021', '-O', '-C', 'panic=abort', str(old_source), '--extern',
                    'normalize=' + str(ROOT / 'target/release/libnormalize.rlib'),
                    '-L', 'dependency=' + str(ROOT / 'target/release/deps'), '-o', str(old_binary)]
    subprocess.run(compile_argv, cwd=ROOT, check=True)
    fixed = ROOT / 'target/release/rvrun'
    seeds = [bytes(32), bytes(range(32)), hashlib.sha256(b'recovery-a-independent-native-20261101').digest()]
    rows = []
    qemu_logs = OUT / 'qemu'
    qemu_logs.mkdir(exist_ok=True)
    for name in ['fibonacci', 'keccak-f1600', 'sha256-merkle-path']:
        image = ROOT / 'guests' / (name + '.elf')
        _, entry, segments = elf(image)
        for i, seed in enumerate(seeds):
            vm = ref.VM(segments, entry, max_cycles=1 << 22)
            expected = vm.run(seed)
            assert expected == MODELS[name](seed)
            row = dict(guest=name, seed_hex=seed.hex(), elf_sha256=sha(image), retired=vm.cycles,
                       expected_hex=expected.hex(), native=[])
            for label, binary in [('before', old_binary), ('fixed', fixed)]:
                for ceiling in sorted({4096, vm.cycles - 1, vm.cycles, vm.cycles + 1}):
                    argv = [str(binary), str(image), seed.hex(), '--cycles', str(ceiling)]
                    p = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, timeout=30)
                    should_halt = vm.cycles <= ceiling
                    match = (p.returncode == 0) == should_halt
                    if should_halt:
                        count = re.search(r'^cycles: ([0-9]+)$', p.stderr, re.M)
                        match &= p.stdout.strip() == expected.hex() and count is not None and int(count[1]) == vm.cycles
                    else:
                        match &= p.returncode == 1 and p.stdout == '' and 'guest did not halt within' in p.stderr
                    row['native'].append(dict(binary=label, argv=argv, ceiling=ceiling, exit=p.returncode,
                                              stdout=p.stdout, stderr=p.stderr, should_halt=should_halt, match=bool(match)))
            if name != 'fibonacci':
                log = qemu_logs / f'{name}.{i}.jsonl'
                observed, ecalls = execute(image, seed, log)
                row['qemu'] = dict(log=str(log.relative_to(ROOT)), observed_hex=observed.hex(),
                                   ecalls=ecalls, match=observed == expected)
            rows.append(row)
    before_bad = sum(not c['match'] for r in rows for c in r['native'] if c['binary'] == 'before')
    fixed_bad = sum(not c['match'] for r in rows for c in r['native'] if c['binary'] == 'fixed')
    qemu_bad = sum(not r['qemu']['match'] for r in rows if 'qemu' in r)
    qemu_version = subprocess.check_output([str(engine_path()), '--version'], env=engine_env(), text=True).splitlines()[0]
    receipt = dict(source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                   source_diff=subprocess.check_output(['git', 'diff', 'HEAD', '--', 'guests'], cwd=ROOT, text=True).strip(),
                   recovery_base='e51a5ba', guest_source='da8358f', repair_source='3dd59d5',
                   host=platform.node(), platform=platform.platform(), cpu_affinity=sorted(os.sched_getaffinity(0)),
                   cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                   memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(),
                   compile_argv=compile_argv, before_binary_sha256=sha(old_binary), fixed_binary_sha256=sha(fixed),
                   script_sha256=sha(__file__), repair_source_sha256=sha(ROOT / 'guests/tools/normalize/src/bin/rvrun.rs'),
                   qemu_version=qemu_version, qemu_binary_sha256=sha(engine_path()),
                   before_mismatches=before_bad, fixed_mismatches=fixed_bad, qemu_mismatches=qemu_bad, rows=rows,
                   scope='Halt status, exact retirement and current guest output only; no budget pass, proof soundness or private acceptance claim.')
    (OUT / 'halt-reference-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'RECOVERY_HALT_REFERENCE before_mismatches={before_bad} fixed_mismatches={fixed_bad} qemu_mismatches={qemu_bad} cases={len(rows)}')
    return not (before_bad > 0 and fixed_bad == qemu_bad == 0)


if __name__ == '__main__':
    sys.exit(main())
