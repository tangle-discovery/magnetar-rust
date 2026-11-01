#!/usr/bin/env python3
"""Compare tape constructors on a frozen native proof; never builds a binary.

Default scope is the real 2^20 bucket. Workers select --diagnostic16, or
--diagnostic-small for <=8192-row correctness/construction cases. Counts stay
UNKNOWN; timing never supplies field multiplication/allocation counts.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
NAMES = ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_freeze(receipt, bins):
    tree = subprocess.check_output(['git','rev-parse','HEAD:crates'],cwd=ROOT,text=True).strip()
    assert tree == receipt['crates_tree'], 'build receipt belongs to another crates tree'
    dirty = subprocess.check_output(['git','status','--porcelain','--','crates','vendor','.cargo','Cargo.toml','Cargo.lock'],cwd=ROOT,text=True)
    assert not dirty, 'production source has uncommitted changes'
    files = receipt['source_files']
    required = [str(p.relative_to(ROOT)) for p in (ROOT / 'crates').rglob('*.rs')]
    required += ['Cargo.toml', 'Cargo.lock', '.cargo/config.toml']
    assert set(required) <= set(files), 'source freeze omits production Rust files'
    for name, digest in files.items():
        assert sha(ROOT / name) == digest, 'source changed: ' + name
    for name in NAMES:
        assert sha(bins / name) == receipt['frozen_binaries'][name], 'binary changed: ' + name


def tape_wall(log):
    total = 0.0
    labels = []
    for line in log.splitlines():
        fields = line.split()
        if line.startswith('[c3-timing]') and (fields[1].startswith('tp:') or fields[1] == 'tape'):
            value = float(fields[2])
            assert math.isfinite(value) and value >= 0
            total += value
            labels.append(fields[1])
    assert sum(label.startswith("tp:") for label in labels) == 9, "missing tape substage markers"
    assert labels.count("tape") == 1, "missing tape terminal marker"
    return total




def validate_trace(identity, trace):
    rows, active = trace['records'], trace['active_micro_rows']
    retired, halted = trace['retired_rv64i'], trace['halted_rows']
    assert all(type(x) is int for x in [rows,active,retired,halted])
    assert rows > 0 and rows & (rows-1) == 0
    assert 0 < retired <= active < rows
    assert active+halted == rows and trace['first_halt_index'] == active
    budget = identity['cycles_request']
    assert retired <= budget, 'retirements exceed requested instruction budget'
    if identity['scope'] == 'diagnostic-small':
        assert budget == 4096 and rows <= 8192
    else:
        assert identity['scope'] in ['diagnostic16','paper-scale20']
        assert budget == (65536 if identity['scope']=='diagnostic16' else 1048576)
        assert rows == budget and active > budget//2


def assess(out, freeze):
    """Read a finished raw run. No compilation, prove or verification is launched."""
    identity = json.loads((out/'identity.json').read_text())
    receipt = json.loads(freeze.read_text())
    assert sha(freeze) == identity['freeze_sha256']
    assert receipt['source'] == identity['source']
    assert receipt['crates_tree'] == identity['crates_tree']
    for name, digest in identity['binary_sha256'].items():
        assert sha(out/'frozen-bin'/name) == digest, 'frozen binary changed'
    for name in NAMES:
        assert identity['binary_sha256'][name] == receipt['frozen_binaries'][name]
    assert identity['binary_sha256']['trace-receipt'] == receipt['probe']['binary_sha256']
    assert sha(out/'program.elf') == identity['elf_sha256']
    assert sha(out/'input.bin') == identity['seed_sha256']
    trace = json.loads((out/'trace.json').read_text())
    validate_trace(identity,trace)
    budget=identity['cycles_request']
    rows = json.loads((out/'commands.json').read_text())
    records = {r['name']:r for r in rows}
    assert len(records) == len(rows), 'duplicate command receipt'
    results = {}
    for mode in ['legacy','candidate']:
        run = records[mode].copy()
        assert run['exit'] == 0
        assert Path(run['argv'][0]).name == 'magnetar-prove'
        assert int(run['argv'][run['argv'].index('--cycles')+1]) == budget
        for name in ['wall_s','cpu_s']:
            assert type(run[name]) in [float,int] and math.isfinite(run[name]) and run[name] >= 0
        assert type(run['maxrss_kib']) is int and run['maxrss_kib'] > 0
        assert records[mode+'-honest']['exit'] == 0
        for suffix in ['changed-proof','changed-request','changed-output']:
            assert records[mode+'-'+suffix]['exit'] > 0
        proof, public = out/(mode+'.proof'), out/(mode+'.json')
        run['proof_bytes'] = proof.stat().st_size
        run['proof_sha256'] = sha(proof)
        run['vk_bytes'] = (out/'vk.bin').stat().st_size
        assert run['vk_bytes'] <= 4096
        run['tape_wall_markers_s'] = tape_wall((out/(mode+'.log')).read_text())
        instance = json.loads(public.read_text())
        assert bytes.fromhex(instance['input']) == (out/'input.bin').read_bytes()
        results[mode] = run
    assert (out/'legacy.proof').read_bytes() == (out/'candidate.proof').read_bytes()
    assert (out/'legacy.json').read_bytes() == (out/'candidate.json').read_bytes()
    return {'identity':identity,'trace':trace,'byte_identical':True,'runs':results,
        'interpretation':'single matched diagnostic; no independent speedup or field-count claim'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--program', type=Path)
    ap.add_argument('--input', type=Path)
    ap.add_argument('--probe', type=Path)
    ap.add_argument('--bin-dir', type=Path)
    ap.add_argument('--freeze', type=Path)
    ap.add_argument('--out', type=Path)
    ap.add_argument('--threads', type=int, default=8)
    scope = ap.add_mutually_exclusive_group()
    scope.add_argument('--diagnostic16', action='store_true')
    scope.add_argument('--diagnostic-small', action='store_true')
    ap.add_argument('--assess', type=Path, help='assess a completed directory without another native run')
    args = ap.parse_args()
    if args.assess is not None:
        assert args.freeze is not None, '--assess requires its exact --freeze receipt'
        print(json.dumps(assess(args.assess.resolve(),args.freeze.resolve()),indent=2))
        return
    for name in ['program','input','probe','bin_dir','freeze','out']:
        if getattr(args,name) is None: ap.error('missing --'+name.replace('_','-'))
    assert args.threads > 0
    budget = 4096 if args.diagnostic_small else (65536 if args.diagnostic16 else 1048576)
    label = 'diagnostic-small' if args.diagnostic_small else ('diagnostic16' if args.diagnostic16 else 'paper-scale20')
    program, seed, bins = args.program.resolve(), args.input.resolve(), args.bin_dir.resolve()
    assert len(seed.read_bytes()) == 32
    receipt = json.loads(args.freeze.read_text())
    validate_freeze(receipt, bins)
    assert sha(args.probe) == receipt['probe']['binary_sha256']
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    frozen = out / 'frozen-bin'
    frozen.mkdir()
    for name, path in [(n, bins/n) for n in NAMES] + [('trace-receipt', args.probe)]:
        shutil.copyfile(path, frozen/name)
        (frozen/name).chmod(0o555)
    (out/'input.bin').write_bytes(seed.read_bytes())
    shutil.copyfile(program, out/'program.elf')
    identity = {'source': receipt['source'], 'crates_tree': receipt['crates_tree'],
        'freeze_sha256': sha(args.freeze), 'driver_sha256': sha(Path(__file__)),
        'binary_sha256': {p.name: sha(p) for p in frozen.iterdir()},
        'elf_sha256': sha(program), 'seed_sha256': sha(seed), 'cycles_request': budget,
        'workers': args.threads, 'scope': label, 'host': platform.uname()._asdict(),
        'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text(),
        'cpuset': Path('/sys/fs/cgroup/cpuset.cpus.effective').read_text(),
        'field_counts': 'UNKNOWN: separate exact instrumentation required'}
    (out/'identity.json').write_text(json.dumps(identity, indent=2)+'\n')
    commands = []
    env = dict(os.environ, MAGNETAR_THREADS=str(args.threads), RAYON_NUM_THREADS=str(args.threads), MAGNETAR_TIMING='1')
    env.pop('MAGNETAR_TAPE_LEGACY', None)

    def run(name, argv, mode=None, reject=False, permit_count_failure=False, cwd=ROOT):
        command = list(map(str, argv))
        run_env = env.copy()
        if mode == 'legacy': run_env['MAGNETAR_TAPE_LEGACY'] = '1'
        started = time.monotonic()
        with (out/(name+'.log')).open('w') as log:
            process = subprocess.Popen(command, cwd=cwd, env=run_env, stdout=log, stderr=subprocess.STDOUT)
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
        record = {'name': name, 'argv': command, 'exit': process.returncode,
            'wall_s': time.monotonic()-started, 'cpu_s': usage.ru_utime+usage.ru_stime,
            'maxrss_kib': usage.ru_maxrss}
        commands.append(record)
        (out/'commands.json').write_text(json.dumps(commands, indent=2)+'\n')
        if not permit_count_failure:
            assert process.returncode > 0 if reject else process.returncode == 0, record
        return record

    run('trace', [frozen/'trace-receipt', out/'program.elf', out/'input.bin', budget],
        permit_count_failure=args.diagnostic_small)
    trace = json.loads(next(l for l in (out/'trace.log').read_text().splitlines() if l.startswith('{')))
    validate_trace(identity,trace)
    (out/'trace.json').write_text(json.dumps(trace, indent=2)+'\n')
    run('preprocess', [frozen/'magnetar-preprocess', '--program', out/'program.elf', '--vk', out/'vk.bin'])
    assert (out/'vk.bin').stat().st_size <= 4096
    results = {}
    for mode in ['legacy', 'candidate']:
        proof, public = out/(mode+'.proof'), out/(mode+'.json')
        record = run(mode, [frozen/'magnetar-prove', '--program', out/'program.elf', '--input', out/'input.bin',
            '--cycles', budget, '--proof', proof, '--public', public], mode=mode)
        record['tape_wall_markers_s'] = tape_wall((out/(mode+'.log')).read_text())
        record['proof_bytes'] = proof.stat().st_size
        record['proof_sha256'] = sha(proof)
        record['vk_bytes'] = (out/'vk.bin').stat().st_size
        jail = out/(mode+'-verify')
        jail.mkdir()
        for src, dest in [(proof, 'proof.bin'), (public, 'public.json'), (out/'vk.bin', 'vk.bin')]:
            shutil.copyfile(src, jail/dest)
        verify = [frozen/'magnetar-verify', '--vk', jail/'vk.bin', '--cycles', budget,
            '--proof', jail/'proof.bin', '--public', jail/'public.json']
        run(mode+'-honest', verify, cwd=jail)
        changed = bytearray(proof.read_bytes())
        changed[len(changed)//2] ^= 1
        (jail/'changed.bin').write_bytes(changed)
        wrong = verify.copy(); wrong[wrong.index('--proof')+1] = jail/'changed.bin'
        run(mode+'-changed-proof', wrong, reject=True, cwd=jail)
        wrong = verify.copy(); wrong[wrong.index('--cycles')+1] = budget-1
        run(mode+'-changed-request', wrong, reject=True, cwd=jail)
        instance = json.loads(public.read_text())
        output = bytearray.fromhex(instance['output'])
        if output: output[0] ^= 1
        else: output.append(0)
        instance['output'] = output.hex()
        (jail/'changed.json').write_text(json.dumps(instance))
        wrong = verify.copy(); wrong[wrong.index('--public')+1] = jail/'changed.json'
        run(mode+'-changed-output', wrong, reject=True, cwd=jail)
        results[mode] = record
    assert (out/'legacy.proof').read_bytes() == (out/'candidate.proof').read_bytes(), 'proof bytes differ'
    assert (out/'legacy.json').read_bytes() == (out/'candidate.json').read_bytes(), 'public bytes differ'
    validate_freeze(receipt, bins)
    for name, digest in identity['binary_sha256'].items(): assert sha(frozen/name) == digest
    result = assess(out,args.freeze.resolve())
    (out/'result.json').write_text(json.dumps(result, indent=2)+'\n')
    print('TAPE_NATIVE_COMPARISON_PASS', label)


if __name__ == '__main__': main()
