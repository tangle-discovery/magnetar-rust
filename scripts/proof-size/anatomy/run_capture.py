#!/usr/bin/env python3
"""Capture an exact-release fibonacci-scale run; small --exp 12 before 20.

Run from the repository root. Writes only under scripts/proof-size/anatomy/.
Native verification runs in an otherwise empty directory without the ELF.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from wire_anatomy import parse, require, strict_json

BASE = '9a945f651e3b2f2e1b1e78901c497ea10b9872e5'
OWN = 'scripts/proof-size/anatomy/'
SEED = 'c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def command_output(args):
    return subprocess.check_output(args, text=True).strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--exp', type=int, choices=[12, 20], required=True)
    ap.add_argument('--threads', type=int, default=4)
    ap.add_argument('--seed-hex', default=SEED)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    root = Path.cwd().resolve()
    out = args.output.resolve()
    require(out.is_relative_to(root / OWN), 'output must stay in owned directory')
    require(not out.exists(), 'output already exists; keep old evidence immutable')
    require(len(bytes.fromhex(args.seed_hex)) == 32, '32-byte seed required')
    changes = command_output(['git', 'diff', '--name-only', BASE, '--']).splitlines()
    require(all(p.startswith(OWN) for p in changes), 'production differs from frozen baseline')
    out.mkdir(parents=True)
    bin_dir = root / 'target/release'
    env = os.environ.copy()
    # Freeze every relevant protocol/runtime control used by these commands.
    for k in list(env):
        if k.startswith(('MAGNETAR_', 'MOSAIC_', 'RAYON_')):
            del env[k]
    env.update(MAGNETAR_THREADS=str(args.threads), RAYON_NUM_THREADS=str(args.threads),
               MAGNETAR_TIMING='1')
    elf = root / f'guests/scale/bin/fibonacci-scale.e{args.exp}.elf'
    shutil.copyfile(elf, out / 'program.elf')
    (out / 'seed.bin').write_bytes(bytes.fromhex(args.seed_hex))
    manifest = dict(schema='magnetar-anatomy-capture-v1', source_commit=BASE,
                    source_tree=command_output(['git', 'rev-parse', BASE + '^{tree}']),
                    harness_commit=command_output(['git', 'rev-parse', 'HEAD']),
                    requested_floor=1 << args.exp, scale_exp=args.exp,
                    seed_hex=args.seed_hex, commands=[], correctness={},
                    hardware={}, environment={k: env[k] for k in
                        ['MAGNETAR_THREADS', 'RAYON_NUM_THREADS', 'MAGNETAR_TIMING']})
    manifest['compiler'] = command_output(['rustc', '-vV'])
    manifest['hardware']['lscpu'] = command_output(['lscpu'])
    manifest['hardware']['uname'] = command_output(['uname', '-a'])
    for name in ['cpu.max', 'memory.max', 'cpuset.cpus.effective']:
        path = Path('/sys/fs/cgroup') / name
        manifest['hardware'][name] = path.read_text().strip() if path.exists() else 'UNKNOWN'
    archive = subprocess.Popen(['git', 'archive', BASE], stdout=subprocess.PIPE)
    source_hash = hashlib.sha256()
    for block in iter(lambda: archive.stdout.read(1 << 20), b''):
        source_hash.update(block)
    require(archive.wait() == 0, 'source archive failed')
    manifest['source_archive_sha256'] = source_hash.hexdigest()
    manifest['hashes'] = {str(p.relative_to(root)): sha(p) for p in [
        bin_dir / 'magnetar-preprocess', bin_dir / 'magnetar-prove',
        bin_dir / 'magnetar-verify', bin_dir / 'rvrun', elf,
        root / OWN / 'wire_anatomy.py', root / OWN / 'run_capture.py']}

    def save():
        (out / 'manifest.json').write_text(json.dumps(manifest, indent=2, allow_nan=False) + '\n')

    def run(label, argv, expected=0, cwd=root):
        log = out / (label + '.log')
        timing = out / (label + '.time.json')
        timed = [str(a) for a in argv]
        start = time.time_ns()
        mono = time.monotonic_ns()
        with log.open('wb') as f:
            p = subprocess.Popen(timed, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT)
            _pid, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
        timing.write_text(json.dumps(dict(wall_s=(time.monotonic_ns() - mono) / 1e9,
                         user_s=usage.ru_utime, system_s=usage.ru_stime,
                         max_rss_kib=usage.ru_maxrss, exit=p.returncode)) + '\n')
        entry = dict(label=label, argv=timed, cwd=str(cwd), start_unix_ns=start,
                     end_unix_ns=time.time_ns(), exit=p.returncode,
                     log_sha256=sha(log), time_sha256=sha(timing))
        manifest['commands'].append(entry)
        save()
        require((p.returncode == 0) if expected == 0 else (p.returncode != 0),
                f'{label}: unexpected exit {p.returncode}')
        return log.read_text()

    save()
    ref = run('reference', [bin_dir / 'rvrun', out / 'program.elf', args.seed_hex,
                            '--cycles', 1 << args.exp])
    retired = re.search(r'^cycles: (\d+)$', ref, re.M)
    require(retired is not None, 'reference missing retired count')
    retired = int(retired.group(1))
    require((1 << (args.exp - 1)) < retired <= 1 << args.exp,
            'ELF is not a true trace in the requested bucket')
    ref_output = re.search(r'^([0-9a-f]+)$', ref, re.M).group(1)
    manifest['reference_retired'] = retired
    manifest['reference_output'] = ref_output
    run('preprocess', [bin_dir / 'magnetar-preprocess', '--program', out / 'program.elf',
                       '--vk', out / 'vk.bin'])
    run('prove', [bin_dir / 'magnetar-prove', '--program', out / 'program.elf',
                  '--input', out / 'seed.bin', '--cycles', 1 << args.exp,
                  '--proof', out / 'proof.bin', '--public', out / 'public.json'])
    report = parse((out / 'proof.bin').read_bytes(), (out / 'vk.bin').read_bytes())
    require(report['T'] == 1 << args.exp and report['retired'] == retired,
            'proof and reference disagree on actual T/retired')
    public = strict_json((out / 'public.json').read_text())
    require(public['output'] == ref_output and public['input'] == args.seed_hex,
            'public does not match reference execution')
    require(public['program'] == (out / 'vk.bin').read_bytes()[11:43].hex(),
            'public program identity differs from key')
    jail = out / 'verify-without-program'
    jail.mkdir()
    for name in ['vk.bin', 'proof.bin', 'public.json']:
        shutil.copyfile(out / name, jail / name)
    verify = [bin_dir / 'magnetar-verify', '--vk', 'vk.bin', '--cycles', 1 << args.exp,
              '--proof', 'proof.bin', '--public', 'public.json']
    run('verify-honest', verify, cwd=jail)
    manifest['correctness']['honest_program_absent'] = 'PASS'
    bad = dict(public)
    value = bytearray.fromhex(bad['output'])
    require(value, 'empty public output cannot exercise wrong-output probe')
    value[0] ^= 1
    bad['output'] = value.hex()
    (jail / 'public.json').write_text(json.dumps(bad))
    run('reject-output', verify, expected=1, cwd=jail)
    manifest['correctness']['wrong_output'] = 'PASS'
    shutil.copyfile(out / 'public.json', jail / 'public.json')
    run('preprocess-other', [bin_dir / 'magnetar-preprocess', '--program',
                            root / 'guests/committed/hot-cell-increment.elf',
                            '--vk', jail / 'vk.bin'])
    run('reject-cross-program', verify, expected=1, cwd=jail)
    manifest['correctness']['cross_program'] = 'PASS'
    shutil.copyfile(out / 'vk.bin', jail / 'vk.bin')
    data = bytearray((out / 'proof.bin').read_bytes())
    positions = sorted(set([0, 4, 8, 12, len(data) - 1] +
                          [s['offset'] for s in report['spans']
                           if s['component'].endswith('.length')] +
                          list(range(16, len(data), max(1, len(data) // 32)))))
    for i, pos in enumerate(positions):
        data[pos] ^= 1
        (jail / 'proof.bin').write_bytes(data)
        run(f'reject-byte-{i}-{pos}', verify, expected=1, cwd=jail)
        data[pos] ^= 1
    manifest['correctness']['byte_tamper'] = dict(verdict='PASS', positions=positions)
    shutil.rmtree(jail)
    for p in out.iterdir():
        if p.is_file() and p.name != 'manifest.json':
            manifest['hashes'][str(p.relative_to(root))] = sha(p)
    manifest['actual_T'], manifest['retired'] = report['T'], report['retired']
    manifest['total_bytes'] = report['total']
    (out / 'anatomy.json').write_text(json.dumps(report, sort_keys=True) + '\n')
    manifest['hashes'][str((out / 'anatomy.json').relative_to(root))] = sha(out / 'anatomy.json')
    save()
    print(f'CAPTURE PASS T={report["T"]} retired={retired} bytes={report["total"]}')


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print(f'CAPTURE FAILED: {e}', file=sys.stderr)
        sys.exit(1)
