#!/usr/bin/env python3
"""Independent fresh-input check of the preserved Keccak candidate and halt repair.

Reuses the author's existing diagnostic8192 proof. Never generates an e20 proof.
The strict4096 prove is expected to fail; that requirement remains open.
"""
from pathlib import Path
import hashlib
import json
import os
import platform
import re
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / 'artifacts/verify-growth/recovery-a/keccak-immediate-independent'
AUTHOR = ROOT / 'artifacts/verify-growth/recovery-a/keccak'
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i'))
sys.path.insert(0, str(ROOT / 'artifacts/reference-rv64i/frozen'))
from qemu_abi import elf, execute, engine_path, engine_env
from models import m_keccak


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    OUT.mkdir(exist_ok=True)
    env = dict(os.environ)
    env.pop('RUSTC_WRAPPER', None)
    rows, calls = [], []
    report = dict(kind='check', host=platform.node(), platform=platform.platform(),
                  cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                  memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip(),
                  source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  worker_candidate='root-immediate-variant-of-fc40b04',
                  source_status=subprocess.check_output(['git', 'status', '--short'], cwd=ROOT, text=True),
                  calls=calls, native=rows, qemu=[], scope='Independent candidate count/output, diagnostic proof/rejection and development checks; strict4096 fails, no security or growth acceptance.')
    def save():
        (OUT / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    def call(label, argv, accept=True, cwd=ROOT):
        argv = list(map(str, argv))
        start = time.monotonic_ns()
        p = subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True, timeout=180)
        row = dict(label=label, argv=argv, cwd=str(cwd), exit=p.returncode,
                   stdout=p.stdout, stderr=p.stderr, wall_ns=time.monotonic_ns()-start)
        calls.append(row)
        save()
        assert (p.returncode == 0) == accept, row
        return p
    call('offline-release', ['cargo', 'build', '--release', '--offline', '--locked'])
    call('rustc-version', ['rustc', '--version', '--verbose'])
    raw = OUT / 'rebuilt-raw.elf'
    rebuilt = OUT / 'rebuilt.elf'
    call('rebuild-source', ['rustc', '--edition', '2021', '-C', 'opt-level=3', '-C',
         'target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb', '-C', 'panic=abort',
         '-C', 'code-model=small', '--target', 'riscv64imac-unknown-none-elf', '-C',
         'link-arg=-Tguests/link.ld', '-C', 'link-arg=--build-id=none',
         ROOT/'guests/src/keccak-f1600/main.rs', '-o', raw])
    call('normalize-rebuilt', [ROOT/'target/release/normalize', raw, rebuilt])
    candidate = ROOT/'guests/keccak-f1600.elf'
    assert rebuilt.read_bytes() == candidate.read_bytes() == (ROOT/'guests/bin/keccak-f1600.elf').read_bytes()
    helper = ROOT/'target/recovery-root-keccak-native'
    call('compile-native-helper', ['rustc', '--edition', '2021', '-O', '-C', 'panic=abort',
         AUTHOR/'native-run.rs', '--extern', 'mvm=target/release/libmvm.rlib',
         '-L', 'dependency=target/release/deps', '-o', helper])
    seed_path = OUT/'fresh-seeds.json'
    if not seed_path.exists():
        seed_path.write_text(json.dumps({'zero': bytes(32).hex(), 'ff': ('ff'*32),
            'seq': bytes(range(32)).hex(), **{f'fresh-{i}': secrets.token_bytes(32).hex() for i in range(5)}}, indent=2)+'\n')
    seeds = json.loads(seed_path.read_text())
    counts = {}
    for arm, image in [('incumbent', AUTHOR/'incumbent/keccak-f1600.elf'), ('candidate', candidate)]:
        counts[arm] = []
        for label, seed in seeds.items():
            expected = m_keccak(bytes.fromhex(seed)).hex()
            full = call(f'{arm}-{label}-native-full', [helper, image, seed, 1 << 20])
            observed = json.loads(full.stdout)
            assert observed['halted'] and observed['output'] == expected and len(bytes.fromhex(expected)) == 200
            n = observed['retired']
            counts[arm].append(n)
            for ceiling in [n, n-1, 4096, 0]:
                native = call(f'{arm}-{label}-native-{ceiling}', [helper, image, seed, ceiling])
                result = json.loads(native.stdout)
                should_halt = ceiling >= n
                assert result['halted'] == should_halt and result['retired'] == min(ceiling, n)
                cli = call(f'{arm}-{label}-rvrun-{ceiling}',
                           [ROOT/'target/release/rvrun', image, seed, '--cycles', ceiling], should_halt)
                if should_halt:
                    count = re.search(r'^cycles: ([0-9]+)$', cli.stderr, re.M)
                    assert result['output'] == expected == cli.stdout.strip() and int(count[1]) == n
                else:
                    assert cli.returncode == 1 and cli.stdout == '' and 'guest did not halt within' in cli.stderr
                rows.append(dict(arm=arm, seed=seed, ceiling=ceiling, retired=n, halted=should_halt,
                                 expected_output=expected, native_result=result, elf_sha256=sha(image)))
            if arm == 'candidate':
                log = OUT/f'qemu-{label}.jsonl'
                output, ecalls = execute(image, bytes.fromhex(seed), log)
                assert output.hex() == expected
                report['qemu'].append(dict(seed=seed, output_hex=output.hex(), ecalls=ecalls,
                                           log=str(log.relative_to(ROOT)), elf_sha256=sha(image)))
            report['counts'] = counts
            save()
    assert all(n == 5535 for n in counts['incumbent']) and all(n == 5135 for n in counts['candidate'])
    controls = ROOT/'artifacts/verify-growth/recovery-a/keccak-immediate-controls'
    public = json.loads((controls/'public.json').read_text())
    assert public['program'] == sha(candidate) and public['output'] == m_keccak(bytes.fromhex(public['input'])).hex()
    regenerated_vk = OUT/'candidate.vk'
    call('preprocess-current', [ROOT/'target/release/magnetar-preprocess', '--program', candidate, '--vk', regenerated_vk])
    assert regenerated_vk.read_bytes() == (controls/'candidate.vk').read_bytes() and regenerated_vk.stat().st_size <= 4096
    jail = OUT/'verify-cwd'
    jail.mkdir(exist_ok=True)
    def verify(label, pub, proof, cycles=8192, vk=regenerated_vk, accept=False):
        return call(label, [ROOT/'target/release/magnetar-verify', '--vk', vk, '--cycles', cycles,
                           '--proof', proof, '--public', pub], accept, cwd=jail)
    verify('honest-existing-proof', controls/'public.json', controls/'honest.proof', accept=True)
    for label in ['wrong-input', 'wrong-output']:
        verify(label, controls/(label+'.json'), controls/'honest.proof')
    wrong_program = dict(public, program=sha(ROOT/'guests/fibonacci.elf'))
    (OUT/'wrong-program.json').write_text(json.dumps(wrong_program)+'\n')
    verify('wrong-program', OUT/'wrong-program.json', controls/'honest.proof')
    verify('wrong-proof', controls/'public.json', controls/'wrong.proof')
    verify('wrong-key', controls/'public.json', controls/'honest.proof', vk=controls/'other.vk')
    verify('wrong-request', controls/'public.json', controls/'honest.proof', cycles=4096)
    budget_proof, budget_public = OUT/'budget4096.proof', OUT/'budget4096.public.json'
    assert not budget_proof.exists() and not budget_public.exists()
    call('strict-prove4096', [ROOT/'target/release/magnetar-prove', '--program', candidate,
         '--input', controls/'seed.bin', '--cycles', 4096, '--proof', budget_proof, '--public', budget_public], False)
    assert not budget_proof.exists() and not budget_public.exists()
    call('fips', ['python3', ROOT/'scripts/reference-fips.py', '--out', OUT/'fips.json'])
    call('native-workloads', ['cargo', 'test', '--release', '--offline', '--locked',
         '-p', 'mvm', '--test', 'workloads', '-p', 'normalize', '--test', 'interp_workloads'])
    env['GUEST_ELF'] = 'guests/fibonacci.elf'
    call('selfcheck', ['bash', ROOT/'scripts/selfcheck.sh'])
    report['qemu_version'] = subprocess.check_output([str(engine_path()), '--version'], env=engine_env(), text=True).splitlines()[0]
    report['hashes'] = {str(p.relative_to(ROOT)): sha(p) for p in [Path(__file__), candidate,
        ROOT/'guests/src/keccak-f1600/main.rs', ROOT/'target/release/rvrun', helper,
        ROOT/'target/release/magnetar-verify', ROOT/'target/release/magnetar-prove', seed_path,
        controls/'honest.proof', controls/'public.json', regenerated_vk]}
    report['assessment'] = 'CHECKED_PARTIAL; Keccak_budget_pass=False; security/growth open'
    save()
    print('ROOT_KECCAK_CANDIDATE_PASS count=5135 incumbent=5535 qemu=8 strict4096=REJECT budget_pass=False')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
