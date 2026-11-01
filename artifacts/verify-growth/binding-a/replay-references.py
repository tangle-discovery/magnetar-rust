#!/usr/bin/env python3
"""Replay CURRENT native execution against retained independent reference bytes.

This reuses frozen QEMU/Geth/Jolt evidence; it does not rerun those executors.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import re
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    a = ap.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    runner = root / 'target/release/rvrun'
    manifest = json.loads((root / 'magnetar.json').read_text())['guests']
    paths = ['artifacts/root-j/jolt/rerun/receipt.json', 'artifacts/root-j/evm/run/receipt.json',
             'docs/sources/reference-rv64i-root/guest-results.json',
             'docs/sources/reference-rv64i-root/semantics-results.json']
    jolt, evm, qemu, semantics = [json.loads((root / p).read_text()) for p in paths]
    jm = module(root / 'scripts/reference-jolt.py', 'reference_jolt')
    jm.validate(jolt['rows'], manifest, jolt['seeds'])
    module(root / 'scripts/reference-evm.py', 'reference_evm').validate(evm['rows'])
    assert len(qemu) == 105 and len(semantics) == 385
    fixtures = json.loads((root / 'artifacts/reference-rv64i/fixtures.json').read_text())
    sf = json.loads((root / 'artifacts/reference-rv64i/semantics-run/fixtures.json').read_text())
    for g, f in fixtures.items():
        assert sha(root / manifest[g]) == f['elf_sha256']
    rows = []
    cache = {}

    def compare(engine, guest, elf, seed, expected, old_elf_hash, retired=None):
        assert sha(elf) == old_elf_hash
        key = (str(elf), seed)
        if key not in cache:
            argv = [str(runner), str(elf), seed, '--cycles', '1048576']
            p = subprocess.run(argv, capture_output=True, text=True, timeout=30, cwd=out)
            cache[key] = dict(argv=argv, exit=p.returncode, stdout=p.stdout, stderr=p.stderr)
        got = cache[key]
        assert got['exit'] == 0, got
        assert got['stdout'].strip() == expected, (engine, guest, seed, got)
        match = re.fullmatch(r'cycles: (\d+)\s*', got['stderr'])
        assert match, got
        if retired is not None:
            assert int(match.group(1)) == retired, (engine, guest, retired, got)
        rows.append(dict(reference=engine, guest=guest, seed_hex=seed,
                         elf_sha256=old_elf_hash, reference_output=expected,
                         reference_retired=retired, native=got, matched=True))

    for r in jolt['rows']:
        retired = int(re.fullmatch(r'JOLT_REFERENCE_RETIRED=(\d+)\s*', r['reference_stderr']).group(1))
        compare('retained-Jolt', r['guest'], root / manifest[r['guest']], r['seed_hex'],
                r['reference_output'], r['elf_sha256'], retired)
    for r in evm['rows']:
        compare('retained-Geth', 'evm-erc20-transfer', root / manifest['evm-erc20-transfer'],
                r['seed_hex'], r['reference_output'], evm['hashes']['guest'])
    for r in qemu:
        assert r['pass_'] is True and r['expected_hex'] == r['observed_hex']
        compare('retained-QEMU-guest', r['guest'], root / manifest[r['guest']], r['seed_hex'],
                r['observed_hex'], r['elf_sha256'], r['python_cycles'])
    for g, f in sf.items():
        (out / (g + '.elf')).write_bytes(bytes.fromhex(f['elf_hex']))
    for r in semantics:
        assert r['pass'] is True and r['expected_hex'] == r['observed_hex']
        compare('retained-QEMU-semantics', r['guest'], out / (r['guest'] + '.elf'), r['seed_hex'],
                r['observed_hex'], r['elf_sha256'], r['python_cycles'])
    receipt = dict(source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
                   native_binary_sha256=sha(runner), host=platform.uname()._asdict(),
                   reference_receipt_hashes={p: sha(root / p) for p in paths},
                   source_tree_sha256=subprocess.check_output(['git', 'rev-parse', 'HEAD:crates/mvm'], cwd=root, text=True).strip(),
                   elf_hashes={g: sha(root / p) for g, p in manifest.items()},
                   reused_jolt=jolt['hashes'], reused_geth=evm['hashes'], rows=rows,
                   native_executions=len(cache),
                   scope='Current native execution vs retained independent outputs; references were NOT rerun; hidden acceptance UNKNOWN')
    for name, path in [('cpuinfo', '/proc/cpuinfo'), ('cpu_max', '/sys/fs/cgroup/cpu.max'),
                       ('memory_max', '/sys/fs/cgroup/memory.max'), ('cpuset', '/sys/fs/cgroup/cpuset.cpus.effective')]:
        receipt[name] = Path(path).read_text()
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'CURRENT_NATIVE_RETAINED_REFERENCE_PASS cases={len(rows)} native_runs={len(cache)} Jolt=105 Geth=72 QEMU=490')


if __name__ == '__main__':
    main()
