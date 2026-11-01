#!/usr/bin/env python3
"""Independently remeasure the frozen worker candidate on the lead's cases.

An output/count match is distinct from passing the 4096 instruction ceiling.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    repo = Path(__file__).resolve().parents[3]
    commit = subprocess.check_output(['git', 'rev-parse', 'da8358f^{commit}'],
                                     cwd=repo, text=True).strip()
    dest = repo / 'artifacts/verify-growth/lead-a/candidate-da8358f'
    dest.mkdir(exist_ok=False)
    baseline = json.loads((repo / 'artifacts/verify-growth/lead-a/reference/receipt.json').read_text())
    sys.path.insert(0, str(repo / 'artifacts/reference-rv64i'))
    sys.path.insert(0, str(repo / 'scripts/referee'))
    from qemu_abi import elf
    spec = importlib.util.spec_from_file_location(
        'corrected_rvref', repo / 'artifacts/reference-rv64i/corrected/rvref.py')
    reference = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reference)
    rows, hashes = [], {}
    runner = repo / 'target/release/rvrun'
    for name in ['keccak-f1600', 'sha256-merkle-path']:
        image = subprocess.check_output(['git', 'show', f'{commit}:guests/{name}.elf'], cwd=repo)
        source = subprocess.check_output(['git', 'show', f'{commit}:guests/src/{name}/main.rs'], cwd=repo)
        path = dest / (name + '.elf')
        path.write_bytes(image)
        hashes[name] = dict(elf_sha256=sha(image), source_sha256=sha(source))
        _, entry, segments = elf(path)
        for old in [r for r in baseline['rows'] if r['guest'] == name]:
            seed = bytes.fromhex(old['seed_hex'])
            vm = reference.VM(segments, entry, max_cycles=1 << 22)
            output = vm.run(seed)
            cases = []
            for limit in [4096, 1 << 22]:
                argv = [str(runner), str(path), old['seed_hex'], '--cycles', str(limit)]
                result = subprocess.run(argv, text=True, capture_output=True, timeout=30)
                count = re.search(r'^cycles: ([0-9]+)$', result.stderr, re.M)
                match = ((result.returncode == 0) == (vm.cycles <= limit))
                if result.returncode == 0:
                    match &= (count is not None and int(count[1]) == vm.cycles
                              and result.stdout.strip() == old['expected_hex'])
                else:
                    match &= ('guest did not halt within' in result.stderr
                              and result.stdout == '')
                cases.append(dict(argv=argv, exit=result.returncode,
                                  stdout=result.stdout, stderr=result.stderr, match=match))
            rows.append(dict(guest=name, seed_hex=old['seed_hex'],
                             seed_label=old['seed_label'], baseline_retired=old['retired'],
                             candidate_retired=vm.cycles, within4096=vm.cycles <= 4096,
                             output_matches=output.hex() == old['expected_hex'], cases=cases))
        counts = [r['candidate_retired'] for r in rows if r['guest'] == name]
        print(f'{name}: retired={min(counts)}..{max(counts)} within4096={max(counts) <= 4096}')
    report = dict(candidate_commit=commit, lead_commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
        source_hashes=hashes, runner_sha256=sha(runner.read_bytes()),
        script_sha256=sha(Path(__file__).read_bytes()), host=baseline['host'],
        cpu_model=baseline['cpu_model'], cpu_max=baseline['cpu_max'],
        memory_max=baseline['memory_max'], rows=rows,
        scope='Same-host independent count/output remeasurement of worker candidate; '
              'partial progress, no hidden acceptance, QEMU rerun, or ISA lower-bound claim.')
    (dest / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    match = all(r['output_matches'] and all(c['match'] for c in r['cases']) for r in rows)
    eligible = all(r['within4096'] for r in rows)
    print(f'GUEST_REMEASUREMENT_MATCH={match} cases={len(rows)} budget_eligible={eligible}')
    return not match


if __name__ == '__main__':
    sys.exit(main())
