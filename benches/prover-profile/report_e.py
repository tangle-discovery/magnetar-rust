#!/usr/bin/env python3
"""Reconcile a complete frozen e-run profile, rerun its binding controls, and report.

Timing is an archived observation, not an independent performance remeasurement.
The packet's verifier runs with no program in its working directory; this is not
an OS file-access jail. No full-system security certificate follows.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('packet', type=Path)
    ap.add_argument('--report', type=Path)
    ap.add_argument('--source-root', type=Path,
                    help='optionally check every frozen source blob against this Git object store')
    ap.add_argument('--accounting-only', action='store_true',
                    help='reconcile archived measurements without executing native binaries')
    args = ap.parse_args()
    root = args.packet.resolve()
    manifest = json.loads((root / 'manifest.json').read_text())
    for name, expected in manifest['files'].items():
        p = (root / name).resolve()
        assert p.is_relative_to(root) and sha(p) == expected, 'packet differs: ' + name
    freeze = json.loads((root / 'freeze.json').read_text())
    identity = json.loads((root / 'run/identity.json').read_text())
    meta = json.loads((root / 'run/native/meta.json').read_text())
    final = json.loads((root / 'run/native/final.json').read_text())
    trace = json.loads((root / 'run/trace.json').read_text())
    assert freeze['source_commit'] == identity['source'] == meta['source']
    assert freeze['crates_tree'] == identity['crates_tree']
    if args.source_root:
        for name, expected in freeze['source_files'].items():
            blob = subprocess.check_output(['git', '-C', str(args.source_root), 'show',
                                            freeze['source_commit'] + ':' + name])
            assert hashlib.sha256(blob).hexdigest() == expected, 'source blob differs: ' + name
    assert meta['binary']['sha256'] == identity['binary_hashes']['magnetar-prove']
    assert sha(root / 'program.elf') == identity['elf_sha256']
    assert sha(root / 'input.bin') == identity['input_sha256']
    assert meta['inputs'][0]['sha256'] == identity['elf_sha256']
    assert meta['inputs'][1]['sha256'] == identity['input_sha256']
    for name, expected in freeze['frozen_binaries'].items():
        assert expected == identity['binary_hashes'][name]
        if not args.accounting_only:
            assert sha(root / 'bin' / name) == expected
    if not args.accounting_only:
        assert sha(root / 'bin/trace-receipt') == freeze['probe']['binary_sha256']
    events = [json.loads(x) for x in (root / 'run/native/events.jsonl').read_text().splitlines()]
    samples = [json.loads(x) for x in (root / 'run/native/samples.jsonl').read_text().splitlines()]
    stages = module(root / 'helpers/reconcile_j.py').reconcile(
        meta, final, events, samples, trace, identity['source'], 16, 'totalpcs-v5')
    assert stages == json.loads((root / 'run/stages.json').read_text())
    costs = module(root / 'helpers/core_costs.py').summarize(stages, paper_rate=7_200_000)
    assert costs == json.loads((root / 'run/core-costs.json').read_text())
    # Replay the execution-only probe and the native verifier from the packet.
    # This checks binding again; it deliberately does not rerun the prover timer.
    assert json.loads((root / 'run/trace-work.txt').read_text().splitlines()[0]) == trace
    if not args.accounting_only:
        p = subprocess.run([root / 'bin/trace-receipt', root / 'program.elf', root / 'input.bin',
                            '65536'], text=True, capture_output=True)
        assert p.returncode == 0 and json.loads(p.stdout.splitlines()[0]) == trace
        assert p.stdout == (root / 'run/trace-work.txt').read_text()
    jail = root / 'run/verify-inputs'
    base = [str(root / 'bin/magnetar-verify'), '--vk', str(jail / 'vk.bin'),
            '--cycles', '65536', '--proof', str(jail / 'proof.bin'),
            '--public', str(jail / 'public.json')]
    probes = [('honest', None, None), ('proof', '--proof', str(jail / 'changed.bin')),
              ('output', '--public', str(jail / 'changed-public.json')),
              ('key', '--vk', str(jail / 'other-vk.bin')),
              ('request', '--cycles', '65535')]
    for label, flag, value in ([] if args.accounting_only else probes):
        cmd = base.copy()
        if flag:
            cmd[cmd.index(flag) + 1] = value
        p = subprocess.run(cmd, cwd=jail, text=True, capture_output=True)
        assert p.returncode == 0 if label == 'honest' else p.returncode > 0, label
        assert (' ACCEPT' if label == 'honest' else 'magnetar-verify: REJECT') in p.stdout + p.stderr
    public = json.loads((jail / 'public.json').read_text())
    assert public['output'] == trace['output'] and public['input'] == (root / 'input.bin').read_bytes().hex()
    assert (jail / 'vk.bin').stat().st_size <= 4096
    if args.report:
        work = json.loads((root / 'work.json').read_text())
        assert set(work) == {r['stage'] for r in costs['stages']}
        text = ['# Current-production 2^16 prover CPU cost', '',
                f"CPU_us_per_cycle={costs['total_core_us_per_trace_cycle']:.9f}; whole_budget_us=1.6666667; security=conditional.", '',
                f"Source {identity['source']}; CPU {final['cpu_s']:.6f}s; elapsed {final['elapsed_s']:.6f}s; kernel peak RSS {final['rss_kib_lifetime_peak']}KiB.", '',
                '|Stage|Elapsed s|CPU s|CPU us/cycle|Whole budget multiple|Sampled RSS MiB|CPU/elapsed|Work geometry|',
                '|---|---:|---:|---:|---:|---:|---:|---|']
        for r in costs['stages']:
            text.append(f"|{r['stage']}|{r['wall_s']:.6f}|{r['cpu_s']:.6f}|{r['core_us_per_trace_cycle']:.6f}|{r['ratio_to_paper_whole_cycle_core_budget']:.3f}|{r['rss_kib_sampled_peak']/1024:.3f}|{r['observed_cpu_parallelism']:.3f}|{work[r['stage']]}|")
        text += ['', 'Stage CPU and RSS are asynchronous samples; lifetime CPU and peak RSS are kernel wait4 observations. Nested markers are not added to top-level intervals. Work geometry is source/probe data, not measured arithmetic operation counts. No cross-host speedup or whole-system security follows.']
        args.report.write_text('\n'.join(text) + '\n')
    if args.accounting_only:
        print('E_PROFILE_ACCOUNTING_RECHECK_PASS; native replay=NOT_RUN')
    else:
        print('E_PROFILE_RECHECK_PASS; honest=ACCEPT; proof/output/key/request=REJECT')
    return 0


if __name__ == '__main__':
    sys.exit(main())
