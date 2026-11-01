#!/usr/bin/env python3
"""Recheck archived RC5 native/count receipts and shipped verifier; never prove."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'artifacts/prover-rate/d/rc5-e20'
COUNTS = ROOT / 'artifacts/prover-rate/d/rc5-e20-counts'
SOURCE = '2b2a908759c1c9e8cad31d8b4a48e024160504ca'
def read(p): return json.loads(p.read_text())
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def lines(p): return [json.loads(x) for x in p.read_text().splitlines()]

def main():
    native = OUT / 'run'
    manifest = read(OUT / 'transport/packed-release-manifest.json')
    freeze = read(OUT / 'bundle/freeze.json')
    receipt = read(OUT / 'receipt.json')
    meta, final, trace = [read(native / name) for name in ['native/meta.json', 'native/final.json', 'trace.json']]
    assert manifest['source_commit'] == freeze['source_commit'] == receipt['source'] == meta['source'] == SOURCE
    assert read(OUT / 'admission.json')['status'] == 'FROZEN_RELEASE_PROFILE_COMPLETE'
    assert manifest['archive_bytes'] == (OUT / 'transport/packed-release.tar.xz').stat().st_size == 2047908
    assert manifest['archive_sha256'] == sha(OUT / 'transport/packed-release.tar.xz')
    for name, digest in manifest['frozen_binaries'].items():
        assert sha(native / 'frozen-bin' / name) == sha(OUT / 'bundle/frozen-bin' / name) == digest
    assert meta['binary']['sha256'] == manifest['frozen_binaries']['magnetar-prove']
    assert sha(OUT / 'input.bin') == meta['inputs'][1]['sha256']
    assert meta['inputs'][0]['sha256'] == manifest['elf_sha256']
    assert sha(native / 'identity.json') == meta['inputs'][2]['sha256']
    stages = module('reconcile_j').reconcile(meta, final, lines(native / 'native/events.jsonl'),
                lines(native / 'native/samples.jsonl'), trace, SOURCE, 20, 'totalpcs-v5')
    assert stages == read(native / 'stages.json')
    assert receipt['proof_bytes'] == (native / 'proof.bin').stat().st_size == 1189212
    assert receipt['proof_sha256'] == sha(native / 'proof.bin')
    assert receipt['vk_bytes'] == (native / 'vk.bin').stat().st_size == 155
    control_names = ['byteflip', 'changed-output', 'changed-input', 'changed-request', 'cross-key',
                     'source-G', 'source-ROM', 'source-RAM0', 'shared-terminal']
    for name in control_names:
        assert 'magnetar-verify: REJECT' in (OUT / 'fresh-controls' / (name + '.log')).read_text()
    assert ' ACCEPT' in (OUT / 'fresh-controls/honest.log').read_text()
    count_freeze = read(COUNTS / 'count-freeze.json'); count_receipt = read(COUNTS / 'receipt.json')
    count_final = read(COUNTS / 'native/final.json')
    assert count_final['complete'] is True and count_final['exit_code'] == 0
    assert count_receipt['release_proof_identical'] is True
    assert (COUNTS / 'proof.bin').read_bytes() == (native / 'proof.bin').read_bytes()
    assert sha(COUNTS / 'frozen-count-bin/magnetar-prove') == count_freeze['instrumented_binary_sha256']
    counts = read(COUNTS / 'counts-core-schema.json')
    assert counts['production_source'] == count_freeze['production_source'] == SOURCE
    assert counts['trace_rows'] == trace['records'] == 1048576
    assert counts['paper_corresponding_operation_counts'] == 'UNKNOWN'
    labels = [r['stage'] for r in stages['stages']]
    raw = module('field_count_assess').reconcile(lines(COUNTS / 'counts.jsonl'), labels[:-1] + ['cli_exit'])
    for stage in raw['stages']:
        actual = counts['stages'][stage['stage']]
        for key, value in stage['counts'].items(): assert value == actual[key]
        assert actual['base_backend_generic_products_inclusive'] == sum(actual[k] for k in ['backend_pclmul_products', 'backend_portable_products', 'backend_pmull_products', 'arith_generic_products'])
        assert actual['backend_nontrivial_products'] == actual['backend_arg_other'] + actual['arith_generic_products'] - actual['arith_unit_operand_generic']
    assert all(counts['whole'][k] == sum(c[k] for c in counts['stages'].values()) for k in counts['whole'])
    assert read(COUNTS / 'core-costs-with-counts.json') == module('core_costs').summarize(stages, counts)
    assert count_receipt['count_snapshot_sha256'] == sha(COUNTS / 'counts.jsonl')
    assert count_receipt['counts_schema_sha256'] == sha(COUNTS / 'counts-core-schema.json')
    assert sha(OUT / 'root-gates/gates-receipt.json') == freeze['gates_sha256']
    # One final honest check uses only the shipped verifier, compact key and
    # archived public/proof files. It never executes a guest or invokes a prover.
    command = [native / 'frozen-bin/magnetar-verify', '--vk', native / 'vk.bin', '--proof', native / 'proof.bin',
               '--public', native / 'public.json', '--cycles', '1048576']
    p = subprocess.run(list(map(str, command)), cwd=OUT / 'fresh-controls', capture_output=True, text=True)
    assert p.returncode == 0 and ' ACCEPT' in p.stdout + p.stderr
    print('RC5_E20_NATIVE_COUNTS_ARCHIVE_RECHECK_PASS')

if __name__ == '__main__': main()
