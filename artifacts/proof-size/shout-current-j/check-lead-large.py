#!/usr/bin/env python3
"""Independently decode retained lead proof bytes; do not rerun the prover."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    root, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    evidence = '3d52ff3bcb7a8dbaf94b1c80c1963f587949b43d'
    prefix = 'artifacts/proof-size/run-j/native-current-e20/'
    for name in ['proof.bin', 'vk.bin', 'seed.bin', 'public.json', 'receipt.json']:
        data = subprocess.check_output(['git', 'show', evidence + ':' + prefix + name], cwd=root)
        (out / name).write_bytes(data)
    lead = json.loads((out / 'receipt.json').read_text())
    assert sha(out / 'proof.bin') == lead['proof_sha256'] == '79c2bb96fe57eaad3ff5596f9f8dcdbe64c21f9e35af2771415d1fd7d88d3048'
    assert (out / 'seed.bin').read_bytes().hex() == lead['input_hex']
    source = root / 'artifacts/proof-size/shout-current-j/decode-lead-large.rs'
    library = root / 'target/release/libmprove.rlib'
    native = out / 'decode-lead-large'
    compile_cmd = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
        '-L', 'dependency=' + str(root / 'target/release/deps'),
        '--extern', 'mprove=' + str(library), str(source), '-o', str(native)]
    start = time.monotonic()
    subprocess.run(compile_cmd, check=True, cwd=root, capture_output=True)
    cmd = [str(native), str(out / 'proof.bin'), str(out / 'vk.bin')]
    result = subprocess.run(cmd, cwd=out, capture_output=True, text=True, check=True)
    (out / 'decode.stdout').write_text(result.stdout)
    (out / 'decode.stderr').write_text(result.stderr)
    decoded = json.loads(result.stdout.splitlines()[0])
    assert decoded['proof_bytes'] == lead['proof_bytes'] == 905316
    assert decoded['retired'] == lead['retired'] == 732652
    assert decoded['n'] == lead['log2_t'] == 20
    assert decoded['requested'] == lead['requested_cycles'] == 1048576
    sections = {r['name']: r for r in lead['sections']}
    assert sections['Shout']['bytes'] == decoded['shout_bytes'] == 7604
    assert sections['Mosaic']['bytes'] == 566152
    n, a, w = [decoded[k] for k in ['n', 'a', 'w']]
    legacy_formula = 1356 + 564*n + 432*a + 200*w + 100*3
    assert legacy_formula == 17128
    assert decoded['shout_bytes'] - legacy_formula == -9524
    report = {'kind': 'independent-native-codec-observation',
        'evidence_commit': evidence, 'lead_producer_source': lead['source_commit'],
        'decoder_source_commit': subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
        'decoder_rs_sha256': sha(source), 'mprove_rlib_sha256': sha(library),
        'native_decoder_sha256': sha(native), 'proof_sha256': sha(out/'proof.bin'),
        'input_hex': lead['input_hex'], 'guest_sha256': lead['guest_sha256'],
        'compile_argv': compile_cmd, 'decode_argv': cmd,
        'compile_and_decode_wall_s': time.monotonic()-start,
        'toolchain': subprocess.check_output(['rustc','--version'],text=True).strip(),
        'decoded': decoded, 'legacy_shout_formula_bytes': legacy_formula,
        'shout_formula_delta': -9524, 'lead_mosaic_bytes': 566152,
        'combined_delta_arithmetic': -9524 + 24 + 8,
        'scope': 'Native C3/Shout codec and schedule audit of retained lead bytes. No prover run and no independent combined-proof verification. Legacy count is formula-derived here, not a new measured baseline. Lead producer source9a12003 unavailable locally; producer provenance and 14 cryptographic rejection results remain lead observations.'}
    (out/'independent-receipt.json').write_text(json.dumps(report,indent=2)+'\n')
    print(result.stdout, end='')


if __name__ == '__main__':
    main()
