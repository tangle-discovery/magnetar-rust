#!/usr/bin/env python3
"""Calibrate evidence accounting; synthetic records never count as native proofs."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('accountant', BASE/'account-retained.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def main():
    results = []
    observed = module.account(BASE/'inherited/paired')
    assert observed['proofs']['e12']['valid_retained_artifact']
    assert not observed['ready_for_native_verify']
    results.append('real retained e12 accepted as receipt-consistent; missing e20 refused')
    # This manufactures only accounting metadata. The wrapper still requires
    # original binaries/source and actual native verification before acceptance.
    with tempfile.TemporaryDirectory(prefix='accounting-calibration-', dir=BASE) as tmp:
        pair = Path(tmp)/'paired'
        shutil.copytree(BASE/'inherited/paired', pair)
        fixture = json.loads((pair/'fixtures.json').read_text())[1]
        d = pair/'e20'
        proof = bytearray((pair/'e12/proof.bin').read_bytes())
        struct.pack_into('<I', proof, 8, 21)
        struct.pack_into('<I', proof, 12, 1 << 20)
        struct.pack_into('<I', proof, 20, 1 << 20)
        (d/'proof.bin').write_bytes(proof)
        (d/'public.json').write_text(json.dumps({'program': fixture['elf_sha256'],
            'input': module.SEED, 'output': fixture['output_hex_reference']}))
        receipt = json.loads((pair/'proofs-receipt.json').read_text())
        receipt['proofs']['e20'] = {'bytes': len(proof), 'vk_bytes': (d/'vk.bin').stat().st_size,
            'header_u32': list(struct.unpack_from('<IIIIII', proof)),
            'hashes': {name: module.sha(d/name) for name in ['vk.bin', 'proof.bin', 'public.json']}}
        (pair/'proofs-receipt.json').write_text(json.dumps(receipt))
        assert module.account(pair)['ready_for_native_verify']
        results.append('synthetic metadata-complete accounting fixture accepted; native validity UNASSESSED')
        original_proof = bytes(proof)
        original_public = (d/'public.json').read_bytes()
        original_receipt = (pair/'proofs-receipt.json').read_bytes()
        cases = [
            ('missing second proof', lambda: (d/'proof.bin').unlink()),
            ('blank proof', lambda: (d/'proof.bin').write_bytes(b'')),
            ('corrupt proof body', lambda: (d/'proof.bin').write_bytes(original_proof[:-1]+bytes([original_proof[-1]^1]))),
            ('wrong retired header', lambda: (d/'proof.bin').write_bytes(original_proof[:12]+struct.pack('<I', 4096)+original_proof[16:])),
            ('wrong input', lambda: (d/'public.json').write_text(json.dumps({'program': fixture['elf_sha256'], 'input': '00'*32, 'output': fixture['output_hex_reference']}))),
            ('NaN byte count', lambda: (pair/'proofs-receipt.json').write_text(json.dumps(dict(receipt, proofs=dict(receipt['proofs'], e20=dict(receipt['proofs']['e20'], bytes=float('nan'))))))),
            ('missing emission receipt', lambda: (pair/'proofs-receipt.json').write_text(json.dumps(dict(receipt, proofs={'e12': receipt['proofs']['e12']})))),
        ]
        for name, corrupt in cases:
            (d/'proof.bin').write_bytes(original_proof)
            (d/'public.json').write_bytes(original_public)
            (pair/'proofs-receipt.json').write_bytes(original_receipt)
            corrupt()
            outcome = module.account(pair)
            assert not outcome['ready_for_native_verify'], (name, outcome)
            results.append('refused '+name)
        # On this current-source checkout the original pair is absent. The
        # wrapper must return before invoking any child or creating outputs.
        repo = BASE.parents[3]
        native = subprocess.run([sys.executable, str(BASE/'verify-retained.py'), '--repo', str(repo)],
                                capture_output=True, text=True)
        assert native.returncode == 2 and 'no child launched' in native.stdout, native
        results.append('original-driver wrapper refused absent pair/current-source regime before launching child')
    print(json.dumps({'kind': 'check', 'cases': results, 'native_proves': 0,
                      'native_pair_acceptance': 'UNASSESSED', 'growth': 'UNKNOWN'}, indent=2))
    print(f'ACCOUNTING_CALIBRATION_PASS cases={len(results)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
