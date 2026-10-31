#!/usr/bin/env python3
"""Bind carried 25b proofs to immutable git bytes, without guessing producers."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys

from wire_anatomy import parse, require, strict_json

CARRIER = '15903c122ea2470887e2bf9f04aaa49e5b93c0f7'
BASE = '9a945f651e3b2f2e1b1e78901c497ea10b9872e5'
ELF = 'guests/scale/bin/fibonacci-scale.e20.elf'
SAMPLES = {
    'v6': ('benches/v6/run/fibonacci-scale.e20',
           'cb5cca07b2fdebcdc13854ce5c2a5d2ccc52426c'),
    'diet6': ('benches/scale/diet6-rebase/run/fibonacci-scale.20',
              '55d83bd59c13de49f7195eb1de091c443769c98c'),
}


def get(rev, path):
    return subprocess.check_output(['git', 'show', rev + ':' + path])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    root = Path.cwd().resolve()
    out = a.output.resolve()
    require(out.is_relative_to(root / 'scripts/proof-size/anatomy'), 'output outside ownership')
    require(not out.exists(), 'preserve old evidence; choose a new output directory')
    out.mkdir(parents=True)
    report = dict(schema='magnetar-inherited-anatomy-v1', carrier_commit=CARRIER,
                  carrier_tag='magnetar-rust-20261025b/rc1',
                  fresh_baseline_commit=BASE, samples={})
    for label, (directory, first_commit) in SAMPLES.items():
        d = out / label
        d.mkdir()
        files = {}
        for name in ['proof.bin', 'vk.bin', 'seed.bin', 'public.json']:
            path = directory + '/' + name
            value = get(CARRIER, path)
            require(value == get(BASE, path) == get(first_commit, path),
                    'carried artifact differs from original commit')
            (d / name).write_bytes(value)
            files[name] = dict(sha256=hashlib.sha256(value).hexdigest(), bytes=len(value),
                              git_blob=subprocess.check_output(['git', 'rev-parse',
                                     CARRIER + ':' + path], text=True).strip(), path=path)
        elf = get(CARRIER, ELF)
        require(elf == get(BASE, ELF) == get(first_commit, ELF), 'ELF changed across carriers')
        (d / 'program.elf').write_bytes(elf)
        files['program.elf'] = dict(sha256=hashlib.sha256(elf).hexdigest(), bytes=len(elf), path=ELF)
        public = strict_json((d / 'public.json').read_text())
        require(public['input'] == (d / 'seed.bin').read_bytes().hex(), 'seed/public mismatch')
        require(public['program'] == (d / 'vk.bin').read_bytes()[11:43].hex(),
                'public/vk program mismatch')
        anatomy = parse((d / 'proof.bin').read_bytes(), (d / 'vk.bin').read_bytes())
        (d / 'anatomy.json').write_text(json.dumps(anatomy, sort_keys=True) + '\n')
        require(anatomy['T'] == 1 << 20 and anatomy['retired'] == 732652,
                'historical T/retired mismatch')
        require(anatomy['total'] == 956804 and anatomy['stages']['Mosaic'] == 595112,
                'rounded inherited description does not match exact carried artifact')
        entry = dict(files=files, first_artifact_commit=first_commit,
                     carrier_source_commit=CARRIER, producer_source_commit='UNKNOWN',
                     producer_binary_sha256='UNKNOWN', original_2_pow_20_command='UNKNOWN',
                     actual_T=anatomy['T'], retired=anatomy['retired'],
                     proof_bytes=anatomy['total'], mosaic_bytes=anatomy['stages']['Mosaic'],
                     binding_scope='git carrier + exact bytes + public/vk/seed consistency; '
                                   'not producer source/binary attestation')
        if label == 'v6':
            table = get(CARRIER, 'benches/v6/summary.csv').decode()
            row = next(r for r in csv.DictReader(io.StringIO(table)) if
                       r['class_log2t'] == '20' and r['shape'] == 'fibonacci-scale')
            require(row['seed_hex'] == public['input'] and int(row['retired']) == anatomy['retired'],
                    'historical CSV mismatch')
            entry['historical_row'] = row
            entry['hardware'] = 'UNKNOWN: v6 CSV/logs do not attest exact host/binary'
            for name in ['pr.log', 'pp.log', 'vf.log']:
                (d / name).write_bytes(get(CARRIER, directory + '/' + name))
        else:
            header = get(CARRIER, 'benches/scale/diet6-rebase/README.txt').decode()
            entry['claimed_producer_source_commit'] = '8c23ae4c71cc275f7bd0620b6081d53868bf5dd5'
            entry['claimed_hardware_receipt'] = header.strip()
            entry['producer_source_commit'] = 'UNKNOWN: README is a claim, no binary digest receipt'
            entry['original_2_pow_20_command'] = get(CARRIER, directory + '/runner.sh').decode()
            (d / 'runner.sh').write_text(entry['original_2_pow_20_command'])
            (d / 'README.txt').write_text(header)
            (d / 'prove.log').write_bytes(get(CARRIER,
                'benches/scale/diet6-rebase/logs/fibonacci-scale.20.prove.log'))
        report['samples'][label] = entry
    (out / 'binding.json').write_text(json.dumps(report, indent=2) + '\n')
    print('INHERITED CARRIER BINDING PASS; producer source/binary UNKNOWN')


if __name__ == '__main__':
    main()
