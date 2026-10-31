#!/usr/bin/env python3
"""Validate retained e20 bytes, command receipts and exact partitions; no prove."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from wire_anatomy import parse


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    own = Path(__file__).resolve().parent
    root = own.parents[2]
    sample = own / 'artifacts/fresh-e20'
    manifest = json.loads((sample / 'manifest.json').read_text())
    report = parse((sample / 'proof.bin').read_bytes(), (sample / 'vk.bin').read_bytes())
    assert (report['T'], report['retired'], report['total']) == (1048576, 732652, 912812)
    assert report == json.loads((sample / 'anatomy-independent.json').read_text())
    checked, absent, changed = [], [], []
    for path, digest in manifest['hashes'].items():
        p = root / path
        if not p.exists():
            absent.append(path)
        elif sha(p) != digest:
            changed.append(path)
        else:
            checked.append(path)
    # Parser evolved during original audit; only its capture-time hash differs.
    assert changed == ['scripts/proof-size/anatomy/wire_anatomy.py'], changed
    command_results = []
    for c in manifest['commands']:
        label = c['label']
        log, timing = sample / (label + '.log'), sample / (label + '.time.json')
        assert sha(log) == c['log_sha256'] and sha(timing) == c['time_sha256']
        t = json.loads(timing.read_text())
        assert t['exit'] == c['exit']
        if label.startswith('reject-'):
            assert t['exit'] != 0
        else:
            assert t['exit'] == 0
        command_results.append(dict(label=label, exit=t['exit'], log_sha256=sha(log)))
    p = subprocess.run([sys.executable, str(own / 'replay_packet.py'),
                        str(own / 'artifacts/bundle-common.json.md'),
                        str(own / 'artifacts/bundle-ruler.json.md'),
                        str(own / 'artifacts/bundle-fresh-e20.json.md')], capture_output=True, text=True)
    assert p.returncode == 0 and 'WIRE ACCOUNTING REPLAY PASS' in p.stdout
    table = [dict(component=k, bytes_before=v, bytes_after='UNKNOWN',
                  source=report['proof_sha256'], security_effect='repaired measurement pending')
             for k, v in sorted(report['stages'].items())]
    table.append(dict(component='total', bytes_before=report['total'], bytes_after='UNKNOWN',
                      source=report['proof_sha256'], security_effect='no tuning or security closure'))
    result = dict(verdict='RETAINED E20 RECOVERY PASS',
                  original_ref='4e8e65a548644ac0edfc176e3a9c44c3e6737939',
                  source_commit=manifest['source_commit'], source_tree=manifest['source_tree'],
                  source_archive_sha256=manifest['source_archive_sha256'],
                  T=report['T'], retired=report['retired'], proof_sha256=report['proof_sha256'],
                  producer_hardware=manifest['hardware'], producer_commands=command_results,
                  prove_resources=json.loads((sample / 'prove.time.json').read_text()),
                  verified_files=checked, unavailable_original_binaries=absent,
                  capture_time_parser_changed=changed,
                  binary_sha256s={k:v for k,v in manifest['hashes'].items() if k.startswith('target/')},
                  input_sha256=sha(sample / 'seed.bin'), elf_sha256=sha(sample / 'program.elf'),
                  component_table=table, replay_stdout=p.stdout,
                  script_sha256=sha(Path(__file__).resolve()),
                  continuity='fresh allocated container; original native process/session not resumed',
                  inherited25b_producer_identity='UNKNOWN', full_security='NOT ESTABLISHED')
    (own / 'artifacts/resume-baseline-certificate.json').write_text(json.dumps(result, indent=2) + '\n')
    print('RETAINED E20 RECOVERY PASS')


if __name__ == '__main__':
    main()
