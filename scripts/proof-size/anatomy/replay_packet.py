#!/usr/bin/env python3
"""Recompute a Knowledge packet's bytes and ruler canaries, without Cargo/git.

Usage: python3 replay_packet.py bundle.json.md
The bundle page contains one fenced JSON object with compressed file contents.
This runs the delivered accountant on inputs, never a claimed verdict as code.
"""
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def read_page(path, language):
    text = Path(path).read_text()
    begin = '```' + language + '\n'
    if text.count(begin) != 1:
        raise ValueError('expected one ' + language + ' block')
    return text.split(begin, 1)[1].split('\n```', 1)[0]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('bundle', type=Path, nargs='+')
    a = ap.parse_args()
    packet = dict(files={}, samples={})
    for page in a.bundle:
        part = json.loads(read_page(page, 'json'))
        for key in ['files', 'samples']:
            for name, value in part[key].items():
                if name in packet[key] and packet[key][name] != value:
                    raise ValueError('conflicting packet entry: ' + name)
                packet[key][name] = value
    with tempfile.TemporaryDirectory(prefix='magnetar-byte-replay-') as tmp:
        tmp = Path(tmp)
        for name, item in packet['files'].items():
            path = tmp / name
            if not path.resolve().is_relative_to(tmp):
                raise ValueError('unsafe packet path')
            value = gzip.decompress(base64.b64decode(item['gzip_base64'], validate=True))
            if hashlib.sha256(value).hexdigest() != item['sha256'] or len(value) != item['bytes']:
                raise ValueError('packet file hash mismatch: ' + name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)
        spec = importlib.util.spec_from_file_location('wire_anatomy', tmp / 'wire_anatomy.py')
        module = importlib.util.module_from_spec(spec)
        sys.modules['wire_anatomy'] = module
        spec.loader.exec_module(module)
        for sample, expected in packet['samples'].items():
            d = tmp / sample
            report = module.parse((d / 'proof.bin').read_bytes(), (d / 'vk.bin').read_bytes())
            canonical = json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
            if hashlib.sha256(canonical).hexdigest() != expected['report_sha256']:
                raise ValueError('recomputed report differs: ' + sample)
            result = subprocess.run([sys.executable, str(tmp / 'test_accountant.py'),
                                     str(d / 'proof.bin'), '--vk', str(d / 'vk.bin')],
                                    text=True, capture_output=True)
            if result.returncode or 'ACCOUNTANT CALIBRATION PASS' not in result.stdout:
                raise ValueError('ruler failed: ' + result.stdout + result.stderr)
            print(sample + ': ' + result.stdout.splitlines()[0])
        print('WIRE ACCOUNTING REPLAY PASS')


if __name__ == '__main__':
    main()
