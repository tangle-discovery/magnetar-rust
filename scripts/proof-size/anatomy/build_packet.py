#!/usr/bin/env python3
"""Freeze byte evidence and runnable scripts into one portable Knowledge page."""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import sys

from wire_anatomy import parse, require


def main():
    own = Path(__file__).resolve().parent
    files = {}
    candidates = list(own.glob('*.py')) + list((own / 'logs').glob('*'))
    candidates += [p for p in (own / 'artifacts').rglob('*') if p.is_file() and
                   not any(x in p.name for x in ['bundle', 'packet'])]
    for p in sorted(candidates):
        if '__pycache__' in p.parts:
            continue
        value = p.read_bytes()
        files[str(p.relative_to(own))] = dict(bytes=len(value),
            sha256=hashlib.sha256(value).hexdigest(),
            gzip_base64=base64.b64encode(gzip.compress(value, mtime=0)).decode())
    samples = {}
    for path in ['inherited-25b/v6', 'inherited-25b/diet6', 'fresh-e12', 'fresh-e20']:
        p = own / 'artifacts' / path
        if (p / 'proof.bin').exists():
            r = parse((p / 'proof.bin').read_bytes(), (p / 'vk.bin').read_bytes())
            samples['artifacts/' + path] = dict(
                report_sha256=hashlib.sha256(json.dumps(r, sort_keys=True,
                    separators=(',', ':')).encode()).hexdigest(),
                total=r['total'], T=r['T'], retired=r['retired'], proof_sha256=r['proof_sha256'])
    packet = dict(schema='magnetar-byte-evidence-packet-v1', files=files, samples=samples,
                  warning='Captured CLI receipts are evidence, not independently rerun cryptographic gates. '
                          'Full security remains unestablished; no promotion.')
    prefixes = {'common': ''}
    prefixes.update({p.replace('artifacts/', '').replace('/', '-'): p for p in samples})
    for label, prefix in prefixes.items():
        selected = {k: v for k, v in files.items() if
                    (k.startswith(prefix + '/') if prefix else
                     not any(k.startswith(s + '/') for s in samples))}
        part = dict(schema=packet['schema'], files=selected,
                    samples={prefix: samples[prefix]} if prefix else {}, warning=packet['warning'])
        result = own / ('artifacts/bundle-' + label + '.json.md')
        result.write_text('---\nkind: evidence\n---\n```json\n' +
                          json.dumps(part, sort_keys=True, separators=(',', ':')) + '\n```\n')
        print('PACKET PASS ' + label + ' bytes=' + str(result.stat().st_size))


if __name__ == '__main__':
    main()
