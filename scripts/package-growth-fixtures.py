#!/usr/bin/env python3
"""Retain public native growth fixtures as a literal Knowledge-compatible file.

Restore: mkdir RESTORED; base64 -d PACKET.b64 | tar xzf - -C RESTORED
Then audit-verifier-growth.py --cases RESTORED/cases.json --out MEASUREMENT.
Only the listed public fixture files enter the archive; binaries/tool caches
and credential-bearing environment files are never collected.
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    source = args.fixtures.resolve()
    cases = json.loads((source / 'cases.json').read_text())
    if set(cases) != {'12', '14', '20'}:
        parser.error('all three completed public fixture cases required')
    files = {}
    portable = {}
    common_seed = None
    for power in ['12', '14', '20']:
        portable[power] = {}
        for key, filename in [('program', 'program.elf'), ('seed', 'seed.bin'),
                              ('vk', 'vk.bin'), ('proof', 'proof.bin'), ('public', 'public.json')]:
            data = Path(cases[power][key]).read_bytes()
            archive_path = f'e{power}/{filename}'
            files[archive_path] = data
            portable[power][key] = archive_path
        seed = files[f'e{power}/seed.bin']
        if len(seed) != 32 or (common_seed is not None and seed != common_seed):
            parser.error('exact shared32-byte seed required')
        common_seed = seed
        public = json.loads(files[f'e{power}/public.json'])
        if public['program'] != sha(files[f'e{power}/program.elf']):
            parser.error('ELF identity differs from public program')
        for log in ['command-0.log', 'command-1.log']:
            files[f'e{power}/{log}'] = (source / f'e{power}' / log).read_bytes()
    files['cases.json'] = (json.dumps(portable, indent=2) + '\n').encode()
    files['preparation.json'] = (source / 'preparation.json').read_bytes()
    manifest = {name: {'sha256': sha(data), 'bytes': len(data)} for name,data in files.items()}
    files['packet-manifest.json'] = (json.dumps(manifest, indent=2) + '\n').encode()
    tar_bytes = io.BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode='w', format=tarfile.PAX_FORMAT) as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    compressed = gzip.compress(tar_bytes.getvalue(), mtime=0)
    encoded = base64.encodebytes(compressed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(encoded)
    receipt = {'scope': 'public native fixtures, not a full-system soundness certificate',
               'gzip_sha256': sha(compressed), 'base64_sha256': sha(encoded),
               'base64_bytes': len(encoded), 'members': manifest}
    args.out.with_suffix(args.out.suffix + '.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'GROWTH_PACKET_WRITTEN files={len(files)} bytes={len(encoded)} sha256={sha(encoded)}')


if __name__ == '__main__':
    main()
