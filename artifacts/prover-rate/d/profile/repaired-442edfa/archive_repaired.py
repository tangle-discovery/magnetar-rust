#!/usr/bin/env python3
"""Archive/restore repaired native evidence, refusing changed existing files."""
import argparse
import base64
import hashlib
import io
import json
import lzma
from pathlib import Path
import tarfile

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[4]


def digest(b):
    return hashlib.sha256(b).hexdigest()


def pack():
    assert json.loads((OUT/'validity.json').read_text())['validity'] == 'SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID'
    files = [p for p in sorted(OUT.rglob('*')) if p.is_file()
             and not any(n in p.parts for n in ['encoded', '__pycache__'])
             and not p.name.startswith(('bundle.', 'publication-'))
             and p.name not in ['rustup-init', 'archive.log', 'archive-restore.log']]
    records = []
    with tarfile.open(OUT/'bundle.tar.xz', 'w:xz', preset=6) as archive:
        for p in files:
            raw = p.read_bytes()
            rel = str(p.relative_to(ROOT))
            entry = tarfile.TarInfo(rel)
            entry.size, entry.mode, entry.mtime = len(raw), p.stat().st_mode & 0o777, 0
            archive.addfile(entry, io.BytesIO(raw))
            records.append({'path': rel, 'bytes': len(raw), 'sha256': digest(raw), 'mode': entry.mode})
    compressed = (OUT/'bundle.tar.xz').read_bytes()
    encoded = base64.encodebytes(compressed)
    (OUT/'bundle.tar.xz.b64').write_bytes(encoded)
    (OUT/'bundle.manifest.json').write_text(json.dumps({'format': 'tar.xz/base64',
        'archive_sha256': digest(compressed), 'base64_sha256': digest(encoded), 'files': records}, indent=2)+'\n')
    restore()
    print('REPAIRED_ARCHIVE_ROUNDTRIP_PASS')


def restore():
    manifest = json.loads((OUT/'bundle.manifest.json').read_text())
    encoded = (OUT/'bundle.tar.xz.b64').read_bytes()
    assert digest(encoded) == manifest['base64_sha256']
    raw = base64.decodebytes(encoded)
    assert digest(raw) == manifest['archive_sha256']
    expected = {r['path']: r for r in manifest['files']}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz') as archive:
        members = archive.getmembers()
        assert len(members) == len(expected)
        for member in members:
            assert member.isfile() and member.name in expected
            target = ROOT/member.name
            assert target.resolve().is_relative_to(OUT)
            data = archive.extractfile(member).read()
            row = expected.pop(member.name)
            assert len(data) == row['bytes'] and digest(data) == row['sha256']
            if target.exists():
                assert target.read_bytes() == data, 'changed existing evidence: ' + member.name
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                target.chmod(row['mode'])
        assert not expected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['pack', 'restore'])
    if parser.parse_args().action == 'pack':
        pack()
    else:
        restore()
        print('REPAIRED_ARCHIVE_RESTORE_PASS')
