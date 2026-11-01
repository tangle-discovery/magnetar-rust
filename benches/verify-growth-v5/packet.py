#!/usr/bin/env python3
"""Content-addressed bounded evidence packet; preserves bytes, never executes."""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile


def digest(b):
    return hashlib.sha256(b).hexdigest()


def page_bytes(p):
    if not p.exists():
        p = Path(str(p) + '.md')
    payload = p.read_bytes()
    if payload.startswith(b'```'):
        lines = payload.splitlines()
        fence = lines[0].split(b'text')[0].split(b'json')[0]
        assert lines[-1] == fence
        payload = b'\n'.join(lines[1:-1]) + b'\n'
    return payload


def pack(root, encoded, base_root=None, v4_root=None):
    files = []
    for p in root.rglob('*'):
        decoded_binary = p.parent.name == 'frozen-bin' and p.name == 'verify-growth-decoded'
        if not p.is_file() or any(n.startswith('encoded') or n in
                ['api-envelope-v1', 'current-binding', 'restored-check', 'restored-full-v3']
                or (n == 'frozen-bin' and not decoded_binary)
                for n in p.relative_to(root).parts):
            continue
        rel = str(p.relative_to(root))
        if p.name.startswith('packet-'):
            continue
        if not decoded_binary and p.suffix not in ['.json', '.jsonl', '.log', '.md', '.elf', '.bin']:
            continue
        if rel.endswith('guest.raw.elf'):
            continue
        b = p.read_bytes()
        item = {'path': rel, 'sha256': digest(b), 'bytes': len(b), 'mode': p.stat().st_mode & 0o777}
        base_rel = rel.removeprefix('first-complete-v2/')
        if base_root and p.suffix in ['.bin', '.elf'] and (base_root / base_rel).is_file() and digest((base_root / base_rel).read_bytes()) == item['sha256']:
            item['external_base_path'] = base_rel
        elif v4_root and p.name == 'v4-proof.bin':
            point = next(n for n in p.relative_to(root).parts if n in ['e12', 'e14', 'e16', 'e18', 'e20'])
            inherited = Path(point) / 'proof.bin'
            assert digest((v4_root / inherited).read_bytes()) == item['sha256']
            item['external_v4_path'] = str(inherited)
        elif p.name == 'wrong-proof.bin':
            base = (p.parent / 'proof.bin').read_bytes()
            assert len(base) == len(b)
            patch = [[i, y] for i, (x, y) in enumerate(zip(base, b)) if x != y]
            assert len(patch) == 1
            item.update(base_sha256=digest(base), patch=patch)
        files.append(item)
    # Include the binding receipt/logs; rebuild its executable from root source.
    for p in (root / 'current-binding').glob('*'):
        if p.suffix in ['.json', '.log']:
            b = p.read_bytes(); files.append({'path': str(p.relative_to(root)), 'sha256': digest(b), 'bytes': len(b), 'mode': 0o644})
    manifest = {'files': files}
    stream = io.BytesIO(); seen = set()
    with tarfile.open(fileobj=stream, mode='w') as archive:
        def add(name, data):
            info = tarfile.TarInfo(name); info.size = len(data); archive.addfile(info, io.BytesIO(data))
        add('manifest.json', json.dumps(manifest, sort_keys=True).encode())
        for item in files:
            if 'patch' in item or 'external_base_path' in item or 'external_v4_path' in item:
                continue
            if item['sha256'] in seen:
                continue
            seen.add(item['sha256']); add('objects/' + item['sha256'], (root / item['path']).read_bytes())
    compressed = gzip.compress(stream.getvalue(), mtime=0)
    encoded.mkdir(parents=True, exist_ok=True)
    text = base64.b64encode(compressed).decode(); chunks = []
    for i, start in enumerate(range(0, len(text), 64000)):
        payload = text[start:start+64000] + '\n'; name = f'packet.part{i:03}.b64'
        (encoded / name).write_text(payload)
        chunks.append({'path': name, 'sha256': digest(payload.encode()), 'bytes': len(payload)})
    outer = {'schema': 1, 'archive_sha256': digest(compressed), 'archive_bytes': len(compressed), 'chunks': chunks, 'files': len(files)}
    if base_root:
        outer['base_identity_sha256'] = digest((base_root / 'identity.json').read_bytes())
    if v4_root:
        outer['v4_evidence_commit'] = '1dc3be4180a789766c34284ded2738703703e6f7'
        outer['v4_scope'] = 'retained proof bytes only; never re-prove v4'
    (encoded / 'manifest.json').write_text(json.dumps(outer, indent=2) + '\n')
    print('V5_PACKET_PACK_PASS ' + json.dumps({'files': len(files), 'chunks': len(chunks), 'bytes': len(compressed)}))


def restore(encoded, root, base_root=None, v4_root=None):
    outer = json.loads(page_bytes(encoded / 'manifest.json')); pieces = []
    if 'base_identity_sha256' in outer:
        assert base_root is not None, 'this packet requires --base-root'
        assert digest((base_root / 'identity.json').read_bytes()) == outer['base_identity_sha256']
    for item in outer['chunks']:
        payload = page_bytes(encoded / item['path'])
        assert digest(payload) == item['sha256'] and len(payload) == item['bytes']; pieces.append(payload.strip())
    compressed = base64.b64decode(b''.join(pieces), validate=True)
    assert digest(compressed) == outer['archive_sha256'] and len(compressed) == outer['archive_bytes']
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(compressed))) as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        for item in manifest['files']:
            rel = Path(item['path']); assert not rel.is_absolute() and '..' not in rel.parts
            if 'external_v4_path' in item:
                external = Path(item['external_v4_path'])
                assert v4_root is not None, 'this packet requires retained --v4-root bytes'
                assert not external.is_absolute() and '..' not in external.parts
                payload = (v4_root / external).read_bytes()
            elif 'external_base_path' in item:
                external = Path(item['external_base_path'])
                assert base_root is not None and not external.is_absolute() and '..' not in external.parts
                payload = (base_root / external).read_bytes()
            elif 'patch' in item:
                payload = bytearray(archive.extractfile('objects/' + item['base_sha256']).read())
                assert digest(payload) == item['base_sha256']
                for i, value in item['patch']: payload[i] = value
                payload = bytes(payload)
            else:
                payload = archive.extractfile('objects/' + item['sha256']).read()
            assert digest(payload) == item['sha256'] and len(payload) == item['bytes']
            p = root / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(payload); p.chmod(item['mode'])
    print('V5_PACKET_RESTORE_PASS files=' + str(len(manifest['files'])))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('mode', choices=['pack', 'restore'])
    ap.add_argument('--root', type=Path, required=True); ap.add_argument('--encoded', type=Path, required=True)
    ap.add_argument('--base-root', type=Path)
    ap.add_argument('--v4-root', type=Path)
    a = ap.parse_args()
    if a.mode == 'pack': pack(a.root, a.encoded, a.base_root, a.v4_root)
    else: restore(a.encoded, a.root, a.base_root, a.v4_root)
