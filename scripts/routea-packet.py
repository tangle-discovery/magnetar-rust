#!/usr/bin/env python3
"""Create a self-contained compressed evidence packet and Knowledge page index."""
import base64
import hashlib
import io
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'artifacts/verify-growth/routea-j'
PREFIX = 'pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-j/'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    assert json.loads((BASE / 'pair/pair.json').read_text())['status'] == 'FINISHED'
    dest = BASE / 'exports'
    dest.mkdir(exist_ok=True)
    files = [p for p in BASE.rglob('*') if p.is_file() and 'exports' not in p.relative_to(BASE).parts and p.name != 'check-binding' and not p.name.endswith('.tmp')]
    scripts = ['routea-evidence.py', 'routea-bind22a.py', 'routea-followup.py', 'assess-routea-evidence.py', 'routea-trace-check.py', 'routea-packet.py', 'routea-recheck.py', 'check-current-binding.py', 'check-current-binding.rs', 'selfcheck.sh']
    files += [ROOT / 'scripts' / p for p in scripts]
    files += [ROOT / f'guests/scale/bin/fibonacci-scale.e{k}.elf' for k in (12, 20)]
    files += [ROOT / 'guests/scale/src/fibonacci-scale/main.rs', ROOT / 'guests/scale/calib.csv']
    manifest = {}
    archive = dest / 'final-evidence.tar.xz'
    with tarfile.open(archive, 'w:xz', preset=6) as tar:
        for p in sorted(files):
            raw = p.read_bytes()
            name = str(p.relative_to(ROOT))
            manifest[name] = {'bytes': len(raw), 'sha256': sha(raw)}
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(raw))
        raw = (json.dumps(manifest, indent=2) + '\n').encode()
        info = tarfile.TarInfo('packet-members.json')
        info.size = len(raw)
        tar.addfile(info, io.BytesIO(raw))
    raw = archive.read_bytes()
    parts = []
    for i, offset in enumerate(range(0, len(raw), 262144)):
        part = raw[offset:offset+262144]
        name = f'final-evidence.part{i:03}.b64'
        (dest / name).write_text(base64.b64encode(part).decode() + '\n')
        parts.append({'page': PREFIX + name + '.md', 'bytes': len(part), 'sha256': sha(part)})
    data = {'kind': 'evidence', 'archive_sha256': sha(raw), 'archive_bytes': len(raw), 'parts': parts,
            'native_verifier_sha256': json.loads((BASE / 'pair/pair.json').read_text())['hashes']['target/release/magnetar-verify'],
            'members': len(manifest), 'excluded': 'Native executable bytes are represented by exact hashes. The helper is reproducible from included source. Current proof, modified proofs, keys, public inputs, ELF bytes, logs and process snapshots are included.'}
    (dest / 'final-index.json').write_text(json.dumps(data, indent=2) + '\n')
    print(json.dumps(data, indent=2))


if __name__ == '__main__':
    main()
