#!/usr/bin/env python3
"""Materialize a Knowledge evidence packet, assess it and optionally rerun native controls."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


def code(path, language):
    return path.read_text().split('```' + language + '\n', 1)[1].split('\n```', 1)[0]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--knowledge-root', type=Path, default=Path.cwd())
    p.add_argument('--verifier', type=Path, help='exact native binary from the measurement; hash is enforced')
    args = p.parse_args()
    base = args.knowledge_root / 'pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-j'
    index = json.loads(code(base / 'final-index.json.md', 'json'))
    parts = []
    for item in index['parts']:
        raw = base64.b64decode(code(args.knowledge_root / item['page'], 'base64'), validate=True)
        assert len(raw) == item['bytes'] and digest(raw) == item['sha256']
        parts.append(raw)
    raw = b''.join(parts)
    assert len(raw) == index['archive_bytes'] and digest(raw) == index['archive_sha256']
    with tempfile.TemporaryDirectory(prefix='routea-packet-') as temp:
        root = Path(temp)
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz') as archive:
            for member in archive:
                path = Path(member.name)
                assert member.isfile() and not path.is_absolute() and '..' not in path.parts
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
        for name, row in json.loads((root / 'packet-members.json').read_text()).items():
            content = (root / name).read_bytes()
            assert len(content) == row['bytes'] and digest(content) == row['sha256']
        artifacts = root / 'artifacts/verify-growth/routea-j'
        subprocess.run([sys.executable, str(root / 'scripts/assess-routea-evidence.py'), '--artifacts', str(artifacts), '--out', str(root / 'assessment.json'), '--selftest'], check=True)
        if args.verifier:
            verifier = args.verifier.resolve()
            assert digest(verifier.read_bytes()) == index['native_verifier_sha256']
            count = 0
            for k in (12, 20):
                d = artifacts / 'pair' / f'e{k}'
                controls = artifacts / f'e{k}-controls'
                cases = [('honest', d / 'vk.bin', d / 'proof.bin', d / 'public.json', 0),
                         ('modified', d / 'vk.bin', controls / f'e{k}-modified.bin', d / 'public.json', 1),
                         ('wrong-output', d / 'vk.bin', d / 'proof.bin', controls / f'e{k}-wrong-output.json', 1),
                         ('cross-program', controls / 'wrong-vk.bin', d / 'proof.bin', d / 'public.json', 1)]
                for name, vk, proof, public, expected in cases:
                    cmd = [str(verifier), '--vk', str(vk), '--cycles', str(1 << k), '--proof', str(proof), '--public', str(public)]
                    run = subprocess.run(cmd, cwd=controls, capture_output=True, text=True)
                    assert run.returncode == expected, (k, name, run.stderr)
                    assert ('ACCEPT' if expected == 0 else 'REJECT') in run.stderr
                    count += 1
            binding = artifacts / 'checks/binding'
            run = subprocess.run([str(verifier), '--vk', str(binding / 'vk.bin'), '--cycles', '8192', '--proof', str(binding / 'modified.bin'), '--public', str(binding / 'public.json')], cwd=binding, capture_output=True, text=True)
            assert run.returncode == 1 and 'vs verify: RoundSumMismatch' in run.stderr
            print(f'NATIVE_PACKET_CONTROLS_PASS={count + 1}')
    print('KNOWLEDGE_ROUTEA_PACKET_PASS')


if __name__ == '__main__':
    main()
