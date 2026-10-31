#!/usr/bin/env python3
"""Replay from a Knowledge store root against the explicitly supplied checkout.

Extract this page's single Python block, then run: python3 replay.py --repo PATH.
The source manifest is read as data and matched before executing the stage checks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

PREFIX = Path('pages/magnetar-rust-sandbox/work/proof-size/opening')


def block(path, lang):
    text = path.read_text()
    found = re.findall(r'^```' + lang + r'\n(.*?)^```\s*$', text, re.M | re.S)
    assert len(found) == 1, (path, len(found))
    return found[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', type=Path, required=True)
    args = ap.parse_args()
    repo = args.repo.resolve()
    manifest = json.loads(block(PREFIX / 'field-lift/artifacts/stage-report.json.md', 'json'))
    for name, digest in manifest['source_sha256'].items():
        data = (repo / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest, ('source mismatch', name)
        if name.startswith('crates/mmem/src/'):
            assert block(PREFIX / (name + '.md'), 'rust').encode() == data
    stem = Path('scripts/proof-size/opening/field-lift')
    for f in ['check_stage.py', 'artifacts/theorem_check.py']:
        data = block(PREFIX / 'field-lift' / (f + '.md'), 'python')
        assert data == (repo / stem / f).read_text(), ('reproducer mismatch', f)
    result = subprocess.run([sys.executable, str(repo / stem / 'check_stage.py'), '--repo', str(repo)])
    assert result.returncode == 0, result.returncode
    print('KNOWLEDGE_F256_STAGE_REPLAY_PASS; FULL_ERROR_UNKNOWN')


if __name__ == '__main__':
    main()
