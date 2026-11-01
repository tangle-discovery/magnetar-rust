#!/usr/bin/env python3
"""Stage exact committed artifact files as single-fenced Knowledge pages.

Binary files use a base64 fence; decode that fence to recover the exact bytes.
This creates local staging only. Runtime knowledge_record is the publishing API.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--commit', required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    root = Path(__file__).resolve().parents[3]
    folder = a.out.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    files = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', a.commit,
        '--', 'artifacts/verify-growth-d/ladder'], cwd=root, text=True).splitlines()
    plan = []
    for i, file in enumerate(files):
        data = subprocess.check_output(['git', 'show', a.commit + ':' + file], cwd=root)
        binary = Path(file).suffix in ['.bin', '.elf']
        try:
            content = data.decode('utf8') if not binary else base64.b64encode(data).decode()
        except UnicodeDecodeError:
            binary, content = True, base64.b64encode(data).decode()
        language = 'base64' if binary else {'.py':'python','.rs':'rust','.json':'json'}.get(Path(file).suffix,'text')
        fence = '`' * max(3, max([len(m.group()) + 1 for m in re.finditer(r'`{3,}', content)] or [3]))
        path = 'pages/magnetar-rust-sandbox/' + file + '.md'
        block = f'---FILE: {path}---\n{fence}{language}\n{content.rstrip(chr(10))}\n{fence}\n---END FILE---\n'
        staged = folder / f'{i:04}.page'
        staged.write_text(block)
        parts = []
        for j, start in enumerate(range(0, len(block), 48000)):
            part = folder / f'{i:04}.{j:03}.part'
            part.write_text(block[start:start+48000])
            parts.append(str(part))
        plan.append(dict(path=path, staged=str(staged), size=len(block), parts=parts,
                         binary_encoding='base64' if binary else None,
                         source_sha256=hashlib.sha256(data).hexdigest()))
    (folder / 'plan.json').write_text(json.dumps(plan, indent=2)+'\n')
    print(json.dumps(dict(commit=a.commit, pages=len(plan), bytes=sum(x['size'] for x in plan),
                          plan=str(folder / 'plan.json'))))


if __name__ == '__main__':
    main()
