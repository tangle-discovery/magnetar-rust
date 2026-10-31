#!/usr/bin/env python3
"""Rebuild the checked source view without changing the lead's integration branch."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

p = argparse.ArgumentParser()
p.add_argument('--repo', required=True)
p.add_argument('--out', required=True)
a = p.parse_args()
repo, out = Path(a.repo).resolve(), Path(a.out).resolve()
here = Path(__file__).resolve().parent
manifest = json.loads((here / 'validation-source.json').read_text())
assert not out.exists(), str(out)
subprocess.run(['git', 'worktree', 'add', '--detach', str(out), manifest['validation_base']],
               cwd=repo, check=True)
for name in manifest['router_files']:
    (out / name).write_bytes((here / (Path(name).name + '.snapshot')).read_bytes())
lib = out / 'crates/mprove/src/lib.rs'
text = lib.read_text()
assert text.count('pub mod twist256;') == 1
lib.write_text(text.replace('pub mod twist256;', 'pub mod twist256;\npub mod memwire_stages256;'))
subprocess.run(['git', 'apply', str(here / 'c3-consumer.patch')], cwd=out, check=True)
files = subprocess.check_output(['git', 'ls-files', '-co', '--exclude-standard', '--',
                                'Cargo.toml', 'Cargo.lock', '.cargo/config.toml', 'crates'],
                               cwd=out, text=True).splitlines()
actual = {f: hashlib.sha256((out / f).read_bytes()).hexdigest()
          for f in sorted(set(files)) if (out / f).is_file()}
assert actual == manifest['files'], {f: (manifest['files'].get(f), actual.get(f))
    for f in set(actual) | set(manifest['files']) if actual.get(f) != manifest['files'].get(f)}
digest = hashlib.sha256(json.dumps(actual, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
assert digest == manifest['source_tree_sha256']
print('TWIST_H_VALIDATION_SOURCE_MATCH ' + digest)
