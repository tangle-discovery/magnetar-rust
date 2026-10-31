#!/usr/bin/env python3
"""Compile and execute a source-bound seam probe after the release build."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[3]
os.chdir(root)
out = root / 'artifacts/prover-rate/lead'
deps = root / 'target/release/deps'
graph_argv = ['cargo', 'build', '--release', '--offline', '--locked',
              '--message-format=json', '-p', 'mprove', '--lib']
graph = subprocess.run(graph_argv, capture_output=True, text=True)
(out / 'state-seam-library-graph.log').write_text(graph.stderr)
if graph.returncode:
    print(graph.stderr, end='')
    raise SystemExit(graph.returncode)
artifacts = {}
for line in graph.stdout.splitlines():
    item = json.loads(line)
    if item.get('reason') == 'compiler-artifact':
        libs = [Path(p) for p in item['filenames'] if p.endswith('.rlib')]
        if libs:
            artifacts[item['target']['name']] = libs[0]
cmd = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
       '-L', f'dependency={deps}']
libraries = {}
for name in ['marith', 'mfield', 'mhash', 'mprove', 'mspartan', 'mpoly']:
    if name not in artifacts:
        raise SystemExit(f'Build release libraries first: missing {name}')
    # Cargo's one selected dependency graph, never a newest-file heuristic:
    # the release dir can contain multiple incompatible feature/profile units.
    selected = artifacts[name]
    libraries[name] = {'path': str(selected), 'sha256': hashlib.sha256(selected.read_bytes()).hexdigest()}
    cmd += ['--extern', f'{name}={selected}']
binary = out / 'state-seam-probe'
cmd += [str(out / 'state-seam-probe.rs'), '-o', str(binary)]
compiled = subprocess.run(cmd, capture_output=True, text=True)
(out / 'state-seam-probe-build.log').write_text(compiled.stdout + compiled.stderr)
receipt = {'graph_argv': graph_argv, 'graph_exit': graph.returncode,
           'compile_argv': cmd, 'compile_exit': compiled.returncode, 'libraries': libraries}
if compiled.returncode == 0:
    result = subprocess.run([str(binary)], capture_output=True, text=True)
    receipt.update({'argv': [str(binary)], 'exit': result.returncode, 'stdout': result.stdout,
                    'stderr': result.stderr, 'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest()})
    (out / 'state-seam-probe.log').write_text(result.stdout + result.stderr)
    print(result.stdout, end='')
    code = result.returncode
else:
    print(compiled.stderr, end='')
    code = compiled.returncode
(out / 'state-seam-probe-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
raise SystemExit(code)
