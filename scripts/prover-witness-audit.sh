#!/usr/bin/env bash
# Build exact release plus a separate read-only geometry tool, then audit.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --offline --locked
python3 - <<'PY'
import pathlib, subprocess
p=pathlib.Path('target/release/deps')
for name,crates in [('workload-witness-audit',['mprove','marith','mvm','mspartan']),
                    ('pcs-work-descriptors',['mprove','marith'])]:
    cmd=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort',
         'scripts/'+name+'.rs','-L','dependency='+str(p),
         '-o','target/release/'+name]
    for crate in crates:
        libs=list(p.glob('lib'+crate+'-*.rlib'))
        if len(libs)!=1:
            raise SystemExit(f'need one clean release rlib for {crate}: {libs}')
        cmd+=['--extern',crate+'='+str(libs[0])]
    subprocess.run(cmd,check=True)
PY
exec python3 scripts/prover-witness-audit.py "$@"
