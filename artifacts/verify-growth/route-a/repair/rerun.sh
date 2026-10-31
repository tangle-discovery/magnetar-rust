#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(cd -- "$here/../../../.." && pwd)
source "$here/environment.sh"
if [[ ! -e "$repo_root/.route-a-repair/.git" ]]; then
  git -C "$repo_root" worktree add --detach .route-a-repair 3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d
fi
[[ $(git -C "$repo_root/.route-a-repair" rev-parse HEAD) == 3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d ]]
git -C "$repo_root/.route-a-repair" diff --exit-code -- crates Cargo.toml Cargo.lock
bash "$here/build_independent.sh" > "$here/independent-build.log" 2>&1
AUDIT_OUT="$here/run" "$here/independent-bin" > "$here/independent.log" 2>&1
python3 "$here/oracle.py" > "$here/oracle.log" 2>&1
python3 "$here/vm_check.py" > "$here/vm-check.log" 2>&1
# The independently authored checks above are decisive; upstream tests are additional coverage.
if [[ "${1:-}" != --core ]]; then
CARGO_TARGET_DIR="$repo_root/.target-route-a" cargo test --manifest-path "$repo_root/.route-a-repair/Cargo.toml" -p msumcheck -p mspartan --release --offline --locked > "$here/focused-tests.log" 2>&1
if CARGO_TARGET_DIR="$repo_root/.target-route-a" cargo build --manifest-path "$repo_root/.route-a-repair/Cargo.toml" --release --offline --locked > "$here/workspace-build.log" 2>&1; then
  printf '%s\n' 'WORKSPACE_BUILD_PASS'
else
  python3 - "$here/workspace-build.log" <<'PY'
import sys,pathlib
s=pathlib.Path(sys.argv[1]).read_text()
assert s.count('error[E0046]')==3 and s.count('absorb_bytes')>=3,s[-800:]
print('WORKSPACE_BUILD_EXPECTED_INTEGRATION_DEPENDENCY_3_MISSING_ABSORBS')
PY
fi
if CARGO_TARGET_DIR="$repo_root/.target-route-a" bash "$repo_root/.route-a-repair/scripts/selfcheck.sh" > "$here/selfcheck.log" 2>&1; then
  printf '%s\n' 'SELFCHECK_PASS'
else
  python3 - "$here/selfcheck.log" <<'PY'
import sys,pathlib
s=pathlib.Path(sys.argv[1]).read_text()
assert 'PASS=0 FAIL=2 SKIP=0' in s,s
print('SELFCHECK_INTEGRATION_DEPENDENCY_RETAINED')
PY
fi
fi
python3 "$here/metadata.py"
cat "$here/independent.log" "$here/oracle.log" "$here/vm-check.log"
printf '%s\n' 'ROUTE_A_INDEPENDENT_REPAIR_SCOPED_PASS_FULL_C3_UNKNOWN'
