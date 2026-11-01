# Scope guard: stop the unmodified selfcheck before its e20-only stage.
set -T
trap 'case "$BASH_COMMAND" in *"--cycles 1048576"*) printf "%s\n" "SCOPE_GUARD: selfcheck stopped before unauthorized e20 launch; full selfcheck UNKNOWN"; exit 125;; esac' DEBUG
