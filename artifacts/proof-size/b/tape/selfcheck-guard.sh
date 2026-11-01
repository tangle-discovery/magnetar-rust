# Run the unmodified native selfcheck through its small-proof scaling checks.
# The final 2^20 proving command is intentionally blocked before it starts:
# this worker must reuse the frozen f1b9fcf profile rather than duplicate it.
# Exit 77 means PARTIAL, never a passing full selfcheck or a scaling result.
set -T
trap 'case "$BASH_COMMAND" in *\"\$BIN/magnetar-prove\"*"--cycles 1048576"*) echo "SELFCHECK_PARTIAL_E20_NOT_RERUN_REUSE_FROZEN_F1B9FCF"; exit 77;; esac' DEBUG
