#!/usr/bin/env bash
# Development ruler over all 15 delivered guests: see scripts/check-all-guests.py.
exec python3 "$(dirname "$0")/check-all-guests.py" "$@"
