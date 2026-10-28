#!/bin/bash
# bisect the chaos-101 crash across release tags (one build per tag)
set -u
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
G=benches/verdict-hunt/corpus/chaos-101.elf
for tag in d8fce12 7c8fbb6 502f2eee 6a3538c8 0740305c f9944305 47dca399; do
  WT=/tmp/bis-$tag
  rm -rf $WT; git worktree add -q $WT $tag 2>/dev/null || { echo "$tag worktree-fail"; continue; }
  cd $WT
  export CARGO_TARGET_DIR=/tmp/bis-tgt-$tag
  cargo build --release --offline --locked >/dev/null 2>&1
  P=$CARGO_TARGET_DIR/release/magnetar-prove
  rm -rf /tmp/bis-run && mkdir -p /tmp/bis-run
  head -c 32 /dev/urandom > /tmp/bis-run/in.bin
  timeout 300 "$P" --program "$WT/$G" --input /tmp/bis-run/in.bin --cycles 1024 --proof /tmp/bis-run/p.bin --public /tmp/bis-run/pub.json >/tmp/bis-run/o.txt 2>/tmp/bis-run/e.txt
  rc=$?
  echo "BISECT $tag rc=$rc err=[$(head -c 200 /tmp/bis-run/e.txt)]"
  cd "$ROOT"
done
git worktree list | grep bis | awk '{print $1}' | xargs -r git worktree remove --force 2>/dev/null
echo "BISECT-DONE"
