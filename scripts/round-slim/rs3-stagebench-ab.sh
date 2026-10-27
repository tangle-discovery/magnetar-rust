#!/usr/bin/env bash
# rs3-stagebench-ab.sh — DECISION-GRADE stage-local A/B for RS-3: the
# shout stage alone, in-process (magnetar-stage-bench), interleaved
# base,head xN at e16 and e18. The whole-prove A/B (rs3-ab.sh) is
# PSI-confounded at hot host slices (unchanged stages moved by the
# same +30-50% as shout there); this isolates the one stage RS-3
# touches. PSI disclosed per invocation.
# Usage: rs3-stagebench-ab.sh <iters>   (e.g. rs3-stagebench-ab.sh 7)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ITERS="${1:?iters}"
BASE_REF="${RS3_BASE:-c646ca0a}"
W=/tmp/opencode/rs3-sb
rm -rf "$W"; mkdir -p "$W"
LOGS="$ROOT/rs3-gate-logs"; mkdir -p "$LOGS"

echo "== build HEAD (isolated target dir)"
( cd "$ROOT" && CARGO_TARGET_DIR="$W/head-target" cargo build --release --offline --locked \
    --bin magnetar-stage-bench >"$LOGS/sb-head-build.log" 2>&1 ) || { echo "RS3-SB FAIL head build" >&2; exit 1; }

echo "== build BASE $BASE_REF (isolated target dir + worktree)"
BASE_SHA=$(git -C "$ROOT" rev-parse --verify "$BASE_REF^{commit}" 2>/dev/null) || { echo "RS3-SB FAIL base ref" >&2; exit 1; }
git -C "$ROOT" worktree prune
# stale registrations from a crashed attempt block re-add; prune first
git -C "$ROOT" worktree add --detach "$W/base" "$BASE_SHA" >>"$LOGS/sb-base-fetch.log" 2>&1 || { echo "RS3-SB FAIL base worktree" >&2; exit 1; }
# identical HARNESS code both sides: apply the shout-only knob patch to
# the base worktree (metrics-harness-only change; no protocol change)
cat >"$W/sb-knob.patch" <<'KNOBEOF'
From 21f3788f69008c6cac26a8cc90ee4b016c81d200 Mon Sep 17 00:00:00 2001
From: Discovery agents <discovery-agents@users.noreply.github.com>
Date: Tue, 27 Oct 2026 18:57:41 +0000
Subject: [PATCH] stage-bench: MAGNETAR_SB_SHOUT_ONLY mode (skip
 prove_vs/prove_tape; metrics-harness knob for in-band shout A/Bs at scale
 shapes)

---
 crates/mprove/src/bin/magnetar-stage-bench.rs | 112 ++++++++++--------
 scripts/round-slim/rs3-stagebench-ab.sh       |  11 +-
 2 files changed, 70 insertions(+), 53 deletions(-)

diff --git a/crates/mprove/src/bin/magnetar-stage-bench.rs b/crates/mprove/src/bin/magnetar-stage-bench.rs
index ad8f1c6..aebfa6a 100644
--- a/crates/mprove/src/bin/magnetar-stage-bench.rs
+++ b/crates/mprove/src/bin/magnetar-stage-bench.rs
@@ -30,6 +30,11 @@ fn main() {
     let input = [0u8; 32];
     let prog = mvm::elf::load(&bytes).expect("load elf");
     let exp = mvm::virt::expand(&prog).expect("expand");
+    // [RS-3] shout-only mode: skip prove_vs/prove_tape (their outputs are
+    // unused by the shout stage) so interleaved shout A/Bs fit in one
+    // gate request at scale shapes (metrics-harness knob; no protocol
+    // surface changes).
+    let shout_only = std::env::var("MAGNETAR_SB_SHOUT_ONLY").is_ok();
 
     println!("stage\tguest\tlog2_T\tms\tretired");
     for log in logs {
@@ -43,59 +48,68 @@ fn main() {
             }
         };
         let t1 = Instant::now();
-        let mut ts = mhash::transcript::Transcript::new("stage-bench");
-        let (_vs_proof, _) = match mprove::protocol3::prove_vs(&sys, &input, &mut ts) {
-            Ok(p) => p,
-            Err(e) => {
-                println!("prove_vs\t{}\t{}\tERR\t{}", args[1], log, e);
-                continue;
-            }
+        let t2 = if shout_only {
+            t1
+        } else {
+            let mut ts = mhash::transcript::Transcript::new("stage-bench");
+            let (_vs_proof, _) = match mprove::protocol3::prove_vs(&sys, &input, &mut ts) {
+                Ok(p) => p,
+                Err(e) => {
+                    println!("prove_vs\t{}\t{}\tERR\t{}", args[1], log, e);
+                    continue;
+                }
+            };
+            Instant::now()
         };
-        let t2 = Instant::now();
         let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
-        let tape_spec = layout
-            .segs
-            .iter()
-            .find(|s| s.id == marith::layout::SegId::Tape)
-            .cloned()
-            .unwrap();
-        let tape_base = tape_spec.base as usize;
-        let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
-        let out = match mvm::micro::run_micro(&prog, &exp, input, budget) {
-            Ok(mvm::micro::MicroEnd::Halted { output, .. }) => output,
-            _ => Vec::new(),
-        };
-        let tt = match mprove::memstages::build_tape_tables(&sys.w_rows, tape_base, &out, sys.log_t)
-        {
-            Ok(t) => t,
-            Err(e) => {
-                println!("tape\t{}\t{}\tERR\t{}", args[1], log, e);
-                continue;
+        let t3 = if shout_only {
+            t2
+        } else {
+            let tape_spec = layout
+                .segs
+                .iter()
+                .find(|s| s.id == marith::layout::SegId::Tape)
+                .cloned()
+                .unwrap();
+            let tape_base = tape_spec.base as usize;
+            let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
+            let out = match mvm::micro::run_micro(&prog, &exp, input, budget) {
+                Ok(mvm::micro::MicroEnd::Halted { output, .. }) => output,
+                _ => Vec::new(),
+            };
+            let tt =
+                match mprove::memstages::build_tape_tables(&sys.w_rows, tape_base, &out, sys.log_t)
+                {
+                    Ok(t) => t,
+                    Err(e) => {
+                        println!("tape\t{}\t{}\tERR\t{}", args[1], log, e);
+                        continue;
+                    }
+                };
+            let mut tape_tab =
+                msumcheck::BitTab::zeroed((1usize << tape_alloc) * (1usize << sys.log_t));
+            for i in 0..tape_tab.bits {
+                if sys
+                    .w_rows
+                    .bit_padded(i >> tape_alloc, tape_base + (i & ((1 << tape_alloc) - 1)))
+                    & 1
+                    == 1
+                {
+                    tape_tab.set_bit(i);
+                }
             }
+            let tape_bits: std::sync::Arc<msumcheck::BitTab> = std::sync::Arc::new(tape_tab);
+            let mut ts2 = mhash::transcript::Transcript::new("stage-bench");
+            let (_tape_proof, _claims) = mprove::memstages::prove_tape(
+                &tt,
+                marith::layout::SegId::Tape.code(),
+                tape_alloc,
+                &tape_bits,
+                &mut ts2,
+            )
+            .expect("prove_tape");
+            Instant::now()
         };
-        let mut tape_tab =
-            msumcheck::BitTab::zeroed((1usize << tape_alloc) * (1usize << sys.log_t));
-        for i in 0..tape_tab.bits {
-            if sys
-                .w_rows
-                .bit_padded(i >> tape_alloc, tape_base + (i & ((1 << tape_alloc) - 1)))
-                & 1
-                == 1
-            {
-                tape_tab.set_bit(i);
-            }
-        }
-        let tape_bits: std::sync::Arc<msumcheck::BitTab> = std::sync::Arc::new(tape_tab);
-        let mut ts2 = mhash::transcript::Transcript::new("stage-bench");
-        let (_tape_proof, _claims) = mprove::memstages::prove_tape(
-            &tt,
-            marith::layout::SegId::Tape.code(),
-            tape_alloc,
-            &tape_bits,
-            &mut ts2,
-        )
-        .expect("prove_tape");
-        let t3 = Instant::now();
         let pc_spec = layout
             .segs
             .iter()
diff --git a/scripts/round-slim/rs3-stagebench-ab.sh b/scripts/round-slim/rs3-stagebench-ab.sh
index 14639aa..2bbbf92 100755
--- a/scripts/round-slim/rs3-stagebench-ab.sh
+++ b/scripts/round-slim/rs3-stagebench-ab.sh
@@ -26,13 +26,16 @@ git -C "$ROOT" worktree add --detach "$W/base" "$BASE_SHA" >>"$LOGS/sb-base-fetc
     || { echo "RS3-SB FAIL base build" >&2; exit 1; }
 
 HB="$W/head-target/release"; BB="$W/base-target/release"
-ELF="$ROOT/guests/committed/fibonacci.elf"
+ELF16="$ROOT/guests/scale/bin/fibonacci-scale.e16.elf"
+ELF18="$ROOT/guests/scale/bin/fibonacci-scale.e18.elf"
 one() { # <bin> <tag>
   local BIN="$1" TAG="$2" PSI
   PSI=$(awk '/^some/ {print $2}' /proc/pressure/cpu 2>/dev/null || echo "?")
-  local OUT
-  OUT=$(env MAGNETAR_THREADS=6 "$BIN/magnetar-stage-bench" "$ELF" 16 18 2>/dev/null | grep '^prove_shout')
-  echo "$OUT" | awk -v t="$TAG" -v p="$PSI" '{ print "SB " t " log="$3 " shout_ms=" $4 " psi=" p }'
+  local OUT16 OUT18
+  OUT16=$(env MAGNETAR_THREADS=6 MAGNETAR_SB_SHOUT_ONLY=1 "$BIN/magnetar-stage-bench" "$ELF16" 16 2>/dev/null | grep '^prove_shout')
+  OUT18=$(env MAGNETAR_THREADS=6 MAGNETAR_SB_SHOUT_ONLY=1 "$BIN/magnetar-stage-bench" "$ELF18" 18 2>/dev/null | grep '^prove_shout')
+  echo "$OUT16" | awk -v t="$TAG" -v p="$PSI" '{ print "SB " t " log="$3 " shout_ms=" $4 " psi=" p }'
+  echo "$OUT18" | awk -v t="$TAG" -v p="$PSI" '{ print "SB " t " log="$3 " shout_ms=" $4 " psi=" p }'
 }
 
 echo "== interleaved shout-stage A/B x$ITERS at e16+e18 (A=base rc14, B=rs3 HEAD)"
-- 
2.39.5

KNOBEOF
git -C "$W/base" apply --include="crates/mprove/src/bin/magnetar-stage-bench.rs" "$W/sb-knob.patch" >>"$LOGS/sb-base-fetch.log" 2>&1 || { echo "RS3-SB FAIL base harness patch" >&2; exit 1; }
( cd "$W/base" && env -u CARGO_TARGET_DIR CARGO_TARGET_DIR="$W/base-target" \
    cargo build --release --offline --locked --bin magnetar-stage-bench >"$LOGS/sb-base-build.log" 2>&1 ) \
    || { echo "RS3-SB FAIL base build" >&2; exit 1; }

HB="$W/head-target/release"; BB="$W/base-target/release"
ELF16="$ROOT/guests/scale/bin/fibonacci-scale.e16.elf"
ELF18="$ROOT/guests/scale/bin/fibonacci-scale.e18.elf"
one() { # <bin> <tag>
  local BIN="$1" TAG="$2" PSI
  PSI=$(awk '/^some/ {print $2}' /proc/pressure/cpu 2>/dev/null || echo "?")
  local OUT16 OUT18
  OUT16=$(env MAGNETAR_THREADS=6 MAGNETAR_SB_SHOUT_ONLY=1 "$BIN/magnetar-stage-bench" "$ELF16" 16 2>/dev/null | grep '^prove_shout')
  OUT18=$(env MAGNETAR_THREADS=6 MAGNETAR_SB_SHOUT_ONLY=1 "$BIN/magnetar-stage-bench" "$ELF18" 18 2>/dev/null | grep '^prove_shout')
  echo "$OUT16" | awk -v t="$TAG" -v p="$PSI" '{ print "SB " t " log="$3 " shout_ms=" $4 " psi=" p }'
  echo "$OUT18" | awk -v t="$TAG" -v p="$PSI" '{ print "SB " t " log="$3 " shout_ms=" $4 " psi=" p }'
}

psi_now() { awk '/^some/ {print $2}' /proc/pressure/cpu 2>/dev/null | sed 's/avg10=//' || echo 99; }

echo "== interleaved shout-stage A/B x$ITERS at e16+e18 (A=base rc14, B=rs3 HEAD)"
echo "== PSI-GATED (s13-gen2 lesson): each pair waits up to 420 s for some-avg10 < ${SB_PSI_MAX:-15}"
: > "$W/sb-raw.txt"
for i in $(seq 1 "$ITERS"); do
  WAITED=0
  while [ "$(psi_now)" \> "${SB_PSI_MAX:-15}" ] 2>/dev/null; do
    [ "$WAITED" -ge 420 ] && break
    sleep 15; WAITED=$((WAITED + 15))
  done
  echo "== pair $i starting at psi=$(psi_now) (waited ${WAITED}s)"
  one "$BB" "A-base"
  one "$HB" "B-rs3"
done | tee -a "$W/sb-raw.txt"

python3 - "$W/sb-raw.txt" <<'EOF'
import sys, statistics
rows = []
for line in open(sys.argv[1]):
    p = dict(x.split('=') for x in line.split()[1:])
    rows.append((p['log'], line.split()[1], int(p['shout_ms']), float(p['psi'])))
for log in ('16', '18'):
    b = [r[2] for r in rows if r[0] == log and r[1] == 'A-base']
    h = [r[2] for r in rows if r[0] == log and r[1] == 'B-rs3']
    if not b or not h:
        continue
    pairs = [(bb, hh) for bb, hh in zip(b, h)]
    ratios = [bb / hh for bb, hh in pairs if hh]
    bp = [f"{bb}/{hh}" for bb, hh in pairs]
    print(f"SHOUT e{log}: base_ms={[x for x in b]} head_ms={[x for x in h]}")
    print(f"SHOUT e{log}: pairs base/head ms {bp}")
    print(f"SHOUT e{log}: MEDIAN base={statistics.median(b):.0f} head={statistics.median(h):.0f} ratio={statistics.median(b)/statistics.median(h):.3f}x pair_ratios={[f'{r:.3f}' for r in ratios]} median_pair={statistics.median(ratios):.3f}x")
EOF
git -C "$ROOT" worktree remove --force "$W/base" >/dev/null 2>&1 || true
echo "RS3-SB: DONE"
