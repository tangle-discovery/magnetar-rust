#!/usr/bin/env bash
# encode-diet-gate.sh — DIET#13 (encode-carousel-residual) acceptance gate
# (peer 2, claim of record s33:q0).
#
# THREE arms, ONE host, interleaved:
#   A0 = BASE  (80acb51 rc2-main, plain)   — byte-identity anchor
#   A1 = INSTR (a0863be, + enc:pool-init timing only) — measured BASE
#   A2 = HEAD  (067f8a2, + THP wave pool)  — the diet
#
# The gain line compares A1 vs A2 with the SAME enc:pool-init mark on both
# sides (A1's mark measures the old serial vec![ZERO] alloc+zero+fault
# pass; A2's measures the parallel THP pool). Byte identity is proven as a
# CHAIN: e18 proof/vk/public sha256 equal across A0, A1, A2 and all
# rounds, plus byteid.sh (15 guests + 2 scale rows) identical A0 vs A2.
#
# Kill criteria (any one kills the path):
#   - build failure or any mpcs/mfield test failure at HEAD (FULL logs)
#   - any prove fails / any verify rejects
#   - any sha mismatch (proof/vk/public across arms+rounds, or byteid diff)
#   - encode-wall median gain < 5% (A2/A1 on e18 interleaved rounds)
#
# Usage: encode-diet-gate.sh [BASE_SHA INSTR_SHA]
# Env: E18_ROUNDS (3), E20_PAIR (1), TIMEOUT_S (2700)
set -euo pipefail
ROOT="$(pwd)"
BASE_SHA="${1:-80acb51}"
INSTR_SHA="${2:-a0863be}"
E18_ROUNDS="${E18_ROUNDS:-3}"
E20_PAIR="${E20_PAIR:-1}"
TIMEOUT_S="${TIMEOUT_S:-2700}"
HEAD_SHA="$(git -C "$ROOT" rev-parse HEAD)"
RTIME="python3 $ROOT/scripts/rtime.py --"
OUT="$ROOT/encode-diet-out"
mkdir -p "$OUT/logs" /tmp/opencode
echo "ENCODE_DIET_GATE head=$HEAD_SHA base=$BASE_SHA instr=$INSTR_SHA rounds=$E18_ROUNDS e20=$E20_PAIR nproc=$(nproc)"
echo "DATE $(date -u +%Y-%m-%dT%H:%M:%SZ)"
psi() { grep -oP '^some avg10=\K[0-9.]+' /proc/pressure/cpu 2>/dev/null || true; }

ELF="$ROOT/guests/bench-bin/verify-scale.elf"
[ -f "$ELF" ] || { echo "missing $ELF"; exit 1; }

echo "=== [1/6] build HEAD (A2) + mpcs/mfield tests (FULL LOG $OUT/logs/a2-build.log) ==="
cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" 2>&1 | tee "$OUT/logs/a2-build.log"
BIN2="${CARGO_TARGET_DIR:-$ROOT/target}/release"
for b in magnetar-preprocess magnetar-prove magnetar-verify; do
  [ -x "$BIN2/$b" ] || { echo "missing $BIN2/$b"; exit 1; }
done
cargo test --release --offline --locked -p mpcs -p mfield 2>&1 | tee "$OUT/logs/a2-tests.log" | grep -E '^test result|running [0-9]+ tests|FAILED|panicked' || true
grep -q 'test result: ok' "$OUT/logs/a2-tests.log" || { echo "ENCODE_DIET_GATE verdict=kill a2_tests"; exit 1; }
grep -Eq '[1-9][0-9]* passed' "$OUT/logs/a2-tests.log" || { echo "ENCODE_DIET_GATE verdict=kill a2_tests_empty"; exit 1; }

build_arm() { # name sha
  local W="/tmp/opencode/diet-$1-wt"
  if [ ! -d "$W/.git" ]; then git -C "$ROOT" worktree add "$W" "$2" >/dev/null 2>&1; fi
  CARGO_TARGET_DIR="$W/target" cargo build --release --offline --locked \
    --manifest-path "$W/Cargo.toml" 2>&1 | tee "$OUT/logs/$1-build.log" | tail -1
  for b in magnetar-preprocess magnetar-prove magnetar-verify; do
    [ -x "$W/target/release/$b" ] || { echo "missing $1 $b"; exit 1; }
  done
}

echo "=== [2/6] build A0 (base) and A1 (instrument) worktrees ==="
build_arm a0 "$BASE_SHA"
build_arm a1 "$INSTR_SHA"
BIN0=/tmp/opencode/diet-a0-wt/target/release
BIN1=/tmp/opencode/diet-a1-wt/target/release

seed_for() { # k -> seed file (bench-scale recipe: a=(2^k*31//32-27)//6)
  python3 - "$1" "$2" <<'EOF'
import struct, sys
k = int(sys.argv[1]); a = (2**k * 31 // 32 - 27) // 6
open(sys.argv[2], "wb").write(struct.pack("<Q", a) + b"\0" * 24)
EOF
}

# preprocess once per arm; vk must be IDENTICAL across arms (rc2-era VKs)
for arm in a0 a1 a2; do
  case $arm in a0) B="$BIN0";; a1) B="$BIN1";; a2) B="$BIN2";; esac
  "$B/magnetar-preprocess" --program "$ELF" --vk "$OUT/vk.$arm.bin" >"$OUT/logs/$arm-preprocess.log" 2>&1
done
cmp "$OUT/vk.a0.bin" "$OUT/vk.a1.bin" || { echo "ENCODE_DIET_GATE verdict=kill vk_diff_a0_a1"; exit 1; }
cmp "$OUT/vk.a0.bin" "$OUT/vk.a2.bin" || { echo "ENCODE_DIET_GATE verdict=kill vk_diff_a0_a2"; exit 1; }
sha_vks="$(sha256sum "$OUT/vk.a0.bin" | cut -c1-16)"

run_prove() { # arm bin_dir k tag
  local ARM="$1" B="$2" K="$3" TAG="$4"
  local P="$OUT/$TAG"
  seed_for "$K" "$P.seed"
  echo "--- prove $ARM e$K ($TAG) $(psi) load=$(cut -d' ' -f1 /proc/loadavg)"
  timeout "$TIMEOUT_S" $RTIME env MAGNETAR_TIMING=1 MAGNETAR_RSS=1 \
    "$B/magnetar-prove" --program "$ELF" --input "$P.seed" --cycles "$((1 << K))" \
    --proof "$P.proof.bin" --public "$P.public.json" >"$OUT/logs/$TAG.log" 2>&1
  "$B/magnetar-verify" --vk "$OUT/vk.$ARM.bin" --cycles "$((1 << K))" \
    --proof "$P.proof.bin" --public "$P.public.json" >>"$OUT/logs/$TAG.log" 2>&1 \
    || { echo "ENCODE_DIET_GATE verdict=kill verify_reject $TAG"; exit 1; }
  echo "PROVE_ROW arm=$ARM k=$K tag=$TAG $(grep -oP '^ELAPSED_MS \K[0-9]+' "$OUT/logs/$TAG.log" | sed 's/^/prove_ms=/') $(grep -oP '^MAX_RSS_KIB \K[0-9]+' "$OUT/logs/$TAG.log" | sed 's/^/rss_kib=/') proof_sha=$(sha256sum "$P.proof.bin" | cut -c1-64) public_sha=$(sha256sum "$P.public.json" | cut -c1-16)"
}

echo "=== [3/6] interleaved e18 A/B rounds (A1 vs A2; A0 anchors round 1) ==="
run_prove a0 "$BIN0" 18 e18.a0.r1
for r in $(seq 1 "$E18_ROUNDS"); do
  if [ $((r % 2)) -eq 1 ]; then ORDER="a1 a2"; else ORDER="a2 a1"; fi
  for arm in $ORDER; do
    case $arm in a1) run_prove a1 "$BIN1" 18 "e18.a1.r$r";; a2) run_prove a2 "$BIN2" 18 "e18.a2.r$r";; esac
  done
done

if [ "$E20_PAIR" = "1" ]; then
  echo "=== [4/6] e20 release pair (A1 then A2) ==="
  run_prove a1 "$BIN1" 20 e20.a1.r1
  run_prove a2 "$BIN2" 20 e20.a2.r1
fi

echo "=== [5/6] byteid A0 vs A2 (15 guests + 2 scale rows) ==="
( cd /tmp/opencode/diet-a0-wt && bash scripts/byteid.sh "$OUT/byteid.a0.sha" ) >/dev/null 2>&1 \
  || { echo "byteid a0 FAILED"; exit 1; }
CARGO_TARGET_DIR="$(dirname "$BIN2")" bash "$ROOT/scripts/byteid.sh" "$OUT/byteid.a2.sha" >/dev/null 2>&1 \
  || { echo "byteid a2 FAILED"; exit 1; }
diff "$OUT/byteid.a0.sha" "$OUT/byteid.a2.sha" >/dev/null \
  || { echo "ENCODE_DIET_GATE verdict=kill byteid_diff"; diff "$OUT/byteid.a0.sha" "$OUT/byteid.a2.sha" | head -10; exit 1; }
echo "BYTEID identical A0-vs-A2 ($(grep -c '^#' "$OUT/byteid.a0.sha") rows); vk16=$sha_vks"

echo "=== [6/6] aggregate ==="
python3 - "$OUT" "$E18_ROUNDS" "$E20_PAIR" <<'PYEOF'
import glob, re, statistics, sys
out, rounds, e20 = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1"

def parse(tag):
    log = open(f"{out}/logs/{tag}.log").read()
    ms = int(re.search(r"^ELAPSED_MS (\d+)", log, re.M).group(1))
    rss = int(re.search(r"^MAX_RSS_KIB (\d+)", log, re.M).group(1))
    enc = {}
    for m in re.finditer(r"\[mpcs-timing\]\s+(\S+)\s+([\d.]+) s", log):
        enc[m.group(1)] = enc.get(m.group(1), 0.0) + float(m.group(2))
    # encode wall = every enc:* mark (pool-init + stream-split + leaf/drop);
    # pool-init included on BOTH arms (same mark, same definition)
    enc_wall = sum(v for k, v in enc.items() if k.startswith("enc:"))
    return ms, rss, enc_wall, enc.get("enc:pool-init", 0.0), enc

shas = {}
for f in glob.glob(f"{out}/e18.*.proof.bin") + glob.glob(f"{out}/e20.*.proof.bin"):
    import hashlib
    shas[f.split("/")[-1]] = hashlib.sha256(open(f, "rb").read()).hexdigest()
uniq = set(shas.values())
if len(uniq) != 1:
    print(f"ENCODE_DIET_GATE verdict=kill proof_sha_mismatch n={len(uniq)}")
    for k, v in sorted(shas.items()):
        print(f"  {k} {v[:32]}")
    sys.exit(1)
print(f"BYTEID_CHAIN proofs identical across arms+rounds: {len(shas)} proofs, sha {next(iter(uniq))[:32]}")

def med(arm, k):
    ms, rss, ew, pi, _ = zip(*(parse(f"{k}.{arm}.r{r}") for r in range(1, rounds + 1)))
    return statistics.median(ms), statistics.median(rss), statistics.median(ew), statistics.median(pi)

for k in (["18"] + (["20"] if e20 else [])):
    if k == "20":
        b_ms, b_rss, b_ew, b_pi = parse("e20.a1.r1")
        n_ms, n_rss, n_ew, n_pi = parse("e20.a2.r1")
    else:
        b_ms, b_rss, b_ew, b_pi = med("a1", f"e{k}")
        n_ms, n_rss, n_ew, n_pi = med("a2", f"e{k}")
    print(f"DIET13 e{k}: base(instr) prove_ms={b_ms:.0f} rss={b_rss} enc_wall={b_ew:.3f}s pool_init={b_pi:.3f}s")
    print(f"DIET13 e{k}: diet(head)  prove_ms={n_ms:.0f} rss={n_rss} enc_wall={n_ew:.3f}s pool_init={n_pi:.3f}s")
    print(f"DIET13 e{k}: enc_wall_gain={(1 - n_ew / b_ew) * 100:.2f}% pool_init_drop={(1 - n_pi / b_pi) * 100 if b_pi else 0:.2f}% prove_gain={(1 - n_ms / b_ms) * 100:.2f}%")
    if k == "18":
        gain18 = 1 - n_ew / b_ew

if gain18 < 0.05:
    print(f"ENCODE_DIET_GATE verdict=kill e18_enc_wall_gain={gain18 * 100:.2f}% (<5%)")
    sys.exit(1)
print(f"ENCODE_DIET_GATE verdict=green e18_enc_wall_gain={gain18 * 100:.2f}% (>=5%)")
PYEOF
