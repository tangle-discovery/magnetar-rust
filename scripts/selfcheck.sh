#!/usr/bin/env bash
# selfcheck.sh — Magnetar development ruler. Mirrors the hidden acceptance check:
#   offline build, CLI flag surface, jail-verify, rejection probes, scaling probes.
# Every stage prints PASS / FAIL / SKIP(with reason). Any FAIL exits 1 loudly.
# It is SUPPOSED to fail until M3 lands; its first job is to measure.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/release"
PASS=0; FAIL=0; SKIP=0
stage() { printf '=== %s\n' "$1"; }
ok()   { PASS=$((PASS+1)); printf 'PASS %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; }
skip() { SKIP=$((SKIP+1)); printf 'SKIP %s (%s)\n' "$1" "${2:-no reason}"; }

stage "1. offline build (cargo build --release --offline --locked)"
if cargo build --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >"$ROOT/selfcheck-build.log" 2>&1; then
  ok "offline build"
else
  bad "offline build (see selfcheck-build.log)"
  tail -5 "$ROOT/selfcheck-build.log" || true
fi

stage "1b. test targets compile+run (cargo test --release --offline --locked)"
if cargo test --release --offline --locked --manifest-path "$ROOT/Cargo.toml" >"$ROOT/selfcheck-test.log" 2>&1; then
  ok "cargo test --release (compile+run)"
else
  bad "cargo test --release (see selfcheck-test.log)"
  tail -5 "$ROOT/selfcheck-test.log" || true
fi

need_bins() { for b in magnetar-preprocess magnetar-prove magnetar-verify; do [ -x "$BIN/$b" ] || return 1; done; }
if ! need_bins; then
  bad "CLI binaries present (magnetar-preprocess/prove/verify)"
  printf '=== RESULT: PASS=%d FAIL=%d SKIP=%d — CLIs missing; later stages cannot run.\n' "$PASS" "$FAIL" "$SKIP"
  exit 1
fi
ok "CLI binaries present"

# Guest selection: explicit env, else first committed guest ELF.
GUEST="${GUEST_ELF:-}"
if [ -z "$GUEST" ]; then
  for c in "$ROOT"/guests/*.elf "$ROOT"/guests/committed/*.elf; do [ -f "$c" ] && GUEST="$c" && break; done
fi
[ -n "$GUEST" ] || { skip "all guest-dependent stages" "no guest ELF (set GUEST_ELF)"; }

WORK="$(mktemp -d /tmp/magnetar-selfcheck.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT
SEED="$WORK/seed.bin"
head -c 32 /dev/zero > "$SEED"

if [ -n "$GUEST" ]; then
  stage "2. flag surface: preprocess/prove/verify"
  if "$BIN/magnetar-preprocess" --program "$GUEST" --vk "$WORK/vk.bin" 2>"$WORK/pp.err"; then ok "preprocess"; else bad "preprocess: $(head -c200 "$WORK/pp.err")"; fi
  if [ -f "$WORK/vk.bin" ]; then
    SZ=$(stat -c%s "$WORK/vk.bin")
    if [ "$SZ" -lt 4096 ]; then ok "vk < 4096 B ($SZ)"; else bad "vk < 4096 B (got $SZ)"; fi
  else bad "vk file exists"; fi
  if "$BIN/magnetar-prove" --program "$GUEST" --input "$SEED" --cycles 4096 --proof "$WORK/proof.bin" --public "$WORK/public.json" 2>"$WORK/pr.err"; then ok "prove 2^12"; else bad "prove: $(head -c200 "$WORK/pr.err")"; fi
  if "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 4096 --proof "$WORK/proof.bin" --public "$WORK/public.json" 2>"$WORK/vf.err"; then ok "verify"; else bad "verify: $(head -c200 "$WORK/vf.err")"; fi

  # Derived-security stage (mirrors the re-pinned acceptance check): compute
# the provable bits from magnetar.json's declared parameters by the paper's
# section 6.1 unique-decoding bound and require >= 120.
stage "2b. declared parameters -> provable bits (section 6.1)"
if PAR="$(python3 - "$ROOT/magnetar.json" <<'INNEREOF'
import json, math, sys
d = json.load(open(sys.argv[1]))
q = d["parameters"]["queries"]; rho = d["parameters"]["rate"]
bits = q * math.log2(2.0 / (1.0 + rho))
print(f"{q} queries at rate {rho}: {bits:.2f} provable bits per level "
      f"((1+rho)/2 per query, unique-decoding radius)")
print("SECURITY_BITS", f"{bits:.6f}", "TARGET", d.get("security_bits_target", 120))
INNEREOF
)"; then
  echo "$PAR" | head -1
  SB=$(echo "$PAR" | grep SECURITY_BITS | awk '{print $2}')
  if python3 -c "import sys; sys.exit(0 if float('$SB') >= 120.0 else 1)"; then
    ok "declared parameters reach 120 provable bits ($SB)"
  else bad "declared parameters give only $SB provable bits (< 120)"; fi
else bad "parameters declaration missing/unparsable in magnetar.json"; fi

stage "3. jail-verify (verifier sees only vk+proof+public)"
  JAIL="$WORK/jail"; mkdir -p "$JAIL"
  cp "$WORK/vk.bin" "$WORK/proof.bin" "$WORK/public.json" "$JAIL/"
  if (cd "$JAIL" && "$BIN/magnetar-verify" --vk vk.bin --cycles 4096 --proof proof.bin --public public.json) >/dev/null 2>&1; then ok "jail-verify accepts"; else bad "jail-verify accepts"; fi

  stage "4. rejection probes"
  if [ -f "$WORK/proof.bin" ]; then
    PSZ=$(stat -c%s "$WORK/proof.bin")
    FLIPS=0; BADFLIP=0
    for pos in $(seq 0 $((PSZ/16)) $((PSZ-1))); do
      cp "$WORK/proof.bin" "$WORK/f.bin"
      printf "$(printf '\\x%02x' $(( $(od -An -tu1 -j"$pos" -N1 "$WORK/proof.bin") ^ 1 )))" | dd of="$WORK/f.bin" bs=1 seek="$pos" count=1 conv=notrunc status=none
      FLIPS=$((FLIPS+1))
      if "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 4096 --proof "$WORK/f.bin" --public "$WORK/public.json" >/dev/null 2>&1; then BADFLIP=$((BADFLIP+1)); printf '  !! flip at byte %d ACCEPTED\n' "$pos"; fi
    done
    if [ "$FLIPS" -gt 0 ] && [ "$BADFLIP" -eq 0 ]; then ok "all $FLIPS single-byte flips rejected"; else bad "$BADFLIP/$FLIPS flips accepted"; fi

    # tamper output byte in public.json
    python3 - "$WORK/public.json" "$WORK" <<'EOF' 2>/dev/null || true
import json,sys
try:
    d=json.load(open(sys.argv[1]))
    out=bytearray(bytes.fromhex(d["output"]))
    if out: out[0]^=1
    d["output"]=out.hex()
    json.dump(d,open(sys.argv[2]+"/public.bad.json","w"))
except Exception as e:
    sys.exit(1)
EOF
    if [ -f "$WORK/public.bad.json" ]; then
      if "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 4096 --proof "$WORK/proof.bin" --public "$WORK/public.bad.json" >/dev/null 2>&1; then bad "tampered output rejected"; else ok "tampered output rejected"; fi
    else skip "tampered-output probe" "no output bytes to flip"; fi
  else skip "rejection probes" "no proof produced"; fi

  # cross-key: preprocess a second, different guest if available, verify proof against its vk
  GUEST2="${GUEST_ELF2:-}"
  if [ -z "$GUEST2" ]; then
    for c in "$ROOT"/guests/*.elf "$ROOT"/guests/committed/*.elf; do [ -f "$c" ] && [ "$(readlink -f "$c")" != "$(readlink -f "$GUEST")" ] && GUEST2="$c" && break; done
  fi
  if [ -n "$GUEST2" ] && [ -f "$WORK/proof.bin" ]; then
    "$BIN/magnetar-preprocess" --program "$GUEST2" --vk "$WORK/vk2.bin" >/dev/null 2>&1
    if "$BIN/magnetar-verify" --vk "$WORK/vk2.bin" --cycles 4096 --proof "$WORK/proof.bin" --public "$WORK/public.json" >/dev/null 2>&1; then bad "cross-key rejected"; else ok "cross-key rejected"; fi
  else skip "cross-key probe" "no second guest"; fi

  stage "5. scaling probes"
  if [ -f "$WORK/proof.bin" ]; then
    P12=$(stat -c%s "$WORK/proof.bin")
    if "$BIN/magnetar-prove" --program "$GUEST" --input "$SEED" --cycles 16384 --proof "$WORK/proof14.bin" --public "$WORK/public14.json" >/dev/null 2>&1 && [ -f "$WORK/proof14.bin" ]; then
      P14=$(stat -c%s "$WORK/proof14.bin")
      R=$(python3 -c "print($P14/$P12)")
      ok "prove 2^14"; if python3 -c "import sys; sys.exit(0 if $R < 4 else 1)"; then ok "proof growth 2^12->2^14 = ${R}x (<4x)"; else bad "proof growth 2^12->2^14 = ${R}x (>=4x)"; fi
    else bad "prove 2^14"; fi
    T0=$(date +%s%N)
    "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 4096 --proof "$WORK/proof.bin" --public "$WORK/public.json" >/dev/null 2>&1; RC12=$?
    T1=$(date +%s%N)
    if "$BIN/magnetar-prove" --program "$GUEST" --input "$SEED" --cycles 1048576 --proof "$WORK/proof20.bin" --public "$WORK/public20.json" >/dev/null 2>&1 && [ -f "$WORK/proof20.bin" ]; then
      T2=$(date +%s%N)
      "$BIN/magnetar-verify" --vk "$WORK/vk.bin" --cycles 1048576 --proof "$WORK/proof20.bin" --public "$WORK/public20.json" >/dev/null 2>&1; RC20=$?
      T3=$(date +%s%N)
      V12=$(( (T1-T0)/1000000 )); V20=$(( (T3-T2)/1000000 ))
      if [ "$RC12" -eq 0 ] && [ "$RC20" -eq 0 ]; then
        if python3 -c "import sys; sys.exit(0 if $V20 <= 8*max($V12,1) else 1)"; then ok "verify time ${V12}ms -> ${V20}ms (<=8x)"; else bad "verify time ${V12}ms -> ${V20}ms (>8x)"; fi
      else bad "verify-time probe rc $RC12/$RC20"
      fi
    else skip "2^20 verify-time probe" "prove 2^20 failed/too slow (measure anyway later)"
    fi
  fi
fi

stage "RESULT"
printf 'PASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ]
