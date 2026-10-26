#!/usr/bin/env bash
# stage-profile.sh — per-stage wall-time profile of magnetar-prove (Construction 3).
#
# Runs both Table-1 headline guests at --cycles 4096 with MAGNETAR_TIMING=1
# (the c3::tmark instrumentation already in the tree; zero cost when unset)
# and aggregates the [c3-timing] marks into a stage x ms x share table.
#
# Mark semantics (c3::tmark prints seconds since the PREVIOUS mark, and a
# stage's sub-marks precede the stage's own mark):
#   - a top-level mark's value is that stage's trailing work -> stage itself
#   - a sub-mark's value is work of the stage currently running -> the NEXT
#     top-level mark to appear in the stream (vs:* -> prove_vs, ram:*/seq:*
#     -> the twist stage that is proving, tp:* -> tape, shift:* -> shift,
#     pcs:* -> pcs)
#   - v_* marks are the post-proof self-verify pass (excluded from prove)
#   - guest execution happens before the first mark (reported as the gap
#     between wall clock and the mark sum)
#
# Usage:  bash stage-profile.sh [repo_root]
#   repo_root defaults to $MAGNETAR_REPO, then to
#   /home/drew/.cache/disco/host/magnetar-rust-20261021a/main.
#   Needs a release build: cargo build --release --offline --locked
#   (BIN dir = $CARGO_TARGET_DIR/release, else repo_root/target/release).
#
# Output: tables on stdout + stage-profile-<guest>.tsv in the cwd.
# Decisive line: "TOP2 <guest>: <stage1> <stage2>".
set -u
REPO="${1:-${MAGNETAR_REPO:-/home/drew/.cache/disco/host/magnetar-rust-20261021a/main}}"
BIN="${CARGO_TARGET_DIR:-$REPO/target}/release"
PROVE="$BIN/magnetar-prove"
[ -x "$PROVE" ] || { echo "stage-profile: $PROVE missing (build first)" >&2; exit 1; }
WORK="$(mktemp -d /tmp/magnetar-stageprof.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT
head -c 32 /dev/zero > "$WORK/seed.bin"

profile_one() { # $1=elf-name  $2=reps
  local elf="$REPO/guests/$1.elf" reps="$2" rep
  [ -f "$elf" ] || { echo "stage-profile: missing $elf" >&2; exit 1; }
  : > "$WORK/all.err"
  local t0 t1
  for rep in $(seq 1 "$reps"); do
    t0=$(date +%s%N)
    { time -p env MAGNETAR_TIMING=1 "$PROVE" --program "$elf" --input "$WORK/seed.bin" \
      --cycles 4096 --proof "$WORK/p.bin" --public "$WORK/p.json" \
      2>>"$WORK/all.err" >/dev/null ; } 2>>"$WORK/all.err" || { cat "$WORK/all.err" >&2; exit 1; }
    t1=$(date +%s%N)
    echo "WALL_MS $(( (t1-t0)/1000000 ))" >> "$WORK/all.err"
  done
  python3 - "$1" "$WORK/all.err" <<'PYEOF'
import sys, re
guest, path = sys.argv[1], sys.argv[2]
TOP = ["guest_exec","build_vs","prove_vs","twist_regs","twist_ram","tape","scan",
       "state","shift","store","shout","assemble","pcs","rom_open","ram0_open","serialize"]
marks, walls, users = [], [], []
cur_user = 0.0
for ln in open(path):
    m = re.match(r'\[c3-timing\]\s+(\S+)\s+(start|[\d.]+)', ln)
    if m:
        marks.append((m.group(1), m.group(2)))
    elif ln.startswith("WALL_MS"):
        walls.append(int(ln.split()[1]))
    elif ln.startswith("user "):
        cur_user = float(ln.split()[1])
        users.append(cur_user)
# split into runs at the first mark of each run ("guest_exec start")
runs, cur = [], []
for lbl, val in marks:
    if lbl == "guest_exec" and val == "start":
        if cur: runs.append(cur)
        cur = []
    cur.append((lbl, val))
if cur: runs.append(cur)
def parse(run):
    """stage -> seconds (sub-mark intervals owned by the NEXT top-level mark)"""
    st = {}
    verify = 0.0
    for i, (lbl, val) in enumerate(run):
        if val == "start":
            continue
        v = float(val)
        if lbl in TOP:
            st[lbl] = st.get(lbl, 0.0) + v
        elif lbl.startswith("v_"):
            verify += v
        else:
            owner = None
            for lbl2, _ in run[i+1:]:
                if lbl2 in TOP:
                    owner = lbl2
                    break
            if owner is None:
                owner = "unattributed"
            st[owner] = st.get(owner, 0.0) + v
    return st, verify
parsed = [parse(r) for r in runs]
keys = [k for k in TOP if any(k in p[0] for p in parsed)]
med = {k: sorted(p[0].get(k,0.0) for p in parsed)[len(parsed)//2] for k in keys}
tot = sum(med.values())
wall = sorted(walls)[len(walls)//2]
user = sorted(users)[len(users)//2] if users else 0.0
rows = sorted([(k, med[k]) for k in keys if med[k] > 0], key=lambda x: -x[1])
print(f"# stage profile: {guest} @ cycles=4096, median of {len(runs)} rep(s)")
print(f"# mark-sum {tot:.3f} s; wall {wall/1000:.3f} s; user-cpu {user:.3f} s "
      f"(avg parallelism {user/max(wall/1000,1e-9):.1f}x; host contention inflates wall)")
print(f"# {'stage':<12} {'ms':>9} {'share':>7}   (share of mark-sum)")
for k, v in rows:
    print(f"  {k:<12} {v*1000:9.0f} {100*v/tot:6.1f}%")
with open(f"stage-profile-{guest}.tsv","w") as f:
    f.write("stage\tms\tshare_pct_of_marksum\n")
    for k, v in rows:
        f.write(f"{k}\t{v*1000:.0f}\t{100*v/tot:.2f}\n")
top2 = [k for k, _ in rows[:2]]
print(f"TOP2 {guest}: {top2[0]} {top2[1]}")
PYEOF
}

echo "=== fibonacci (3 reps, median)"
profile_one fibonacci 3
echo
echo "=== sha256-merkle-path (3 reps)"
profile_one sha256-merkle-path 3
