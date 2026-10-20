#!/usr/bin/env python3
"""Referee attack 1b: public.json mutations. Every mutation that changes the
program/input/output semantics must be REJECTED (nonzero exit, no panic).
Benign formatting changes may pass. Exit 0 on a semantics-changing mutation
is a soundness finding; a panic is a robustness finding."""
import json, os, subprocess, sys

T = os.environ["CARGO_TARGET_DIR"] + "/release"
W = "/tmp/opencode/work/batch"
V = T + "/magnetar-verify"
GUEST = sys.argv[1] if len(sys.argv) > 1 else "fibonacci"
pub = json.load(open(f"{W}/pub-{GUEST}.json"))
P, I, O = pub["program"], pub["input"], pub["output"]
vk, proof = f"{W}/vk-{GUEST}.bin", f"{W}/proof-{GUEST}.bin"

def run_with(obj_or_str):
    path = "/tmp/opencode/work/batch/attack/mut.json"
    with open(path, "w") as f:
        if isinstance(obj_or_str, str): f.write(obj_or_str)
        else: json.dump(obj_or_str, f)
    r = subprocess.run([V, "--vk", vk, "--cycles", "4096", "--proof", proof, "--public", path],
                       capture_output=True, text=True, cwd="/tmp/opencode/work/attack")
    panicked = "panicked" in r.stderr or r.returncode == 101
    return r.returncode, panicked, r.stderr.strip()[:120]

def flip(s, i):
    c = s[i]
    repl = "0" if c != "0" else "1"
    return s[:i] + repl + s[i+1:]

cases = []  # (label, payload, changes_semantics)
# --- program field ---
for i in (0, len(P)//2, len(P)-1):
    cases.append((f"program flip@{i}", {**pub, "program": flip(P, i)}, True))
cases += [
    ("program uppercase", {**pub, "program": P.upper()}, False),   # case-insensitive parse MAY be ok; flag if accepted? semantics same -> allowed
    ("program odd", {**pub, "program": P[:-1]}, True),
    ("program extra", {**pub, "program": P + "00"}, True),
    ("program empty", {**pub, "program": ""}, True),
    ("program missing", {k: v for k, v in pub.items() if k != "program"}, True),
    ("program null", {**pub, "program": None}, True),
    ("program nonhex", {**pub, "program": "zz" * 32}, True),
    ("program wrongguest", {**pub, "program": json.load(open(f"{W}/pub-sha256.json"))["program"]}, True),
]
# --- input field ---
for i in (0, 7, 31, 63):
    cases.append((f"input flip@{i}", {**pub, "input": flip(I, i)}, True))
cases += [
    ("input uppercase", {**pub, "input": I.upper()}, False),
    ("input odd", {**pub, "input": I[:-1]}, True),
    ("input empty", {**pub, "input": ""}, True),
    ("input missing", {k: v for k, v in pub.items() if k != "input"}, True),
    ("input all-zero", {**pub, "input": "00" * 32}, True),
    ("input all-ff", {**pub, "input": "ff" * 32}, True),
]
# --- output field ---
for i in range(0, len(O), 2):
    cases.append((f"output flipbyte@{i//2}", {**pub, "output": flip(O, i)}, True))
cases += [
    ("output empty", {**pub, "output": ""}, True),
    ("output trunc1", {**pub, "output": O[:-2]}, True),
    ("output append", {**pub, "output": O + "00"}, True),
    ("output prepend", {**pub, "output": "00" + O}, True),
    ("output uppercase", {**pub, "output": O.upper()}, False),
    ("output odd", {**pub, "output": O[:-1]}, True),
    ("output huge 1MiB", {**pub, "output": "ab" * (1024 * 1024)}, True),
    ("output huge 8MiB", {**pub, "output": "ab" * (8 * 1024 * 1024)}, True),
    ("output all-zero-samelen", {**pub, "output": "00" * (len(O) // 2)}, True),
    ("output missing", {k: v for k, v in pub.items() if k != "output"}, True),
    ("output nonhex", {**pub, "output": "xy" * (len(O) // 2)}, True),
]
# --- structural ---
cases += [
    ("extra unknown field", {**pub, "note": "hello"}, False),
    ("json array", '["a","b"]', True),
    ("json string", '"nope"', True),
    ("empty file", "", True),
    ("not json", "garbage{{{", True),
    ("nested null", {"program": None, "input": None, "output": None}, True),
    ("numbers", {"program": 1, "input": 2, "output": 3}, True),
    ("duplicate output keys", json.dumps(pub)[:-1] + ',"output":"00"}', True),
    ("whitespace padded", json.dumps(pub, indent=4), False),
    ("field swap values", {"program": O, "input": I, "output": P}, True),
]

accepts, panics, benign_rejects = [], [], []
for label, payload, sem in cases:
    rc, pan, err = run_with(payload)
    if pan: panics.append((label, rc, err))
    if rc == 0:
        if sem: accepts.append((label, "SEMANTIC-CHANGE ACCEPTED"))
        else: benign_rejects.append((label, "accepted (benign formatting)"))
    # semantics-changing must be nonzero; benign either way is fine
print(f"public.json mutations on {GUEST}: {len(cases)} cases")
print(f"SOUNDNESS (accepted semantic mutation): {accepts if accepts else 'NONE'}")
print(f"PANICS: {panics if panics else 'NONE'}")
print(f"benign-accepted (allowed): {[l for l,_ in benign_rejects]}")
sys.exit(1 if accepts or panics else 0)
