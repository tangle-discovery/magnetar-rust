#!/usr/bin/env python3
"""Referee attack 1a: cross-key. Can proof for program A verify against program B's key?

Three forgery shapes per ordered pair (A!=B):
  plain : vk_B + proof_A + pub_A            (program field says A)
  reid  : vk_B + proof_A + pub_A with program field rewritten to B's id
  fullpub: vk_B + proof_A + pub_B           (public instance of B entirely)
Expect: verifier nonzero exit for every pair. Any exit 0 is a SOUNDNESS FINDING.
Also panic detection (exit 101 or 'panicked' on stderr).
"""
import json, os, subprocess, sys, itertools

T = os.environ["CARGO_TARGET_DIR"] + "/release"
W = "/tmp/opencode/work/batch"
GUESTS = "fibonacci hot-cell-increment stream-copy pointer-chase binary-search radix-sort-u64 lz4-decode varint-decode sha256 keccak-f1600 sha256-merkle-path erc20-transfer erc20-transfer-from erc20-mixed-block evm-erc20-transfer".split()
V = T + "/magnetar-verify"

def run(vk, proof, pub, cycles=4096, cwd="/tmp/opencode/work/attack"):
    r = subprocess.run([V, "--vk", vk, "--cycles", str(cycles), "--proof", proof, "--public", pub],
                       capture_output=True, text=True, cwd=cwd)
    panicked = "panicked" in r.stderr or r.returncode == 101
    return r.returncode, panicked, r.stderr.strip()[:160]

def main():
    ids = {}
    for g in GUESTS:
        ids[g] = json.load(open(f"{W}/pub-{g}.json"))["program"]
    assert len(set(ids.values())) == len(GUESTS), "program ids not distinct!"
    findings, panics = [], []
    n = 0
    for a, b in itertools.permutations(GUESTS, 2):
        pub, pf = f"{W}/pub-{a}.json", f"{W}/attack/pub-{a}-reid-{b}.json"
        pj = json.load(open(pub)); pj["program"] = ids[b]; json.dump(pj, open(pf, "w"))
        for tag, p in (("plain", pub), ("reid", pf), ("fullpub", f"{W}/pub-{b}.json")):
            rc, pan, err = run(f"{W}/vk-{b}.bin", f"{W}/proof-{a}.bin", p)
            n += 1
            if pan: panics.append((a, b, tag, rc, err))
            if rc == 0: findings.append((a, b, tag))
    print(f"cross-key: {n} attempts over {len(GUESTS)}x{len(GUESTS)-1} pairs x3 shapes")
    print(f"ACCEPTED (soundness hole): {findings if findings else 'NONE'}")
    print(f"PANICS: {panics if panics else 'NONE'}")
    return 1 if findings or panics else 0

if __name__ == "__main__":
    sys.exit(main())
