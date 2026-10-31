#!/usr/bin/env python3
"""Native CLI controls and rejection probes for the early-C3 repair.

Runs real preprocess/prove and a program-free verifier in an artifact directory.
Router repair copy: serialize public JSON in the native producer format (spaces
after colons); the inherited minimal native parser rejects compact JSON before
any cryptographic check. All inherited mutations/expected exits are unchanged.
No claims about honest-KeyGen forgery or whole-system soundness follow from these
mutation probes. The frozen baseline identity-rebound acceptance is a separate
negative control retained by the lead.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sections(proof):
    if proof[:4] != b"MAGP" or struct.unpack_from("<I", proof, 4)[0] != 1:
        raise ValueError("unknown proof framing")
    pos, spans = 16, []
    while pos < len(proof):
        size = struct.unpack_from("<I", proof, pos)[0]
        start, end = pos + 4, pos + 4 + size
        if end > len(proof):
            raise ValueError("truncated section")
        spans.append((start, end))
        pos = end
    if pos != len(proof) or len(spans) != 10:
        raise ValueError("expected exactly ten C3 sections")
    return spans


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    ap.add_argument("--guest", default="guests/committed/fibonacci.elf")
    ap.add_argument("--out", default="artifacts/proof-size/router/current-binding")
    ap.add_argument("--seed", default=bytes(range(32)).hex())
    ap.add_argument("--cycles", type=int, default=4096)
    args = ap.parse_args()
    repo = args.repo.resolve()
    out = (repo / args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    guest = (repo / args.guest).resolve()
    bins = {k: repo / "target/release" / ("magnetar-" + k) for k in ("preprocess", "prove", "verify")}
    rows = []
    env = dict(os.environ, MAGNETAR_THREADS="8", RAYON_NUM_THREADS="8", MAGNETAR_TIMING="1")
    env.pop("MAGNETAR_VERIFY_REPEAT", None)

    def run(name, argv, expected=0):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.monotonic()
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            p = subprocess.run([str(a) for a in argv], cwd=out, env=env, stdout=stdout, stderr=stderr, timeout=240)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        row = {"name": name, "argv": [str(a) for a in argv], "cwd": str(out), "exit": p.returncode,
               "expected_exit": expected, "wall_s": time.monotonic() - start,
               "cpu_s": after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
               "peak_rss_kib": None}
        rows.append(row)
        (out / "commands.json").write_text(json.dumps(rows, indent=2) + "\n")
        print(name, "exit", p.returncode, "expected", expected, flush=True)
        if p.returncode != expected:
            raise AssertionError(f"{name}: exit {p.returncode} != {expected}; see {out / (name + '.stderr')}")

    seed = bytes.fromhex(args.seed)
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    (out / "seed.bin").write_bytes(seed)
    run("preprocess", [bins["preprocess"], "--program", guest, "--vk", out / "vk.bin"])
    run("prove", [bins["prove"], "--program", guest, "--input", out / "seed.bin", "--cycles", args.cycles,
                  "--proof", out / "proof.bin", "--public", out / "public.json"])
    original_proof = (out / "proof.bin").read_bytes()
    original_vk = (out / "vk.bin").read_bytes()
    public = json.loads((out / "public.json").read_text())
    spans = sections(original_proof)
    log_t, retired = struct.unpack_from("<II", original_proof, 8)
    if len(original_vk) != 155 or public["input"] != seed.hex():
        raise AssertionError("noncanonical public input/key")
    for name, binary in bins.items():
        if not binary.is_file():
            raise AssertionError(f"missing native binary {name}")
    # Verifier process receives no program flag and runs from an artifact-only
    # directory. This is not a filesystem jail; selfcheck separately jails it.
    def verify(name, proof=original_proof, vk=original_vk, pub=public, expected=1):
        case = out / name
        case.mkdir(exist_ok=True)
        (case / "proof.bin").write_bytes(proof)
        (case / "vk.bin").write_bytes(vk)
        (case / "public.json").write_text(json.dumps(pub) + "\n")
        run(name, [bins["verify"], "--vk", case / "vk.bin", "--cycles", args.cycles,
                   "--proof", case / "proof.bin", "--public", case / "public.json"], expected)

    verify("honest", expected=0)
    vk_rebound = bytearray(original_vk)
    vk_rebound[11] ^= 1
    rebound_public = copy.deepcopy(public)
    rebound_public["program"] = vk_rebound[11:43].hex()
    verify("coordinated-key-public-identity-rebound", vk=vk_rebound, pub=rebound_public)
    for name, offset in (("vk-rom-root", 43), ("vk-ram0-root", 83), ("vk-entry", 119), ("vk-config", 123)):
        changed = bytearray(original_vk)
        changed[offset] ^= 1
        verify(name, vk=changed)
    for offset in (0, 31):
        changed = copy.deepcopy(public)
        data = bytearray.fromhex(changed["input"])
        data[offset] ^= 1
        changed["input"] = data.hex()
        verify(f"input-byte-{offset}", pub=changed)
    output = bytes.fromhex(public["output"])
    if guest.name == "fibonacci.elf":
        a, x, y, _ = struct.unpack("<QQQQ", seed)
        for _ in range(16 + (a & 31)):
            x, y = y, (x + y) & ((1 << 64) - 1)
        if output != struct.pack("<Q", x):
            raise AssertionError("fibonacci output differs from the independent ABI recurrence")
    for offset in sorted({0, max(0, len(output) - 1)}):
        changed = copy.deepcopy(public)
        data = bytearray(output or b"\0")
        data[offset] ^= 1
        changed["output"] = data.hex()
        verify(f"output-byte-{offset}", pub=changed)
    for name, data in (("output-append", output + b"\0"), ("output-empty", b"" if output else b"\0")):
        changed = copy.deepcopy(public)
        changed["output"] = data.hex()
        verify(name, pub=changed)
    for name, offset, value in (("header-version", 4, 2), ("header-logT", 8, log_t + 1),
                                ("header-retired", 12, max(0, retired - 1))):
        changed = bytearray(original_proof)
        struct.pack_into("<I", changed, offset, value)
        verify(name, proof=changed)
    mosaic_start, mosaic_end = spans[9]
    if mosaic_end - mosaic_start < 32:
        raise AssertionError("missing cm_G")
    for offset in (0, 31):
        changed = bytearray(original_proof)
        changed[mosaic_start + offset] ^= 1
        verify(f"cmG-byte-{offset}", proof=changed)
    # Both state arguments share one canonical section. Mutate full-F256
    # continuity data while preserving outer framing and the early root.
    state_start, state_end = spans[5]
    state_version, old_len = struct.unpack_from("<II", original_proof, state_start)
    if state_version != 1:
        raise AssertionError("unknown combined state section")
    cont_len_at = state_start + 8 + old_len
    cont_len = struct.unpack_from("<I", original_proof, cont_len_at)[0]
    cont_start = cont_len_at + 4
    if cont_len != 64 + 96 * log_t or cont_start + cont_len != state_end:
        raise AssertionError("noncanonical state continuity geometry")
    for name, offset in (("state-continuity-input-low", 0), ("state-continuity-input-high", 16),
                         ("state-continuity-output-high", cont_len - 16)):
        changed = bytearray(original_proof)
        changed[cont_start + offset] ^= 1
        verify(name, proof=changed)
    changed = bytearray(original_proof)
    struct.pack_into("<I", changed, state_start, 2)
    verify("combined-state-version", proof=changed)
    # Mutate a round message, retaining a valid proof container and cm_G.
    changed = bytearray(original_proof)
    changed[spans[0][0] + 32] ^= 1
    verify("VS-round-message", proof=changed)
    receipt = {
        "commit": subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip(),
        "branch": subprocess.check_output(["git", "-C", str(repo), "branch", "--show-current"], text=True).strip(),
        "guest": str(guest), "guest_sha256": sha(guest), "seed_hex": seed.hex(),
        "proof_sha256": sha(out / "proof.bin"), "proof_bytes": len(original_proof), "vk_sha256": sha(out / "vk.bin"),
        "vk_bytes": len(original_vk), "cm_g": original_proof[mosaic_start:mosaic_start + 32].hex(),
        "log_t": log_t, "retired": retired, "output_bytes": len(output),
        "log_l2": (max(1, len(output)) - 1).bit_length(),
        "binaries": {k: {"path": str(v), "sha256": sha(v)} for k, v in bins.items()},
        "public": public, "environment": {k: env[k] for k in ("MAGNETAR_THREADS", "RAYON_NUM_THREADS", "MAGNETAR_TIMING")},
        "cases": rows,
        "unknowns": ["full hidden gate", "F256 integration", "virtual discharge/continuity/onehot/QROM closure", "paper-scale rate/peakRSS"],
        "scope": "CLI statement-integrity mutations, not a full honest-KeyGen forgery test",
    }
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"EARLY_C3_CLI_PASS honest=1 rejected={len(rows)-3} proof_bytes={len(original_proof)} log_l2={receipt['log_l2']}")


if __name__ == "__main__":
    main()
