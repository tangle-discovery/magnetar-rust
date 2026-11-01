#!/usr/bin/env python3
"""Reuse inherited algebra controls; extend canonical 11-section C3 framing.

The native CLI still commits virtual segments. These controls retain binding
coverage while consumer repair is unintegrated; they cannot close that gap.
"""
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
INHERITED = ROOT / "artifacts/prover-rate/algebra/repair_probe.py"
spec = importlib.util.spec_from_file_location("algebra_repair_probe", INHERITED)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

def sections(proof):
    if proof[:4] != b"MAGP" or struct.unpack_from("<I", proof, 4)[0] != 1:
        raise ValueError("unknown framing")
    pos, spans = 16, []
    while pos < len(proof):
        length = struct.unpack_from("<I", proof, pos)[0]
        start, end = pos + 4, pos + 4 + length
        if end > len(proof):
            raise ValueError("truncated section")
        spans.append((start, end))
        pos = end
    if pos != len(proof) or len(spans) != 11:
        raise ValueError("expected current eleven-section C3 framing")
    return spans

def main():
    # Current framing puts the requested-budget section FIRST. Preserve it
    # while presenting the ten reduction sections expected by the old probe.
    base.sections = lambda proof: sections(proof)[1:]
    # Current wire::PublicJson expects the prover's colon-space formatting.
    # The inherited probe rewrote honest public data as compact JSON, causing
    # a parser rejection before any cryptographic check. Preserve native form.
    class CanonicalJson:
        loads = staticmethod(json.loads)
        @staticmethod
        def dumps(value, **kw):
            if kw.get("separators") == (",", ":"):
                kw["separators"] = (", ", ": ")
            return json.dumps(value, **kw)
    base.json = CanonicalJson
    base.main()
    out_arg = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else "artifacts/prover-rate/algebra/repair-cli"
    repo_arg = sys.argv[sys.argv.index("--repo") + 1] if "--repo" in sys.argv else str(ROOT)
    repo = Path(repo_arg).resolve()
    out = (repo / out_arg).resolve()
    receipt = json.loads((out / "receipt.json").read_text())
    proof = (out / "proof.bin").read_bytes()
    all_spans = sections(proof)
    spans = all_spans[1:]
    start, end = spans[0]
    pos = start
    for _ in range(2):
        rounds = struct.unpack_from("<I", proof, pos)[0]; pos += 4
        for _ in range(rounds):
            coeffs = struct.unpack_from("<I", proof, pos)[0]; pos += 4 + coeffs * 32
    pos += 6 * 32
    rounds = struct.unpack_from("<I", proof, pos)[0]; pos += 4
    for _ in range(rounds):
        coeffs = struct.unpack_from("<I", proof, pos)[0]; pos += 4 + coeffs * 32
    pos += 32  # vW
    segments = struct.unpack_from("<I", proof, pos)[0]; pos += 4
    if pos + segments * 32 != end or segments < 9:
        raise ValueError("noncanonical VS segments")
    mutations = {}
    for index in (0, 1, 2, 8):
        for limb in (0, 16):
            changed = bytearray(proof); changed[pos + index * 32 + limb] ^= 1
            mutations[f"VS-segment-{index}-limb-{limb}"] = bytes(changed)
    parts = [proof[a:b] for a,b in spans]
    parts[1], parts[2] = parts[2], parts[1]
    budget = proof[all_spans[0][0]:all_spans[0][1]]
    mutations["register-RAM-consumer-section-swap"] = proof[:16] + struct.pack("<I",len(budget)) + budget + b"".join(struct.pack("<I", len(p)) + p for p in parts)
    rows = []
    cycles = json.loads((out / "commands.json").read_text())[2]["argv"]
    cycles = cycles[cycles.index("--cycles") + 1]
    for name, changed in mutations.items():
        case = out / name; case.mkdir(exist_ok=True)
        (case / "proof.bin").write_bytes(changed)
        argv = [str(repo / "target/release/magnetar-verify"), "--vk", str(out/"vk.bin"),
                "--cycles", cycles, "--proof", str(case/"proof.bin"), "--public", str(out/"public.json")]
        proc = subprocess.run(argv, cwd=case, capture_output=True, env=dict(os.environ, MAGNETAR_THREADS="8", RAYON_NUM_THREADS="8"))
        (case/"stdout").write_bytes(proc.stdout); (case/"stderr").write_bytes(proc.stderr)
        rows.append({"name": name, "argv": argv, "exit": proc.returncode})
    (out/"virtual-controls.json").write_text(json.dumps(rows,indent=2)+"\n")
    # Print observations only; a separate scorer applies the pass line.
    print(json.dumps({"extra_cases":len(rows), "exit_codes":[r["exit"] for r in rows]}))

if __name__ == "__main__":
    main()
