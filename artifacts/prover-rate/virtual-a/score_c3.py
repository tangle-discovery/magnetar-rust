#!/usr/bin/env python3
"""Recompute native C3 binding verdicts from frozen output, not printed PASS."""
import hashlib
import json
from pathlib import Path
import struct
import sys

def assess(directory):
    p = Path(directory)
    commands = json.loads((p / "commands.json").read_text())
    positive = {"preprocess", "prove", "honest"}
    negative = {"coordinated-key-public-identity-rebound", "vk-rom-root", "vk-ram0-root", "vk-entry", "vk-config",
                "input-byte-0", "input-byte-31", "output-byte-0", "output-byte-7", "output-append", "output-empty",
                "header-version", "header-logT", "header-retired", "cmG-byte-0", "cmG-byte-31",
                "state-continuity-input-low", "state-continuity-input-high", "state-continuity-output-high",
                "combined-state-version", "VS-round-message"}
    if len(commands) != len(positive | negative) or {c["name"] for c in commands} != positive | negative:
        raise ValueError("missing/duplicate native binding scenarios")
    for c in commands:
        if type(c["exit"]) is not int or c["exit"] != (0 if c["name"] in positive else 1):
            raise ValueError("wrong native exit " + c["name"])
        if c["name"] not in ("preprocess", "prove") and "--program" in c["argv"]:
            raise ValueError("program passed to verifier")
    extra = json.loads((p/"virtual-controls.json").read_text())
    names = {f"VS-segment-{i}-limb-{j}" for i in (0,1,2,8) for j in (0,16)} | {"register-RAM-consumer-section-swap"}
    if len(extra) != 9 or {r["name"] for r in extra} != names or any(type(r["exit"]) is not int or r["exit"] != 1 for r in extra):
        raise ValueError("incomplete/wrong virtual claim controls")
    public = json.loads((p/"public.json").read_text())
    seed = (p/"seed.bin").read_bytes()
    a,x,y,_ = struct.unpack("<QQQQ",seed)
    for _ in range(16+(a&31)): x,y=y,(x+y)&((1<<64)-1)
    if bytes.fromhex(public["output"]) != struct.pack("<Q",x) or public["input"] != seed.hex():
        raise ValueError("independent Fibonacci/public-input disagreement")
    proof = (p/"proof.bin").read_bytes()
    if len((p/"vk.bin").read_bytes()) != 155 or struct.unpack_from("<II",proof,16) != (4,4096):
        raise ValueError("key/budget framing")
    return {"honest":1,"binding_rejected":len(negative),"virtual_controls_rejected":9,
            "proof_sha256":hashlib.sha256(proof).hexdigest(),"proof_bytes":len(proof),
            "independent_output_hex":struct.pack("<Q",x).hex(),"virtual_discharge":"UNKNOWN",
            "scope":"native C3 still commits virtual segments; mutation probes do not close soundness"}

if __name__ == "__main__":
    print(json.dumps(assess(sys.argv[1]),sort_keys=True))
