#!/usr/bin/env python3
"""Recheck raw bytes from Knowledge code pages, without a Rust installation.

Run from the Knowledge store root. This replays accounting only; native
verification and source/build binding are separately retained in receipts.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import types

PREFIX = Path("pages/magnetar-rust-sandbox/artifacts/proof-size/accounting-j")

def unpack(path):
    text = Path(path).read_text()
    match = re.search(r"^```[^\n]*\n(.*?)^```\s*$", text, re.M | re.S)
    if not match:
        raise ValueError("missing complete code block: "+str(path))
    return match.group(1)

def main():
    source = PREFIX/"account.py.md"
    module = types.ModuleType("knowledge_account")
    module.__dict__["__file__"] = str(source.resolve())
    exec(compile(unpack(source), str(source), "exec"), module.__dict__)
    for name in ("current-small", "current-e20"):
        folder = PREFIX/name
        proof = base64.b64decode(unpack(folder/"proof.bin.md"), validate=False)
        stored = json.loads(unpack(folder/"account.json.md"))
        receipt = json.loads(unpack(folder/"receipt.json.md"))
        actual_sha = hashlib.sha256(proof).hexdigest()
        if actual_sha != stored["proof_sha256"]:
            raise ValueError("proof digest mismatch")
        path = "artifacts/proof-size/accounting-j/"+name+"/proof.bin"
        if receipt["files"][path] != {"bytes": len(proof), "sha256": actual_sha}:
            raise ValueError("receipt binding mismatch")
        actual = module.parse(proof, copy.deepcopy(stored["geometry"]))
        for key in ("proof_bytes", "log_t", "retired", "categories", "sections", "leaves", "sum_to_length"):
            if actual[key] != stored[key]:
                raise ValueError("replayed accounting mismatch: "+key)
        for cut in (0, 15, len(proof)-1):
            try:
                module.parse(proof[:cut], copy.deepcopy(stored["geometry"]))
            except module.Reject:
                continue
            raise ValueError("truncation accepted")
        print("REPLAY_BYTES_PASS", name, len(proof), "sum-to-length; digest binding; truncation rejected")

if __name__ == "__main__":
    main()
