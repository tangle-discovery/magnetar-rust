#!/usr/bin/env python3
"""Native honest and modified-proof controls on one retained, bound artifact."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import account as a

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "current-small"
    folder = a.BASE/mode
    receipt = json.loads((folder/"receipt.json").read_text())
    a.check_binding(receipt)
    proof = (folder/"proof.bin").read_bytes()
    report = a.account(folder/"receipt.json")
    records = []
    with tempfile.TemporaryDirectory(dir=a.BASE) as tmp:
        temp = Path(tmp)
        def check(label, proof_data, public_data=None, key=None, accept=False):
            (temp/"proof.bin").write_bytes(proof_data)
            (temp/"public.json").write_bytes(public_data or (folder/"public.json").read_bytes())
            argv = [str(a.ROOT/"target/release/magnetar-verify"), "--vk", str(key or folder/"vk.bin"),
                    "--cycles", str(receipt["requested_cycles"]), "--proof", str(temp/"proof.bin"),
                    "--public", str(temp/"public.json")]
            run = subprocess.run(argv, cwd=temp, capture_output=True, text=True)
            assert (run.returncode == 0) == accept, (label, run.returncode, run.stderr)
            records.append({"control": label, "exit": run.returncode, "expected_accept": accept,
                            "proof_sha256": hashlib.sha256(proof_data).hexdigest(),
                            "stderr": run.stderr, "verifier_sha256": a.digest(a.ROOT/"target/release/magnetar-verify")["sha256"]})
        check("honest/program-absent-working-directory", proof, accept=True)
        offsets = {0, len(proof)-1} | {s["start"] for s in report["sections"]} | set(range(0, len(proof), max(1,len(proof)//16)))
        for off in sorted(offsets):
            changed = bytearray(proof)
            changed[off] ^= 1
            check(f"byte-flip at {off}", bytes(changed))
        check("truncated", proof[:-1])
        public = json.loads((folder/"public.json").read_text())
        output = bytearray.fromhex(public["output"])
        assert output
        output[0] ^= 1
        public["output"] = output.hex()
        check("changed-public-output", proof, json.dumps(public).encode())
        public = json.loads((folder/"public.json").read_text())
        public["input"] = (bytes([255])+bytes.fromhex(public["input"])[1:]).hex()
        check("changed-public-input", proof, json.dumps(public).encode())
        other_key = temp/"other-vk.bin"
        pp = subprocess.run([str(a.ROOT/"target/release/magnetar-preprocess"), "--program", str(a.ROOT/"guests/hot-cell-increment.elf"), "--vk", str(other_key)], capture_output=True)
        assert pp.returncode == 0
        check("wrong-program-key", proof, key=other_key)
    result = {"proof_sha256": a.digest(folder/"proof.bin")["sha256"], "source_commit": receipt["commit"],
              "records": records, "count": len(records), "verdict": "BOUND_NATIVE_CONTROLS_PASS",
              "limitation": "Program-free working directory is not an OS file-access jail; controls do not establish 120-bit soundness."}
    (folder/"proof-controls.json").write_text(json.dumps(result, indent=2)+"\n")
    print("BOUND_NATIVE_CONTROLS_PASS", len(records), "honest acceptance and modified-instance rejections")

if __name__ == "__main__":
    main()
