#!/usr/bin/env python3
"""Contract controls: real bound proof passes; degraded data must fail."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import account as a

def main():
    folder = a.BASE/(sys.argv[1] if len(sys.argv) > 1 else "current-small")
    receipt = json.loads((folder/"receipt.json").read_text())
    good = a.account(folder/"receipt.json")
    data = (folder/"proof.bin").read_bytes()
    rows = []
    def rejected(label, action):
        try:
            action()
        except (a.Reject, KeyError, FileNotFoundError, ValueError):
            rows.append({"control": label, "result": "REJECT"})
            return
        raise AssertionError("degraded data accepted: "+label)
    for key in ("commit", "source_tree", "source_files", "binaries", "files", "commands", "complete"):
        bad = copy.deepcopy(receipt)
        bad.pop(key)
        rejected("missing "+key, lambda: a.check_binding(bad))
    for group in ("source_files", "binaries", "files"):
        bad = copy.deepcopy(receipt)
        bad[group].pop(next(iter(bad[group])))
        rejected("missing member "+group, lambda: a.check_binding(bad))
    bad = copy.deepcopy(receipt)
    key = next(iter(bad["files"]))
    bad["files"][key]["sha256"] = "0"*64
    rejected("unbound digest", lambda: a.check_binding(bad))
    bad = copy.deepcopy(receipt)
    bad["input_hex"] = "ff"*32
    rejected("unbound input", lambda: a.check_binding(bad))
    cuts = {0, 1, 15, 16, len(data)-1}
    for section in good["sections"]:
        cuts |= {section["length_offset"], section["start"]-1, section["end"]-1}
    for cut in sorted(cuts):
        rejected(f"truncated at {cut}", lambda: a.parse(data[:cut], copy.deepcopy(good["geometry"])))
    rejected("extra trailing byte", lambda: a.parse(data+b"\0", copy.deepcopy(good["geometry"])))
    for section in good["sections"]:
        damaged = bytearray(data)
        damaged[section["length_offset"]:section["start"]] = (0xffffffff).to_bytes(4, "little")
        rejected("oversized "+section["name"], lambda: a.parse(damaged, copy.deepcopy(good["geometry"])))
    native = a.BASE/"decode"
    with tempfile.TemporaryDirectory(dir=a.BASE) as tmp:
        for label, payload in [("missing-last-section", data[:good["sections"][-1]["length_offset"]]),
                               ("truncated", data[:-1]), ("extended", data+b"\0")]:
            path = Path(tmp)/"proof.bin"
            path.write_bytes(payload)
            p = subprocess.run([str(native), str(path), str(folder/"vk.bin"), str(folder/"public.json")], capture_output=True)
            if p.returncode == 0:
                raise AssertionError("active decoder accepted "+label)
            rows.append({"control": "native "+label, "result": "REJECT", "exit": p.returncode})
    result = {"honest_bound": "PASS", "controls": rows, "count": len(rows),
              "verdict": "ACCOUNTING_CONTROLS_PASS"}
    (folder/"account-controls.json").write_text(json.dumps(result, indent=2)+"\n")
    print("ACCOUNTING_CONTROLS_PASS", len(rows), "degraded inputs rejected")

if __name__ == "__main__":
    main()
