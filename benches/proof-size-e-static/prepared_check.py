#!/usr/bin/env python3
"""Independent byte conservation of native prepared-static consumer components.

These are native PCS scenarios, not complete C3 proofs, keys or public instances.
The fixed four cells use G16 and static packed logs7/6/16. Full C3 bytes retain
their separate frozen measurements until the owner activates and remeasures.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path


def check(d, component, disclosure, joint):
    assert d["evaluation_arguments"] == 1
    for key, value in d.items():
        if key != "scope":
            assert type(value) is int and value >= 0, key
    assert d["component_total"] == len(component)
    assert d["disclosure_bytes"] == len(disclosure)
    assert d["joint_total"] == len(joint)
    assert component.startswith(disclosure) and component.endswith(joint)
    assert d["disclosure_bytes"] + d["partial_reductions"] + d["joint_total"] == len(component)
    assert d["disclosure_codewords"] + d["disclosure_metadata"] == len(disclosure)
    assert sum(d[k] for k in ["joint_framing", "source_rows", "source_paths", "joint_rounds", "joint_value",
        "terminal_roots", "terminal_rows", "terminal_paths", "terminal_rounds", "terminal_bottom", "terminal_w"]) == len(joint)
    assert joint[:8] == b"MTPCSv01"
    assert d["joint_framing"] == 40 and d["joint_value"] == d["terminal_w"] == 32
    assert disclosure[:8] == b"MSTCS001"
    rom, ram = d["rom_log"], d["ram_log"]
    assert rom in (7,16) and ram in (6,16)
    direct = (rom == 7, ram == 6)
    assert d["disclosure_codewords"] == (16384 if direct[0] else 0) + (8192 if direct[1] else 0)
    assert d["disclosure_metadata"] == 12+16*sum(direct)
    assert d["partial_reductions"] == 12640*(2-sum(direct))
    assert int.from_bytes(disclosure[8:12],"little") == int(direct[0])+2*int(direct[1])
    pos=12
    for index, (n, full) in enumerate(zip((rom,ram),direct)):
        if not full:
            continue
        assert int.from_bytes(disclosure[pos:pos+4],"little") == index+1
        assert int.from_bytes(disclosure[pos+4:pos+8],"little") == n
        assert disclosure[pos+8:pos+16] == b"MSTCD001"
        pos += 16 + (16384 if index==0 else 8192)
    assert pos == len(disclosure)


def main():
    root=Path("benches/proof-size-e-static/prepared")
    rows=[]
    for case in ["7-6","16-6","7-16","16-16"]:
        path=root/case
        d=json.loads((path/"account.json").read_text())
        files=[(path/n).read_bytes() for n in ["component.bin","disclosures.bin","joint.bin"]]
        check(d,*files)
        for key in ["terminal_bottom","source_rows","disclosure_metadata"]:
            bad=deepcopy(d); del bad[key]
            try: check(bad,*files)
            except (AssertionError,KeyError): pass
            else: raise AssertionError("omitted component charge accepted")
        try: check(d,files[0]+b"\0",*files[1:])
        except AssertionError: pass
        else: raise AssertionError("trailing component data accepted")
        rows.append(dict(case=case,account=d,sha256={n:hashlib.sha256((path/n).read_bytes()).hexdigest()
            for n in ["account.json","component.bin","disclosures.bin","joint.bin"]}))
    (root/"checked.json").write_text(json.dumps(rows,indent=2)+"\n")
    print("PREPARED_STATIC_COMPONENT_CONSERVATION_PASS cases=4 calibration=16/16 rejected; full_C3_bytes=unmeasured")


if __name__ == "__main__":
    main()
