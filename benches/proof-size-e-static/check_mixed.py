#!/usr/bin/env python3
"""Independent accounting and controls for the real C3 mixed-ROM fixture."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import sys
from check_full import check

def main():
    root=Path(sys.argv[1]) if len(sys.argv)>1 else Path("benches/proof-size-e-static/mixed-native")
    rows={};calibration=0
    for arm in ("before","after"):
        p=root/arm;d=json.loads((p/"account.json").read_text())
        files=[(p/n).read_bytes() for n in ("proof.bin","vk.bin","public.json","joint.bin")]
        assert (d["trace_rows"],d["retired"],d["packed_g_log"],d["requested_cycles"])==(256,173,16,4096)
        assert d["source_dims"]==([[[10,6]],[[9,6]],[[0,6]]] if arm=="before" else [[[10,6]],[[9,6]]])
        rows[arm]=check(d,*files,expected_g_log=16)
        probes=[]
        for field in ("terminal_bottom_vector","disclosure_codewords","disclosure_metadata"):
            bad=deepcopy(d);del bad["mosaic"][field];probes.append((bad,files))
        bad=deepcopy(d);bad["proof_bytes"]=float("nan");probes.append((bad,files))
        probes.extend([(d,[files[0][:-1],*files[1:]]),(d,[files[0]+b"\0",*files[1:]])])
        for bad,case in probes:
            try:check(bad,*case,expected_g_log=16)
            except (AssertionError,KeyError,IndexError,ValueError,struct.error):calibration+=1
            else:raise AssertionError("degraded mixed ledger accepted")
        rows[arm]["sha256"]={n:hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("proof.bin","vk.bin","public.json","joint.bin")}
    native=json.loads((root/"after/native-claim-controls.json").read_text())
    assert native==dict(rom_claims=1,ram0_claims=2,native_claim_mutations_rejected=14,nontrivial_reorders=2,discharges=1)
    commands=json.loads((root/"commands.json").read_text());controls=[c for c in commands if Path(c["argv"][0]).name=="magnetar-verify"]
    assert len(controls)==16
    for c in controls:assert c["exit_code"]==(0 if Path(c["log"]).stem=="honest" else 1)
    rows["calibration_rejected"]=calibration;rows["saved_B"]=rows["before"]["proof_B"]-rows["after"]["proof_B"]
    assert rows["saved_B"]==11140
    (root/"checked.json").write_text(json.dumps(rows,indent=2)+"\n")
    print(f"PREPARED_STATIC_MIXED_BYTE_CONSERVATION_PASS rawfiles=2 calibration={calibration}/12 controls=16 returned_claim_mutations=14")
if __name__=="__main__":main()
