#!/usr/bin/env python3
"""Independent native-byte parser and schedule computation for the rehearsal.

No compiler report supplies a verdict. All lengths are read from raw files and
recomputed using the unchanged canonical S149/rate1/8 geometry. Calibration
rejects omitted terminal/codeword metadata, NaN, truncation and trailing bytes.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import sys

NAMES=["VS","registers","RAM","tape","scan","state","shift","store","Shout","Mosaic"]

def params(n):
    assert 6<=n<=36
    schedules=[]
    def extend(s):
        for nu in range(3,6):
            mu=s[-1][0]-nu
            if mu<=15: schedules.append(s+[(mu,nu)])
            else: extend(s+[(mu,nu)])
    for nu in range(6,min(8,n)+1):
        if n-nu<=12: schedules.append([(n-nu,nu)])
        else: extend([(n-nu,nu)])
    def cost(s):
        return sum(min(149,1<<(m+3))*((16<<(v+(i>0)))+32*(m+3)) for i,(m,v) in enumerate(s))+96*s[0][0]+32*(len(s)-1)+32+(32<<s[-1][0])
    return min((s for s in schedules if len(s)<=(4 if n>=34 else 3)),key=lambda s:(cost(s),s))

def check(d,wire,key,public,joint,expected_g_log=None):
    def count(v):
        assert type(v) is int and v>=0
        return v
    for k in ("proof_bytes","key_bytes","public_bytes","framing","request_bytes","trace_rows","packed_g_log","retired","requested_cycles","queries","log_inv_rate","evaluation_arguments","established_bits"):
        count(d[k])
    assert d["queries"]==149 and d["log_inv_rate"]==3 and d["evaluation_arguments"]==1 and d["established_bits"]==0
    assert (d["proof_bytes"],d["key_bytes"],d["public_bytes"])==(len(wire),len(key),len(public))
    assert wire[:4]==b"MAGP" and struct.unpack_from("<I",wire,4)[0]==1
    log_t,retired=struct.unpack_from("<II",wire,8)
    assert (1<<log_t)==d["trace_rows"] and retired==d["retired"]
    # The mixed fixture additionally pins its larger verifier-derived G cube.
    assert d["packed_g_log"]==(log_t+6 if expected_g_log is None else expected_g_log)
    pos=16; sections=[]
    for _ in range(11):
        size,=struct.unpack_from("<I",wire,pos);pos+=4
        assert pos+size<=len(wire)
        sections.append(wire[pos:pos+size]);pos+=size
    assert pos==len(wire) and len(sections[0])==4
    assert struct.unpack("<I",sections[0])[0]==d["requested_cycles"]
    assert d["framing"]==60 and d["request_bytes"]==4
    assert set(d["sections"])==set(NAMES)
    assert all(count(d["sections"][n])==len(s) for n,s in zip(NAMES,sections[1:]))
    assert 60+4+sum(d["sections"].values())==len(wire)
    mosaic=sections[-1]
    prepared=d["prepared"]; assert type(prepared) is bool
    assert mosaic[32:40]==(b"MPC3S001" if prepared else b"MPC3T001")
    assert len(key)==155 and key[:4]==b"MAGV"
    rom_rows,rom_cols=struct.unpack_from("<II",key,75)
    ram_words,=struct.unpack_from("<I",key,115)
    static=[max(rom_rows+(rom_cols-1).bit_length(),13)-7,ram_words-1]
    direct=[149 >= 1<<(params(n)[0][0]+3) for n in static]
    source=[params(d["packed_g_log"])]+[params(n) for n,full in zip(static,direct) if not prepared or not full]
    assert d["source_dims"]==[[list(x) for x in s] for s in source]
    joint_log=(sum(1<<s[0][0] for s in source)-1).bit_length()
    joint_log=max(joint_log,5)
    terminal=params(joint_log+1)
    assert d["terminal_dims"]==[list(x) for x in terminal]
    source_rows=[min(149,1<<(s[0][0]+3))*(16<<s[0][1]) for s in source]
    source_paths=[min(149,1<<(s[0][0]+3))*(s[0][0]+3)*32 for s in source]
    assert d["source_rows"]==source_rows and d["source_paths"]==source_paths
    reductions=[7488+224*(sum(s[0])+7) for s in source]
    assert d["reduction_bytes"]==reductions
    codewords=sum((128<<n) for n,full in zip(static,direct) if full) if prepared else 0
    metadata=12+16*sum(direct) if prepared else 0
    expected=dict(cm_G_and_version=40,disclosure_codewords=codewords,
        disclosure_metadata=metadata,reductions=sum(reductions),joint_framing=40,
        source_codeword_rows=sum(source_rows),source_authentication_paths=sum(source_paths),
        joint_rounds=96*joint_log,joint_value=32,terminal_roots=32*(len(terminal)-1),
        terminal_codeword_rows=sum(min(149,1<<(m+3))*(16<<(v+(i>0))) for i,(m,v) in enumerate(terminal)),
        terminal_authentication_paths=sum(min(149,1<<(m+3))*(m+3)*32 for m,v in terminal),
        terminal_rounds=96*terminal[0][0],terminal_bottom_vector=32<<terminal[-1][0],terminal_w=32,dictionary=0)
    assert d["mosaic"]==expected
    assert all(count(v)>=0 for v in d["mosaic"].values())
    assert sum(expected.values())==len(mosaic)
    disclosure=codewords+metadata
    assert mosaic[40+disclosure+sum(reductions):]==joint
    assert joint[:8]==b"MTPCSv01"
    if prepared:
        assert mosaic[40:48]==b"MSTCS001" and struct.unpack_from("<I",mosaic,48)[0]==sum(int(full)<<i for i,full in enumerate(direct))
        pos=52
        for label,(n,full) in enumerate(zip(static,direct),1):
            if not full:continue
            size=128<<n
            assert struct.unpack_from("<II",mosaic,pos)==(label,n)
            assert mosaic[pos+8:pos+16]==b"MSTCD001"
            pos+=16+size
        assert pos==40+disclosure
    # Every source row/path, coefficient, complete bottom vector and terminal w
    # is included. No metadata offsets supplied by the report are trusted.
    assert len(joint)==sum(expected[k] for k in expected if k not in ("cm_G_and_version","disclosure_codewords","disclosure_metadata","reductions","dictionary"))
    return dict(proof_B=len(wire),key_B=len(key),public_B=len(public),sections=d["sections"],mosaic=expected,terminal_dims=terminal,source_dims=source)

def main():
    root=Path(sys.argv[1]) if len(sys.argv)>1 else Path("benches/proof-size-e-static/rehearsal")
    results={}; rejected=0
    for name in ("small","e16"):
        results[name]={}
        for arm in ("before","after"):
            directory=root/name/arm
            d=json.loads((directory/"account.json").read_text(),parse_constant=lambda v:(_ for _ in ()).throw(ValueError(v)))
            assert (d["trace_rows"],d["retired"],d["requested_cycles"]) == ((256,173,4096) if name=="small" else (65536,46057,65536))
            files=[(directory/n).read_bytes() for n in ("proof.bin","vk.bin","public.json","joint.bin")]
            results[name][arm]=check(d,*files)
            probes=[]
            for field in ("terminal_bottom_vector","disclosure_codewords","disclosure_metadata"):
                bad=deepcopy(d);del bad["mosaic"][field];probes.append((bad,files))
            bad=deepcopy(d);bad["proof_bytes"]=float("nan");probes.append((bad,files))
            probes.extend([(d,[files[0][:-1],*files[1:]]),(d,[files[0]+b"\0",*files[1:]])])
            for bad,case in probes:
                try:check(bad,*case)
                except (AssertionError,KeyError,IndexError,ValueError,struct.error):rejected+=1
                else:raise AssertionError("degraded native ledger accepted")
            results[name][arm]["sha256"]={n:hashlib.sha256((directory/n).read_bytes()).hexdigest() for n in ("proof.bin","vk.bin","public.json","joint.bin")}
        results[name]["saved_B"]=results[name]["before"]["proof_B"]-results[name]["after"]["proof_B"]
        for filename in ("input.bin","vk.bin","public.json"):
            assert (root/name/"before"/filename).read_bytes()==(root/name/"after"/filename).read_bytes()
        native=json.loads((root/name/"after/native-claim-controls.json").read_text())
        assert native==dict(rom_claims=1,ram0_claims=2,native_claim_mutations_rejected=14,nontrivial_reorders=2,discharges=1)
        assert "NATIVE_STATIC_ALL_RETURNED_CLAIMS_PASS rom=1 ram0=2 rejected=14 reordered=2" in (root/name/"after/all-claims.log").read_text()
    commands=json.loads((root/"commands.json").read_text())
    controls=[c for c in commands if Path(c["argv"][0]).name=="magnetar-verify"]
    assert len(controls)==32
    for c in controls:
        assert c["exit_code"]==(0 if Path(c["log"]).stem=="honest" else 1)
    assert "PASS=14 FAIL=0 SKIP=0" in (root/"selfcheck.log").read_text()
    (root/"checked.json").write_text(json.dumps(dict(cases=results,calibration_rejected=rejected),indent=2)+"\n")
    print(f"PREPARED_STATIC_FULL_BYTE_CONSERVATION_PASS files=4 calibration={rejected}/24 native_rawfiles=exact")

if __name__=="__main__":main()
