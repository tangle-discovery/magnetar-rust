#!/usr/bin/env python3
"""Recompute arithmetic and expose source order. This is not a soundness theorem."""
from pathlib import Path
from fractions import Fraction
import hashlib, json, math, subprocess

root = Path(__file__).resolve().parents[3]
base = Path(__file__).resolve().parent
files = ["crates/mprove/src/c3.rs", "crates/mprove/src/pcs.rs",
         "crates/mprove/src/protocol3.rs", "crates/mpcs/src/params.rs",
         "crates/mpcs/src/evalarg.rs", "crates/mpcs/src/ringswitch.rs",
         "crates/mpcs/src/mosaic.rs", "crates/mpcs/src/commit.rs",
         "crates/mpcs/src/rs.rs", "crates/mhash/src/transcript.rs",
         "magnetar.json", "Cargo.lock"]

def location(path, needle):
    lines = (root / path).read_text().splitlines()
    hits = [i+1 for i,s in enumerate(lines) if needle in s]
    if not hits: raise ValueError(f"missing source anchor {path}: {needle}")
    return {"path": path,"needle":needle,"lines":hits}

# Calibrate the simple ordinal question independently of actual source.
def is_early(ops): return ops.index("cm") < ops.index("VS")
assert is_early(["statement","cm","VS","memory"])
assert not is_early(["statement","VS","memory","cm"])

anchors = [location("crates/mprove/src/c3.rs", x) for x in [
 "let (vs_proof, _) = prove_vs", "let pcs = prove_pcs(",
 "let claims = verify_vs", "verify_pcs(a_rom"]]
anchors += [location("crates/mprove/src/pcs.rs", x) for x in [
 "let (cm_g, matrix) = mpcs::commit::commit", "ts.absorb_bytes(dom::PCS, &cm_g)",
 "ts.absorb_bytes(dom::PCS, &proof.cm_g)"]]
assert anchors[0]["lines"][0] < anchors[1]["lines"][0]
assert anchors[2]["lines"][0] < anchors[3]["lines"][0]
q = 149
per = Fraction(9,16)**q
rows = []
for levels in [1,2,3,4,5,9,10,11,12,13,14]:
    eps=levels*per
    rows.append(dict(levels=levels,bits=-math.log2(float(eps)),
                     units_2neg128=float(eps*2**128),
                     at_most_2neg120=(eps*2**120 <= 1)))
assert rows[6]["at_most_2neg120"]
assert not rows[-1]["at_most_2neg120"]
min_s=next(s for s in range(300) if 10*Fraction(9,16)**s*2**120 <= 1)
assert min_s == 149
manifest=json.loads((root/"magnetar.json").read_text())
assert manifest["parameters"] == {"queries":149,"rate":0.125}
out={"source_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip(),
 "protocol_source_sha256":{p:hashlib.sha256((root/p).read_bytes()).hexdigest() for p in files},
 "commitment_order":"LATE: VS and memory reductions precede cm_G; static observation, no forged proof asserted",
 "source_anchors":anchors,"queries":q,"rate":"1/8","per_level_bits":-math.log2(float(per)),
 "unique_decoding_query_union":rows,"minimum_S_for_10_levels":min_s,
 "declared_field_rows_12_14_corner":820,
 "declared_field_rows_bits":256-math.log2(820),
 "digest_equations_corner":149*(102+69+69),
 "digest_equation_exponent_arithmetic":256-math.log2(149*(102+69+69)),
 "binding_assessment":"Digest-equation count is arithmetic only; adversarial oracle-query and extraction losses are unbounded by this count. No QROM theorem verified.",
 "unknowns":["independent knowledge-soundness theorem for the modified Ligerito evaluation argument",
             "QROM oracle query budget and full reduction losses","accepted-forgery witness"]}
print(json.dumps(out,indent=2))
print("AUDIT_SOURCE_OK arithmetic_and_source_order_only")
