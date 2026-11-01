#!/usr/bin/env python3
"""Independent, exact current-source reduction prices. No security certificate.

Uses native verifier-shape output as data, checks it against separately derived
Python degree arrays, and prices sampled supports with Fraction. Missing terms,
fields, source bindings or premises propagate UNKNOWN. --require-full returns 1.
"""
import argparse
import ast
import copy
from fractions import Fraction as F
import hashlib
import json
import math
from pathlib import Path
import re
import sys

PREFIX = Path("artifacts/proof-size-d/ledger")
Q = 1 << 256
TARGET = F(1, 1 << 120)
TAPE = ["S1v", "S1c", "S1t", "S2n", "S3n", "S4b", "S4c", "S6", "S7"]
REQUIRED_UNKNOWN = ["current_source_RoK_and_virtual_discharge", "PCS_proximity_and_extraction",
                    "Merkle_binding_in_declared_oracle_model", "NI_compiler_and_knowledge_extractor"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unfence(text):
    if text.startswith("```"):
        lines = text.splitlines(keepends=True)
        if not lines[-1].startswith("```"):
            raise ValueError("unclosed code page")
        return "".join(lines[1:-1])
    return text


def read_json(path):
    return json.loads(unfence(Path(path).read_text()))


def integer(n, label, lo=0, hi=1 << 256):
    if type(n) is not int or not lo <= n <= hi:
        raise ValueError(f"invalid {label}: {n!r}")
    return n


def exact(x):
    return {"numerator": str(x.numerator), "denominator": str(x.denominator),
            "bits": None if not x else math.log2(x.denominator) - math.log2(x.numerator),
            "at_most_2^-120": x <= TARGET}


def compose(required, rows, domains, premises):
    """Fail-closed generic sum; supplied data cannot supply its own verdict."""
    missing, total = [], F(0)
    if not isinstance(rows, dict) or not isinstance(domains, dict) or not required:
        return {"status": "UNKNOWN", "missing": ["inventory"]}
    for name in required:
        try:
            r = rows[name]
            n = integer(r["numerator"], name)
            domain = domains[r["domain"]]
            bits = integer(domain["support_bits"], "support_bits", 1, 4096)
            excluded = integer(domain["excluded_values"], "excluded_values", 0, (1 << bits) - 1)
            if not r["source_refs"] or not domain["source_refs"]:
                raise ValueError("source provenance")
            for premise in r["premises"]:
                if premises.get(premise) is not True:
                    raise ValueError("premise " + premise)
            total += F(n, (1 << bits) - excluded)
        except (KeyError, TypeError, ValueError) as e:
            missing.append(name + ": " + str(e))
    return {"status": "UNKNOWN", "missing": missing} if missing else {
        "status": "CONDITIONAL_SUM", "error": exact(total)}


def tape_schedules(n, q, alloc):
    # Independent variable-incidence derivation; not imported from the Rust probe.
    # Degenerate q=0 removes all EQM_k terms in S4b.
    return [[2] * (n + 5), [3] * n + [4] * 5 + [3] * 5,
            [2] * n + [3] * (5 + alloc),
            [2] * q + [q + 1] * (3 + n) + [2] * 4,
            [3] * q + [2] * 3 + [q + 3] * 3 + [q + 3] * n + [2] * 4,
            [2] * (n + 4) + [3] * 5 if q else [2] * (n + 3) + [1] + [3] * 5,
            [3] * (n + 3) + [4] * 5 + [3] * 5,
            [3] * n + [2] * 4 + [2] * 5, [2] * (n + 6)]


def memory_schedules(a, d, n):
    # ph_expand declares all a+n variables, including expanded chunk factors.
    return [[d + 1] * a + [d + 2] * n,
            [d + 1] * a + [d + 2] * n,
            [d + 1] * a + [d + 2] * n,
            [d + 1] * (a + n)]


def schedules(n):
    def extend(prev, prefix):
        out = []
        for nu in range(3, 6):
            mu = prev - nu
            new = prefix + [[mu, nu]]
            out += [new] if mu <= 15 else extend(mu, new)
        return out
    out = []
    for nu in range(6, min(8, n) + 1):
        mu = n - nu
        out += [[[mu, nu]]] if mu <= 12 else extend(mu, [[mu, nu]])
    return [d for d in out if len(d) <= (4 if n >= 34 else 3)]


def modeled(dims, s, e):
    return (sum(s * (1 << (nu + (i > 0))) * 16 + s * (mu + e) * 32
                for i, (mu, nu) in enumerate(dims)) + 96 * dims[0][0] + 32 * len(dims))


def best_schedule(n, s, e):
    return min(schedules(n), key=lambda d: (modeled(d, s, e), d))


def expression(text, names):
    text = text.replace("st.lt", "lt").replace("st.lq", "lq")
    def walk(n):
        if isinstance(n, ast.Constant) and type(n.value) is int:
            return n.value
        if isinstance(n, ast.Name) and n.id in names:
            return names[n.id]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return walk(n.left) + walk(n.right)
        raise ValueError("unaudited source dimension: " + text)
    return walk(ast.parse(text.strip(), mode="eval").body)


def tape_weights(excerpts, n, q, alloc):
    key = "crates/mprove/src/memstages.rs::"
    src = excerpts[key + "tape_sc_tabs"]["text"]
    names = {"lt": n, "lq": q, "tape_alloc": alloc}
    for name, rhs in re.findall(r"let (\w+) = ([^;]+);", src.split("let pts:")[0]):
        if name not in names:
            names[name] = expression(rhs, names)
    src = src.split("let pts:")[1].split("let mut tabs:")[0]
    branches = re.findall(r"(\d+|_) => vec!\[(.*?)\],", src, re.S)
    if [r[0] for r in branches] != list(map(str, range(8))) + ["_"]:
        raise ValueError("tape branch inventory drift")
    result = {}
    for label, (_, block) in zip(TAPE, branches):
        dims = [expression(e, names) for e in re.findall(r"fresh_point256\(([^,]+), ts\)", block)]
        if not dims:
            raise ValueError("tape field/support missing at " + label)
        result[label] = dims
    verify = excerpts[key + "verify_tape"]["text"]
    dims = [expression(e, names) for e in re.findall(r"fresh_point256\(([^,]+), ts\)", verify)]
    if len(dims) != 4:
        raise ValueError("tape direct inventory drift")
    result.update({f"D{i + 1}": [d] for i, d in enumerate(dims)})
    return result


def check_native(d, s, e):
    n, q, a = d["log_t"], d["log_output"], d["a_rom"]
    for name, value in {"tape": tape_schedules(n, q, d["tape_alloc"]),
                        "regs": memory_schedules(6, 2, n), "ram": memory_schedules(27, 3, n),
                        "scan": memory_schedules(1, 1, n),
                        "shift": [2] * 21 + [4] * n,
                        "store": [2] * 12 + [8] * n,
                        "shout": [[4] * n, [2] * (n + a + (d["rom_width"] - 1).bit_length())]}.items():
        if d[name] != value:
            raise ValueError(f"independent native geometry mismatch: {name} at {(n,q,a)}")
    for p in d["pcs"]:
        dims = best_schedule(p["n"], s, e)
        if p["dims"] != dims or p["modeled_bytes"] != modeled(dims, s, e):
            raise ValueError("PCS independent schedule mismatch")
        if p["partial_levels"] != sum(s < (1 << (mu + e)) for mu, nu in dims):
            raise ValueError("PCS partial/full-open mismatch")


def price_case(d, data):
    n, q, ar, lm, ell = (d[k] for k in ["log_t", "log_output", "a_rom", "log_m", "mosaic_l"])
    rows = {}
    def row(name, numerator, ref, domain="full", degree=None, count=1, reason=""):
        rows[name] = {"numerator": numerator, "domain": domain, "count": count,
                      "degree_schedule": degree, "source_refs": [ref],
                      "premises": ["fixed_tables_and_common_claim_discharge"], "reason": reason}
    vref = "crates/mspartan/src/virtual.rs::virtual_spartan_verify"
    row("VS_zero_weights", 2 * (n + lm), vref)
    row("VS_outer_bin", 3 * (n + lm), vref, degree=[3] * (n + lm))
    row("VS_outer_fld", 3 * (n + lm), vref, degree=[3] * (n + lm))
    row("VS_six_independent_coefficients", 1, vref,
        reason="one nonzero linear form, not six errors and not a power batch")
    row("VS_inner", 2 * lm, vref, degree=[2] * lm)
    for family, a, dc, p in [("regs",6,2,2),("ram",27,3,1),("scan",1,1,1)]:
        ref = "crates/mprove/src/memwire256.rs::twist_stage_verify"
        w, seq = a // dc, p + 1
        row(family+"_value_weights", seq * (n + 6), ref,
            reason="fixed relation: common 6-column-coordinate and n-cycle point")
        for label, sched, count in zip(["I2","I3","I1","bitbind"], d[family], [p,1,seq,seq]):
            row(family+"_"+label, count*sum(sched), ref, degree=sched, count=count)
        row(family+"_collision_r", seq*dc*3*w, "crates/mprove/src/memshape256.rs::delta_params",
            domain="collision", reason="cleared cubic numerator; at most 3 per r-coordinate, two roots excluded")
        row(family+"_collision_weights", seq*dc*n, ref)
        row(family+"_collision_sc", seq*dc*4*n, ref, degree=[4]*n,count=seq*dc)
        row(family+"_nonempty_weights", seq*dc*n, ref)
        row(family+"_nonempty_sc", seq*dc*(w+2*n), ref, degree=[1]*w+[2]*n,count=seq*dc)
        row(family+"_bitbind_weights", seq*n, ref)
        row(family+"_bitbind_gamma", seq, ref, reason="a independent coefficients; one linear-form error per sequence")
        # IncW decompositions are exact supplied identities. Their committed-bit
        # truth and consistency are covered by common PCS, not a fresh 64/Q term.
    weights = tape_weights(data["excerpts"], n, q, d["tape_alloc"])
    for name, sched in zip(TAPE,d["tape"]):
        row("tape_sc_"+name,sum(sched),"crates/mprove/src/memstages.rs::tape_sc_kinds",degree=sched)
    for name,dims in weights.items():
        row("tape_weight_"+name,sum(dims),"crates/mprove/src/memstages.rs::"+
            ("verify_tape" if name.startswith("D") else "tape_sc_tabs"))
    row("state_final",n,"crates/mprove/src/memwire_stages256.rs::state_stage_verify",degree=[1]*n)
    cv = (ar + 33 - 1).bit_length()
    row("state_continuity_weights",n+cv,"crates/mprove/src/state_continuity.rs::points")
    row("state_continuity_sc",2*n,"crates/mprove/src/state_continuity.rs::verify",degree=[2]*n)
    row("shift_weights",n+6,"crates/mprove/src/memwire_stages256.rs::shift_stage_verify")
    row("shift_sc",sum(d["shift"]),"crates/mprove/src/memwire_stages256.rs::shift_stage_verify",degree=d["shift"])
    row("store_fresh_weights",n+6,"crates/mprove/src/memwire256.rs::twist_stage_verify",
        reason="fresh RAM increment statement for RouterStore; charged once here")
    row("store_sc",sum(d["store"]),"crates/mprove/src/memwire_stages256.rs::store_stage_verify",degree=d["store"])
    # Tape-scan's fresh increment is checked against its increment component but
    # introduces no new memory assertion/consumer, so no independent SZ event.
    row("shout_collision_r",3*ar,"crates/mprove/src/shout_stage.rs::collision_points",domain="collision")
    row("shout_collision_weights",n,"crates/mprove/src/shout_stage.rs::verify_shout")
    row("shout_collision_sc",sum(d["shout"][0]),"crates/mprove/src/shout_stage.rs::collision_spec",degree=d["shout"][0])
    row("shout_lookup_weights",n,"crates/mprove/src/shout_stage.rs::verify_shout")
    row("shout_lookup_batch",1,"crates/mprove/src/shout_stage.rs::verify_shout",domain="nonzero",
        reason="nonzero alpha0 plus independent address/value coefficients: at most 1/(Q-1)")
    row("shout_lookup_sc",sum(d["shout"][1]),"crates/mprove/src/shout_stage.rs::lookup_spec",degree=d["shout"][1])
    s,e=data["parameters"]["queries"],data["parameters"]["log_inv_rate"]
    openings=[]
    for name,p,bit_l in zip(["G","ROM","RAM0"],d["pcs"],[ell,d["pcs"][1]["n"]+7,d["pcs"][2]["n"]+7]):
        row(name+"_batch",1,"crates/mpcs/src/mosaic.rs::verify_batch")
        row(name+"_batch_sc",2*bit_l,"crates/mpcs/src/mosaic.rs::verify_batch",degree=[2]*bit_l)
        lp=bit_l-8
        row(name+"_ringswitch_batch",1,"crates/mpcs/src/ringswitch.rs::check_ringswitch")
        row(name+"_ringswitch_sc",2*lp,"crates/mpcs/src/ringswitch.rs::check_ringswitch",degree=[2]*lp)
        sis=[min(s,1<<(mu+e)) for mu,nu in p["dims"]]
        # alpha^t has degree s_i-1; lambda plus each later beta is one.
        row(name+"_lig_alpha",sum(si-1 for si in sis),"crates/mpcs/src/evalarg.rs::verify")
        row(name+"_lig_lambda_beta",len(sis),"crates/mpcs/src/evalarg.rs::verify")
        row(name+"_lig_sc",2*p["dims"][0][0],"crates/mpcs/src/evalarg.rs::verify",degree=[2]*p["dims"][0][0])
        levels=[]
        for (mu,nu),si in zip(p["dims"],sis):
            leaves=1<<(mu+e)
            partial=si<leaves
            # Hypergeometric upper bound if at most (1+rho)/2 of rows pass.
            good=((1<<e)+1)*(1<<mu)//2
            hyper=F(1)
            if partial:
                for j in range(si):
                    hyper *= F(max(0,good-j),leaves-j)
            else:
                hyper=F(0)
            levels.append({"mu":mu,"nu":nu,"F128_columns":1<<(nu+(len(levels)>0)),
                           "query_support":leaves,"queries":si,"partial":partial,
                           "paper_error":exact(F((1<<e)+1,1<<(e+1))**s if partial else F(0)),
                           "without_replacement_upper":exact(hyper),
                           "domain":"F128 additive RS subspace; row indices, not F256 field challenges"})
        openings.append({"name":name,"packed_n":p["n"],"bit_cube_l":bit_l,
                         "ring_rounds":lp,"levels":levels})
    known=compose(list(rows),rows,data["field_domains"],{"fixed_tables_and_common_claim_discharge":True})
    partial=sum(x["partial"] for op in openings for x in op["levels"])
    per=F((1<<e)+1,1<<(e+1))**s
    total_weight=sum(sum(ds) for ds in weights.values())
    return {"dimensions":{k:d[k] for k in ["log_t","log_output","a_rom","log_m","mosaic_l","component_count"]},
            "rows":rows,"tape_weights":weights,"tape_weight_numerator":total_weight,
            "conditional_tape_weight_error":exact(F(total_weight,Q)),"openings":openings,
            "partial_levels":partial,"conditional_paper_proximity_union":exact(partial*per),
            "conditional_algebraic_sum":known,"complete_interactive_knowledge_error":"UNKNOWN",
            "conditional_interactive_numeric_part":exact(F(int(known["error"]["numerator"]),int(known["error"]["denominator"]))+partial*per),
            "unresolved_terms":{key:"UNKNOWN" for key in REQUIRED_UNKNOWN},
            "symbolic_interactive":"E_alg[fixed tables/common discharge] + E_PCS_proximity_extraction + E_Merkle; requires current-source RoK/consumer mapping",
            "symbolic_noninteractive":"Compiler_bound(Q_A, time_A, round_structure, E_interactive, extractor_premises); root-owned, UNKNOWN",
            "random_coin_counterfactual":{"all_full_support_terms_if_embedded_F128":
                exact(sum(F(r["numerator"],(1<<128)-data["field_domains"][r["domain"]]["excluded_values"]) for r in rows.values())),
                "scope":"counterfactual diagnostic only; active shared samplers are F256"}}


def calibrate():
    d={"full":{"support_bits":4,"excluded_values":0,"source_refs":["fixture"]}}
    r={"a":{"numerator":2,"domain":"full","source_refs":["fixture"],"premises":["P"]},
       "b":{"numerator":1,"domain":"full","source_refs":["fixture"],"premises":["P"]}}
    good=compose(["a","b"],r,d,{"P":True})
    if good["status"]!="CONDITIONAL_SUM" or good["error"]["numerator"]!="3" or good["error"]["denominator"]!="16":
        raise ValueError("complete-control ruler failure")
    controls=[]
    for label, rows, domains, premises in [
        ("degraded_missing_term",{"a":r["a"]},d,{"P":True}),
        ("missing_field",r,{"full":{"excluded_values":0,"source_refs":["fixture"]}},{"P":True}),
        ("missing_premise",r,d,{}),("reported_verdict_is_not_data",{"status":"PASS"},d,{"P":True})]:
        if compose(["a","b"],rows,domains,premises)["status"]!="UNKNOWN":
            raise ValueError("accepted negative control: "+label)
        controls.append(label)
    for bad in [None,"",float("nan"),True,-1]:
        cr=copy.deepcopy(r);cr["b"]["numerator"]=bad
        if compose(["a","b"],cr,d,{"P":True})["status"]!="UNKNOWN":
            raise ValueError("accepted malformed number")
        controls.append("malformed_number_"+repr(bad))
    return {"complete":"3/16", "unknown_controls":controls,"negative_count":len(controls)}


def audit(data, repo=None):
    if data["schema"]!="magnetar.interactive-ledger.d.v1":
        raise ValueError("wrong input schema")
    if set(data["unknown_terms"]) != set(REQUIRED_UNKNOWN):
        raise ValueError("missing unresolved-term inventory")
    if data["established_bits"] != 0 or data["target_bits"] != 120:
        raise ValueError("security declaration drift")
    for key,ex in data["excerpts"].items():
        if sha(ex["text"].encode()) != ex["sha256"]:
            raise ValueError("source excerpt drift: "+key)
        if ex["file_sha256"] != data["source_sha256"][ex["path"]]:
            raise ValueError("source parent binding drift: "+key)
    if repo:
        for name,digest in data["source_sha256"].items():
            if sha((repo/name).read_bytes()) != digest:
                raise ValueError("current source binding mismatch: "+name)
    if data["parameters"]!={"queries":149,"log_inv_rate":3}:
        raise ValueError("source parameter drift")
    if data["source_constants"]!={"QUERIES":149,"LOG_INV_RATE":3,"MAX_PARTIAL_LEVELS":10,"MAX_LOG_LEN":36}:
        raise ValueError("source constants changed")
    if data["field_domains"]["full"]["support_bits"] != 256:
        raise ValueError("active field/support drift")
    for key,excluded in [("full",0),("collision",2),("nonzero",1)]:
        dom=data["field_domains"][key]
        if dom["support_bits"]!=256 or dom["excluded_values"]!=excluded:
            raise ValueError("restricted challenge support drift: "+key)
    for key,needle in [("crates/mhash/src/transcript.rs::challenge_field256","F256::from_canonical_bytes(h)"),
                       ("crates/mprove/src/memshape256.rs::challenge_fld","challenge_field256"),
                       ("crates/mprove/src/memwire256.rs::challenge_fld","challenge_field256"),
                       ("crates/mprove/src/memstages.rs::fresh_point256","challenge_field256"),
                       ("crates/mprove/src/shout_stage.rs::shout_point","challenge_field256")]:
        if needle not in data["excerpts"][key]["text"]:
            raise ValueError("sampler interface drift: "+key)
    s,e=149,3
    per=F(9,16)**s
    results=[]
    expected={(6,3,6,7),(12,3,6,7),(20,3,6,7),(20,20,6,7),
              (20,20,16,16),(24,20,16,16),(20,0,6,7),(12,7,15,20)}
    observed=[tuple(r["dimensions"][k] for k in ["log_t","log_output","a_rom","log_words_ram"])
              for r in data["native_shapes"]]
    if len(observed)!=len(expected) or set(observed)!=expected:
        raise ValueError("missing or duplicated native geometry case")
    for native in data["native_shapes"]:
        d=native["dimensions"]
        check_native(d,s,e)
        results.append(price_case(d,data))
    corner=next(r for r in results if r["dimensions"]["log_t"]==20 and r["dimensions"]["log_output"]==20)
    if corner["tape_weight_numerator"]!=309:
        raise ValueError("tape 309 independent price mismatch")
    cal=calibrate()
    return {"schema":data["schema"],"source_commit":data["source_commit"],
            "source_sha256":data["source_sha256"],"script_sha256":sha(Path(__file__).read_bytes()),
            "paper_per_partial_level":exact(per),"paper_ten_level_union":exact(10*per),
            "min_S_per_level":next(i for i in range(1,1000) if F(9,16)**i<=TARGET),
            "min_S_ten_level_union":next(i for i in range(1,1000) if 10*F(9,16)**i<=TARGET),
            "cases":results,"calibration":cal,"whole_system_bits":"UNKNOWN", "established_bits":0,"target_bits":120,
            "tape309_exclusions":["nine sumchecks S1v,S1c,S1t,S2n,S3n,S4b,S4c,S6,S7",
                 "register/RAM/scan memory identities, collision/nonempty/address-bit checks",
                 "VS outer/inner/zero-check/batching", "state final and adjacent-state continuity",
                 "shift/store routing and Shout lookup/collision/exact-one",
                 "all G/ROM/RAM0 batches and ring switches", "PCS evaluation algebraic/proximity/folding/extraction",
                 "Merkle binding/hash game", "virtual claim discharge/execution relation",
                 "Fiat-Shamir NI compiler/extractor, concrete adversary scenarios"],
            "concrete_adversary_scenarios":{"oracle_queries":"symbolic Q_A; no ceiling inferred",
                 "time":"symbolic time_A", "formula":"root-owned compiler theorem; UNKNOWN",
                 "numeric_security_claim":None},
            "required_gaps_preserved":data["required_gaps"],"open_dispute":"c309bb08b9af"}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input",type=Path,default=Path(__file__).resolve().parents[1]/PREFIX/"input-data.json")
    ap.add_argument("--repo",type=Path)
    ap.add_argument("--receipt",type=Path)
    ap.add_argument("--json",action="store_true")
    ap.add_argument("--require-full",action="store_true")
    a=ap.parse_args()
    try:
        result=audit(read_json(a.input),a.repo)
        if a.receipt:
            a.receipt.write_text(json.dumps(result,indent=2,allow_nan=False)+"\n")
        if a.json:
            print(json.dumps(result,indent=2,allow_nan=False))
        else:
            print("Complete established security remains 0 bits; target 120 bits.")
            print("source="+result["source_commit"])
            print("per_level_bits=%.12f ten_level_union_bits=%.12f"%(result["paper_per_partial_level"]["bits"],result["paper_ten_level_union"]["bits"]))
            for c in result["cases"]:
                print("geometry=%s tape_weights=%s partial_levels=%s conditional_algebraic_bits=%.12f"%
                      (c["dimensions"],c["tape_weight_numerator"],c["partial_levels"],c["conditional_algebraic_sum"]["error"]["bits"]))
            print("controls=complete:3/16 degraded:UNKNOWN missing-field:UNKNOWN negatives=%s"%result["calibration"]["negative_count"])
            print("LEDGER_D_CHECKED; TAPE309_F256; COMPLETE_INTERACTIVE=UNKNOWN; NI=UNKNOWN; ESTABLISHED_BITS=0")
        return 1 if a.require_full else 0
    except (ValueError,KeyError,TypeError,FileNotFoundError,AssertionError) as e:
        print("LEDGER_D_REJECT: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
