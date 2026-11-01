#!/usr/bin/env python3
"""Exact constructive ledger B; unknown premises remain unknown.

Default exit0 means the conditional arithmetic, interface inventory and negative
controls ran. --require-full exits1. Drift/malformed/unsupported inputs exit2.
Reruns require only Python's standard library; native evidence has a separate
runner and is read as data. Never infer adversary queries from honest calls.
"""
import argparse
from copy import deepcopy
from fractions import Fraction as F
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import sys

sys.set_int_max_str_digits(200000) # exact finite products across the ten-level union

ROOT=Path(__file__).resolve().parents[2]
OUT=Path("artifacts/noninteractive-b")
spec=importlib.util.spec_from_file_location("ledger_a",ROOT/"scripts/security-ledger-a.py")
A=importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)

def sha(b):return hashlib.sha256(b).hexdigest()
def exact(v):
    if not isinstance(v,F) or v<0:raise ValueError("invalid rational")
    return {"numerator":str(v.numerator),"denominator":str(v.denominator),
            "bits":None if v==0 else math.log2(v.denominator)-math.log2(v.numerator),
            "at_most_2^-120":v<=F(1,1<<120)}

def miss(n,k,s):
    for x,name in [(n,"n"),(k,"k"),(s,"s")]:A.integer(x,name,1,1<<40)
    if k>n or s>n:raise ValueError("invalid code/query dimensions")
    t=(n-k)//2
    agreeing=n-t-1
    if s>agreeing:return F(0)
    result=F(1)
    for j in range(s):result*=F(agreeing-j,n-j)
    return result

def schedules(log):
    rows=[]
    for m in re.finditer(r'^NATIVE_PARAMS_B (\{[^\n]+\})$',log,re.M):rows.append(json.loads(m[1]))
    if len(rows)!=31 or sorted(x.get("n") for x in rows)!=list(range(6,37)):
        raise ValueError("missing/duplicate native schedules")
    for row in rows:
        if set(row)!={"n","queries","rate_log","dims"}:raise ValueError("invalid schedule keys")
        for key in ["n","queries","rate_log"]:A.integer(row[key],key,1,10000)
        if row["queries"]!=149 or row["rate_log"]!=3:raise ValueError("native parameters drift")
        dims=row["dims"]
        if not dims or not isinstance(dims,list):raise ValueError("missing dimensions")
        previous=row["n"]
        for pair in dims:
            if not isinstance(pair,list) or len(pair)!=2:raise ValueError("invalid dimensions")
            mu,nu=pair
            A.integer(mu,"mu",0,36);A.integer(nu,"nu",1,36)
            if mu+nu!=previous:raise ValueError("broken recursive geometry")
            previous=mu
    return sorted(rows,key=lambda x:x["n"])

def opening(row):
    rows=[];query=F(0);degree=0
    for i,(mu,nu) in enumerate(row["dims"]):
        n=1<<(mu+row["rate_log"]);k=1<<mu;s=min(row["queries"],n)
        theta=nu-(i==0) # fixed first selector paired before proximity
        if theta<0:raise ValueError("missing pair-selector mapping")
        m=miss(n,k,s)
        rows.append({"level":i,"mu":mu,"nu":nu,"code_rows":str(n),"dimension":str(k),
                     "unique_radius":str((n-k)//2),"queries":s,"random_fold_coordinates":theta,
                     "miss":exact(m),"affine_proximity_degree":str(n*theta),"glue_degree":s})
        query+=m;degree+=n*theta+s
    degree+=2*row["dims"][0][0]
    return {"table_log_len":row["n"],"levels":rows,
            "scope":"conditional random-point interactive full-row-oracle route; not complete PCS/FS certificate",
            "quadratic_sumcheck_degree":2*row["dims"][0][0],"field_degree_union":str(degree),
            "query_miss_union":exact(query),"field_union":exact(F(degree,1<<256)),
            "candidate_oracle_knowledge_budget":exact(query+F(degree,1<<256))}

def require_complete_numeric_terms(terms,required):
    if not isinstance(terms,dict) or set(terms)!=set(required):raise ValueError("missing/extra composition leaf")
    for value in terms.values():
        if value is None:raise ValueError("UNKNOWN premise cannot be replaced by zero")
        if not isinstance(value,F) or value<0:raise ValueError("invalid composition term")
    return sum(terms.values(),F(0))

def finite_regime(r):
    if not isinstance(r,dict):raise ValueError("missing regime")
    if r.get("model") not in ["ROM-classical","QROM-quantum"]:raise ValueError("unsupported oracle model")
    if r.get("instance") not in ["fixed-before-oracle","adaptive-after-oracle"]:raise ValueError("missing instance timing")
    for key in ["adversary_queries","verifier_queries","extractor_queries","proofs"]:
        A.integer(r.get(key),key,1,1<<256)
    if not isinstance(r.get("extractor"),str) or not r["extractor"]:raise ValueError("missing extractor type")
    # Accepted syntax is never evidence that the cited theorem applies.
    return r["adversary_queries"]+r["verifier_queries"]+r["extractor_queries"]

def numeric_theorem(theorem,premises):
    supported={"dfm20-cor13":A.dfm_cor13,"cms19-database-only":A.cms_database}
    if theorem not in supported:raise ValueError("no finite theorem constants: cannot instantiate O-notation or unnamed QROM")
    required={"source_mapping","knowledge_predicate","extractor","query_overhead","all_reductions"}
    if not isinstance(premises,dict) or any(not premises.get(x) for x in required):
        raise ValueError("missing constructive theorem premise")
    return False # no accepted whole-source theorem certificate in this delivery

def interface_inventory(root,binding):
    result=[]
    for name in binding["files"]:
        if not name.endswith('.rs'):continue
        source=(root/name).read_text()
        function="module"
        for no,line in enumerate(source.splitlines(),1):
            fn=re.search(r'\bfn\s+(\w+)',line)
            if fn:function=fn[1]
            if line.lstrip().startswith(("//","*")):continue
            for call in re.finditer(r'\b(?:\w+)\.(challenge_field256|challenge_field|challenge_u32|challenge_u64|absorb_bytes|absorb_u32|absorb_field256|absorb_field|absorb_fields)\s*\(',line):
                result.append({"file":name,"line":no,"enclosing_function_lexical":function,
                               "api":call[1],"source":line.strip()})
    return {"scope":"lexical source sites, includes prover/verifier/support paths; never dynamic rounds or Q",
            "source_commit":binding["source_commit"],"sites":result,
            "shared_primitives":{"hash":"SHA256 ideal-oracle model; actual standard hash code retained",
                                 "field":"F256 arithmetic over F128 tower; tape weights currently F128",
                                 "transcript":"absorbed-message hash chain; challenges do not mutate state; wrapping u32 counter",
                                 "row_queries":"U32/U64 rejection, distinct sorted rows, duplicate retries; no finite retry bound in source"}}

def controls(native):
    rejected=[]
    def refuse(label,fn):
        try:fn()
        except (ValueError,KeyError,TypeError,json.JSONDecodeError):rejected.append(label)
        else:raise ValueError("degraded calibration accepted: "+label)
    if miss(8,2,2)!=F(3,14) or miss(8,1,8)!=0:
        raise ValueError("independent miss known-answer failed")
    if require_complete_numeric_terms({"a":F(1,8),"b":F(1,16)},["a","b"])!=F(3,16):
        raise ValueError("composition known-answer failed")
    good={"model":"QROM-quantum","instance":"adaptive-after-oracle","adversary_queries":4,
          "verifier_queries":3,"extractor_queries":2,"proofs":1,"extractor":"straightline-state-preserving"}
    if finite_regime(good)!=9:raise ValueError("regime overhead calibration failed")
    refuse("missing_numeric_leaf",lambda:require_complete_numeric_terms({"a":F(0)},["a","b"]))
    refuse("unknown_leaf_zero_laundering",lambda:require_complete_numeric_terms({"a":None},["a"]))
    refuse("nan_leaf",lambda:require_complete_numeric_terms({"a":float('nan')},["a"]))
    refuse("honest_calls_as_adversary_Q",lambda:finite_regime(dict(good,adversary_queries=None)))
    refuse("unbounded_quantum_hash",lambda:finite_regime(dict(good,adversary_queries="unbounded")))
    refuse("missing_extractor_overhead",lambda:finite_regime({k:v for k,v in good.items() if k!='extractor_queries'}))
    refuse("missing_instance_timing",lambda:finite_regime(dict(good,instance=None)))
    refuse("cdhz_O_constants_as_exact",lambda:numeric_theorem("cdhz-O-as-1",{}))
    refuse("invented_additive_QROM",lambda:numeric_theorem("unnamed-additive-QROM",{}))
    refuse("missing_theorem_premise",lambda:numeric_theorem("dfm20-cor13",{}))
    refuse("missing_native_schedule",lambda:schedules(native.replace("NATIVE_PARAMS_B ","OMITTED ",1)))
    refuse("degraded_native_queries",lambda:schedules(native.replace('"queries":149','"queries":148',1)))
    refuse("nan_native_queries",lambda:schedules(native.replace('"queries":149','"queries":NaN',1)))
    return rejected

def audit(root):
    inherited=A.audit(root) # inherited19negative controls and pinned production source
    binding=json.loads((root/OUT/"source-bindings.json").read_text())
    hashes=A.source_inputs(root,binding)
    native=(root/OUT/"native-extractor.log").read_text()
    data=schedules(native)
    openings={str(row["n"]):opening(row) for row in data}
    corner=[openings[str(n)] for n in [36,31,33]]
    # This separately reports all conditional oracle route terms, never full knowledge.
    c=sum((F(int(x["candidate_oracle_knowledge_budget"]["numerator"]),int(x["candidate_oracle_knowledge_budget"]["denominator"])) for x in corner),F(0))
    neg=controls(native)
    required=["VS","registers","RAM","tape_sumchecks","state","continuity","routers","Shout",
              "mosaic_batch","ring_switch","all_three_PCS_openings","ROM_QROM_extraction"]
    terms={name:None for name in required}
    return {"schema":"magnetar.constructive-noninteractive-b.v1","source_commit":binding["source_commit"],
            "source_files_sha256":hashes,"script_sha256":sha(Path(__file__).read_bytes()),
            "native_schedule_log_sha256":sha(native.encode()),"opening_oracle_route":openings,
            "corner_three_opening_oracle_budget":exact(c),
            "terminal_authentication":{"status":"MISSING",
                "source_oracle_budget_applicable":False,
                "arithmetic_scope":"uninstantiated fixed-terminal-table hypothesis",
                "source_observation":"proof.w is used only in the final scalar product equality",
                "repair_proposal":"artifacts/noninteractive-b/terminal-consumer.rs"},
            "scope":"conditional interactive IOP recovery route including local fold/query/glue; global predicate and compiler OPEN",
            "inherited_parameter_union":inherited["parameters"]["partial_level_union"],
            "inherited_tape_weighting":inherited["tape_weighting"],
            "inherited_theorem_routes":inherited["theorem_routes"],
            "dfm_cor13_diagnostics":inherited["dfm_cor13_scenarios"],
            "cms_database_diagnostics":inherited["cms_database_scenarios"],
            "cms_oracle_lift":{"equation":"p_oracle <= (sqrt(A_database)+sqrt(h/2^lambda))^2",
                               "h":"UNKNOWN","extractor_constants":"UNKNOWN",
                               "scope":"an intermediate soundness bound cannot substitute for knowledge extraction"},
            "composition_interface":json.loads((root/OUT/"composition.json").read_text()),
            "composition":{"leaves":terms,"equation":"epsilon_I <= sum(reduction_errors)+epsilon_PCS_G+epsilon_PCS_ROM+epsilon_PCS_RAM0; epsilon_NI=selected_compiler(epsilon_RBR, VC_extraction, Q and overheads)",
                           "result":"UNKNOWN","missing":"complete composed knowledge predicate, all reduction terms and source-compatible finite noninteractive extractor"},
            "paper_claim":{"model":"public-coin classical ROM knowledge; expected-polynomial asymptotic extractor",
                           "soundness":"epsilonStat+epsilonPCS; per-round target2^-120 in section6.1",
                           "finite_query_cap":"UNSPECIFIED","concrete_extraction_loss":"UNKNOWN"},
            "stronger_concrete_QROM_requirement":{"adversary":"quantum with coherent RO queries; classical proof output",
                    "adversary_queries":"UNKNOWN","verifier_queries":"UNKNOWN","extractor_queries":"UNKNOWN",
                    "proof_count":"UNKNOWN","fixed_or_adaptive_statement":"UNKNOWN",
                    "extractor_regime":"selected theorem must specify straightline/rewinding and output-state guarantee",
                    "complete_bound":"UNKNOWN"},
            "counter_proposal":json.loads((root/OUT/"counter-receipt.json").read_text()),
            "interface_map":interface_inventory(root,binding),
            "calibration":{"inherited_negative_count":inherited["calibration"]["negative_count"],
                           "additional_negative_count":len(neg),"additional_rejected":neg},
            "manifest_established_bits":inherited["manifest_security_bits"],
            "complete_bound":"UNKNOWN","missing_theorem_premise":"fixed authenticated terminal table; source-compatible composed round-by-round knowledge plus finite noninteractive extraction mapping/constants"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=ROOT);p.add_argument("--receipt",type=Path)
    p.add_argument("--require-full",action="store_true");p.add_argument("--json",action="store_true")
    args=p.parse_args()
    try:
        result=audit(args.root.resolve());encoded=json.dumps(result,indent=2,allow_nan=False)+'\n'
        if args.receipt:args.receipt.write_text(encoded)
        if args.json:print(encoded,end='')
        else:
            c=result["corner_three_opening_oracle_budget"]
            print("CONSTRUCTIVE_LEDGER_PASS; native_schedules=31; calibrated_refusals=19+13")
            print(f"conditional_three_PCS_oracle_budget_bits={c['bits']:.12f}; scope=interactive_oracle_candidate")
            print("source_PCS_budget_applicability=WITHDRAWN; fixed_terminal_table_premise=MISSING")
            print("complete bound=UNKNOWN; missing theorem premise="+result["missing_theorem_premise"])
            print("manifest established=0; no finite O-notation constants or unbounded QROM assumptions")
        return 1 if args.require_full else 0
    except (ValueError,KeyError,TypeError,FileNotFoundError,json.JSONDecodeError) as exc:
        print("CONSTRUCTIVE_LEDGER_REJECT: "+str(exc),file=sys.stderr);return 2

if __name__=='__main__':sys.exit(main())
