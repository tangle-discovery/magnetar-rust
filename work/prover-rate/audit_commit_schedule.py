#!/usr/bin/env python3
"""Source witness for the inherited schedule; not a cryptographic certificate.

Exit 2 records the specific inherited late-commit path. Exit 3 means the
source changed and needs a fresh audit. This script never certifies a repair.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess


def function(text, name):
    match = re.search(r"(?m)^(?:pub(?:\([^)]*\))? )?fn " + name + r"\(", text)
    if match is None:
        raise ValueError("missing function: " + name)
    end = text.find("\n}", match.end())
    if end < 0:
        raise ValueError("missing function boundary: " + name)
    return match.start(), text[match.start():end + 2]


def locate(text, name, needle):
    start, body = function(text, name)
    if body.count(needle) != 1:
        raise ValueError(f"expected one {needle!r} in {name}, got {body.count(needle)}")
    offset = start + body.index(needle)
    return {"function": name, "line": text.count("\n", 0, offset) + 1,
            "source": text.splitlines()[text.count("\n", 0, offset)].strip()}


def audit(root):
    paths = ["crates/mprove/src/c3.rs", "crates/mprove/src/pcs.rs",
             "crates/mprove/src/protocol3.rs", "crates/mprove/src/memwire.rs",
             "crates/mprove/src/memstages.rs"]
    src = {p: (root / p).read_text() for p in paths}
    c3, pcs, vs, mem, tape = (src[p] for p in paths)
    entries = {
        "prover_vs": (0, "prove_c3_with_records", "let (vs_proof, _) = prove_vs("),
        "prover_replay_genesis": (0, "prove_c3_with_records", "let mut tv = Transcript::new(C3_TRANSCRIPT)"),
        "prover_pcs": (0, "prove_c3_with_records", "let pcs = prove_pcs("),
        "pcs_commit": (1, "prove_pcs", "let (cm_g, matrix) = mpcs::commit::commit("),
        "pcs_absorb": (1, "prove_pcs", "ts.absorb_bytes(dom::PCS, &cm_g)"),
        "vs_reduction": (2, "prove_vs", "virtual_spartan_prove("),
        "verifier_vs": (0, "verify_c3", "let claims = verify_vs("),
        "verifier_pcs_decode": (0, "verify_c3", "let pcs = pcs_proof_from_bytes("),
        "verifier_pcs": (0, "verify_c3", "verify_pcs("),
        "verifier_absorb": (1, "verify_pcs", "ts.absorb_bytes(dom::PCS, &proof.cm_g)"),
        "twist_first_challenge": (3, "twist_stage_prove", "let q = challenge_vec("),
        "twist_deterministic_component": (3, "twist_stage_prove", "comp_bits(&seqs[s], i, w, n)"),
        "twist_deterministic_increment": (3, "twist_stage_prove", "inc_bits(&trace.incs, n)"),
        "tape_builder": (4, "build_tape_tables", "let t = 1usize << log_t"),
    }
    refs = {}
    for key, (idx, name, needle) in entries.items():
        refs[key] = {"path": paths[idx], **locate(src[paths[idx]], name, needle)}
    _, core = function(c3, "prove_c3_with_records")
    pre_vs = core.split("let (vs_proof, _) = prove_vs(", 1)[0]
    _, statement = function(vs, "absorb_vs_statement")
    statement_absorbs = [line.strip() for line in statement.splitlines()
                         if "ts.absorb_" in line]
    inherited_pattern = (
        refs["prover_vs"]["line"] < refs["prover_pcs"]["line"]
        and refs["verifier_vs"]["line"] < refs["verifier_pcs_decode"]["line"]
        and refs["pcs_commit"]["line"] < refs["pcs_absorb"]["line"]
        and "mpcs::commit::commit(" not in pre_vs
        and "dom::PCS" not in pre_vs
        and not any("PCS" in s for s in statement_absorbs)
    )
    return {
        "status": "OBSERVED_INHERITED_LATE_COMMIT" if inherited_pattern else "REQUIRES_FRESH_AUDIT",
        "proof_of_forgery": False, "repair_certified": False,
        "source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "source_files_sha256": {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in paths},
        "references": refs, "vs_statement_absorbs": statement_absorbs,
        "scope": "Named inherited call path and manually reviewed deterministic witness inputs; no whole-program dataflow or soundness proof.",
        "next_required": "Root-coordinated pre-challenge commitment and identical verifier/internal-replay prefix, followed by independent transcript/security review.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    try:
        report = audit(args.repo.resolve())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"status": "REQUIRES_FRESH_AUDIT", "error": str(exc)}))
        return 3
    print(json.dumps(report, indent=2))
    return 2 if report["status"] == "OBSERVED_INHERITED_LATE_COMMIT" else 3


if __name__ == "__main__":
    raise SystemExit(main())
