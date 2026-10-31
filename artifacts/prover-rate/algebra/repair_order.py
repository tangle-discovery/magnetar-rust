#!/usr/bin/env python3
"""Static call-order guard; an aid to review, not a dynamic soundness test."""
import argparse
from pathlib import Path
import re


def body(text, name):
    start = text.index("fn " + name + "(")
    opening = text.index("{", start)
    level = 1
    for i in range(opening + 1, len(text)):
        if text[i] == "{":
            level += 1
        elif text[i] == "}":
            level -= 1
            if level == 0:
                return text[start:i+1]
    raise AssertionError("unclosed function " + name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    args = ap.parse_args()
    root = args.repo
    c3 = (root / "crates/mprove/src/c3.rs").read_text()
    pcs = (root / "crates/mprove/src/pcs.rs").read_text()
    mem = (root / "crates/mprove/src/memwire.rs").read_text()
    prove = body(c3, "prove_c3_with_records")
    prepare = prove.index("prepare_pcs(")
    transcript = prove.index("Transcript::new(")
    prefix = prove.index("bind_c3_statement(")
    vs = prove.index("prove_vs(")
    assert prepare < transcript < prefix < vs < prove.index("open_prepared_pcs(")
    for name in ("build_tape_tables(", "build_ohf_support(", "memwire::build_twist_aux("):
        assert prove.index(name) < prepare, name
    assert "challenge_" not in prove[:prepare]
    assert "twist_stage_prove(" not in prove[:prepare]
    assert "prove_tape(" not in prove[:prepare]
    assert "prove_shout(" not in prove[:prepare]
    assert prove.count("prepare_pcs(") == 1
    assert prove.count("bind_c3_statement(") == 2  # prover and VS-claim replay
    assert prove.index("bind_c3_statement(", prefix + 1) < prove.index("verify_vs(")
    verify = body(c3, "verify_c3")
    assert verify.index("bind_c3_statement(") < verify.index("verify_vs(")
    assert "verify_pcs_after_commit(" in verify
    assert "verify_pcs(" not in verify
    assert "p.log_l2 = output_log_l2(output)?" in verify
    assert "vk.entry_micro_pc as u128" in prove
    assert "crate::state_continuity::prove(" in prove
    assert "crate::state_continuity::verify(" in verify
    assert "stage_claims.extend(continuity_claims)" in prove
    assert "stage_claims.extend(continuity_claims)" in verify
    mapping = body(c3, "continuity_claims_to_pcs")
    assert "point[rows..]" in mapping and "&point[..rows]" in mapping
    assert "StateIn.code()" in mapping and "StateOut.code()" in mapping
    assert "state_section_from_bytes(" in verify
    prefix_body = body(c3, "bind_c3_statement")
    assert "challenge_" not in prefix_body
    for term in ("vk.to_bytes()", "QUERIES", "LOG_INV_RATE", "PACK_VARS", "p.dims", "p.basis",
                 "ml.suffix(i)", "input", "output", "ProofWriter::new(log_t, retired)", "output_log_l2(output)", "cm_g"):
        assert term in prefix_body, term
    assert prefix_body.count("ts.absorb_bytes(dom::PCS, cm_g)") == 1
    prepare_body = body(pcs, "prepare_pcs")
    assert "Transcript" not in prepare_body and "challenge_" not in prepare_body
    assert prepare_body.count("mpcs::commit::commit(") == 1
    assert "claim" not in prepare_body.split("{")[0]
    open_body = body(pcs, "open_prepared_pcs")
    assert "mpcs::commit::commit(" not in open_body
    assert "absorb_bytes(dom::PCS" not in open_body
    shape = body(c3, "validate_twist_aux_shape")
    assert "Transcript" not in shape and "challenge_" not in shape
    assert "trace.n != params.n" in shape and "trace.a != params.a" in shape
    assert prove.index("validate_twist_aux_shape(") < prove.index("memwire::build_twist_aux(")
    aux = body(mem, "build_twist_aux")
    assert "Transcript" not in aux and "challenge_" not in aux
    assert "twist_stage_prove(" not in aux
    assert "read_addrs" in aux and "write_addrs" in aux and "trace.incs" in aux
    assert "build_twist_aux(trace, params)" in body(mem, "twist_stage_prove")
    print("EARLY_C3_STATIC_ORDER_PASS deterministic-prep < one-commit < identical-prefix < VS/memory; no late first cmG absorb")
    print("Scope: source-order guard only; native honest/rejection and independent root integration gates remain mandatory")


if __name__ == "__main__":
    main()
