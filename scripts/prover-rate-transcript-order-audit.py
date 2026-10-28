#!/usr/bin/env python3
"""Read immutable source and report the Construction 3 transcript order.

This is a source-order observation, not a cryptographic counterexample.
It intentionally fails if the audited call structure changes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--source", default="9a945f651e3b2f2e1b1e78901c497ea10b9872e5")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    def git(*argv):
        return subprocess.check_output(["git", "-C", str(args.repo), *argv], text=True)
    source = git("rev-parse", args.source + "^{commit}").strip()
    pins = {}
    def read(path):
        body = git("show", source + ":" + path)
        pins[path] = hashlib.sha256(body.encode()).hexdigest()
        return body
    c3 = read("crates/mprove/src/c3.rs")
    protocol = read("crates/mprove/src/protocol3.rs")
    pcs = read("crates/mprove/src/pcs.rs")
    virtual = read("crates/mspartan/src/virtual.rs")
    def function(body, name):
        start = re.search(r"(?m)^(?:pub(?:\([^)]*\))?\s+)?fn\s+" + re.escape(name) + r"(?:<[^\n]*>)?\(", body)
        if start is None:
            raise ValueError("function unavailable: " + name)
        tail = body[start.end():]
        end = re.search(r"(?m)^(?:pub(?:\([^)]*\))?\s+)?fn\s+", tail)
        return body[start.start():start.end() + end.start()] if end else body[start.start():]
    def position(body, token):
        offset = body.find(token)
        if offset < 0:
            raise ValueError("required source token absent: " + token)
        return offset
    prover = function(c3, "prove_c3_with_records")
    verifier = function(c3, "verify_c3")
    pcs_prover = function(pcs, "prove_pcs")
    pcs_verifier = function(pcs, "verify_pcs")
    statement = function(protocol, "absorb_vs_statement")
    assert position(prover, "Transcript::new(C3_TRANSCRIPT)") < position(prover, "prove_vs(") < position(prover, "prove_pcs(")
    assert position(verifier, "Transcript::new(C3_TRANSCRIPT)") < position(verifier, "verify_vs(") < position(verifier, "verify_pcs(")
    for body, first in [(prover, "prove_vs("), (verifier, "verify_vs(")]:
        prefix = body[:position(body, first)]
        assert "absorb_bytes" not in prefix and "cm_g" not in prefix and "cm_G" not in prefix
    for name in ["prove_vs", "verify_vs"]:
        wrapper = function(protocol, name)
        assert "absorb_vs_statement(" in wrapper and "cm_" not in wrapper
    assert "cm_" not in statement
    assert position(pcs_prover, "mpcs::commit::commit(") < position(pcs_prover, "ts.absorb_bytes(dom::PCS, &cm_g)")
    assert "ts.absorb_bytes(dom::PCS, &proof.cm_g)" in pcs_verifier
    assert "ts.challenge_field256(dom::VS_TAU_BIN)" in function(virtual, "virtual_spartan_prove")
    assert "ts.challenge_field256(dom::VS_TAU_BIN)" in function(virtual, "virtual_spartan_verify")
    locations = []
    for path, body, token in [
        ("crates/mprove/src/c3.rs", c3, "let (vs_proof, _) = prove_vs"),
        ("crates/mprove/src/c3.rs", c3, "let pcs = prove_pcs("),
        ("crates/mprove/src/c3.rs", c3, "let claims = verify_vs("),
        ("crates/mprove/src/protocol3.rs", protocol, "fn absorb_vs_statement("),
        ("crates/mprove/src/pcs.rs", pcs, "ts.absorb_bytes(dom::PCS, &cm_g)"),
        ("crates/mprove/src/pcs.rs", pcs, "ts.absorb_bytes(dom::PCS, &proof.cm_g)"),
        ("crates/mspartan/src/virtual.rs", virtual, "ts.challenge_field256(dom::VS_TAU_BIN)")]:
        locations.append(dict(path=path, line=body[:position(body, token)].count("\n") + 1, token=token))
    result = dict(verdict="SOURCE_TRANSCRIPT_ORDER_CONFIRMED", source=source,
                  observation="VS challenge transcript does not include cm_G; cm_G is committed/absorbed later in PCS",
                  scope="static source order; end-to-end dishonest proof and independent soundness verdict UNKNOWN",
                  source_sha256=pins, locations=locations,
                  vs_statement_fields=["a_rom", "log_t", "input32"],
                  proposal="require review/repair of the pre-challenge commitment prerequisite before accepting the paper's knowledge-error composition")
    text = json.dumps(result, indent=2) + "\n"
    if args.out:
        args.out.write_text(text)
    print(text, end="")


if __name__ == "__main__":
    main()
