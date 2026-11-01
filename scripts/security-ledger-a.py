#!/usr/bin/env python3
"""Exact, fail-closed partial security ledger for the audited source snapshot.

Default exit 0 means the audit and its negative controls ran, never that the
protocol is certified. --require-full exits 1 while a theorem premise is open.
No packages, network, Rust toolchain, or floating point is needed for decisions.
"""

import argparse
import ast
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tempfile
from fractions import Fraction as F

# The bounded exact stream-tail fractions can exceed Python 3.11's default
# decimal printing limit; this is output formatting, never a float decision.
if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(1000000)


ROOT = Path(__file__).resolve().parents[1]
BINDINGS = Path("artifacts/noninteractive-a/source-bindings.json")
TARGET = 120


def integer(value, name, low=0, high=100000):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"invalid {name}")
    return value


def sha(data):
    return hashlib.sha256(data).hexdigest()


def exact(value):
    return {"numerator": str(value.numerator), "denominator": str(value.denominator),
            "bits": None if value == 0 else -math.log2(value.numerator) + math.log2(value.denominator),
            "at_least_120_bits": value <= F(1, 1 << TARGET)}


def proximity(queries, inverse_rate_log, levels):
    integer(queries, "queries", 1, 10000)
    integer(inverse_rate_log, "inverse_rate_log", 1, 16)
    integer(levels, "levels", 1, 1000)
    return levels * F((1 << inverse_rate_log) + 1, 1 << (inverse_rate_log + 1)) ** queries


def min_queries(inverse_rate_log, levels, multiplier=1, budget=F(1, 1 << TARGET)):
    if type(multiplier) is not int or multiplier < 1 or not F(0) < budget <= 1:
        raise ValueError("invalid multiplier or error budget")
    for q in range(1, 10001):
        if multiplier * proximity(q, inverse_rate_log, levels) <= budget:
            return q
    raise ValueError("query search exhausted")


def dfm_cor13(interactive_error, oracle_queries, challenge_rounds, challenge_bits):
    """DFM arXiv:2003.05207v3 Cor. 13, summed over instances, inverted.

    Only for the theorem's mFS and an applicable interactive soundness bound.
    This is not a concrete knowledge extractor theorem for the present source.
    """
    if not isinstance(interactive_error, F) or not 0 <= interactive_error <= 1:
        raise ValueError("invalid interactive error")
    integer(oracle_queries, "oracle_queries", 0, 1 << 256)
    integer(challenge_rounds, "challenge_rounds", 1, 10000)
    integer(challenge_bits, "challenge_bits", 1, 4096)
    n = challenge_rounds
    factor = F((2 * oracle_queries + n + 1) ** (2 * n), math.factorial(n))
    additive_interactive = F(math.factorial(n), 1 << challenge_bits)
    return factor, factor * (interactive_error + additive_interactive)


def cms_database(interactive_rbr_error, total_oracle_queries, digest_bits):
    """CMS full version §8.5.1: 6(t² epsilon + 4t³ / 2^lambda).

    Intermediate compressed-database SOUNDNESS bound. The oracle-game transfer,
    extractor guarantee, transcript mapping, and overhead remain separate.
    """
    if not isinstance(interactive_rbr_error, F) or not 0 <= interactive_rbr_error <= 1:
        raise ValueError("invalid round-by-round error")
    integer(total_oracle_queries, "total_oracle_queries", 1, 1 << 256)
    integer(digest_bits, "digest_bits", 1, 4096)
    t = total_oracle_queries
    return 6 * t * t * interactive_rbr_error + F(24 * t ** 3, 1 << digest_bits)


def minimum_hash_bits(total_oracle_queries):
    """Smallest width for the CMS hash summand ALONE to be <= 2^-120."""
    integer(total_oracle_queries, "total_oracle_queries", 1, 1 << 256)
    numerator = 24 * total_oracle_queries ** 3 * (1 << TARGET)
    return (numerator - 1).bit_length()


def query_stream(n, s, attempts_per_new=256):
    """Exact fixed-prefix sampler calculation, NOT an adaptive/QROM bound.

    Source uses MAX rather than 2^w to form the rejection threshold. For a
    power-of-two range this rejects an entire residue block. At j distinct
    indices, each fresh raw oracle word adds a new index with probability
    (limit/2^w)*(n-j)/n. Duplicate retries and raw-word rejection both count.
    """
    integer(n, "query range", 1, 1 << 63)
    integer(s, "distinct queries", 1, n)
    integer(attempts_per_new, "attempt cap", 1, 10000)
    width = 32 if n < (1 << 32) else 64
    limit = (((1 << width) - 1) // n) * n
    raw_reject = 1 - F(limit, 1 << width)
    retry_max = 1 - F(limit, 1 << width) * F(n - s + 1, n)
    tail = min(F(1), s * retry_max ** attempts_per_new)
    subsets = math.comb(n, s)
    return {"rows": n, "distinct_queries": s, "raw_word_bits": width,
            "raw_rejection_probability": exact(raw_reject),
            "maximum_retry_probability": exact(retry_max),
            "fixed_prefix_cap_tail": exact(tail),
            "hypothetical_raw_hash_cap": s * attempts_per_new,
            "uniform_subset_count": str(subsets),
            "minimum_uniform_subset_entropy_bits_ceiling": (subsets - 1).bit_length(),
            "cap_is_implemented": False,
            "scope": "fixed prefix, fresh independent words, before counter wrap only; chosen-prefix quantum loss NOT included"}


def modeled_bytes(dims, queries, rate_log):
    """Independent integer implementation; compared to native params.rs output."""
    return sum(queries * ((16 << (nu + int(i > 0))) + 32 * (mu + rate_log))
               for i, (mu, nu) in enumerate(dims)) + 96 * dims[0][0] + 32 * len(dims)


def source_schedule(n, queries, rate_log):
    integer(n, "table log length", 6, 36)
    all_dims = []

    def extend(dims):
        for nu in range(3, 6):
            nxt = dims + [(dims[-1][0] - nu, nu)]
            if nxt[-1][0] <= 15:
                all_dims.append(nxt)
            else:
                extend(nxt)

    for nu in range(6, min(8, n) + 1):
        top = [(n - nu, nu)]
        if n - nu <= 12:
            all_dims.append(top)
        else:
            extend(top)
    all_dims = [d for d in all_dims if len(d) <= (4 if n >= 34 else 3)]
    return min(all_dims, key=lambda d: (modeled_bytes(d, queries, rate_log), d))


def terminal_repair_costs(queries, rate_log):
    rows = []
    for n in range(6, 37):
        dims = source_schedule(n, queries, rate_log)
        mu, nu = dims[-1]
        counts = [min(queries, 1 << (m + rate_log)) for m, _ in dims]
        merkle_calls = sum(s * (m + rate_log + 1) for s, (m, _) in zip(counts, dims))
        absorbs = len(dims) - 1 + sum(counts) + dims[0][0]
        field_calls = dims[0][0] + 2 * len(dims)
        rows.append({"n": n, "dims": dims, "current_modeled_opening_bytes": modeled_bytes(dims, queries, rate_log),
                     "authenticated_table_extra_bytes": 16 << (mu + nu + int(len(dims) > 1)),
                     "paper_final_vector_bytes": 32 << mu,
                     "paper_replaces_round_and_scalar_bytes": 96 * mu + 32,
                     "paper_route_net_extra_bytes": (32 << mu) - 96 * mu - 32,
                     "verifier_hash_account": {"merkle_leaf_and_node_calls": merkle_calls,
                                               "transcript_absorbs": absorbs,
                                               "field_challenge_calls": field_calls,
                                               "minimum_raw_query_calls": sum(counts),
                                               "minimum_total_excluding_statement": merkle_calls + absorbs + field_calls + sum(counts),
                                               "maximum_total": "UNBOUNDED BY SOURCE RETRY CAP"}})
    return rows


def interface_audit(transcript_src, eval_src):
    """An exact source-shape observation; never an extractor certificate."""
    challenge = rust_function(transcript_src, "challenge_hash")
    sampler = rust_function(eval_src, "sample_queries")
    capped = rust_function(eval_src, "sample_queries_capped")
    verifier = rust_function(eval_src, "verify")
    if "self.counter.wrapping_add(1)" not in challenge or "self.state =" in challenge:
        raise ValueError("challenge chain changed; repeat source/theorem mapping")
    if "while set.len() < s" not in sampler or "Some(sample_queries(tr, n, s))" not in capped:
        raise ValueError("query retry interface changed; repeat source/theorem mapping")
    if "proof.w.mul(g_final) == claim" not in verifier or "proof.rounds.len() != mu0 as usize" not in verifier:
        raise ValueError("terminal interface changed; repeat terminal premise audit")
    return {"terminal_anchor": "ABSENT: proof-supplied scalar; primary final-vector check not implemented",
            "source_compatible_rbr_knowledge": "UNPROVED",
            "cms_strong_rbr": "required for external challenge hashes; not supplied by ordinary degree union",
            "vector_coin_interface": "multiple independently addressable raw oracle calls, variable retries, sorted subset",
            "counter_bits": 32, "counter_wrap_policy": "wrapping_add; no bound enforced",
            "verifier_retry_cap": "ABSENT; sample_queries_capped only checks s<=n",
            "next_constructive_route": "authenticate terminal table or implement paper final vector through PCS owner",
            "chain_rehash_alone_supplies_terminal_premise": False,
            "prototype_is_integrated": False}


def safe_sum(expression, names):
    """Read the small integer geometry expressions in the verifier, not eval()."""
    expression = expression.replace("st.lt", "lt").replace("st.lq", "lq")
    node = ast.parse(expression.strip(), mode="eval").body

    def go(n):
        if isinstance(n, ast.Constant) and type(n.value) is int:
            return n.value
        if isinstance(n, ast.Name) and n.id in names:
            return names[n.id]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return go(n.left) + go(n.right)
        raise ValueError(f"unaudited geometry expression: {expression}")

    return go(node)


def rust_function(source, name):
    start = re.search(r"\bfn " + re.escape(name) + r"\s*\(", source)
    if start is None:
        raise ValueError(f"missing Rust function {name}")
    opening = source.index("{", start.start())
    depth = 1
    pos = opening + 1
    while depth and pos < len(source):
        depth += (source[pos] == "{") - (source[pos] == "}")
        pos += 1
    if depth:
        raise ValueError(f"unbalanced Rust function {name}")
    return source[opening + 1:pos - 1]


def tape_weighting(source, log_t=20, log_output=20, tape_alloc=7):
    """Read all fresh-point dimensions from actual verifier code.

    Each checked identity is multilinear in its fresh equality-weight point.
    The degree union here is conditional on the committed relation and on the
    terminal checks; it is an error BUDGET, never an attack probability.
    """
    integer(log_t, "log_t", 0, 24)
    integer(log_output, "log_output", 0, 20)
    integer(tape_alloc, "tape_alloc", 6, 16)
    names = {"lt": log_t, "lq": log_output, "tape_alloc": tape_alloc}
    tabs = rust_function(source, "tape_sc_tabs")
    for name, expr in re.findall(r"let (\w+) = ([^;]+);", tabs.split("let pts:")[0]):
        if name not in names:
            names[name] = safe_sum(expr, names)
    branches = re.findall(r"(\d+|_) => vec!\[(.*?)\],", tabs.split("let pts:")[1].split("let mut tabs:")[0], re.S)
    if [x[0] for x in branches] != [str(i) for i in range(8)] + ["_"]:
        raise ValueError("unaudited tape verifier branch shape")
    labels = ["S1v", "S1c", "S1t", "S2n", "S3n", "S4b", "S4c", "S6", "S7"]
    rows = []
    for label, (_, body) in zip(labels, branches):
        dims = [safe_sum(e, names) for e in re.findall(r"fresh_point\(([^,]+), ts\)", body)]
        if not dims:
            raise ValueError(f"missing fresh weight for {label}")
        rows.append({"id": label, "fresh_point_dimensions": dims, "total_degree_budget": sum(dims)})
    verify = rust_function(source, "verify_tape")
    dims = [safe_sum(e, names) for e in re.findall(r"fresh_point\(([^,]+), ts\)", verify)]
    if len(dims) != 4:
        raise ValueError("unaudited tape direct-check shape")
    rows += [{"id": f"D{i+1}", "fresh_point_dimensions": [d], "total_degree_budget": d}
             for i, d in enumerate(dims)]
    fresh = rust_function(source, "fresh_point")
    if "ts.challenge_field(dom::TWIST)" not in fresh:
        raise ValueError("tape field changed: re-audit sampling and all consumers")
    degree = sum(row["total_degree_budget"] for row in rows)
    return {"log_t": log_t, "log_output_bytes": log_output, "tape_alloc_vars": tape_alloc,
            "sampling_field_bits": 128, "sumcheck_field_bits": 256,
            "rows": rows, "degree_union": degree,
            "conditional_weighting_error": exact(F(degree, 1 << 128)),
            "scope": "tape fresh weights and D1-D4 only; excludes F256 sumchecks, other reductions, PCS, FS"}


def source_inputs(root, binding):
    if binding.get("schema") != "magnetar.noninteractive-source.v1":
        raise ValueError("invalid binding schema")
    files = binding.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("missing source bindings")
    observed = {}
    for name, expected in files.items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or not re.fullmatch("[a-f0-9]{64}", expected):
            raise ValueError("invalid source binding")
        observed[name] = sha((root / path).read_bytes())
        if observed[name] != expected:
            raise ValueError(f"source drift: {name}; re-audit required")
    return observed


def parse_parameters(manifest, source):
    def const(name):
        matches = re.findall(r"^pub const " + name + r"\s*:\s*\w+\s*=\s*(\d+)\s*;", source, re.M)
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous parameter {name}")
        return int(matches[0])
    q, e, levels = [const(n) for n in ("QUERIES", "LOG_INV_RATE", "MAX_PARTIAL_LEVELS")]
    integer(q, "queries", 1, 10000)
    integer(e, "rate exponent", 1, 16)
    integer(levels, "partial levels", 1, 1000)
    params = manifest["parameters"]
    integer(params["queries"], "manifest queries", 1, 10000)
    if params["queries"] != q or type(params["rate"]) not in (int, float) or not math.isfinite(params["rate"]):
        raise ValueError("manifest/source mismatch or invalid rate")
    if F(str(params["rate"])) != F(1, 1 << e):
        raise ValueError("manifest/source rate mismatch")
    if not exact(proximity(q, e, levels))["at_least_120_bits"]:
        raise ValueError("proximity union below target")
    declared = manifest["security_bits"]
    if type(declared) not in (int, float) or not math.isfinite(declared) or declared != 0:
        raise ValueError("nonzero or invalid full-system declaration without certificate")
    if manifest["security_bits_target"] != TARGET:
        raise ValueError("target drift")
    return q, e, levels


def theorem_gate(theorem, premises):
    required = {
        "dfm20-cor13": {"canonical_mfs", "quantum_interactive_aok", "all_reduction_errors", "query_budget"},
        "cms19-thm8.6": {"source_bcs_mapping", "strong_rbr_knowledge", "concrete_extractor_constants",
                           "oracle_game_transfer", "all_reduction_errors", "query_budget"},
        "cdhz25": {"full_primary_theorem", "source_bcs_mapping", "quantum_state_restoration",
                    "concrete_extractor_constants", "all_reduction_errors", "query_budget"},
    }
    if theorem not in required:
        raise ValueError("unsupported theorem; unnamed additive QROM loss is inadmissible")
    missing = sorted(required[theorem] - premises)
    # This ledger contains no positive complete-source theorem certificate.
    return {"theorem": theorem, "missing": missing, "certified": False}


def calibrations(root, bindings, manifest, params_src, tape_src):
    passed = []

    def reject(label, fn):
        try:
            fn()
        except (ValueError, KeyError, TypeError, FileNotFoundError):
            passed.append(label)
        else:
            raise ValueError(f"negative calibration accepted: {label}")

    # Small exact known answers exercise formulas independently of target rows.
    if proximity(2, 1, 1) != F(9, 16) or proximity(2, 1, 3) != F(27, 16):
        raise ValueError("positive proximity calibration failed")
    factor, bound = dfm_cor13(F(1, 16), 1, 2, 8)
    if factor != F(625, 2) or bound != F(5625, 256):
        raise ValueError("positive DFM calibration failed")
    if cms_database(F(1, 16), 2, 8) != F(9, 4):
        raise ValueError("positive CMS database calibration failed")
    if minimum_hash_bits(1) != 125 or minimum_hash_bits(1 << 64) != 317:
        raise ValueError("positive hash-width calibration failed")
    stream = query_stream(8, 2, 2)
    # MAX/8 rejects eight raw words; after one distinct word there are seven
    # fresh accepted residues out of eight. The tail is a union upper bound.
    retry = 1 - F((1 << 32) - 8, 1 << 32) * F(7, 8)
    if stream["maximum_retry_probability"] != exact(retry) or stream["fixed_prefix_cap_tail"] != exact(2 * retry ** 2):
        raise ValueError("positive rejection/duplicate calibration failed")
    if query_stream(1 << 32, 2)["raw_word_bits"] != 64:
        raise ValueError("wide query interface changed")
    if source_schedule(12, 149, 3) != [(6, 6)] or source_schedule(36, 149, 3) != [(30, 6), (25, 5), (20, 5), (15, 5)]:
        raise ValueError("positive schedule calibration failed")
    for lt in [6, 12, 20, 24]:
        for lq in [0, 6, 7, 20]:
            # Independently collected symbolic row sum, derived in proofs.md.
            if tape_weighting(tape_src, lt, lq, 7)["degree_union"] != 9 * lt + 3 * lq + 69:
                raise ValueError("positive tape-weight calibration failed")
    if min_queries(3, 10) != parse_parameters(manifest, params_src)[0]:
        raise ValueError("incumbent minimal-query boundary changed")
    for label, changed in (("too_few_queries", {"queries": 148, "rate": 0.125}),
                           ("degraded_rate", {"queries": 149, "rate": 0.25}),
                           ("missing_queries", {"rate": 0.125}),
                           ("nan_rate", {"queries": 149, "rate": float("nan")}),
                           ("boolean_queries", {"queries": True, "rate": 0.125})):
        bad = dict(manifest, parameters=changed)
        reject(label, lambda b=bad: parse_parameters(b, params_src))
    bad_source = params_src.replace("QUERIES: usize = 149", "QUERIES: usize = 148")
    bad_manifest = dict(manifest, parameters={"queries": 148, "rate": 0.125})
    reject("coordinated_source_manifest_downgrade", lambda: parse_parameters(bad_manifest, bad_source))
    bad_source = params_src.replace("LOG_INV_RATE: u32 = 3", "LOG_INV_RATE: u32 = 2")
    bad_manifest = dict(manifest, parameters={"queries": 149, "rate": 0.25})
    reject("coordinated_rate_downgrade", lambda: parse_parameters(bad_manifest, bad_source))
    for label, value in (("unsupported_claim120", 120), ("nan_declaration", float("nan")),
                         ("blank_declaration", "")):
        reject(label, lambda v=value: parse_parameters(dict(manifest, security_bits=v), params_src))
    reject("unnamed_additive_qrom", lambda: theorem_gate("standard-additive-QROM", set()))
    for name in ("dfm20-cor13", "cms19-thm8.6", "cdhz25"):
        g = theorem_gate(name, set())
        if g["certified"] or not g["missing"]:
            raise ValueError("missing theorem premise was accepted")
        passed.append("missing_premises_" + name)
    reject("missing_source_binding", lambda: source_inputs(root, {"schema": bindings["schema"], "files": {}}))
    with tempfile.TemporaryDirectory(dir=root / "artifacts/noninteractive-a") as temp:
        fixture = Path(temp)
        name = next(iter(bindings["files"]))
        (fixture / name).parent.mkdir(parents=True, exist_ok=True)
        (fixture / name).write_bytes((root / name).read_bytes() + b"\n// source drift canary\n")
        reject("source_drift", lambda: source_inputs(fixture, {"schema": bindings["schema"],
                                                                "files": {name: bindings["files"][name]}}))
    reject("tape_field_falsely_lifted", lambda: tape_weighting(tape_src.replace(
        "ts.challenge_field(dom::TWIST)", "ts.challenge_field256(dom::TWIST)")))
    reject("nan_query_count", lambda: proximity(float("nan"), 3, 10))
    reject("invalid_theorem_rounds", lambda: dfm_cor13(F(1, 16), 1, 0, 256))
    reject("query_overfull", lambda: query_stream(8, 9))
    reject("query_empty", lambda: query_stream(8, 0))
    reject("query_boolean_range", lambda: query_stream(True, 1))
    reject("query_nan_cap", lambda: query_stream(8, 2, float("nan")))
    reject("outside_schedule_envelope", lambda: source_schedule(37, 149, 3))
    ts = (root / "crates/mhash/src/transcript.rs").read_text()
    ev = (root / "crates/mpcs/src/evalarg.rs").read_text()
    observed = interface_audit(ts, ev)
    if observed["prototype_is_integrated"] or observed["chain_rehash_alone_supplies_terminal_premise"]:
        raise ValueError("unsupported terminal premise accepted")
    passed.extend(["prototype_not_source_premise", "cosmetic_chain_not_terminal_anchor"])
    reject("silent_retry_semantics_change", lambda: interface_audit(ts, ev.replace(
        "Some(sample_queries(tr, n, s))", "sample_queries_bounded(tr, n, s)")))
    reject("silent_terminal_semantics_change", lambda: interface_audit(ts, ev.replace(
        "proof.w.mul(g_final) == claim", "anchored_w.mul(g_final) == claim")))
    return {"positive_formula_controls": 9, "tape_geometry_controls": 16,
            "rejected": passed, "negative_count": len(passed)}


def audit(root):
    binding = json.loads((root / BINDINGS).read_text())
    hashes = source_inputs(root, binding)
    manifest = json.loads((root / "magnetar.json").read_text())
    params_src = (root / "crates/mpcs/src/params.rs").read_text()
    tape_src = (root / "crates/mprove/src/memstages.rs").read_text()
    q, e, levels = parse_parameters(manifest, params_src)
    scenarios = []
    for log_queries in [0, 16, 32, 40, 64]:
        t = 1 << log_queries
        # Scenario assumption: rbr error is the inherited proximity union.
        # No current-source rbr certificate is inferred from that assumption.
        hash_term = F(24 * t ** 3, 1 << 256)
        remaining = F(1, 1 << TARGET) - hash_term
        need = None if remaining <= 0 else min_queries(e, levels, 6 * t * t, remaining)
        scenarios.append({"total_query_budget": str(t), "log2_total_query_budget": log_queries,
                          "scope": "CMS intermediate database soundness only; assumed rbr premises, NOT full knowledge bound",
                          "bound": exact(cms_database(proximity(q, e, levels), t, 256)),
                          "hash_term": exact(hash_term),
                          "minimum_hash_bits_for_hash_term_alone": minimum_hash_bits(t),
                          "minimum_S_for_this_intermediate_budget": need})
    dfm = []
    for n in [1, 2, 32]:
        factor, bound = dfm_cor13(proximity(q, e, levels), 1 << 32, n, 256)
        dfm.append({"scenario_rounds": n, "oracle_queries": str(1 << 32),
                    "factor": exact(factor), "unclamped_bound": exact(bound),
                    "scope": "hypothetical canonical mFS; no current-source round count or interactive certificate"})
    tests = calibrations(root, binding, manifest, params_src, tape_src)
    gates = [theorem_gate(t, set()) for t in ("dfm20-cor13", "cms19-thm8.6", "cdhz25")]
    costs = terminal_repair_costs(q, e)
    return {"schema": "magnetar.noninteractive-ledger.v2", "audited_source_commit": binding["source_commit"],
            "source_files_sha256": hashes,
            "script_sha256": sha(Path(__file__).read_bytes()),
            "parameters": {"queries": q, "rate": str(F(1, 1 << e)), "max_partial_levels": levels,
                           "one_partial_level": exact(proximity(q, e, 1)),
                           "partial_level_union": exact(proximity(q, e, levels)),
                           "minimum_queries_per_level": min_queries(e, 1),
                           "minimum_queries_union": min_queries(e, levels)},
            "tape_weighting": tape_weighting(tape_src), "theorem_routes": gates,
            "source_interface": interface_audit((root / "crates/mhash/src/transcript.rs").read_text(),
                                                 (root / "crates/mpcs/src/evalarg.rs").read_text()),
            "query_stream_scenarios": [query_stream(n, min(q, n)) for n in [8, 256, 512, 1 << 20, 1 << 31, 1 << 32, 1 << 33]],
            "terminal_repair_costs": costs,
            "conditional_local_sumcheck_rbr_error": exact(F(2, 1 << 256)),
            "field_interface": {"split_commutes_with_base_generator": True,
                                "interleaved_row_distance_preserved": True,
                                "G_first_coordinate": "fixed injective K-linear pair selector; not an independent F256 draw",
                                "complete_oracle_decoder": "implemented in isolated native prototype",
                                "sparse_or_quantum_extractor": "UNPROVED"},
            "local_extractor_scope": "complete interleaved oracle within strict unique radius; polynomial-time Berlekamp-Welch plus basis inversion; no extraction from sparse openings asserted",
            "cms_database_scenarios": scenarios, "dfm_cor13_scenarios": dfm,
            "calibration": tests, "manifest_security_bits": manifest["security_bits"],
            "whole_system_bits": "UNKNOWN",
            "missing": ["source-compatible concrete quantum knowledge extractor theorem",
                        "authenticated Ligerito terminal evaluation or primary final-vector base case",
                        "strong round-by-round/quantum state-restoration knowledge for composed source IOP",
                        "Ligerito F256 component-split/tensor-basis proximity and extraction premises",
                        "hash-chain/query-sampling interface and all oracle overhead constants",
                        "declared adversary query/time budget and static/adaptive instance regime",
                        "complete current reduction errors; virtual discharge/single PCS/tape teams remain owners"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--require-full", action="store_true")
    args = parser.parse_args()
    try:
        result = audit(args.root.resolve())
        encoded = json.dumps(result, indent=2, allow_nan=False) + "\n"
        if args.receipt:
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(encoded)
        if args.json:
            print(encoded, end="")
        else:
            p = result["parameters"]
            print(f"source_commit={result['audited_source_commit']}")
            print(f"queries={p['queries']}; rate={p['rate']}; partial_levels={p['max_partial_levels']}")
            print(f"per_level_bits={p['one_partial_level']['bits']:.12f}; proximity_union_bits={p['partial_level_union']['bits']:.12f}")
            w = result["tape_weighting"]
            print(f"tape_weight_degree_union={w['degree_union']}; field_bits={w['sampling_field_bits']}; conditional_bits={w['conditional_weighting_error']['bits']:.12f}")
            print("terminal_anchor=" + result["source_interface"]["terminal_anchor"])
            print("query_stream=uncapped; strong_rbr_vector_mapping=UNPROVED")
            for row in result["cms_database_scenarios"]:
                print(f"cms_database_scenario_logQ={row['log2_total_query_budget']}; bits={row['bound']['bits']:.12f}; required_S={row['minimum_S_for_this_intermediate_budget']}")
            print(f"negative_calibration={result['calibration']['negative_count']}/{result['calibration']['negative_count']} rejected")
            print("whole_system_bits=UNKNOWN; missing=" + "; ".join(result["missing"]))
            print("AUDIT_PASS; FULL_SYSTEM_OPEN")
        return 1 if args.require_full else 0
    except (ValueError, KeyError, TypeError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"AUDIT_REJECT: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
