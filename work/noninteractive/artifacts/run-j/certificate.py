#!/usr/bin/env python3
"""Exact conditional arithmetic, never an automated cryptographic proof.

Accepts raw JSON or a Knowledge code page with one json fence. All verdicts
are computed here. No input field may supply a verdict or execute code.
"""
import argparse
import copy
from fractions import Fraction as F
import hashlib
import json
import math
from pathlib import Path
import subprocess

SOURCE = "9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed"
PREMISES = ("interactive_quantum_pok", "exact_fs_compiler", "challenge_distribution",
            "round_and_query_regime", "commitment_extraction", "all_reductions_composed")


def integer(v, name, minimum=0):
    if type(v) is not int or v < minimum:
        raise ValueError(name + " must be an integer >= " + str(minimum))
    return v


def rational(v):
    if not isinstance(v, list) or len(v) != 2:
        raise ValueError("rational must be [integer numerator, positive denominator]")
    return F(integer(v[0], "numerator"), integer(v[1], "denominator", 1))


def strict_json(text):
    def bad(s):
        raise ValueError("non-finite JSON number: " + s)
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate key: " + k)
            out[k] = v
        return out
    return json.loads(text, parse_constant=bad, object_pairs_hook=pairs)


def read_json(path):
    s = Path(path).read_text()
    if s.startswith("```json\n") and s.endswith("\n```\n"):
        s = s[len("```json\n"):-len("\n```\n")]
    return strict_json(s)


def encoded(v):
    return [v.numerator, v.denominator]


def bits(v):
    # Floating point is display-only. All decisions below use Fractions.
    return math.log2(v.denominator) - math.log2(v.numerator) if v else None


def dfm13(kappa, q, n, challenge_bits):
    """Cor.13 inverted after summing its stated additive errors.

    Requires the exact Definition11 compiler, uniform augmented challenge
    range C, and a separate interactive quantum PoK bound. Not assumed for C3.
    """
    q = integer(q, "q")
    n = integer(n, "challenge rounds", 1)
    cb = integer(challenge_bits, "challenge bits", 1)
    d = (2 * q + n + 1) ** (2 * n)
    return F(d, math.factorial(n)) * kappa + F(d, 1 << cb)


def afk3(k, sizes, q):
    if len(k) != len(sizes) or not k:
        raise ValueError("nonempty matching special-soundness vectors required")
    survival = F(1)
    for ki, ni in zip(k, sizes):
        ki = integer(ki, "k", 1)
        ni = integer(ni, "N", 1)
        if ki > ni:
            raise ValueError("k > N")
        survival *= 1 - F(ki - 1, ni)
    return (integer(q, "Q") + 1) * (1 - survival)


def conditional(data):
    if set(data) != {"scope", "model", "theorem", "q", "n", "challenge_bits", "kappa", "premises"}:
        raise ValueError("missing or unexpected certificate keys")
    if data["scope"] != "conditional-arithmetic-only":
        raise ValueError("only conditional arithmetic is implemented")
    if data["model"] != "QROM" or data["theorem"] != "DFM2020-arxiv-v3-Cor13":
        raise ValueError("unimplemented theorem/model")
    p = data["premises"]
    if set(p) != set(PREMISES):
        raise ValueError("missing theorem premise")
    for name in PREMISES:
        item = p[name]
        if not isinstance(item, dict) or set(item) != {"established", "evidence"}:
            raise ValueError("malformed premise: " + name)
        if item["established"] is not True:
            raise ValueError("unestablished premise: " + name)
        if not isinstance(item["evidence"], str) or not item["evidence"].strip():
            raise ValueError("missing premise evidence: " + name)
    kappa = rational(data["kappa"])
    if kappa > 1:
        raise ValueError("kappa > 1")
    b = dfm13(kappa, data["q"], data["n"], data["challenge_bits"])
    return {"scope": "conditional-arithmetic-only", "bound": encoded(b),
            "at_most_2^-120": b <= F(1, 1 << 120),
            "security_bits": 0,
            "warning": "Premise assertions are input data, not verified mathematical proofs."}


def selftest():
    assert 10 * F(9, 16) ** 149 < F(1, 1 << 120)
    assert 20 * F(9, 16) ** 149 > F(1, 1 << 120)
    assert F(4866, 1 << 128) > F(1, 1 << 120)
    toy = {"scope": "conditional-arithmetic-only", "model": "QROM",
           "theorem": "DFM2020-arxiv-v3-Cor13", "q": 1, "n": 1,
           "challenge_bits": 256, "kappa": [1, 1 << 256],
           "premises": {p: {"established": True, "evidence": "SYNTHETIC fixture; no C3 assertion"}
                        for p in PREMISES}}
    out = conditional(toy)
    assert rational(out["bound"]) == F(1, 1 << 251)
    assert out["at_most_2^-120"] and out["security_bits"] == 0
    assert afk3([2, 3], [16, 32], 1) == 2 * (1 - F(15, 16) * F(30, 32))
    mutants = []
    for name in PREMISES:
        d = copy.deepcopy(toy); d["premises"][name]["established"] = False; mutants.append(d)
        d = copy.deepcopy(toy); del d["premises"][name]; mutants.append(d)
    for value in [None, "", "NaN", float("nan"), 1]:
        d = copy.deepcopy(toy); d["premises"][PREMISES[0]]["established"] = value; mutants.append(d)
    for value in [None, "", float("nan"), True, -1]:
        d = copy.deepcopy(toy); d["q"] = value; mutants.append(d)
    d = copy.deepcopy(toy); d["kappa"] = [False, 256]; mutants.append(d)
    d = copy.deepcopy(toy); d["premises"][PREMISES[0]]["evidence"] = ""; mutants.append(d)
    d = copy.deepcopy(toy); d["verdict"] = "PASS"; mutants.append(d)
    for d in mutants:
        try:
            conditional(d)
        except (ValueError, TypeError):
            pass
        else:
            raise AssertionError("degraded fixture accepted")
    for bad in ['{"q": NaN}', '{"q": Infinity}', '{"q":1,"q":2}']:
        try:
            strict_json(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid JSON accepted")
    print("SELFTEST PASS: known-good arithmetic accepted; " + str(len(mutants) + 3) + " degraded fixtures rejected")


def query_trace(n, s):
    """Independent Python replay of the source framing; no Rust execution claim.

    Deliberately exercises duplicate removal at n=256. The diagnostic's
    own 100000-iteration limit is not a bound supplied by the Rust protocol.
    """
    state = hashlib.sha256(b"MAGNETAR-TSnoninteractive-count-j").digest()
    # The domain can be arbitrary for this isolated framing experiment.
    dom = 0x01020304
    tag, width = (b"MAGNETAR-U32", 32) if n < (1 << 32) else (b"MAGNETAR-U64", 64)
    limit = (((1 << width) - 1) // n) * n
    chosen = set()
    counter = 0
    duplicates = rejected = 0
    while len(chosen) < s:
        if counter == 100000:
            raise ValueError("diagnostic query limit")
        frame = tag + dom.to_bytes(4, "big") + state + counter.to_bytes(4, "big")
        counter += 1
        v = int.from_bytes(hashlib.sha256(frame).digest()[:width // 8], "big")
        if v >= limit:
            rejected += 1
            continue
        v %= n
        duplicates += v in chosen
        chosen.add(v)
    return {"rows": n, "distinct": len(chosen), "hash_draws": counter,
            "duplicate_draws": duplicates, "rejected_raw_draws": rejected}


def degree_schedule(products, nvars):
    """Same mathematical definition, independent support-count implementation."""
    return [max(1, max(sum(v in support for support in product) for product in products))
            for v in range(nvars)]


def shout_schedules(n, a, pc, width):
    def seq(start, stop):
        return set(range(start, stop))
    u, m = seq(0, n), seq(n, n+a)
    allum = u | m
    # H1..H6 factor supports copied from verify_shout, bound by source_sha256.
    h1 = [[u, allum, allum], [u, allum], [u, allum], [u, m, set()]]
    h2 = [[u, allum, m], [u, m, u]]
    def encode(x, y):
        return [[x, y, x], [x, x | y, y]]
    h3 = encode(u, seq(n, n+pc))
    h4 = [[allum, allum, u], [allum, allum, m]]
    h5 = encode(u, seq(n, n+width))
    v, w = seq(0, a), seq(a, a+width)
    h6 = encode(v, w)
    return [degree_schedule(p, nv) for p, nv in
            zip([h1,h2,h3,h4,h5,h6], [n+a,n+a,n+pc,n+a,n+width,a+width])]


def audit(data, repo=None):
    if data["source_commit"] != SOURCE:
        raise ValueError("unexpected source")
    if data["security_bits"] != 0 or data["whole_system_bound"] is not None:
        raise ValueError("unestablished whole-system claim")
    # Validate every unresolved assumption, including degraded metadata.
    for p in data["premises"].values():
        if set(p) != {"established", "missing"} or p["established"] is not False:
            raise ValueError("audit premises must retain their explicit unproved status")
        if not isinstance(p["missing"], str) or not p["missing"].strip():
            raise ValueError("missing premise description")
    if repo:
        for path, digest in data["source_sha256"].items():
            b = subprocess.check_output(["git", "-C", repo, "show", SOURCE + ":" + path])
            if hashlib.sha256(b).hexdigest() != digest:
                raise ValueError("source digest mismatch: " + path)
        print("SOURCE HASHES VERIFIED at " + SOURCE)
    query = data["query_arithmetic"]
    s = integer(query["queries"], "queries", 1)
    levels = integer(query["partial_levels"], "levels", 1)
    rho = rational(query["rate"])
    if not 0 < rho < 1:
        raise ValueError("invalid RS rate")
    per = ((1 + rho) / 2) ** s
    union = levels * per
    mem = sum(integer(v, "memory coefficient") for v in data["historical_f128_conservative_coefficients"])
    if mem != 4866:
        raise ValueError("frozen inherited arithmetic changed")
    # Schedules are source-bound observations, not completeness/extraction claims.
    assert sum(data["tape_degree_sums"]) == 1652
    assert sum(data["shout_degree_sums"]) == 430
    report = {
        "source_commit": SOURCE, "security_bits": 0, "whole_system_bound": None,
        "parameter_query_bound": encoded(union),
        "parameter_per_level_bits": bits(per), "parameter_union_bits": bits(union),
        "parameter_query_fraction_of_2^-120": float(union * (1 << 120)),
        "parameter_union_le_2^-120": union <= F(1, 1 << 120),
        "inherited_f128_conditional_bound": encoded(F(mem, 1 << 128)),
        "inherited_f128_conditional_bits": bits(F(mem, 1 << 128)),
        "AFK_hypothetical_Q0_query_bits": bits(union),
        "AFK_hypothetical_Q1_query_bits": bits(2 * union),
        "DFM13_hypothetical_n1_q0_query_bits": bits(dfm13(union, 0, 1, 256)),
        "vs_exact_scalar_draw_formula": "3*s + 5*m + 6",
        "vs_example_s20_m13_scalar_draws": 3 * 20 + 5 * 13 + 6,
        "one_pcs_eval_scalar_draw_formula": "mu0 + 2*(R+1) + sum_i A_i",
        "query_draws_A_i": "realized index attempts, including duplicates and raw rejection retries",
        "raw_query_draw_hard_cap": None,
        "full_system_challenge_round_count": None,
        "independent_python_query_replays": [query_trace(n, 149) for n in (256, 1 << 32, 1 << 36)],
        "twist_kernel_min_scalar_draws_s20": {
            # Initial q/rj; optional fresh q/rj; identity and bitbind rounds;
            # then d*(p+1) onehot+nonempty invocations, assuming one attempt.
            "regs": 26 + 4*3*26 + 6*(2*3 + 4*20),
            "ram": 52 + 4*2*47 + 6*(2*9 + 4*20),
            "scan": 52 + 4*2*21 + 2*(2*1 + 4*20)},
        "router_degree_schedule_s20": {"shift": [2]*21 + [4]*20,
                                         "store": [2]*12 + [8]*20},
        "shout_source_support_example_n20_a15_pc4_width8":
            [sum(x) for x in shout_schedules(20,15,4,8)],
        "missing_premises": {k: v["missing"] for k, v in data["premises"].items()}}
    print(json.dumps(report, indent=2, allow_nan=False))
    print("End-to-end120-bit theorem: UNESTABLISHED; security_bits=0")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("data", nargs="?")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--conditional", action="store_true")
    p.add_argument("--repo")
    args = p.parse_args()
    if args.self_test:
        selftest()
    if args.data:
        d = read_json(args.data)
        if args.conditional:
            print(json.dumps(conditional(d), indent=2, allow_nan=False))
        else:
            audit(d, args.repo)
    if not args.self_test and not args.data:
        p.error("provide data or --self-test")


if __name__ == "__main__":
    main()
