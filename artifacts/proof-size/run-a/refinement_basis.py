#!/usr/bin/env python3
"""Exact F2 polynomial check of the source's Frobenius collision identity.

This is an algebraic premise check, not an implementation security certificate.
The four one-coordinate ordered-pair polynomials form a basis. Their tensor
products are independent for every address width, so a Boolean row with two
set entries has a nonzero collision polynomial, without a width bound.
"""
import itertools
import json


def add(a, b):
    return a ^ b


def mul(a, b):
    out = set()
    for x in a:
        for y in b:
            z = tuple(i + j for i, j in zip(x, y))
            if z in out:
                out.remove(z)
            else:
                out.add(z)
    return out


def cube(a):
    return mul(mul(a, a), a)


def eqpoly(w, index):
    out = {(0,) * w}
    for h in range(w):
        monomial = tuple(int(i == h) for i in range(w))
        term = {monomial}
        if not (index >> h) & 1:
            term.add((0,) * w)
        out = mul(out, term)
    return out


def rank(rows):
    pivots = {}
    for row in rows:
        while row:
            bit = row.bit_length() - 1
            if bit not in pivots:
                pivots[bit] = row
                break
            row ^= pivots[bit]
    return len(pivots)


def run():
    basis = []
    for u, v in itertools.product(range(2), repeat=2):
        ev = eqpoly(1, v)
        polynomial = mul(eqpoly(1, u), mul(ev, ev))
        basis.append(sum(1 << exponent[0] for exponent in polynomial))
    assert basis == [15, 12, 10, 8], basis
    assert rank(basis) == 4
    rows_checked = 0
    for w in range(4):
        eqs = [eqpoly(w, u) for u in range(1 << w)]
        for mask in range(1 << (1 << w)):
            support = [u for u in range(1 << w) if mask >> u & 1]
            a, diag, cross = set(), set(), set()
            for u in support:
                a = add(a, eqs[u])
                diag = add(diag, cube(eqs[u]))
                for v in support:
                    if u != v:
                        cross = add(cross, mul(eqs[u], mul(eqs[v], eqs[v])))
            refined = add(cube(a), diag)
            assert refined == cross, (w, mask)
            assert (not refined) == (len(support) <= 1), (w, mask)
            assert all(max(exp, default=0) <= 3 for exp in refined)
            rows_checked += 1
    result = {
        "kind": "algebraic-premise-only",
        "ordered_pair_basis_coefficients_lsb_first": basis,
        "basis_rank": 4,
        "exhaustive_calibration_widths": [0, 1, 2, 3],
        "rows_checked": rows_checked,
        "unbounded_width_argument": "tensor products of independent bases",
        "required_premise": "same prebound Boolean table in every terminal claim",
        "collision_degree_per_address_coordinate": 3,
        "conditional_address_error": "min(1,3*w/(2**256-2))",
        "cycle_weight_and_degree4_sumcheck_error": "min(1,5*n/2**256)",
        "scope": "one component, before further batching/composition/PCS/Fiat-Shamir losses",
    }
    print(json.dumps(result, sort_keys=True))
    print("REFINEMENT_BASIS_PASS; IMPLEMENTATION_COMPOSITION_OPEN")


if __name__ == "__main__":
    run()
