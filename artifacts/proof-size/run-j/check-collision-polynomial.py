#!/usr/bin/env python3
"""Exact formal GF(2) polynomial check of the paper's collision refinement.

No extension field implementation: monomials are integer exponent tuples and
coefficients are bits. Exhaustive small-width coverage is not a general proof
and does not establish that any production verifier binds these evaluations.
"""
import itertools
import json


def add(left, right):
    return left ^ right


def mul(left, right):
    out = set()
    for x in left:
        for y in right:
            z = tuple(a + b for a, b in zip(x, y))
            if z in out:
                out.remove(z)
            else:
                out.add(z)
    return out


def cube(p):
    # Frobenius is exact: square doubles every monomial exponent.
    return mul({tuple(2 * x for x in t) for t in p}, p)


def main():
    cases = 0
    odd_multihot = 0
    widths = []
    for width in range(4):
        one = {(0,) * width}
        basis = []
        for address in range(1 << width):
            eq = one
            for bit in range(width):
                x = {tuple(int(i == bit) for i in range(width))}
                factor = x if (address >> bit) & 1 else add(one, x)
                eq = mul(eq, factor)
            basis.append(eq)
        nonzero = 0
        for flags in itertools.product((0, 1), repeat=1 << width):
            polynomial, diagonal = set(), set()
            for flag, eq in zip(flags, basis):
                if flag:
                    polynomial = add(polynomial, eq)
                    diagonal = add(diagonal, cube(eq))
            delta = add(cube(polynomial), diagonal)
            weight = sum(flags)
            assert bool(delta) == (weight > 1), (width, flags, delta)
            # Odd parity AND zero collision polynomial select exactly one.
            assert ((weight % 2 == 1) and not delta) == (weight == 1)
            nonzero += bool(delta)
            odd_multihot += weight > 1 and weight % 2 == 1
            cases += 1
        widths.append({'address_bits': width, 'rows': 1 << (1 << width),
                       'nonzero_collision_polynomials': nonzero})
    print(json.dumps({'formal_coefficient_field': 'GF(2)', 'widths': widths,
                      'cases': cases, 'odd_multihot_rows_parity_alone_accepts': odd_multihot,
                      'scope': 'finite symbolic source-identity check, not production soundness'}))
    print('COLLISION_POLYNOMIAL_FINITE_CHECK_PASS')


if __name__ == '__main__':
    main()
