#!/usr/bin/env python3
"""econ_tradeoff.py — the rate/S proof-size economics against the soundness regime.

Derivation harness for work/prove-rate/economics (analysis session; touches no
engine code). Three models, all arithmetic exact unless marked as a measured band.

 1. BYTE MODEL (exact, wire-format-derived). One Ligerito opening of a table
    of 2^n K-elements serializes (crates/mpcs/src/evalarg.rs LigeritoProof::
    to_bytes):
      R*32                                   deeper roots
      sum_i s_i * cols_i * 16                opened rows (K = 16 B)
      sum_i s_i * (mu_i + e) * 32            Merkle paths (SHA-256 digests)
      mu0 * 3 * 32                           round messages (F256, ours only)
      32                                     final w (F256, ours only)
    with s_i = min(S, 2^(mu_i+e)) (evalarg query_count clamps to the codeword
    row count; a fully revealed level carries ALL its rows, never S),
    cols_0 = 2^nu0, cols_{i>=1} = 2^(nu_i+1) (the D6 F256 component split;
    the paper/Ligerito.jl stay F128: cols_i = 2^nu_i, rounds 3*16 B, w 16 B).
    The dims schedule is chosen exactly as the engine chooses it
    (params_for_log_len): minimize modeled_bytes_per_opening (the UNclamped
    form, params.rs) over the admissible family nu0 in 6..=8, deeper nu in
    3..=5, stop at first mu <= 15 (mu0 <= 12 ends after level 0), R <= 2
    frozen at n <= 33, R = 3 only at 34 <= n <= 36, lex tie-break.

 2. SOUNDNESS (SS6.1 unique-decoding frame — the fixed declared regime):
    per-level error = ((2^e+1)/2^(e+1))^S exactly; bits/level =
    S*log2(2/(1+2^-e)). Union over N_LVL partial levels in units of 2^-128
    computed as an EXACT RATIONAL N*2^128*(2^e+1)^S / 2^((e+1)S).
    Bars: per-level >= 120 bits (engine check_derived_security), union
    <= 256 units at N_LVL = 10 (the n<=36 envelope corner,
    MAX_PARTIAL_LEVELS), margin floor 0.3 bits (units <= 256/2^0.3 = 207.9,
    params.rs row15_union_at_extended_corner).

 3. CALIBRATION. The S-independent FLOOR (header + VS + stage sections +
    mosaic batch + ring switches + outputs) is measured by subtraction:
    floor(shape) = measured_total - sum_X B_exact(n_X; 149, 3) at the
    rc22-HEAD measured totals. Proof(shape; S,e) = floor + sum_X B(n_X; S,e).
"""

from math import log2
from fractions import Fraction

# ---------------- exact-integer soundness ----------------

def per_level_error(S, e):
    """Exact Fraction ((2^e+1)/2^(e+1))^S."""
    return Fraction(2 ** e + 1, 2 ** (e + 1)) ** S

def union_units(N, S, e):
    """N * per-level error, in units of 2^-128, exact Fraction."""
    return N * per_level_error(S, e) * Fraction(2 ** 128, 1)

def units_leq(u, bound):
    return u <= bound

def bits_float(S, e):
    return S * log2(2.0 / (1.0 + 2.0 ** -e))

def s_min_bar1(e):
    S = 1
    while per_level_error(S, e) > Fraction(1, 1 << 120):
        S += 1
    return S

def s_min_bar2(e, N=10, bound=256):
    S = 1
    while union_units(N, S, e) > bound:
        S += 1
    return S

def s_min_floor(e, N=10):
    return s_min_bar2(e, N, 256 / 2 ** 0.3)

# ---------------- schedule family (params.rs) ----------------

def extend_schedule(sched, out):
    prev_mu = sched[-1][0]
    for nu in range(3, 6):
        mu = prev_mu - nu
        sched.append((mu, nu))
        if mu <= 15:
            out.append(list(sched))
        else:
            extend_schedule(sched, out)
        sched.pop()

def admissible_schedules(n):
    out = []
    for nu0 in range(6, 9):
        if nu0 > n:
            continue
        mu0 = n - nu0
        sched = [(mu0, nu0)]
        if mu0 <= 12:
            out.append(sched)
            continue
        extend_schedule(sched, out)
    max_levels = 4 if n >= 34 else 3
    return [s for s in out if len(s) <= max_levels]

def modeled_bytes(dims, S, e):  # the engine's UNclamped choice model
    b = 0
    for i, (mu, nu) in enumerate(dims):
        cols = 1 << nu if i == 0 else 1 << (nu + 1)
        b += S * cols * 16
        b += S * (mu + e) * 32
    b += 3 * 32 * dims[0][0]
    b += 32 * (len(dims) - 1)
    b += 32
    return b

def choose_dims(n, S, e):
    best = None
    for dims in admissible_schedules(n):
        mb = modeled_bytes(dims, S, e)
        if best is None or mb < best[0] or (mb == best[0] and dims < best[1]):
            best = (mb, dims)
    return best[1]

def exact_bytes(dims, S, e, f256=True):
    b = 32 * (len(dims) - 1)
    for i, (mu, nu) in enumerate(dims):
        s = min(S, 1 << (mu + e))
        cols = (1 << nu) if (i == 0 or not f256) else (1 << (nu + 1))
        b += s * cols * 16
        b += s * (mu + e) * 32
    b += dims[0][0] * (96 if f256 else 48)
    b += 32 if f256 else 16
    return b

def partial_levels(dims, S, e):
    return sum(1 for (mu, _) in dims if S < (1 << (mu + e)))

def opened_rows(dims, S, e):
    return sum(min(S, 1 << (mu + e)) for (mu, _) in dims)

# ---------------- calibration shapes (rc22 HEAD measured) ----------------
SHAPES = [
    # name, n_G, n_ROM, n_RAM0, measured_bytes   (sources: representation/
    # 12-followups-shadowb2-landing.md rung table; l = 28/30/33/34 pinned by
    # G7; n_ROM = a_rom + log2(next_pow2(214+2*a_rom)) - 7 with a_rom = 6
    # (fib) / 13 (keccak, kkmem); n_RAM0 = log_words_ram - 1 = 6 (no dsegs))
    ("fib-e16",    21, 7,  6, 621336),
    ("fib-e18",    23, 7,  6, 654616),
    ("keccak-e21", 26, 14, 6, 1001876),
    ("kkmem-e22",  27, 14, 6, 1037684),
]

def openings(nG, nR, n0, S, e):
    return (exact_bytes(choose_dims(nG, S, e), S, e) +
            exact_bytes(choose_dims(nR, S, e), S, e) +
            exact_bytes(choose_dims(n0, S, e), S, e))

def fmt_u(u):
    return f"{float(u):.1f}"

def main():
    KiB = 1024.0
    print("== 0. per-query economics (bars exact; S minimums) ==")
    print(f"{'e':>2} {'rate':>6} {'bits/q':>9} {'S bar1(120/level)':>18} "
          f"{'S bar2(union<=256,N=10)':>24} {'S 0.3-bit-floor':>16}")
    for e in range(1, 6):
        bpq = log2(2.0 / (1.0 + 2.0 ** -e))
        print(f"{e:>2} {('1/%d' % (2**e)):>6} {bpq:>9.6f} {s_min_bar1(e):>18} "
              f"{s_min_bar2(e):>24} {s_min_floor(e):>16}")

    print()
    print("== 1. calibration: S-dependent share and FLOOR at (S=149, e=3) ==")
    print(f"{'shape':>11} {'measured':>9} {'S-dep':>8} {'floor':>8} {'S-dep%':>7} "
          f"{'G dims':>24} {'N_LVL':>6} {'union@shape':>12}")
    floors = {}
    for name, nG, nR, n0, meas in SHAPES:
        dG, dR, d0 = choose_dims(nG, 149, 3), choose_dims(nR, 149, 3), choose_dims(n0, 149, 3)
        sdep = openings(nG, nR, n0, 149, 3)
        floors[name] = meas - sdep
        L = partial_levels(dG, 149, 3) + partial_levels(dR, 149, 3) + partial_levels(d0, 149, 3)
        u = union_units(L, 149, 3)
        print(f"{name:>11} {meas:>9} {sdep:>8} {floors[name]:>8} {100.0*sdep/meas:>6.1f}% "
              f"{str(dG):>24} {L:>6} {fmt_u(u):>12}")

    print()
    print("== 2. candidate trade table (exact bytes; deltas vs LANDED) ==")
    cands = [
        ("LANDED 1/8",    149, 3),
        ("comm ex 1/4",   177, 2),
        ("1/4 union-min", 182, 2),
        ("1/4 +floor",    183, 2),
        ("1/4 +1bit",     187, 2),
        ("1/16",          136, 4),
        ("1/16 +1bit",    138, 4),
        ("1/32",          130, 5),
        ("1/2 (out)",     299, 1),
    ]
    hdr = (f"{'setting':>14} {'S':>4} {'e':>2} {'bits/lvl':>9} {'u(N=10)':>8} "
           f"{'margin':>7} {'bar1':>5} {'bar2':>5} {'0.3f':>5}")
    for name, *_ in SHAPES:
        hdr += f" | {name:>9} {'d%':>7}"
    print(hdr)
    for label, S, e in cands:
        u10 = union_units(10, S, e)
        margin = -log2(float(u10) / 256.0)
        bar1 = "PASS" if per_level_error(S, e) <= Fraction(1, 1 << 120) else "FAIL"
        bar2 = "PASS" if u10 <= 256 else "FAIL"
        f03 = "PASS" if float(u10) <= 207.9 else "FAIL"
        row = (f"{label:>14} {S:>4} {e:>2} {bits_float(S,e):>9.3f} {fmt_u(u10):>8} "
               f"{margin:>7.3f} {bar1:>5} {bar2:>5} {f03:>5}")
        for name, nG, nR, n0, meas in SHAPES:
            tot = floors[name] + openings(nG, nR, n0, S, e)
            row += f" | {tot:>9} {100.0*(tot-meas)/meas:>+7.2f}%"
        print(row)

    print()
    print("== 3. per-query byte price at the four shapes' G openings ==")
    for name, nG, *_ in SHAPES:
        d = choose_dims(nG, 149, 3)
        rows_q = sum((1 << nu if i == 0 else 1 << (nu + 1)) for i, (mu, nu) in enumerate(d)) * 16
        paths_q = sum(mu + 3 for mu, _ in d) * 32
        print(f"  {name:>11} G={d}: rows/query={rows_q} B, paths/query={paths_q} B "
              f"(total {rows_q+paths_q} B/query, {149*(rows_q+paths_q)} B at S=149)")

    print()
    print("== 3b. schedule flips + per-shape N_LVL/union per candidate ==")
    for label, S, e in cands:
        if label == "1/2 (out)":
            continue
        line = f"  {label:>14}:"
        for name, nG, nR, n0, meas in SHAPES:
            dG = choose_dims(nG, S, e)
            L = (partial_levels(dG, S, e) + partial_levels(choose_dims(nR, S, e), S, e)
                 + partial_levels(choose_dims(n0, S, e), S, e))
            u = union_units(L, S, e)
            line += f"  {name}:G={dG},L={L},u={fmt_u(u)}"
        print(line)

    print()
    print("== 4. CR-only declared gap per candidate at kkmem-e22 geometry "
          "(N_LVL=4: G 3 + ROM 1 + RAM0 0) ==")
    for label, S, e in cands:
        rows = sum(opened_rows(choose_dims(n, S, e), S, e) for n in (27, 14, 6))
        u4 = union_units(4, S, e)
        tot_cr = float(rows) + float(u4)
        print(f"  {label:>14}: opened rows={rows:>5}  RS(L=4)={fmt_u(u4):>7}  "
              f"CR-total={tot_cr:>7.1f} units = 2^-{128-log2(tot_cr):.2f}")

    print()
    print("== 5. byte-optimal feasible point (min kkmem-e22 bytes s.t. bar2) ==")
    best = None
    for e in range(2, 6):
        S = s_min_bar2(e)
        for Sx in (S, S + 1, S + 2):
            tot = floors["kkmem-e22"] + openings(27, 14, 6, Sx, e)
            if best is None or tot < best[0]:
                best = (tot, Sx, e)
    tot, S, e = best
    meas = [m for n, *_, m in SHAPES if n == "kkmem-e22"][0]
    print(f"  byte-min feasible: e={e} (rate 1/{2**e}), S={S}: kkmem-e22 "
          f"{tot} B ({100.0*(tot-meas)/meas:+.2f}%) — prove/RSS price: "
          f"+{e-3} e-steps UP from landed")

    print()
    print("== 6. PAPER inversion (F128 forms; G + ROM openings) ==")
    # committed G at 2^22 bounded 0.25-1.0 kbit/cycle (paper-parity §1(c)):
    # n_G = 23..25. Their committed ROM (bytecode): a_rom 13..15, wp=256 ->
    # n_ROM = a_rom + 1 = 14..16. Floor band 30-120 KiB (VS+twist rounds F128).
    for nG in (23, 24, 25):
        for nR in (14, 15, 16):
            line = f"  n_G={nG} n_ROM={nR}:"
            for S, e in ((148, 2), (149, 3), (160, 3), (177, 2), (182, 2), (136, 4)):
                b = (exact_bytes(choose_dims(nG, S, e), S, e, f256=False) +
                     exact_bytes(choose_dims(nR, S, e), S, e, f256=False))
                line += (f"  ({S},1/{2**e})={b/KiB+30:.0f}-{b/KiB+120:.0f}KiB"
                         f"[{bits_float(S,e):.0f}b]")
            print(line)
    print("  Ligerito.jl shipped: S=148 (prover.jl:12), inv_rate=4 (configs.jl)")
    print(f"  -> 148*log2(8/5) = {148*log2(1.6):.2f} bits/level under SS6.1.")

    print()
    print("== 7. measured slopes (rc10 A/B at mk 2^16; rc22 anchors) ==")
    print("  prove: 40.5 s (1/4,S=182) / 49.6 s (1/8,S=149) / 61.4 s (1/16,S=136)")
    print("         -> ~19%/e-step (encode volume 2x/e-step); ~S-independent")
    print("  verify: 148 / 145 / 180 ms -> 1/4~=1/8; 1/16 +24%")
    print("  RSS: 2.36 / 3.04 / ~3.6 GiB -> ~0.6-0.7 GiB per e-step at n_G~23")
    print("  rc22-HEAD: verify 50 ms flat e16/e18; kkmem-e22 RSS 9.0 GiB; wall 730 s")

if __name__ == "__main__":
    main()
