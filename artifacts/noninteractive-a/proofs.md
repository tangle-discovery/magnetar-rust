---
kind: evidence
---
# Conditional calculations behind security ledger A

Scope: source 07ebbc0c94480111f20731ffa7e6434ba0b340ff. These are elementary
calculations and theorem inversions, not a composed knowledge-soundness proof.
Run `python3 scripts/security-ledger-a.py --json` from the repository root.

1. At inverse rate 2^e, the assumed per-query agreement fraction is
   p=(2^e+1)/2^(e+1). The per-level budget is p^S and the L-level union is
   Lp^S. To compare with 2^-120, compare the integers
   2^120 L(2^e+1)^S and 2^((e+1)S). This establishes the arithmetic only.
   For sampling without replacement, each factor (D-i)/(N-i) is at most D/N
   when D≤N, so the same miss bound is conservative.

2. For a nonzero multilinear residual in a uniformly random F128 point of
   dimension d, Schwartz–Zippel bounds its zero probability by d/2^128.
   Equality weights are multilinear in that point. Conditional on fixed
   committed residuals and sound terminal discharge, the fresh tape checks
   therefore admit the source-derived degree budgets below. Put n=logT,
   q=log padded output bytes, and a=tape allocation variables.

   | Check | Degree budget in its fresh weight variables |
   |---|---:|
   | S1v | n |
   | S1c | n+10 |
   | S1t | n+5+a |
   | S2n | q |
   | S3n | (n+3)+q+3 |
   | S4b | n+9 |
   | S4c | n+13 |
   | S6 | n |
   | S7 | n |
   | D1 | q+3 |
   | D2 | 5 |
   | D3 | 5 |
   | D4 | n+6 |

   The sum is 9n+3q+a+62, or 309 at (20,20,7). The parser reads the verifier
   expressions; a separately collected symbolic sum checks 16 geometries.
   Every expression is an upper-bound budget, not an attack probability or
   optimality result. F256 sumcheck errors and all other reductions are extra.

3. DFM Corollary 13 gives p_int ≥ a p_FS - b after summing over statements,
   where a=n!/(2Q+n+1)^(2n) and b=n!/|C|. Thus p_FS≤(epsilon_int+b)/a
   whenever an applicable interactive bound gives p_int≤epsilon_int.
   The code preserves both a and b, rather than removing the additive term
   or replacing adversarial Q by the number of honest draws. The construction
   mapping and quantum interactive knowledge premise remain open.

4. CMS's intermediate database soundness expression is
   A=6(t²epsilon+4t³/2^lambda). The full version's Lemma4.9 separately gives
   sqrt(p_oracle)≤sqrt(p_database)+sqrt(h/2^lambda), for h specified oracle
   equations. In particular, p_oracle≤(sqrt(A)+sqrt(h/2^lambda))²; replacing
   p_oracle by A loses a real term. No finite h or extraction loss is silently
   supplied for the present source. The ledger consequently labels A as an
   intermediate diagnostic, and keeps whole_system_bits UNKNOWN.

5. For the CMS hash summand alone, 24t³/2^lambda≤2^-120 iff
   2^lambda≥24t³2^120. The least integer lambda is the binary bit length of
   (24t³2^120)-1. At t=2^64 that is 317. This is a necessary width for that
   particular error budget, not a sufficient repair of the source theorem.

Primary theorem versions, PDF page numbers and checked byte hashes are in
[literature.json](literature.json). All known and missing source premises are in
[the applicability audit](../../docs/noninteractive-security-a.md).
