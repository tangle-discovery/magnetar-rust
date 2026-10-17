# GF(2^256) tower step (design door, M1 documentation only)

Per `docs/SOUNDNESS.md`, if the summed statistical error of the protocol stack
at T=2^20 exceeds 2^-120, one escalation option is raising the challenge field
by a tower step from K = GF(2^128) to K' = GF(2^256). This file pins the exact
construction so the step is a drop-in later; no code in M1.

## Choice of extension

Artin–Schreier quadratic: K' = K[y] / (y^2 + y + mu) with mu in K such that the
absolute trace Tr(mu) = 1. For a degree-2 polynomial over K, reducible ⇔ it has
a root in K; the map L(y) = y^2 + y is K-linear-additive with image exactly the
trace-0 subspace, so y^2 + y = mu has a solution iff Tr(mu) = 0. Hence
y^2 + y + mu is IRREDUCIBLE over K iff Tr(mu) = 1, where

    Tr(m) = m + m^2 + m^4 + ... + m^(2^127)   (XOR of frob(i)(m), i = 0..127).

For the GCM pentanomial x^128 + x^7 + x^2 + x + 1 the trace functional is
concretely Tr(m) = bit127(m) XOR bit121(m): every packing-basis coordinate
except beta_121 and beta_127 has trace 0 (verified by evaluating the XOR of
frob(i)(e_j), i = 0..127, for each basis element e_j; the same check pins
Tr(x^121) = Tr(x^127) = 1, Tr(1) = 0). We therefore pick

    mu = x^121,  i.e. the packing-basis element 0x0200...0000 (bit 121 set),

so the modulus is y^2 + y + x^121. Verification procedure (rerunnable at any
time, ~milliseconds): compute t = XOR_{i=0..127} K::frob(i)(mu) and check
t == K(1); do the same for a handful of trace-0 elements and check t == 0.

## Element layout

An element c in K' is c = c0 + c1·y with c0, c1 in K. Representation: a pair
of K (today: `[u128; 2]`, or `[K; 2]`), c0 the "low" limb and c1 the "high"
limb. K embeds as c0 (c1 = 0); the packing basis extends: 256 witness bits
reinterpret as one K' element with bits 0..127 = c0, bits 128..255 = c1.
Conjugation over K is y -> y + 1, i.e. (c0, c1) -> (c0 + c1, c1); the
norm N(c) = c · conj(c) = c0^2 + c0·c1 + mu·c1^2 lies in K.

## Arithmetic sketches

- add: componentwise XOR of the two K pairs (2 u128 XORs).
- square: c^2 = c0^2 + c1^2·mu + (c1^2)·y... expanded: (c0 + c1 y)^2 =
  c0^2 + c1^2 y^2 = c0^2 + c1^2 (y + mu) = (c0^2 + mu c1^2) + c1^2 y.
  Two K-squarings, one K-mul (mu·c1^2), one XOR.
- mul (Karatsuba): (a0 + a1 y)(b0 + b1 y) =
  (a0 b0 + mu·a1 b1) + ((a0 + a1)(b0 + b1) + a0 b0)·y — the y^2 = y + mu
  reduction contributes an a1 b1·y term, so the high coefficient is
  a0 b1 + a1 b0 + a1 b1 = cross + a0 b0 (adding a1 b1 again, as in the
  classic sketch cross + a0 b0 + a1 b1 + a1 b1, cancels; dropping the
  reduction term as the earlier M1 sketch did is WRONG and was caught by
  the naive cross-check) — 3 K-muls + 1 K-mul by the fixed constant mu
  (a shift-XOR fold over the 2 set bits of x^121 followed by reduction;
  or fold into a precomputed 16x256-byte LUT like squaring) + 3 XORs.
  GF(2)-linearity keeps everything XOR-clean; no carries anywhere.
- frobenius(k) in K' (k a multiple of the K-frobenius): c^(2^t) with t ≡ 0
  mod 128 acts on the coefficients and on y; since y^(2^t) = y + (something),
  the tower Frobenius is again coefficientwise K-frob plus an additive y-term
  derived once at setup from y^(2^128) mod (y^2 + y + mu).
- inverse: c^-1 = conj(c) / N(c) = (c0 + c1, c1) · N(c)^-1 where N(c) is in K;
  one K-inversion (Itoh–Tsujii in K, ~977 ns today) + 2 K-muls + 1 XOR.
  Zero test: c = 0 ⇔ c0 = 0 ∧ c1 = 0.
- |K'^*| = 2^256 - 1; challenge space 2^256 halves knowledge errors by 128
  bits, which is the point of the escalation.

## Serialization

32-byte little-endian: bytes 0..15 = c0.to_le_bytes(), bytes 16..31 =
c1.to_le_bytes() (bit j of byte i is packing coordinate 8i + j, continuing
the K convention so 256-bit vectors serialize as two consecutive K words).
Transcript absorption and Merkle leaves for K' elements are the 32 LE bytes;
existing 16-byte K slots keep working by the c1 = 0 embedding, so wire
formats extend rather than break.

## Cost estimate on the M1 fast paths

One K'-mul ≈ 4 K-muls + XORs ≈ 4 x 13.5 ns ≈ 54 ns; one K'-square ≈ 1.5
K-mul-equivalents ≈ 15 ns (two LUT squarings + one constant mul); one
K'-inverse ≈ one K-inverse + O(1) K-muls ≈ 1.0–1.1 us. Sumcheck rounds run
at most ~2x slower per factor, which the soundness ledger trade buys back.

## Door status

IMPLEMENTED in `tower256.rs` (D6 escalation): `F256` over `K` with the mu
above, cross-checked by the test-only naive `[u64; 4]` reference in
`naive256.rs` (bit-by-bit GF(2^128) schoolbook + tower fold). Tr(mu) = 1 is
asserted in tests (plus a GF(2)-linear-algebra no-root proof). Measured on
the M1 fast path (clmul): F256 mul ~37 ns, square ~19 ns, inv ~260 ns —
matching the estimate below.
