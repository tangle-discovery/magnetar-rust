//! mpcs::ringswitch — ring switching GF(2) -> GF(2^128), docs/pcs-design.md §6
//! (from binius-pcs-2024-504 §1.3; the garbled paper text is superseded by the
//! design doc, and the identities here are the pre-verified ones from §6).
//!
//! Setting: G: {0,1}^l -> GF(2) as a bit table (LSB-first variables, variable 0 =
//! LSB of the index). The FIRST 7 variables are the packing position u and
//! P_G: {0,1}^{l'} -> K (l' = l - 7) is
//!     P_G(w) = sum_{u in {0,1}^7} G(u || w) * beta_u,   beta_u = K(1 << u),
//! i.e. a reinterpret-cast of each 128-bit chunk of G's index range:
//!
//! Packing convention (pinned; see `pack_bits`): for the global index idx of G,
//! the packing position is u = idx mod 128, taken from the low 7 bits LSB-first
//! (bit j of u is G's variable j), and the packed element index is w = idx / 128
//! (G's variables 7..l, LSB-first, variable 7 = LSB of w). Bit j of the u128
//! underlying P_G(w) is G[128*w + j].
//!
//! Claim reduced: Ghat(r) = v for r in K^l  ==>  P_G(rho) = v* proven by the
//! large-field eval argument (§4, owned elsewhere).
//!
//! Protocol (dom PCS throughout; transcript is threaded in by the caller,
//! who is responsible for absorbing the statement (cm, r, v) first):
//!  1. P sends s_v = Ghat(v || r_high) for the 128 points v in {0,1}^7
//!     (r_high = r[7..l)); absorb. Computed by eq-folding the high variables of
//!     the lifted bit table.
//!  2. V checks v == sum_v eq(r[0..7), v) * s_v.
//!  3. V bit-decomposes s_v (s_{u,v} = bit u of s_v), transposes the 128x128 bit
//!     matrix and reads s_u = row u as K (s_u = sum_v s_{u,v} * beta_v).
//!     Honest identity: s_u = sum_w bit_u(eq(r_high, w)) * P_G(w).
//!  4. V draws alpha_u for u in [0,128). Sum-check (degree 2, l' rounds):
//!         sum_{w in {0,1}^{l'}} g(w) * P_G(w) = sum_u alpha_u * s_u,
//!     with g(w) = sum_u alpha_u * bit_u(eq(r_high, w)) (byte-slice accumulated
//!     prover table).
//!  5. P sends v* = P_G(rho). V computes g(rho) = sum_u alpha_u * A^u(rho) with
//!     the transposition algorithm and checks g(rho) * v* == the last round
//!     polynomial at the last challenge. Output claim: (rho, v*) on P_G.
//!
//! Transposition algorithm (§6 step 5): maintain the 128x128 bit matrix
//! M = E_{0,0} whose row u will hold the bits of A^u(rho); per round i,
//!     M <- M + colscale(M, r_{7+i}) + rowscale(M, rho_i),
//! where rowscale multiplies each row (read as a K element) by the scalar and
//! colscale does the same per column via transpose/multiply/transpose-back;
//! then A^u(rho) = row u of M as K. NOTE (divergence from the doc's prose,
//! recorded in pages/magnetar-rust/pcs/questions-w2.md): with the row readout,
//! the colscale scalar is the ring point r_{7+i} and the rowscale scalar is the
//! sum-check challenge rho_i — the §6 line swaps the two labels. The pinned
//! ground truth is the identity A^u(rho) = sum_w eq(rho, w) * bit_u(eq(r_high, w)),
//! tested against the naive sum in `transposition_matches_naive`.
//!
//! Determinism: purely sequential, fixed order everywhere.

use mfield::K;
use mhash::{dom, Transcript};
use mpoly::eq_table;

pub const PACK_VARS: usize = 7;
pub const PACK_SIZE: usize = 1 << PACK_VARS; // 128

// ---------------- packing ----------------

/// Pack a bit table (one byte per bit) into K elements: P_G(w) has bit j equal to
/// `bits[128*w + j]`. Equivalently each 16 LE bytes of the chunk reinterpreted
/// as a u128. `bits.len()` must be a positive multiple of 128. Elements pack
/// independently (parallel over fixed chunks; byte-identical).
pub fn pack_bits(bits: &[u8]) -> Vec<K> {
    assert!(
        !bits.is_empty() && bits.len() % PACK_SIZE == 0,
        "bit table length must be a positive multiple of 128"
    );
    let mut out = vec![K::ZERO; bits.len() / PACK_SIZE];
    let src = bits;
    crate::commit::for_each_chunk_mut_parallel_min(&mut out, 2, |start, end, dst| {
        for (w, slot) in (start..end).zip(dst.iter_mut()) {
            let base = w * PACK_SIZE;
            let mut buf = [0u8; 16];
            for (b, slot_b) in buf.iter_mut().enumerate() {
                let mut byte = 0u8;
                for i in 0..8 {
                    if src[base + 8 * b + i] & 1 == 1 {
                        byte |= 1 << i;
                    }
                }
                *slot_b = byte;
            }
            *slot = K(u128::from_le_bytes(buf));
        }
    });
    out
}

/// Inverse of `pack_bits`.
pub fn unpack_bits(packed: &[K]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packed.len() * PACK_SIZE);
    for k in packed {
        for j in 0..128 {
            out.push(((k.0 >> j) & 1) as u8);
        }
    }
    out
}

/// Lift a bit table to K (each bit as a K element). Parallel over fixed
/// chunks (disjoint writes, elementwise — deterministic).
pub(crate) fn lift_bits(bits: &[u8]) -> Vec<K> {
    let mut out = vec![K::ZERO; bits.len()];
    let src = bits;
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (o, &b) in dst.iter_mut().zip(src[start..end].iter()) {
            *o = K((b & 1) as u128);
        }
    });
    out
}

/// Remove variable `j` of an LSB-first table by binding it at `r` (general form
/// of mpoly::mle_bind for j > 0). Halves the length.
pub(crate) fn bind_var(table: &mut Vec<K>, j: usize, r: K) {
    let n = table.len();
    assert!(n.is_power_of_two() && n >= (1usize << (j + 1)) && j < 63);
    let low_mask = (1usize << j) - 1;
    for out in 0..n / 2 {
        let low = out & low_mask;
        let hi = out >> j;
        let a = low | (hi << (j + 1));
        let b = a | (1 << j);
        let va = table[a];
        let vb = table[b];
        table[out] = va + (vb + va).mul(r);
    }
    table.truncate(n / 2);
}

/// Parallel bind of variable j into a fresh half-size vector (buffer version
/// of `bind_var`; disjoint writes — deterministic).
pub(crate) fn bind_var_buf(table: &[K], j: usize, r: K) -> Vec<K> {
    let n = table.len();
    assert!(n.is_power_of_two() && n >= (1usize << (j + 1)) && j < 63);
    let low_mask = (1usize << j) - 1;
    let mut out = vec![K::ZERO; n / 2];
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (o, slot) in (start..end).zip(dst.iter_mut()) {
            let low = o & low_mask;
            let hi = o >> j;
            let a = low | (hi << (j + 1));
            let b = a | (1 << j);
            let va = table[a];
            let vb = table[b];
            *slot = va + (vb + va).mul(r);
        }
    });
    out
}

// ---------------- shared degree-2 sum-check helpers ----------------

/// Round polynomial of sum_x a(x)*b(x) over the current first variable:
/// coefficients (c0, c1, c2) of the univariate in X (values at X = 0, 1, 2).
/// Chunks run in parallel; partial sums combine by field addition, which is
/// XOR (order-free), so the result is identical for any thread count.
pub(crate) fn round_poly2(a: &[K], b: &[K]) -> [K; 3] {
    use std::sync::Mutex;
    assert_eq!(a.len(), b.len());
    assert!(a.len() % 2 == 0 && !a.is_empty());
    let acc = Mutex::new([K::ZERO, K::ZERO, K::ZERO]);
    crate::commit::for_each_chunk_parallel(a.len() / 2, |start, end| {
        let mut c = [K::ZERO, K::ZERO, K::ZERO];
        let mut i = 2 * start;
        while i < 2 * end {
            let a0 = a[i];
            let a1 = a[i + 1];
            let b0 = b[i];
            let b1 = b[i + 1];
            // 3 products per pair: c0 = sum a0b0, c2 = sum (a0+a1)(b0+b1),
            // and c1 = c0 + c2 + sum a1b1 (expand both sides in char 2).
            c[0] = c[0] + a0.mul(b0);
            c[2] = c[2] + (a1 + a0).mul(b1 + b0);
            c[1] = c[1] + a1.mul(b1);
            i += 2;
        }
        c[1] = c[1] + c[0] + c[2];
        let mut g = acc.lock().expect("round_poly2 lock");
        g[0] = g[0] + c[0];
        g[1] = g[1] + c[1];
        g[2] = g[2] + c[2];
    });
    acc.into_inner().expect("round_poly2 lock")
}

/// Evaluate the degree-2 round polynomial at `x`.
pub(crate) fn poly2_eval(c: &[K; 3], x: K) -> K {
    c[0] + c[1].mul(x) + c[2].mul(x).mul(x)
}

/// Parallel bind of variable 0 (out[j] = a + (b - a)*r over pair (2j, 2j+1))
/// into `dst` (len src/2). Disjoint writes; identical for any thread count.
pub(crate) fn mle_bind_into(src: &[K], dst: &mut [K], r: K) {
    assert_eq!(src.len() % 2, 0);
    assert_eq!(dst.len(), src.len() / 2);
    crate::commit::for_each_chunk_mut_parallel(dst, |start, end, out| {
        for (j, slot) in (start..end).zip(out.iter_mut()) {
            let va = src[2 * j];
            let vb = src[2 * j + 1];
            *slot = va + (vb + va).mul(r);
        }
    });
}

/// Run the full degree-2 sum-check of sum a(x)*b(x) = (implicit claim) binding
/// both tables variable 0 first; returns (round messages, challenges).
/// Absorbs each message before drawing its challenge. Round polynomials and
/// binds run over parallel fixed chunks (XOR-order-free, deterministic).
pub(crate) fn sumcheck2_prove(
    t: &mut Transcript,
    dom_tag: u32,
    a: &mut Vec<K>,
    b: &mut Vec<K>,
) -> (Vec<[K; 3]>, Vec<K>) {
    assert_eq!(a.len(), b.len());
    assert!(a.len().is_power_of_two());
    let nrounds = a.len().trailing_zeros() as usize;
    let mut msgs = Vec::with_capacity(nrounds);
    let mut chals = Vec::with_capacity(nrounds);
    for _ in 0..nrounds {
        let c = round_poly2(a, b);
        t.absorb_fields(dom_tag, &c);
        let r = t.challenge_field(dom_tag);
        let mut na = vec![K::ZERO; a.len() / 2];
        let mut nb = vec![K::ZERO; b.len() / 2];
        mle_bind_into(a, &mut na, r);
        mle_bind_into(b, &mut nb, r);
        *a = na;
        *b = nb;
        msgs.push(c);
        chals.push(r);
    }
    (msgs, chals)
}

/// Round polynomial of sum a(x)*b(x) when a is {0,1}-valued, given as bits:
/// multiplication by 0/1 is a masked XOR (branchless), so round 0 needs no
/// field multiplications at all. Same values as `round_poly2` on the lifted
/// table (products with 0/1 are exact).
pub(crate) fn round_poly2_bit0(bits: &[u8], b: &[K]) -> [K; 3] {
    use std::sync::Mutex;
    assert_eq!(bits.len(), b.len());
    assert!(b.len() % 2 == 0 && b.len() >= 2);
    let acc = Mutex::new([K::ZERO, K::ZERO, K::ZERO]);
    crate::commit::for_each_chunk_parallel(bits.len() / 2, |start, end| {
        let mut c = [K::ZERO, K::ZERO, K::ZERO];
        let mut i = 2 * start;
        while i < 2 * end {
            let a0 = (bits[i] & 1) as u128;
            let a1 = (bits[i + 1] & 1) as u128;
            let b0 = b[i].0;
            let b1 = b[i + 1].0;
            let m0 = 0u128.wrapping_sub(a0);
            let m1 = 0u128.wrapping_sub(a1);
            let md = 0u128.wrapping_sub(a0 ^ a1);
            // c0 += a0*b0; c2 += (a0+a1)*(b0+b1); c1 += a1*b1 (see round_poly2)
            c[0].0 ^= m0 & b0;
            c[2].0 ^= md & (b0 ^ b1);
            c[1].0 ^= m1 & b1;
            i += 2;
        }
        c[1] = c[1] + c[0] + c[2];
        let mut g = acc.lock().expect("round_poly2_bit0 lock");
        g[0] = g[0] + c[0];
        g[1] = g[1] + c[1];
        g[2] = g[2] + c[2];
    });
    acc.into_inner().expect("round_poly2_bit0 lock")
}

/// Bind variable 0 of a {0,1}-valued table given as bits: out[j] =
/// a0 + (a1+a0)*r with (a1+a0) in {0,1} — masked XOR, no field multiplication.
/// Identical values to binding the lifted table.
pub(crate) fn bind_bits0(bits: &[u8], r: K) -> Vec<K> {
    assert!(bits.len() % 2 == 0 && !bits.is_empty());
    let mut out = vec![K::ZERO; bits.len() / 2];
    let rr = r.0;
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (j, slot) in (start..end).zip(dst.iter_mut()) {
            let a0 = (bits[2 * j] & 1) as u128;
            let da = a0 ^ (bits[2 * j + 1] & 1) as u128;
            slot.0 = a0 ^ (0u128.wrapping_sub(da) & rr);
        }
    });
    out
}

/// Degree-2 sum-check of sum a(x)*b(x) where a starts as the {0,1} table
/// `a_bits` (no lift needed): round 0 runs mask-based, later rounds the
/// K-valued path. Returns (round messages, challenges, a[0] at the end).
pub(crate) fn sumcheck2_prove_bits_a(
    t: &mut Transcript,
    dom_tag: u32,
    a_bits: &[u8],
    b: &mut Vec<K>,
) -> (Vec<[K; 3]>, Vec<K>, K) {
    assert_eq!(a_bits.len(), b.len());
    assert!(b.len().is_power_of_two() && b.len() >= 2);
    let mut msgs = Vec::with_capacity(b.len().trailing_zeros() as usize);
    let mut chals = Vec::with_capacity(b.len().trailing_zeros() as usize);
    let c = round_poly2_bit0(a_bits, b);
    t.absorb_fields(dom_tag, &c);
    let r = t.challenge_field(dom_tag);
    msgs.push(c);
    chals.push(r);
    let mut a = bind_bits0(a_bits, r);
    let mut nb = vec![K::ZERO; b.len() / 2];
    mle_bind_into(b, &mut nb, r);
    *b = nb;
    while a.len() > 1 {
        let c = round_poly2(&a, b);
        t.absorb_fields(dom_tag, &c);
        let r = t.challenge_field(dom_tag);
        let mut na = vec![K::ZERO; a.len() / 2];
        let mut nb = vec![K::ZERO; b.len() / 2];
        mle_bind_into(&a, &mut na, r);
        mle_bind_into(b, &mut nb, r);
        a = na;
        *b = nb;
        msgs.push(c);
        chals.push(r);
    }
    debug_assert_eq!(a.len(), 1);
    (msgs, chals, a[0])
}

// ---------------- proof ----------------

/// Ring-switch proof: the 128 s_v values, the l' sum-check round messages
/// (3 coefficients each) and the final v* = P_G(rho).
#[derive(Clone, Debug, PartialEq)]
pub struct RingSwitchProof {
    pub s: [K; PACK_SIZE],
    pub rounds: Vec<[K; 3]>,
    pub final_value: K,
}

impl RingSwitchProof {
    /// Canonical serialization: s || rounds || final, 16 LE bytes per K.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PACK_SIZE * 16 + self.rounds.len() * 48 + 16);
        for k in &self.s {
            out.extend_from_slice(&k.canonical_bytes());
        }
        for c in &self.rounds {
            for k in c {
                out.extend_from_slice(&k.canonical_bytes());
            }
        }
        out.extend_from_slice(&self.final_value.canonical_bytes());
        out
    }

    /// Parse `to_bytes` output; `None` on malformed length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let head = PACK_SIZE * 16;
        if bytes.len() < head + 16 {
            return None;
        }
        let rest = bytes.len() - head - 16;
        if rest % 48 != 0 {
            return None;
        }
        let nrounds = rest / 48;
        let mut pos = 0usize;
        let mut s = [K::ZERO; PACK_SIZE];
        for k in &mut s {
            *k = K::from_canonical_bytes(bytes[pos..pos + 16].try_into().ok()?);
            pos += 16;
        }
        let mut rounds = Vec::with_capacity(nrounds);
        for _ in 0..nrounds {
            let mut c = [K::ZERO; 3];
            for k in &mut c {
                *k = K::from_canonical_bytes(bytes[pos..pos + 16].try_into().ok()?);
                pos += 16;
            }
            rounds.push(c);
        }
        let final_value = K::from_canonical_bytes(bytes[pos..pos + 16].try_into().ok()?);
        Some(RingSwitchProof { s, rounds, final_value })
    }
}

/// Bind variable j of a {0,1}-valued table given as bits, using the mask
/// trick (no field multiplications, no lift): out[o] =
/// bit(a) + (bit(a)^bit(b)) * r with the delta in {0,1}. Same values as
/// binding the lifted table.
pub(crate) fn bind_var_bits0(bits: &[u8], j: usize, r: K) -> Vec<K> {
    let n = bits.len();
    assert!(n.is_power_of_two() && n >= (1usize << (j + 1)) && j < 63);
    let low_mask = (1usize << j) - 1;
    let rr = r.0;
    let mut out = vec![K::ZERO; n / 2];
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (o, slot) in (start..end).zip(dst.iter_mut()) {
            let low = o & low_mask;
            let hi = o >> j;
            let a = low | (hi << (j + 1));
            let b = a | (1 << j);
            let va = (bits[a] & 1) as u128;
            let da = va ^ (bits[b] & 1) as u128;
            slot.0 = va ^ (0u128.wrapping_sub(da) & rr);
        }
    });
    out
}

/// s_v = Ghat(v || r_high) for all 128 v, by folding the high variables of the
/// bit table at r_high (variables 7..l bound in order). The first (largest)
/// fold runs mask-based straight off the bits; the rest bind the K-valued
/// table. Values are identical to folding the lifted table.
fn s_vector(g_bits: &[u8], r: &[K]) -> [K; PACK_SIZE] {
    let l = r.len();
    assert!(l >= PACK_VARS, "nothing to fold below the packing variables");
    if l == PACK_VARS {
        let mut out = [K::ZERO; PACK_SIZE];
        for (o, &b) in out.iter_mut().zip(g_bits.iter()) {
            o.0 = (b & 1) as u128;
        }
        return out;
    }
    let mut tbl = bind_var_bits0(g_bits, PACK_VARS, r[PACK_VARS]);
    for k in PACK_VARS + 1..l {
        tbl = bind_var_buf(&tbl, PACK_VARS, r[k]);
    }
    let mut out = [K::ZERO; PACK_SIZE];
    out.copy_from_slice(&tbl);
    out
}

/// Prover's g table: g(w) = sum_u alpha_u * bit_u(eq(r_high, w)), computed from
/// the eq table by byte-slice accumulation.
fn g_table(alpha: &[K; PACK_SIZE], r_high: &[K]) -> Vec<K> {
    let e = eq_table(r_high);
    // lut[j][b] = sum of alpha[8j + i] over the set bits i of byte value b
    let mut lut = [[K::ZERO; 256]; 16];
    for j in 0..16 {
        for b in 1..256usize {
            let bit = b.trailing_zeros() as usize;
            lut[j][b] = lut[j][b ^ (1 << bit)] + alpha[8 * j + bit];
        }
    }
    e.iter()
        .map(|ew| {
            let bytes = ew.canonical_bytes();
            let mut acc = K::ZERO;
            for j in 0..16 {
                acc = acc + lut[j][bytes[j] as usize];
            }
            acc
        })
        .collect()
}

/// Transpose a 128x128 bit matrix stored as 128 rows of u128.
pub fn transpose_bits(m: &[u128; 128]) -> [u128; 128] {
    let mut out = [0u128; 128];
    for (u, row) in m.iter().enumerate() {
        let mut x = *row;
        while x != 0 {
            let t = x.trailing_zeros() as usize;
            out[t] |= 1u128 << u;
            x &= x - 1;
        }
    }
    out
}

/// Multiply every row (read as a K element) by the scalar.
fn rowscale_bits(m: &[u128; 128], s: K) -> [u128; 128] {
    let mut out = [0u128; 128];
    for u in 0..128 {
        out[u] = K(m[u]).mul(s).0;
    }
    out
}

/// Multiply every column (read as a K element) by the scalar:
/// transpose, rowscale, transpose back.
fn colscale_bits(m: &[u128; 128], s: K) -> [u128; 128] {
    let t = transpose_bits(m);
    let t2 = rowscale_bits(&t, s);
    transpose_bits(&t2)
}

/// The transposition algorithm: A^u(rho) for all u in [0,128), where
/// A^u(rho) = sum_w eq(rho, w) * bit_u(eq(r_high, w)).
/// Maintains M = E_{0,0}; per round i: M ^= colscale(M, r_high[i]) ^ rowscale(M, rho[i]);
/// A^u = row u of M as K.
pub fn a_rows_transposition(rho: &[K], r_high: &[K]) -> [K; PACK_SIZE] {
    assert_eq!(rho.len(), r_high.len());
    let mut m = [0u128; 128];
    m[0] = 1; // E_{0,0}
    for i in 0..rho.len() {
        let cs = colscale_bits(&m, r_high[i]);
        let rs = rowscale_bits(&m, rho[i]);
        for u in 0..128 {
            m[u] ^= cs[u] ^ rs[u];
        }
    }
    let mut out = [K::ZERO; PACK_SIZE];
    for u in 0..128 {
        out[u] = K(m[u]);
    }
    out
}

/// Naive reference: A^u(rho) = sum_w eq(rho, w) * bit_u(eq(r_high, w)) directly.
pub fn a_rows_naive(rho: &[K], r_high: &[K]) -> [K; PACK_SIZE] {
    let e = eq_table(r_high);
    let eqr = eq_table(rho);
    let mut out = [K::ZERO; PACK_SIZE];
    for w in 0..e.len() {
        let coeff = eqr[w];
        if coeff.is_zero() {
            continue;
        }
        let mut x = e[w].0;
        while x != 0 {
            let u = x.trailing_zeros() as usize;
            out[u] = out[u] + coeff;
            x &= x - 1;
        }
    }
    out
}

/// Prover side. `g_bits` is the full bit table of G (len 2^l), (r, v) the claim
/// Ghat(r) = v (v only used for a debug consistency check). Continues `transcript`.
pub fn prove_ringswitch(
    transcript: &mut Transcript,
    g_bits: &[u8],
    r: &[K],
    v: K,
) -> RingSwitchProof {
    let l = r.len();
    assert!(l >= PACK_VARS + 1, "ringswitch needs l >= 8 (l' >= 1)");
    assert_eq!(g_bits.len(), 1usize << l, "bit table length must be 2^l");
    let lp = l - PACK_VARS;

    let s = s_vector(g_bits, r);
    #[cfg(debug_assertions)]
    {
        let eq_low = eq_table(&r[..PACK_VARS]);
        let mut acc = K::ZERO;
        for j in 0..PACK_SIZE {
            acc = acc + eq_low[j].mul(s[j]);
        }
        debug_assert_eq!(acc, v, "prover: claim v inconsistent with Ghat(r)");
    }

    transcript.absorb_fields(dom::PCS, &s);

    let mut alpha = [K::ZERO; PACK_SIZE];
    for u in 0..PACK_SIZE {
        alpha[u] = transcript.challenge_field(dom::PCS);
    }

    let mut pg = pack_bits(g_bits); // P_G over w (len 2^lp)
    let mut gtab = g_table(&alpha, &r[PACK_VARS..]);
    let (rounds, rho) = sumcheck2_prove(transcript, dom::PCS, &mut pg, &mut gtab);
    debug_assert_eq!(rounds.len(), lp);

    let final_value = pg[0]; // P_G(rho)
    transcript.absorb_field(dom::PCS, final_value);

    LAST_RHO.with(|c| *c.borrow_mut() = Some(rho));
    RingSwitchProof { s, rounds, final_value }
}

thread_local! {
    /// Ring-switch challenges of the most recent prover run on this thread.
    /// Protocol assembly should prefer [`prove_ringswitch_with_rho`].
    static LAST_RHO: std::cell::RefCell<Option<Vec<K>>> = const { std::cell::RefCell::new(None) };
}

/// Prover side that also returns rho (the sum-check challenges), so the caller
/// can continue the pipeline (the PCS evaluation argument opens P_G at rho).
/// Transcript-identical to [`prove_ringswitch`].
pub fn prove_ringswitch_with_rho(
    transcript: &mut Transcript,
    g_bits: &[u8],
    r: &[K],
    v: K,
) -> (RingSwitchProof, Vec<K>) {
    let proof = prove_ringswitch(transcript, g_bits, r, v);
    let rho = LAST_RHO.with(|c| c.borrow().clone()).expect("rho recorded");
    (proof, rho)
}

/// Verifier side. Returns (rho, v*): the output claim P_G(rho) = v* for the
/// caller to hand to the large-field eval argument. Continues `transcript`.
pub fn check_ringswitch(
    transcript: &mut Transcript,
    r: &[K],
    v: K,
    proof: &RingSwitchProof,
) -> Result<(Vec<K>, K), String> {
    let l = r.len();
    if l < PACK_VARS + 1 {
        return Err(format!("ringswitch: need l >= 8, got {l}"));
    }
    let lp = l - PACK_VARS;
    if proof.rounds.len() != lp {
        return Err(format!(
            "ringswitch: expected {lp} round messages, got {}",
            proof.rounds.len()
        ));
    }

    // step 2: eq check over the low 7 coordinates
    let eq_low = eq_table(&r[..PACK_VARS]);
    let mut acc = K::ZERO;
    for j in 0..PACK_SIZE {
        acc = acc + eq_low[j].mul(proof.s[j]);
    }
    if acc != v {
        return Err("ringswitch: eq check failed (s inconsistent with claimed v)".into());
    }

    transcript.absorb_fields(dom::PCS, &proof.s);
    let mut alpha = [K::ZERO; PACK_SIZE];
    for u in 0..PACK_SIZE {
        alpha[u] = transcript.challenge_field(dom::PCS);
    }

    // step 3: bit-decompose + transpose -> s_u (row u of the transposed bit
    // matrix, read as K in the packing basis)
    let mut s_bits = [0u128; PACK_SIZE]; // bit v of s_bits[u] = bit u of s_v
    for vbit in 0..PACK_SIZE {
        let mut x = proof.s[vbit].0;
        while x != 0 {
            let u = x.trailing_zeros() as usize;
            s_bits[u] |= 1u128 << vbit;
            x &= x - 1;
        }
    }

    // sum-check claim: sum_u alpha_u * s_u
    let mut claim = K::ZERO;
    for u in 0..PACK_SIZE {
        claim = claim + alpha[u].mul(K(s_bits[u]));
    }

    let mut rho = Vec::with_capacity(lp);
    for (i, cmsg) in proof.rounds.iter().enumerate() {
        transcript.absorb_fields(dom::PCS, cmsg);
        // p(0) + p(1) == running claim (char 2: c1 + c2)
        if cmsg[1] + cmsg[2] != claim {
            return Err(format!("ringswitch: round {i} sum check failed"));
        }
        let ri = transcript.challenge_field(dom::PCS);
        rho.push(ri);
        claim = poly2_eval(cmsg, ri);
    }

    transcript.absorb_field(dom::PCS, proof.final_value);

    // step 5: g(rho) via the transposition algorithm; terminal check
    let a = a_rows_transposition(&rho, &r[PACK_VARS..]);
    let mut g_rho = K::ZERO;
    for u in 0..PACK_SIZE {
        g_rho = g_rho + alpha[u].mul(a[u]);
    }
    if g_rho.mul(proof.final_value) != claim {
        return Err("ringswitch: final check failed".into());
    }
    Ok((rho, proof.final_value))
}

#[cfg(test)]
mod tests {
    use mpoly::mle_eval;
    use super::*;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        let lo = splitmix(s) as u128;
        let hi = splitmix(s) as u128;
        K((hi << 64) | lo)
    }

    fn rand_bits(s: &mut u64, n: usize) -> Vec<u8> {
        (0..n).map(|_| (splitmix(s) & 1) as u8).collect()
    }

    /// (a) Completeness at l = 10, 12, 14, 50 random instances each: prove+verify
    /// passes and (rho, v*) is consistent with direct MLE evaluation of the
    /// packed table at rho.
    #[test]
    fn ringswitch_completeness() {
        for &l in &[10usize, 12, 14] {
            let lp = l - PACK_VARS;
            for inst in 0..50u64 {
                let mut s = (l as u64).wrapping_mul(100_003) ^ inst.wrapping_mul(7919) ^ 0x5eed;
                let g_bits = rand_bits(&mut s, 1usize << l);
                let r: Vec<K> = (0..l).map(|_| rand_k(&mut s)).collect();
                let v = mle_eval(&lift_bits(&g_bits), &r);

                let mut tp = Transcript::new("ringswitch-test");
                let proof = prove_ringswitch(&mut tp, &g_bits, &r, v);
                let mut tv = Transcript::new("ringswitch-test");
                let (rho, vstar) = check_ringswitch(&mut tv, &r, v, &proof)
                    .unwrap_or_else(|e| panic!("verify failed l={l} inst={inst}: {e}"));
                assert_eq!(rho.len(), lp, "l={l} inst={inst}");
                assert_eq!(
                    vstar,
                    mle_eval(&pack_bits(&g_bits), &rho),
                    "v* == P_G(rho) directly, l={l} inst={inst}"
                );
            }
        }
    }

    /// (b) The critical derivation test: the transposition-algorithm matrix
    /// recurrence equals the naive direct sum, for random points and sizes.
    #[test]
    fn transposition_matches_naive() {
        let mut s = 0xC0FFEEu64;
        for lp in 1..=8usize {
            for _ in 0..8 {
                let rho: Vec<K> = (0..lp).map(|_| rand_k(&mut s)).collect();
                let r_high: Vec<K> = (0..lp).map(|_| rand_k(&mut s)).collect();
                let fast = a_rows_transposition(&rho, &r_high);
                let naive = a_rows_naive(&rho, &r_high);
                assert_eq!(fast, naive, "lp={lp}");
                // every row must be exercised: rows are compared elementwise above
            }
        }
    }

    /// The §6 derivation-note identity: honest s_u = sum_w bit_u(eq(r_high,w)) * P_G(w),
    /// where s_u is row u of the transposed bit matrix of the s_v vector.
    #[test]
    fn s_u_identity() {
        let mut s = 0x1234_5678_9abc_u64;
        for &l in &[9usize, 11] {
            let lp = l - PACK_VARS;
            let g_bits = rand_bits(&mut s, 1usize << l);
            let r: Vec<K> = (0..l).map(|_| rand_k(&mut s)).collect();

            let sv = s_vector(&g_bits, &r);
            // transpose bits exactly as the verifier does
            let mut s_bits = [0u128; PACK_SIZE];
            for vbit in 0..PACK_SIZE {
                let mut x = sv[vbit].0;
                while x != 0 {
                    let u = x.trailing_zeros() as usize;
                    s_bits[u] |= 1u128 << vbit;
                    x &= x - 1;
                }
            }
            let pg = pack_bits(&g_bits);
            let e = eq_table(&r[PACK_VARS..]);
            for u in 0..PACK_SIZE {
                let mut rhs = K::ZERO;
                for w in 0..(1usize << lp) {
                    if (e[w].0 >> u) & 1 == 1 {
                        rhs = rhs + pg[w];
                    }
                }
                assert_eq!(K(s_bits[u]), rhs, "l={l} u={u}");
            }
        }
    }

    /// (c) Soundness probes at l = 10: sweep every byte of a serialized proof,
    /// flipping one bit; every tampered proof must be rejected.
    #[test]
    fn tamper_every_byte_rejected() {
        let l = 10usize;
        let mut s = 0xfeed_beef_cafeu64;
        let g_bits = rand_bits(&mut s, 1usize << l);
        let r: Vec<K> = (0..l).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&lift_bits(&g_bits), &r);

        let mut tp = Transcript::new("ringswitch-test");
        let proof = prove_ringswitch(&mut tp, &g_bits, &r, v);
        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), PACK_SIZE * 16 + (l - PACK_VARS) * 48 + 16);

        // tamper v directly
        let mut tv = Transcript::new("ringswitch-test");
        assert!(check_ringswitch(&mut tv, &r, v + K::ONE, &proof).is_err());

        // sweep every byte of the serialized proof
        for i in 0..bytes.len() {
            let mut b2 = bytes.clone();
            b2[i] ^= 0x01;
            let bad = RingSwitchProof::from_bytes(&b2)
                .unwrap_or_else(|| panic!("parse failed at byte {i}"));
            let mut tv = Transcript::new("ringswitch-test");
            assert!(
                check_ringswitch(&mut tv, &r, v, &bad).is_err(),
                "tampered byte {i} accepted"
            );
        }

        // wrong round-message count is rejected
        let mut trunc = proof.clone();
        trunc.rounds.pop();
        let mut tv = Transcript::new("ringswitch-test");
        assert!(check_ringswitch(&mut tv, &r, v, &trunc).is_err());
    }

    /// (d) Packing convention: pack then unpack round-trips, and P_G(w) bits are
    /// exactly G bits at positions [128w, 128w + 128).
    #[test]
    fn packing_roundtrip_and_convention() {
        let mut s = 7u64;
        for &n in &[1usize, 3, 8] {
            let bits = rand_bits(&mut s, 128 * n);
            let packed = pack_bits(&bits);
            assert_eq!(packed.len(), n);
            assert_eq!(unpack_bits(&packed), bits, "round trip n={n}");
            for w in 0..n {
                let mut want = 0u128;
                for j in 0..128 {
                    if bits[128 * w + j] & 1 == 1 {
                        want |= 1u128 << j;
                    }
                }
                assert_eq!(packed[w].0, want, "P_G({w}) bit convention");
            }
        }
    }

    /// Determinism: identical inputs produce byte-identical proofs (the layers
    /// are purely sequential with fixed order; this pins it).
    #[test]
    fn proofs_are_deterministic() {
        let l = 10usize;
        let mut s = 0xd00d_cafeu64;
        let g_bits = rand_bits(&mut s, 1usize << l);
        let r: Vec<K> = (0..l).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&lift_bits(&g_bits), &r);
        let mut p1 = Transcript::new("ringswitch-test");
        let mut p2 = Transcript::new("ringswitch-test");
        let a = prove_ringswitch(&mut p1, &g_bits, &r, v);
        let b = prove_ringswitch(&mut p2, &g_bits, &r, v);
        assert_eq!(a, b);
        assert_eq!(a.to_bytes(), b.to_bytes());
    }
}
