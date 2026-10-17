# Core crate API contracts (v1, core-lead owned)

This file pins the EXACT public signatures every core crate must compile against, so
mfield/mhash/mpoly/msumcheck/mspartan/mprove can be built in parallel and integration
is a merge. Divergence from ARCHITECTURE.md is noted with [DIV-note] and logged in
Knowledge questions. Table layout convention (binding everywhere):

- An evaluation table `t: Vec<K>` of length `2^v` represents a multilinear polynomial
  in v variables. Variable 0 is the LEAST significant bit of the index.
- Binding variable 0: `t'[i] = t[2i] * (1 - r) + t[2i+1] * r`, result length halves.
- Sum-check rounds proceed variable 0 (LSB) first.

## mfield

```rust
pub const POLY: u128 = 0x87; // x^128 + x^7 + x^2 + x + 1 reduction constant

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct K(pub u128);

impl K {
    pub const ZERO: K = K(0);
    pub const ONE: K = K(1);
    pub fn from_bool(b: bool) -> K;
    pub fn from_u64(x: u64) -> K;            // canonical subfield embedding (coords >= 64 zero)
    pub fn to_bits(self) -> [u8; 128];       // bit j = coordinate j
    pub fn from_bits(bits: &[u8; 128]) -> K;
    pub fn mul(self, o: K) -> K;             // CLMUL fast path, portable fallback
    pub fn square(self) -> K;
    pub fn add(self, o: K) -> K;             // xor
    pub fn inv(self) -> K;                   // panics on zero (debug_assert) — never called on 0 in protocol
    pub fn try_inv(self) -> Option<K>;
    pub fn frob(self, k: u32) -> K;          // x -> x^(2^k), 0 <= k < 128 (GF(2)-linear map)
    pub fn pow_bits(self, e: u128) -> K;     // square-and-multiply, exponent as bits
    pub fn canonical_bytes(self) -> [u8; 16]; // LE
    pub fn from_canonical_bytes(b: [u8; 16]) -> K;
    pub fn is_zero(self) -> bool;
    // arithmetic ops impl + Debug (hex) + Display
}
pub fn clmul_available() -> bool;            // runtime CPU detection, used by tests/benches
```

Packing basis: bit j of the u128 IS coordinate beta_j (the "public packing basis");
the tower is constructed so the composition equals the polynomial basis of the GCM
pentanomial. A naive quadratic-extension tower implementation lives behind
`#[cfg(test)]` in `mfield/src/naive.rs` and cross-checks mul/add/inv/Frobenius on
random elements. GF(2^256) door: `mfield/src/tower256.md` documents the next tower
step (comment/doc only in M1; code optional later).

## mhash

```rust
pub fn sha256(data: &[u8]) -> [u8; 32];            // portable + sha_ni path
pub struct Sha256 { /* incremental */ }
impl Sha256 { pub fn new() -> Self; pub fn update(&mut self, &[u8]); pub fn finalize(self) -> [u8;32]; }

pub fn keccak_f1600(state: &mut [u64; 25]);
pub fn sha3_256(data: &[u8]) -> [u8; 32];
pub struct Shake256 { /* incremental XOF */ }
impl Shake256 { pub fn new() -> Self; pub fn absorb(&mut self, &[u8]); pub fn squeeze(&mut self, &mut [u8]); }

pub struct Merkle; // functions, not struct state
pub fn merkle_leaf(index: u64, value: &[u8]) -> [u8; 32];       // SHA-256(0x00 || u64be || value)
pub fn merkle_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32];     // SHA-256(0x01 || l || r)
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32];            // duplicate-last when odd
pub fn merkle_open(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]>; // sibling path
pub fn merkle_verify(root: &[u8; 32], index: usize, value: &[u8], path: &[[u8; 32]]) -> bool;

pub struct Transcript { /* SHA-256 chain state + counter */ }
impl Transcript {
    pub fn new(domain: &str) -> Self;   // domain-seeded: absorb(b"MAGNETAR-TS" || domain)
    pub fn absorb_u32(&mut self, dom: u32, v: u32);
    pub fn absorb_bytes(&mut self, dom: u32, &[u8]);
    pub fn absorb_field(&mut self, dom: u32, K);
    pub fn absorb_fields(&mut self, dom: u32, &[K]);
    pub fn challenge_field(&mut self, dom: u32) -> K;      // first 16 B of SHA-256("MAGNETAR-CHAL"||dom||state||u32be(counter))
    pub fn challenge_u32(&mut self, dom: u32, n: u32) -> u32; // rejection sampling on SHA-256 bytes
}
pub mod dom { pub const PROOF_INIT: u32 = ...; /* registry; assign per protocol step, list in dom.rs */ }
```

## mpoly

```rust
use mfield::K;
pub fn eq_table(r: &[K]) -> Vec<K>;              // len 2^r.len(), eq(r,x) over bool cube, var0=LSB
pub fn eq_eval(r: &[K], x: u64) -> K;            // eq(r, x) for bool x packed in u64 bits
pub fn eq_bind(table: &mut Vec<K>, r: K);        // fold eq table var0
pub fn mle_eval(table: &[K], point: &[K]) -> K;  // eval at arbitrary point (LSB-first)
pub fn mle_bind(table: &mut Vec<K>, r: K);       // in-place fold var0
pub fn mle_bind_all(table: &mut Vec<K>, point: &[K]);
pub fn fold_table(table: &[K], r: &[K]) -> K { let mut t = table.to_vec(); mle_bind_all(&mut t, r); t[0] }

// Linear-map tensor for A(r_row, y) sparse matrix MLE eval:
pub struct SparseMatrix { pub rows: usize, pub cols: usize, pub entries: Vec<(u32, u32, K)> } // sorted by (row,col)
impl SparseMatrix {
    pub fn zero(rows: usize, cols: usize) -> Self;
    pub fn add(&mut self, r: u32, c: u32, v: K);
    pub fn eval(&self, rrow: &[K], rcol: &[K]) -> K;   // sum over nnz of v * eq(rrow,row) * eq(rcol,col)
    pub fn eval_row_fold(&self, rrow: &[K]) -> Vec<K>; // folded column vector: vcol[c] = M(rrow, e_c)
}

pub struct VirtualClaim { pub poly: PolyId, pub point: Vec<K>, pub value: K }
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PolyId {
    Segment(u32),  // [DIV-note] marith::layout will map SegId -> u32; question logged
    Aux(u32),
    MosaicG(u32),
    Rom(u32),
    Ram0,
    Packed(u32),
}
```

## msumcheck

```rust
use mfield::K; use mhash::Transcript;

/// Proves sum_{b in {0,1}^v} SUM_j PROD_i f_{j,i}(b) = c.
/// Spartan outer is products [[Az,Bz,eq],[Cz,eq]]; inner is [[m_fold,z_fold]];
/// eq-batching is [[eq_combined, G]]. Every protocol sumcheck is this shape.
pub struct SumcheckBuilder { /* products of factor tables, all length 2^v */ }
impl SumcheckBuilder {
    pub fn new(products: Vec<Vec<Vec<K>>>) -> Self;
    pub fn total(&self) -> K;                    // claimed sum c
    pub fn num_rounds(&self) -> usize;           // log2(table len)
    pub fn max_degree(&self) -> usize;           // max factors in any product (<= 5 supported)
    /// Round polynomial coefficients [c_0..c_deg] of p(X) = SUM_b' SUM_j PROD_i f(...,X,...).
    /// deg <= max_degree; verifier needs c_0..c_deg (evaluable at 0..deg).
    pub fn round_polynomial(&mut self) -> Vec<K>;
    pub fn bind(&mut self, r: K);
    pub fn finish(self) -> Vec<Vec<K>>;          // per product, the single remaining factor claim
}

/// Verifier state machine driven round-by-round from the transcript.
pub struct SumcheckVerifier { pub claimed_sum: K, rounds_left: usize, pub challenges: Vec<K> }
impl SumcheckVerifier {
    pub fn new(claimed_sum: K, num_rounds: usize) -> Self;
    /// Checks degree <= max_deg and SUM_j c_j == running sum, samples r_i, updates.
    pub fn round(&mut self, ts: &mut Transcript, dom: u32, round_poly: &[K], max_deg: usize)
        -> Result<K, SumcheckError>;
    pub fn final_check(&self, rebuilt_final: K) -> Result<(), SumcheckError>;
}
pub enum SumcheckError { DegreeTooHigh, RoundSumMismatch, FinalMismatch, BadShape }

/// Deterministic parallel fold helpers (fixed chunk order; identical output
/// single-thread vs multi-thread by construction).
pub fn par_for(len: usize, threads: usize, f: impl Fn(usize) + Sync);
pub fn par_bind_chunks(tables: &mut [&mut [K]], r: K, threads: usize);
```

Prove/verify drivers used by mspartan/mprove compose these primitives directly against
a `Transcript` so transcript order is explicit at the protocol layer.

## mspartan (M2 target; start types + Spartan base reduction now)

```rust
pub struct R1cs { pub a: SparseMatrix, pub b: SparseMatrix, pub c: SparseMatrix,
                  pub log_m: usize, pub w_vars: usize, pub x_vars: usize } // z=(w,1,x), m=2^log_m
impl R1cs {
    /// check A z * B z = C z over K for dense z (test helper)
    pub fn sat(&self, w: &[K], x: &[K]) -> bool;
    /// Spartan outer sum-check: prove sum_x eq(tau,x) * (Az(x)*Bz(x)-Cz(x)) = 0
    /// via SumcheckBuilder over tables {A_z-folded, B_z-folded, C_z-folded} and eq.
    /// Outputs terminal values vA, vB, vC at point (rinst?,) rx.
    pub fn spartan_outer(&self, ts: &mut Transcript, z_tables: ...) -> ...;
}
pub struct SimdR1cs { pub base: R1cs, pub log_q: usize }
pub struct DualRelations { pub bin: SimdR1cs /* over F2 coefficients */, pub fld: SimdR1cs /* over K */ }

/// Virtual Spartan Construction 2 (paper §5.3): lockstep outer sum-checks sharing rinst,
/// six terminal values, alpha-batching, ONE inner sum-check, per-segment claims via
/// aligned-subcube identity W(rinst,rcol) = Σ_i eq(qi,bi) Wi(rinst,ri).
pub fn virtual_spartan(... layout: &SegmentLayout, ...) -> Vec<VirtualClaim>;

pub struct SegmentLayout { pub segments: Vec<Segment> } // column-space partition
pub struct Segment { pub id: PolyId, pub log_len: usize, pub suffix: u64 } // aligned suffix bi
```

## mprove (owned by core lead; other leads code against wire.rs/keys.rs)

Wire + keys exactly per ARCHITECTURE.md §Wire formats. Claim ledger:

```rust
pub struct ClaimLedger { entries: Vec<LedgerEntry> }
pub struct LedgerEntry { pub claim: VirtualClaim, pub producer: Stage, pub consumer: Stage, pub discharged: bool }
pub enum Stage { VirtualSpartan, TwistRegs, TwistRam, TwistTape, RouterShift, RouterStore, Shout, Mosaic, Rom, Ram0 }
```
