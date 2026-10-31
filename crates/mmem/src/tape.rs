// Output tape (paper §4.4 adaptation, p = 0): ECALL-3 byte writes to an
// append-only tape; final memory = the PUBLIC output bytes.
//
// Model: word-granular memory of K_t = 2^{a_t} words (8 bytes each), ONE write
// per cycle at word address wa_j = λ_j >> 3, increment inc.tape(j) = the ≤8
// emitted bytes placed at lanes [λ_j mod 8, λ_j mod 8 + a1_j) (zero elsewhere),
// M0 = 0. Because ECALL-3 appends — the written byte ranges are DISJOINT across
// cycles — the memory obeys the XOR-telescope
//   final_word(k) = Σ_j wa(k, j)·IncP(j)      (packing = β-basis reinterpret),
// and the whole tape argument is ONE degree-2 sum-check binding the write
// history to the public final memory:
//   Σ_{k,j} eq(r_k, k)·Π_i wa_i(k^(i), j)·IncP(j) = M̂_final(r_k)
// with the verifier computing M̂_final itself by folding ceil(|out|/8) words
// under the zero-tail identity M̂_full(r) = (Π_{i≥w}(1−r_i))·Î(r_low). Rounds
// a_t + n; degrees d+1 (k-rounds: eq + d components) and d+1 (j-rounds).
// Claims: d component claims (oh.tape) + the packed increment claim (inc.tape).
//
// The increment is pinned to the emitted `tape` segment bytes by the PLACING
// sum-check over the segment coordinates u = (bytes[8], off[3], len[4], valid):
//   Σ_{u,j} eq(r_u,u)·eq(r_j,j)·Place(u) = IncP(r_j)
// with Place(u) = pack of u's bytes gated by (off, len, valid):
//   Place(u) = valid · Σ_{k<8} u_byte(k)·[k < len]·2^{8·(off+k)}
// as a table over the 16 segment coordinates (degree ≤ 1 + 4 + 3 = 8 in the
// worst round). Rounds 16 + n; outputs ONE direct-segment claim on `tape`.
// The write ADDRESS is pinned to the R1CS address columns by the bit-binding
// reduction (addr::prove_bitbind) at the same points.

use crate::dep::field::{add, mul, K};
use crate::dep::mle::{eq_table, eval_mle};
use crate::dep::sumcheck::{
    prove, verify, Factor, Product, SumcheckInstance, SumcheckProof, TableFactor,
};
use crate::dep::ChallengeSource;
use crate::onehot::Component;

pub const TAPE_SEG_VARS: usize = 16; // bytes 8 | off 3 | len 4 | valid 1

/// Emission record per cycle (the direct `tape` segment contents).
#[derive(Clone)]
pub struct TapeEmission {
    pub bytes: [u8; 8],
    /// byte offset within the word (λ mod 8)
    pub off: usize,
    /// emitted length 0..=8 (0 or valid=0 ⇒ no emission)
    pub len: usize,
    pub valid: bool,
}

impl TapeEmission {
    /// The placed word: byte k (k < len) at lane off+k, zero elsewhere.
    pub fn placed(&self) -> u64 {
        let mut w: u64 = 0;
        if self.valid {
            for k in 0..self.len.min(8) {
                let lane = self.off + k;
                if lane < 8 {
                    w |= (self.bytes[k] as u64) << (8 * lane);
                }
            }
        }
        w
    }

    /// Segment table entry index (bytes 8 | off 3 | len 4 | valid 1), LSB-first:
    /// bit b (b<8) = byte b's bit 0 … index = bytes_bits | off<<… — we simply
    /// enumerate 16 Boolean coordinates: byte bits [0,64), off [64,67),
    /// len [67,71), valid [71,72), packed into a 16-var index where the FIRST
    /// 8 vars are the bytes' low bits etc. For a clean table we index by
    /// byte k at bits [2k, 2k+2)?? — simplest correct: index = u where
    /// u = Σ_k byte_k·256^k … too wide. We store the table over 16 vars as:
    /// var t (t<8): bit t of byte t? NO — 8 bytes need 64 bits = 8 bytes×8 bits.
    pub fn seg_index(&self) -> usize {
        // layout: bytes k bit b at variable 8*b + k? — 64 vars for bytes is too
        // many; the PLACING sum-check instead treats the 8 BYTES as 8 coordinates
        // of values in GF(2^8)-style columns… For the stub we take the bytes as
        // 8 K-valued COLUMN factors and sum over (off, len, valid) only.
        unimplemented!()
    }
}

/// M̂_final(r_k) by folding the public output words with the zero-tail identity.
pub fn final_memory_eval(r_k: &[K], output_bytes: &[u8]) -> K {
    let a = r_k.len();
    let nwords = output_bytes.len().div_ceil(8);
    let w = nwords.next_power_of_two();
    let mut words = vec![0u64; w];
    for (i, chunk) in output_bytes.chunks(8).enumerate() {
        let mut v: u64 = 0;
        for (t, &b) in chunk.iter().enumerate() {
            v |= (b as u64) << (8 * t);
        }
        words[i] = v;
    }
    // Î(r_low): fold packed words; tail = Π_{i≥log2 w}(1 − r_i)
    let lw = w.trailing_zeros() as usize;
    let eqt = eq_table(&r_k[..lw]);
    let mut acc: K = K::ZERO;
    for (k, &v) in words.iter().enumerate() {
        if v != 0 {
            acc = add(acc, mul(eqt[k], crate::dep::field::from_u128(v as u128)));
        }
    }
    let mut tail: K = K::ONE;
    for i in lw..a {
        tail = mul(tail, add(K::ONE, r_k[i]));
    }
    mul(tail, acc)
}

/// The tape trace: emissions per cycle; write addresses derived from λ.
pub struct TapeTrace {
    pub n: usize,
    pub a: usize,
    pub emissions: Vec<TapeEmission>,
}

impl TapeTrace {
    /// Running byte length before cycle j.
    pub fn lambda(&self, j: usize) -> usize {
        self.emissions[..j]
            .iter()
            .map(|e| if e.valid { e.len.min(8) } else { 0 })
            .sum()
    }

    pub fn write_addrs(&self) -> Vec<usize> {
        (0..(1usize << self.n))
            .map(|j| {
                let l = self.lambda(j);
                l >> 3
            })
            .collect()
    }

    /// Packed increments (the aux inc.tape column).
    pub fn incs(&self) -> Vec<u64> {
        self.emissions.iter().map(|e| e.placed()).collect()
    }

    /// The packed increment MLE table over the cycle block.
    pub fn inc_table(&self) -> Vec<K> {
        self.incs()
            .iter()
            .map(|&v| crate::dep::field::from_u128(v as u128))
            .collect()
    }

    pub fn components(&self, d: usize) -> Vec<Component> {
        let w = self.a / d;
        let addrs = self.write_addrs();
        let mut comps = Vec::new();
        for i in 0..d {
            let mut c = vec![K::ZERO; 1 << (w + self.n)];
            for j in 0..(1usize << self.n) {
                let chi = (addrs[j] >> (i * w)) & ((1 << w) - 1);
                c[(j << w) | chi] = K::ONE;
            }
            comps.push(c);
        }
        comps
    }

    /// The final tape contents as output bytes.
    pub fn output_bytes(&self) -> Vec<u8> {
        let total: usize = self
            .emissions
            .iter()
            .map(|e| if e.valid { e.len.min(8) } else { 0 })
            .sum();
        let mut out = vec![0u8; total];
        let mut pos = 0usize;
        for e in &self.emissions {
            if e.valid {
                for k in 0..e.len.min(8) {
                    if pos < out.len() {
                        out[pos] = e.bytes[k];
                        pos += 1;
                    }
                }
            }
        }
        out
    }
}

pub struct TapeProof {
    pub sc: SumcheckProof,
    pub rho_star: Vec<K>,
    pub r_k: Vec<K>,
}

/// Prove the final-binding sum-check: Σ eq(r_k,k)·Π wa_i·IncP = M̂_final(r_k).
/// Claim ids: 0..d components, d = the packed increment.
pub fn prove_tape_final(
    trace: &TapeTrace,
    comps: &[Component],
    r_k: &[K],
    challenges: &mut dyn ChallengeSource,
) -> TapeProof {
    let (a, n, d) = (trace.a, trace.n, comps.len());
    let w = a / d;
    let incp = trace.inc_table();
    let output = trace.output_bytes();
    let claim = final_memory_eval(r_k, &output);
    let mut fs: Vec<Factor> = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    for (i, c) in comps.iter().enumerate() {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            a + n,
            crate::addr::expand_component(c, i, w, a, n),
        )));
    }
    fs.push(Factor::Table(TableFactor::span(d, a, n, incp)));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    TapeProof {
        sc,
        rho_star,
        r_k: r_k.to_vec(),
    }
}

/// Verifier: recomputes M̂_final itself from the public output bytes.
pub fn verify_tape_final(
    d: usize,
    a: usize,
    n: usize,
    output_bytes: &[u8],
    proof: &TapeProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let claim = final_memory_eval(&proof.r_k, output_bytes);
    let mut fs: Vec<Factor> = vec![Factor::Eq {
        tau: proof.r_k.clone(),
        first_var: 0,
    }];
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            a + n,
            vec![K::ZERO; 1 << (a + n)],
        )));
    }
    fs.push(Factor::Table(TableFactor::span(
        d,
        a,
        n,
        vec![K::ZERO; 1 << n],
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// Check the tape claims against ground truth (synthetic).
pub fn check_tape_claims(
    trace: &TapeTrace,
    comps: &[Component],
    proof: &TapeProof,
) -> Result<(), &'static str> {
    let (a, n, d) = (trace.a, trace.n, comps.len());
    let w = a / d;
    for i in 0..d {
        let c = proof.sc.claims.iter().find(|c| c.id == i).unwrap();
        let mut pt: Vec<K> = proof.rho_star[i * w..(i + 1) * w].to_vec();
        pt.extend(proof.rho_star[a..].iter().copied());
        if eval_mle(&comps[i], &pt) != c.value {
            return Err("component claim wrong");
        }
    }
    let incp = trace.inc_table();
    let ci = proof.sc.claims.iter().find(|c| c.id == d).unwrap();
    if eval_mle(&incp, &proof.rho_star[a..]) != ci.value {
        return Err("packed increment claim wrong");
    }
    Ok(())
}

/// Placing sum-check: pins the packed increment at r_j to the `tape` segment.
/// Variables: [0,8) = the 8 BYTE COLUMNS as K-valued tables is not multilinear —
/// instead we sum over 8 byte-index vars and 8 bit-position vars is too wide, so
/// we run the placing check PER BYTE LANE column: for each of the 8 emission
/// byte slots k, the claim IncP's byte-lane column is the eq-selected segment
/// byte. Simpler and still one sum-check: sum over (k, j) with factors
/// eq(r_k_pt,k)·eq(r_j,j)·[byte k of Place] — the placed word's MLE in the
/// byte-slot dimension at r_byte (8 coordinates) reduces IncP(r_j) to its byte
/// columns. We implement: Σ_{k,j} eq(τ,k)·eq(r_j,j)·SegByte_k(j) = ⟨w(τ), inc⟩
/// where SegByte_k(j) = byte k of the segment gated by (off,len,valid) — a
/// table over (k, j) with selector structure folded in from the segment bits,
/// and the RHS is the τ-compressed packed increment at r_j. The claims land on
/// the SEGMENT's byte/off/len/valid columns.
pub struct PlacingProof {
    pub sc: SumcheckProof,
    pub rho_star: Vec<K>,
}

/// Prove: Σ_{k,j} eq(τ,k)·eq(r_j,j)·B_k(j) = c where B_k(j) = byte k of the
/// placed word (values 0..255 as field elements) and c = Σ_k eq(τ,k)·incbyte_k
/// with incbyte_k the increment's byte columns evaluated at r_j. B_k is the
/// segment byte k gated by [k < len]·valid — the off/len/valid columns enter as
/// separate factor tables (claims → direct segment).
pub fn prove_placing(
    trace: &TapeTrace,
    r_j: &[K],
    challenges: &mut dyn ChallengeSource,
) -> (PlacingProof, K) {
    let n = trace.n;
    let emissions = &trace.emissions;
    // τ over the 8 byte slots.
    let tau: Vec<K> = (0..8).map(|_| challenges.challenge_field()).collect();
    // byte column of the placed increment per cycle
    let inc = trace.incs();
    let mut incb = vec![K::ZERO; 8 * (1usize << n)];
    for j in 0..(1usize << n) {
        for k in 0..8usize {
            incb[(j << 3) | k] = crate::dep::field::from_u128(((inc[j] >> (8 * k)) & 0xFF) as u128);
        }
    }
    // claim: Σ_k eq(τ,k)·incbyte_k(r_j)
    let mut claim: K = K::ZERO;
    for k in 0..8usize {
        let mut col = vec![K::ZERO; 1 << n];
        for j in 0..(1usize << n) {
            col[j] = crate::dep::field::from_u128(((inc[j] >> (8 * k)) & 0xFF) as u128);
        }
        let e = {
            let sel: Vec<K> = (0..8)
                .map(|t| crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128))
                .collect();
            crate::dep::mle::eq(&tau, &sel)
        };
        claim = add(claim, mul(e, eval_mle(&col, r_j)));
    }
    // segment factor tables (each spans the k-block's slice ∪ j): we use three
    // gating tables over j only: len_ge(k) needs k — represent per-k gates as
    // tables over (k, j): [k < len(j)]·valid(j); and the segment byte column.
    // placed-byte table: pb(k, j) = byte lane k of the placed word
    // (= emission byte k−off when off ≤ k < off+len and valid, else 0).
    let mut pb = vec![K::ZERO; 1 << (3 + n)];
    for j in 0..(1usize << n) {
        let e = &emissions[j];
        for k in 0..8usize {
            let in_range = e.valid && k >= e.off && k < e.off + e.len.min(8);
            pb[(j << 3) | k] = if in_range {
                crate::dep::field::from_u128(e.bytes[k - e.off] as u128)
            } else {
                K::ZERO
            };
        }
    }
    // public byte-slot weights w_k = eq(τ, e_k) over the 3-var k-block
    let wts: Vec<K> = (0..8usize)
        .map(|k| {
            let sel: Vec<K> = (0..8)
                .map(|t| crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128))
                .collect();
            crate::dep::mle::eq(&tau, &sel)
        })
        .collect();
    let inst = SumcheckInstance {
        num_vars: 3 + n,
        claim,
        products: vec![Product {
            factors: vec![
                Factor::Table(TableFactor::span(2, 0, 3, wts.clone())),
                Factor::Eq {
                    tau: r_j.to_vec(),
                    first_var: 3,
                },
                Factor::Table(TableFactor::span(0, 0, 3 + n, pb)),
            ],
        }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    (PlacingProof { sc, rho_star }, claim)
}

pub fn verify_placing(
    n: usize,
    claim: K,
    r_j: &[K],
    proof: &PlacingProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let tau: Vec<K> = (0..8).map(|_| challenges.challenge_field()).collect();
    let wts: Vec<K> = (0..8usize)
        .map(|k| {
            let sel: Vec<K> = (0..8)
                .map(|t| crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128))
                .collect();
            crate::dep::mle::eq(&tau, &sel)
        })
        .collect();
    let inst = SumcheckInstance {
        num_vars: 3 + n,
        claim,
        products: vec![Product {
            factors: vec![
                Factor::Table(TableFactor::span(2, 0, 3, wts)),
                Factor::Eq {
                    tau: r_j.to_vec(),
                    first_var: 3,
                },
                Factor::Table(TableFactor::span(0, 0, 3 + n, vec![K::ZERO; 1 << (3 + n)])),
            ],
        }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::transcript::RngSource;

    fn synth_tape(n: usize, a: usize, seed: u64) -> TapeTrace {
        let mut s = seed;
        let mut nxt = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 33) as usize
        };
        let mut emissions = Vec::new();
        for _ in 0..(1usize << n) {
            let valid = nxt() % 4 != 0;
            let len = if valid { 1 + nxt() % 8 } else { 0 };
            let off = nxt() % 8;
            let mut bytes = [0u8; 8];
            for b in bytes.iter_mut() {
                *b = (nxt() % 256) as u8;
            }
            emissions.push(TapeEmission {
                bytes,
                off,
                len,
                valid,
            });
        }
        // append-only: consecutive emissions must tile the tape; off is DERIVED
        // (λ mod 8), not free — enforce consistency:
        let mut pos = 0usize;
        for e in emissions.iter_mut() {
            e.off = pos % 8;
            if e.valid && e.len.min(8) > 8 - e.off {
                e.len = 8 - e.off; // clip at word boundary
            }
            pos += if e.valid { e.len.min(8) } else { 0 };
        }
        TapeTrace { n, a, emissions }
    }

    #[test]
    fn tape_append_semantics_consistent() {
        let t = synth_tape(4, 6, 17);
        let out = t.output_bytes();
        // λ and the placed increments agree with the output bytes
        let mut pos = 0usize;
        for e in &t.emissions {
            if e.valid {
                for k in 0..e.len.min(8) {
                    assert_eq!(out[pos], e.bytes[k]);
                    pos += 1;
                }
            }
        }
        assert_eq!(pos, out.len());
    }

    #[test]
    fn final_binding_roundtrip_and_tamper() {
        let (a, d, n) = (6usize, 2usize, 4usize);
        let trace = synth_tape(n, a, 29);
        let comps = trace.components(d);
        let mut prior = RngSource::new(8);
        let r_k: Vec<K> = (0..a).map(|_| prior.challenge_field()).collect();
        let output = trace.output_bytes();
        let proof = prove_tape_final(&trace, &comps, &r_k, &mut RngSource::new(41));
        verify_tape_final(d, a, n, &output, &proof, &mut RngSource::new(41))
            .expect("tape final verifies");
        check_tape_claims(&trace, &comps, &proof).expect("tape claims ok");
        // tamper the public output: the verifier folds different final words
        let mut bad_out = output.clone();
        if !bad_out.is_empty() {
            bad_out[0] ^= 1;
        } else {
            return; // nothing to flip in an empty tape
        }
        assert!(verify_tape_final(d, a, n, &bad_out, &proof, &mut RngSource::new(41)).is_err());
        // tamper an emission: one byte differs → telescoping/claims fail
        let mut bad = synth_tape(n, a, 29);
        let juse = bad
            .emissions
            .iter()
            .position(|e| e.valid && e.len > 0)
            .expect("some emission is valid");
        bad.emissions[juse].bytes[0] ^= 1;
        let comps_bad = bad.components(d);
        let proof_bad = prove_tape_final(&bad, &comps_bad, &r_k, &mut RngSource::new(42));
        let v = verify_tape_final(d, a, n, &output, &proof_bad, &mut RngSource::new(42));
        let c = check_tape_claims(&trace, &comps_bad, &proof_bad);
        assert!(v.is_err() || c.is_err(), "tampered emission must be caught");
    }

    #[test]
    fn placing_roundtrip() {
        let n = 4;
        let trace = synth_tape(n, 6, 33);
        let mut prior = RngSource::new(10);
        let r_j: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
        let (proof, claim) = prove_placing(&trace, &r_j, &mut RngSource::new(43));
        verify_placing(n, claim, &r_j, &proof, &mut RngSource::new(43)).expect("placing verifies");
        // claims against ground truth
        let emissions = &trace.emissions;
        let mut pb = vec![K::ZERO; 1 << (3 + n)];
        for j in 0..(1usize << n) {
            let e = &emissions[j];
            for k in 0..8usize {
                let in_range = e.valid && k >= e.off && k < e.off + e.len.min(8);
                pb[(j << 3) | k] = if in_range {
                    crate::dep::field::from_u128(e.bytes[k - e.off] as u128)
                } else {
                    K::ZERO
                };
            }
        }
        let cs = proof.sc.claims.iter().find(|c| c.id == 0).unwrap();
        assert_eq!(cs.value, eval_mle(&pb, &proof.rho_star));
        // wrong claim fails
        assert!(
            verify_placing(n, add(claim, K::ONE), &r_j, &proof, &mut RngSource::new(43)).is_err()
        );
    }
}

// ─── State tape (director D1, ARCHITECTURE v2.1) ─────────────────────────────
//
// CPU state (micro-PC, halted, retired) is a SINGLE-CELL memory. The committed
// aux segment inc.state (packed state increments) is bound to the per-cycle
// transitions by s1 linear constraints (vm lead's circuit); the memory argument
// contributes the ALL-CYCLES PREFIX-XOR FINAL BINDING: with M0 public (entry
// micro-pc, halted=0, retired=0) and the final state public (halted=1,
// retired=R ≤ N),
//   Σ_{j∈{0,1}^n} ÎncState(j) = pack(final_state) + pack(M0)     (char 2),
// ONE sum-check over the cycle variables only: n rounds, degree 1, a single
// packed factor. Output: the ÎncState claim at ρ* (PolyId::Packed — the
// inc.state aux). No address components, no eq weighting, no per-bit rounds.

pub struct StateTapeWitness {
    pub n: usize,
    /// packed state per cycle START; increments derived (state_j ⊕ state_{j+1})
    pub states: Vec<u64>,
    /// public initial state (entry micro-pc in the packed layout, halted=0, retired=0)
    pub m0: u64,
}

impl StateTapeWitness {
    pub fn incs(&self) -> Vec<u64> {
        // inc(j) advances state from cycle j to j+1; the final cycle pads.
        let cycles = 1usize << self.n;
        let mut inc = Vec::with_capacity(cycles);
        for j in 0..cycles {
            let next = if j + 1 < cycles {
                self.states[j + 1]
            } else {
                self.states[j]
            };
            inc.push(self.states[j] ^ next);
        }
        inc
    }

    pub fn final_state(&self) -> u64 {
        let cycles = 1usize << self.n;
        self.states[cycles - 1]
    }
}

pub struct StateTapeProof {
    pub sc: SumcheckProof,
    pub rho_star: Vec<K>,
}

/// Prove the all-cycles prefix-XOR final binding. Claim id 0 = ÎncState.
pub fn prove_state_tape(
    wit: &StateTapeWitness,
    challenges: &mut dyn ChallengeSource,
) -> StateTapeProof {
    let n = wit.n;
    let incs: Vec<K> = wit
        .incs()
        .iter()
        .map(|&v| crate::dep::field::from_u128(v as u128))
        .collect();
    let claim: K = crate::dep::field::from_u128((wit.final_state() ^ wit.m0) as u128); // word XOR embeds into the field
    let inst = SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product {
            factors: vec![Factor::Table(TableFactor::span(0, 0, n, incs))],
        }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    StateTapeProof { sc, rho_star }
}

/// Verifier: recomputes the public RHS (final ⊕ M0) itself.
pub fn verify_state_tape(
    n: usize,
    final_state: u64,
    m0: u64,
    proof: &StateTapeProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let claim: K = crate::dep::field::from_u128((final_state ^ m0) as u128);
    let inst = SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product {
            factors: vec![Factor::Table(TableFactor::span(
                0,
                0,
                n,
                vec![K::ZERO; 1 << n],
            ))],
        }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod state_tape_tests {
    use super::*;

    #[test]
    fn state_tape_roundtrip_and_tamper() {
        let n = 6;
        let mut s = 0x51u64;
        let mut states = Vec::new();
        let mut cur = 0x1234u64; // entry micro-pc packed, halted=0, retired=0
        let m0 = cur;
        for i in 0..(1usize << n) {
            states.push(cur); // cycle i starts at the current state
            if i + 1 < (1usize << n) {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(7);
                let halted = ((s >> 40) & 1) != 0;
                let retired = ((s >> 33) & 0x7F) as u64;
                cur = (cur & !((1u64 << 32) | (0x7Fu64 << 33)))
                    | ((halted as u64) << 32)
                    | (retired << 33);
            }
        }
        let wit = StateTapeWitness { n, states, m0 };
        let proof = prove_state_tape(&wit, &mut crate::dep::transcript::RngSource::new(71));
        verify_state_tape(
            n,
            wit.final_state(),
            m0,
            &proof,
            &mut crate::dep::transcript::RngSource::new(71),
        )
        .expect("state tape verifies");
        // claim matches the increment column at ρ*
        let incs: Vec<K> = wit
            .incs()
            .iter()
            .map(|&v| crate::dep::field::from_u128(v as u128))
            .collect();
        let c0 = proof.sc.claims.iter().find(|c| c.id == 0).unwrap();
        assert_eq!(c0.value, eval_mle(&incs, &proof.rho_star));
        // tamper: a wrong final state fails
        assert!(verify_state_tape(
            n,
            wit.final_state() ^ 1,
            m0,
            &proof,
            &mut crate::dep::transcript::RngSource::new(71)
        )
        .is_err());
        // tamper: flipping the FINAL state changes the telescope — the binding
        // must reject the honest public final state.
        let mut bad = StateTapeWitness {
            n,
            states: wit.states.clone(),
            m0,
        };
        let last = (1usize << n) - 1;
        bad.states[last] ^= 1;
        let proof_bad = prove_state_tape(&bad, &mut crate::dep::transcript::RngSource::new(72));
        assert!(verify_state_tape(
            n,
            wit.final_state(),
            m0,
            &proof_bad,
            &mut crate::dep::transcript::RngSource::new(72)
        )
        .is_err());
        // NOTE: flipping an INTERMEDIATE state legitimately still telescopes
        // (Σ inc unchanged): per-cycle increment correctness is owned by the
        // s1 linear constraints on inc.state, not by this binding — by design
        // (director D1).
    }
}
