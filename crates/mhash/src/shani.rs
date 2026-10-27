//! [commit-residue item 2] Multi-buffer SHA-256 compression kernels
//! (x86 SHA-NI): 2 or 4 INDEPENDENT streams interleaved through the
//! same sha256rnds2/msg1/msg2 pipeline the vendored sha2 backend uses
//! per stream (vendor/sha2/src/sha256/x86_sha.rs), one block per stream
//! per call. The streams' round chains are independent, so the
//! interleaved form fills sha256rnds2 issue slots a single latency-
//! bound chain leaves idle.
//!
//! Digests are FIPS 180-4: every kernel is pinned against the vendored
//! `compress256` called sequentially per stream (`compress_x2_x4_match_
//! sequential`), and the public helpers (`merkle_leaf_x4`,
//! `merkle_node_x4`, `LeafMidstate::absorb_group_x4`) against their
//! sequential originals. Fallback (no SHA-NI / non-x86_64): sequential
//! `compress256` — bit-identical by construction.
//!
//! Honest silicon note (derivation
//! pages/magnetar-rust/work/prove-rate/commit-residue/01-shani.md): the
//! measured single-stream rate (3.87 GiB/s) may already sit at the
//! sha256rnds2 issue floor on this host, in which case these kernels
//! add ~nothing — the bench decides, and the commit benches record it.

use sha2::block_api::compress256;

static SHA_NI_DETECTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// True once runtime detection confirms SHA-NI (x86_64, leaf-7 SHA bit;
/// any SHA-NI part also carries SSSE3/SSE4.1 — checked anyway).
#[cfg(target_arch = "x86_64")]
fn sha_ni_available() -> bool {
    *SHA_NI_DETECTED.get_or_init(|| {
        std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1")
    })
}

#[cfg(not(target_arch = "x86_64"))]
fn sha_ni_available() -> bool {
    false
}

/// The SHA-256 round-constant table (the vendored sha2 crate's
/// sha2::consts::K32 is pub-in-crate; re-declared here verbatim from
/// FIPS 180-4 — pinned against the sequential compress256 by the module
/// tests, which fail on any transcription slip).
#[cfg(target_arch = "x86_64")]
mod sha2_backend_consts {
    pub const K32: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
}

/// The interleaved round/message-schedule structure, instantiated for
/// N = 2 and N = 4 streams. Mirrors vendor x86_sha.rs exactly per
/// stream: rounds4 = two dependent sha256rnds2 + one shuffled constant
/// add; schedule = msg1/alignr/add/msg2 bank rotation; state
/// shuffle-in/shuffle-out identical to the vendored `compress`.
#[cfg(target_arch = "x86_64")]
macro_rules! shani_xn {
    ($rounds:ident, $name:ident, $n:literal) => {
        #[inline]
        #[target_feature(enable = "sha")]
        unsafe fn $rounds(
            r: usize,
            abef: &mut [std::arch::x86_64::__m128i; $n],
            cdgh: &mut [std::arch::x86_64::__m128i; $n],
            w: &[std::arch::x86_64::__m128i; $n],
        ) {
            use sha2_backend_consts::K32;
            use std::arch::x86_64::{
                _mm_add_epi32, _mm_set_epi32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
            };
            let rk = _mm_set_epi32(
                K32[4 * r + 3] as i32,
                K32[4 * r + 2] as i32,
                K32[4 * r + 1] as i32,
                K32[4 * r] as i32,
            );
            // Safety: the whole fn is inside the sha feature boundary;
            // callers gate on sha_ni_available().
            unsafe {
                for b in 0..$n {
                    let t1 = _mm_add_epi32(w[b], rk);
                    cdgh[b] = _mm_sha256rnds2_epu32(cdgh[b], abef[b], t1);
                    let t2 = _mm_shuffle_epi32(t1, 0x0E);
                    abef[b] = _mm_sha256rnds2_epu32(abef[b], cdgh[b], t2);
                }
            }
        }

        #[target_feature(enable = "sha,ssse3,sse4.1")]
        unsafe fn $name(h: &mut [[u32; 8]; $n], blocks: &[[u8; 64]; $n]) {
            use std::arch::x86_64::*;
            // Safety: the whole fn is inside the sha,ssse3,sse4.1
            // feature boundary; callers gate on sha_ni_available().
            unsafe {
                // State in: the vendor's abef/cdgh shuffles.
                let mut dcba = [_mm_setzero_si128(); $n];
                let mut hgfe = [_mm_setzero_si128(); $n];
                for b in 0..$n {
                    let sp = h[b].as_ptr().cast::<__m128i>();
                    dcba[b] = _mm_loadu_si128(sp);
                    hgfe[b] = _mm_loadu_si128(sp.add(1));
                }
                let mut abef = [_mm_setzero_si128(); $n];
                let mut cdgh = [_mm_setzero_si128(); $n];
                for b in 0..$n {
                    let cdab = _mm_shuffle_epi32(dcba[b], 0xB1);
                    let efgh = _mm_shuffle_epi32(hgfe[b], 0x1B);
                    abef[b] = _mm_alignr_epi8(cdab, efgh, 8);
                    cdgh[b] = _mm_blend_epi16(efgh, cdab, 0xF0);
                }
                let abef_save = abef;
                let cdgh_save = cdgh;
                // First 16 rounds from the loaded block.
                let bswap = _mm_set_epi64x(0x0C0D_0E0F_0809_0A0B, 0x0405_0607_0001_0203);
                let mut w = [[_mm_setzero_si128(); 4]; $n];
                for b in 0..$n {
                    let bp = blocks[b].as_ptr().cast::<__m128i>();
                    for i in 0..4 {
                        let raw = _mm_loadu_si128(bp.add(i));
                        w[b][i] = _mm_shuffle_epi8(raw, bswap);
                    }
                }
                for r in 0..4 {
                    let mut cur = [_mm_setzero_si128(); $n];
                    for b in 0..$n {
                        cur[b] = w[b][r];
                    }
                    $rounds(r, &mut abef, &mut cdgh, &cur);
                }
                // 48 scheduled rounds: per stream the vendor bank
                // rotation; the fresh word is staged into `cur` for the
                // interleaved rounds so the rnds2 chains of all streams
                // alternate.
                for grp in 0..3 {
                    let r0 = 4 + 4 * grp;
                    for i in 0..4 {
                        let mut cur = [_mm_setzero_si128(); $n];
                        for b in 0..$n {
                            let w0 = w[b][i];
                            let w1 = w[b][(i + 1) % 4];
                            let w2 = w[b][(i + 2) % 4];
                            let w3 = w[b][(i + 3) % 4];
                            let t1 = _mm_sha256msg1_epu32(w0, w1);
                            let t2 = _mm_alignr_epi8(w3, w2, 4);
                            let t3 = _mm_add_epi32(t1, t2);
                            let wn = _mm_sha256msg2_epu32(t3, w3);
                            w[b][i] = wn;
                            cur[b] = wn;
                        }
                        $rounds(r0 + i, &mut abef, &mut cdgh, &cur);
                    }
                }
                // Feed-forward + state out (vendor shuffles).
                for b in 0..$n {
                    let ab = _mm_add_epi32(abef[b], abef_save[b]);
                    let cd = _mm_add_epi32(cdgh[b], cdgh_save[b]);
                    let feba = _mm_shuffle_epi32(ab, 0x1B);
                    let dchg = _mm_shuffle_epi32(cd, 0xB1);
                    let d0 = _mm_blend_epi16(feba, dchg, 0xF0);
                    let h0 = _mm_alignr_epi8(dchg, feba, 8);
                    let sp = h[b].as_mut_ptr().cast::<__m128i>();
                    _mm_storeu_si128(sp, d0);
                    _mm_storeu_si128(sp.add(1), h0);
                }
            }
        }
    };
}

#[cfg(target_arch = "x86_64")]
shani_xn!(rounds4_x2, compress_block_x2_shani, 2);
#[cfg(target_arch = "x86_64")]
shani_xn!(rounds4_x4, compress_block_x4_shani, 4);

/// Interleave TWO independent one-block compressions. Digests identical
/// to calling the vendored `compress256` per stream (pinned).
pub fn compress256_x2(h: &mut [[u32; 8]; 2], blocks: &[[u8; 64]; 2]) {
    #[cfg(target_arch = "x86_64")]
    if sha_ni_available() {
        // Safety: sha,ssse3,sse4.1 confirmed by runtime detection.
        unsafe { compress_block_x2_shani(h, blocks) };
        return;
    }
    for i in 0..2 {
        compress256(&mut h[i], &[blocks[i]]);
    }
}

/// Interleave FOUR independent one-block compressions. Digests identical
/// to calling the vendored `compress256` per stream (pinned).
pub fn compress256_x4(h: &mut [[u32; 8]; 4], blocks: &[[u8; 64]; 4]) {
    #[cfg(target_arch = "x86_64")]
    if sha_ni_available() {
        // Safety: sha,ssse3,sse4.1 confirmed by runtime detection.
        unsafe { compress_block_x4_shani(h, blocks) };
        return;
    }
    for i in 0..4 {
        compress256(&mut h[i], &[blocks[i]]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(s: &mut u64) -> u64 {
        let mut x = *s;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *s = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// The interleaved kernels equal the vendored sequential compress256
    /// per stream, from the IV and from random midstates (the absorb
    /// regime), over random blocks.
    #[test]
    fn compress_x2_x4_match_sequential() {
        let mut s = 0x5A17_2026u64;
        const IV: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        for _case in 0..64 {
            let mut h2 = [IV; 2];
            let mut h4 = [IV; 4];
            let mut h2_ref = [IV; 2];
            let mut h4_ref = [IV; 4];
            if _case % 2 == 1 {
                // random midstates
                for h in h2.iter_mut().chain(h4.iter_mut()) {
                    for w in h.iter_mut() {
                        *w = xorshift(&mut s) as u32;
                    }
                }
                h2_ref = h2;
                h4_ref = h4;
            }
            let mut blocks2 = [[0u8; 64]; 2];
            let mut blocks4 = [[0u8; 64]; 4];
            for b in blocks2.iter_mut().chain(blocks4.iter_mut()) {
                for byte in b.iter_mut() {
                    *byte = (xorshift(&mut s) >> 32) as u8;
                }
            }
            compress256_x2(&mut h2, &blocks2);
            compress256_x4(&mut h4, &blocks4);
            for i in 0..2 {
                compress256(&mut h2_ref[i], &[blocks2[i]]);
            }
            for i in 0..4 {
                compress256(&mut h4_ref[i], &[blocks4[i]]);
            }
            assert_eq!(h2, h2_ref, "x2 case={_case}");
            assert_eq!(h4, h4_ref, "x4 case={_case}");
        }
    }
}
