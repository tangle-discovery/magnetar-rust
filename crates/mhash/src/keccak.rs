//! Keccak-f[1600], SHA3-256 and incremental SHAKE256 (FIPS 202).
//! Rate 136 bytes (1088-bit) for both SHA3-256 and SHAKE256.

/// Keccak-f[1600] round constants (FIPS 202 §A.1 / Keccak reference, 24 rounds).
#[cfg(test)]
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rho rotation offsets, written out as a table indexed `[x + 5*y]`
/// (lane (x,y) lives at `s[x + 5*y]`). FIPS 202 §2.3.2 / §3.2.2.
#[cfg(test)]
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, // y = 0
    36, 44, 6, 55, 20, // y = 1
    3, 10, 43, 25, 39, // y = 2
    41, 45, 15, 21, 8, // y = 3
    18, 2, 61, 56, 14, // y = 4
];

/// One Keccak-f[1600] permutation in place (theta, rho, pi, chi, iota x24).
/// One Keccak-f[1600] permutation in place, delegated to the `tiny-keccak`
/// crate (2.0.2, CC0-1.0, 261M downloads, zero dependencies). Measured
/// ~1.16x our former portable round loop on the raw permutation and ~1.26x
/// end-to-end SHA3-256 throughput (2026-10-19, `primbench keccak`); state
/// after 2e6 chained permutations is bit-identical to ours. The portable
/// reference implementation below (`keccak_f1600_portable`) is retained for
/// cross-checking in tests.
pub fn keccak_f1600(a: &mut [u64; 25]) {
    tiny_keccak::keccakf(a)
}

/// Portable round-loop reference (test cross-check target).
#[cfg(test)]
fn keccak_f1600_portable(a: &mut [u64; 25]) {
    for &rc in RC.iter() {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        // rho + pi: B[y, (2x+3y) mod 5] = rotl(A[x,y], r[x,y])
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let r = RHO[x + 5 * y];
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(r);
            }
        }
        // chi
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // iota
        a[0] ^= rc;
    }
}

const SHA3_256_RATE: usize = 136; // 1088-bit rate, capacity 512
const SHAKE256_RATE: usize = 136; // SHAKE256 also uses the 1088-bit rate

fn absorb_blocks<'a>(state: &mut [u64; 25], mut data: &'a [u8]) -> &'a [u8] {
    debug_assert_eq!(SHAKE256_RATE, SHA3_256_RATE);
    while data.len() >= SHA3_256_RATE {
        for i in 0..(SHA3_256_RATE / 8) {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&data[8 * i..8 * i + 8]);
            state[i] ^= u64::from_le_bytes(lane);
        }
        keccak_f1600(state);
        data = &data[SHA3_256_RATE..];
    }
    data
}

/// SHA3-256 one-shot (FIPS 202, domain byte 0x06).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let rest = absorb_blocks(&mut state, data);
    // pad10*1 with SHA3 domain separator 0x06 in the first unwritten byte.
    let mut last = [0u8; SHA3_256_RATE];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = 0x06;
    last[SHA3_256_RATE - 1] |= 0x80;
    for i in 0..(SHA3_256_RATE / 8) {
        let mut lane = [0u8; 8];
        lane.copy_from_slice(&last[8 * i..8 * i + 8]);
        state[i] ^= u64::from_le_bytes(lane);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Incremental SHAKE256 XOF (FIPS 202, domain byte 0x1F, rate 136).
/// Absorb any number of times, then squeeze any number of bytes.
pub struct Shake256 {
    state: [u64; 25],
    buf: [u8; SHAKE256_RATE],
    pos: usize,
    squeezing: bool,
}

impl Shake256 {
    pub fn new() -> Self {
        Shake256 {
            state: [0; 25],
            buf: [0; SHAKE256_RATE],
            pos: 0,
            squeezing: false,
        }
    }

    fn xor_buffer_into_state(&mut self) {
        for i in 0..(SHAKE256_RATE / 8) {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&self.buf[8 * i..8 * i + 8]);
            self.state[i] ^= u64::from_le_bytes(lane);
        }
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    /// Absorb more input. Panics if called after squeezing started.
    pub fn absorb(&mut self, data: &[u8]) {
        assert!(!self.squeezing, "Shake256: absorb after squeeze");
        let mut data = data;
        while !data.is_empty() {
            let take = (SHAKE256_RATE - self.pos).min(data.len());
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[..take]);
            self.pos += take;
            data = &data[take..];
            if self.pos == SHAKE256_RATE {
                self.xor_buffer_into_state();
            }
        }
    }

    /// Begin squeezing (pad the absorb buffer), then squeeze bytes on demand.
    fn ensure_squeezing(&mut self) {
        if !self.squeezing {
            self.buf[self.pos] ^= 0x1F;
            self.buf[SHAKE256_RATE - 1] ^= 0x80;
            self.pos = 0;
            self.xor_buffer_into_state();
            self.squeezing = true;
        }
    }

    /// Squeeze `out.len()` more output bytes (continues previous squeezes).
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.ensure_squeezing();
        let mut filled = 0;
        while filled < out.len() {
            let take = (SHAKE256_RATE - self.pos).min(out.len() - filled);
            let mut serialized = [0u8; SHAKE256_RATE];
            for i in 0..(SHAKE256_RATE / 8) {
                serialized[8 * i..8 * i + 8].copy_from_slice(&self.state[i].to_le_bytes());
            }
            out[filled..filled + take].copy_from_slice(&serialized[self.pos..self.pos + take]);
            self.pos += take;
            filled += take;
            if self.pos == SHAKE256_RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha3_256_kat_empty() {
        assert_eq!(
            hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn sha3_256_kat_abc() {
        assert_eq!(
            hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn sha3_256_kat_200xa3() {
        let msg = [0xa3u8; 200];
        assert_eq!(
            hex(&sha3_256(&msg)),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
    }

    #[test]
    fn shake256_kat_empty() {
        let mut s = Shake256::new();
        let mut out = [0u8; 32];
        s.squeeze(&mut out);
        assert_eq!(
            hex(&out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    /// Independent reimplementation used only as a cross-check: the rho
    /// offsets are derived from the definition (offset t(t+1)/2 mod 64 with
    /// the (x,y) walk (1,0) -> (y,(2x+3y) mod 5)) instead of the written-out
    /// table, and everything is expressed with plain loops.
    fn keccak_f1600_indep(a: &mut [u64; 25]) {
        let mut rho = [[0u32; 5]; 5];
        let (mut x, mut y) = (1usize, 0usize);
        for t in 0..24 {
            rho[x][y] = ((t + 1) * (t + 2) / 2) % 64;
            let (nx, ny) = (y, (2 * x + 3 * y) % 5);
            x = nx;
            y = ny;
        }
        for round in 0..24 {
            let mut c = [0u64; 5];
            for i in 0..5 {
                c[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
            }
            for i in 0..5 {
                let d = c[(i + 4) % 5] ^ c[(i + 1) % 5].rotate_left(1);
                for yy in 0..5 {
                    a[i + 5 * yy] ^= d;
                }
            }
            let mut src = *a;
            for yy in 0..5 {
                for xx in 0..5 {
                    let v = src[xx + 5 * yy].rotate_left(rho[xx][yy]);
                    a[yy + 5 * ((2 * xx + 3 * yy) % 5)] = v;
                }
            }
            src = *a;
            for yy in 0..5 {
                for xx in 0..5 {
                    let n1 = src[(xx + 1) % 5 + 5 * yy];
                    let n2 = src[(xx + 2) % 5 + 5 * yy];
                    a[xx + 5 * yy] = src[xx + 5 * yy] ^ ((!n1) & n2);
                }
            }
            a[0] ^= RC[round];
        }
    }

    fn shake256_indep(msg: &[u8], out_len: usize) -> Vec<u8> {
        let rate = 136usize;
        let mut a = [0u64; 25];
        let mut padded = msg.to_vec();
        padded.push(0x1F);
        while padded.len() % rate != 0 {
            padded.push(0);
        }
        *padded.last_mut().unwrap() |= 0x80;
        for block in padded.chunks_exact(rate) {
            for i in 0..rate / 8 {
                let mut lane = [0u8; 8];
                lane.copy_from_slice(&block[8 * i..8 * i + 8]);
                a[i] ^= u64::from_le_bytes(lane);
            }
            keccak_f1600_indep(&mut a);
        }
        let mut out = Vec::with_capacity(out_len);
        while out.len() < out_len {
            for i in 0..rate / 8 {
                out.extend_from_slice(&a[i].to_le_bytes());
            }
            if out.len() < out_len {
                keccak_f1600_indep(&mut a);
            }
        }
        out.truncate(out_len);
        out
    }

    #[test]
    fn keccakf_tiny_keccak_matches_references() {
        // 2026-10-19 adoption: keccak_f1600 now delegates to tiny-keccak.
        // Cross-check it on random states against BOTH retained references
        // (the written-out portable round loop and the independent
        // derived-offsets reimplementation), one permutation and chained.
        let mut s = 0x243F_6A88_85A3_08D3u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..50 {
            let mut a = [0u64; 25];
            for v in a.iter_mut() {
                *v = next();
            }
            let mut b = a;
            let mut c = a;
            keccak_f1600(&mut a);
            keccak_f1600_portable(&mut b);
            keccak_f1600_indep(&mut c);
            assert_eq!(a, b);
            assert_eq!(a, c);
            // chain a few
            for _ in 0..5 {
                let r = next();
                a[0] ^= r;
                b[0] ^= r;
                c[0] ^= r;
                keccak_f1600(&mut a);
                keccak_f1600_portable(&mut b);
                keccak_f1600_indep(&mut c);
                assert_eq!(a, b);
                assert_eq!(a, c);
            }
        }
    }

    #[test]
    fn shake256_abc_cross_checked() {
        // Known prefix 483366601360a8771c6863080cc4114d...; the remaining
        // bytes are pinned by an independent reimplementation.
        let mut s = Shake256::new();
        s.absorb(b"abc");
        let mut out = [0u8; 32];
        s.squeeze(&mut out);
        let h = hex(&out);
        assert!(h.starts_with("483366601360a8771c6863080cc4114d"), "got {h}");
        assert_eq!(h, hex(&shake256_indep(b"abc", 32)));
    }

    #[test]
    fn shake256_more_independent_crosschecks() {
        for msg in [
            &b""[..],
            b"abc",
            b"The quick brown fox jumps over the lazy dog",
        ] {
            for out_len in [1usize, 32, 64, 200, 272, 273] {
                let mut s = Shake256::new();
                s.absorb(msg);
                let mut out = vec![0u8; out_len];
                s.squeeze(&mut out);
                assert_eq!(
                    hex(&out),
                    hex(&shake256_indep(msg, out_len)),
                    "msg={msg:?} n={out_len}"
                );
            }
        }
    }

    #[test]
    fn shake256_squeeze_continuation() {
        let mut a = Shake256::new();
        a.absorb(b"abc");
        let mut first32 = [0u8; 32];
        a.squeeze(&mut first32);
        let mut second32 = [0u8; 32];
        a.squeeze(&mut second32);

        let mut b = Shake256::new();
        b.absorb(b"abc");
        let mut both64 = [0u8; 64];
        b.squeeze(&mut both64);
        assert_eq!(&both64[..32], &first32);
        assert_eq!(&both64[32..], &second32);

        // many small squeezes == one big squeeze
        let mut c = Shake256::new();
        c.absorb(b"abc");
        let mut chunked = Vec::new();
        for _ in 0..21 {
            let mut one = [0u8; 7];
            c.squeeze(&mut one);
            chunked.extend_from_slice(&one);
        }
        let mut big = vec![0u8; 147];
        let mut d = Shake256::new();
        d.absorb(b"abc");
        d.squeeze(&mut big);
        assert_eq!(chunked, big);
    }

    #[test]
    fn shake256_multi_absorb_matches_single() {
        let mut a = Shake256::new();
        a.absorb(b"hel");
        a.absorb(b"lo wor");
        a.absorb(b"ld");
        let mut oa = [0u8; 64];
        a.squeeze(&mut oa);
        let mut b = Shake256::new();
        b.absorb(b"hello world");
        let mut ob = [0u8; 64];
        b.squeeze(&mut ob);
        assert_eq!(oa, ob);
    }
}
