//! Keccak-f[1600], SHA3-256/384/512 and incremental SHAKE256 (FIPS 202).

/// Keccak-f[1600] round constants (FIPS 202 §A.1 / Keccak reference, 24 rounds).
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
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, // y = 0
    36, 44, 6, 55, 20, // y = 1
    3, 10, 43, 25, 39, // y = 2
    41, 45, 15, 21, 8, // y = 3
    18, 2, 61, 56, 14, // y = 4
];

/// One Keccak-f[1600] permutation in place (theta, rho, pi, chi, iota x24).
pub fn keccak_f1600(a: &mut [u64; 25]) {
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

const SHAKE256_RATE: usize = 136; // SHAKE256 also uses the 1088-bit rate

/// Fixed-length SHA-3 (FIPS 202), sharing the Keccak-f[1600] primitive.
/// The rate is 1600 minus twice the digest size; the domain byte is 0x06.
fn sha3_fixed<const N: usize, const RATE: usize>(data: &[u8]) -> [u8; N] {
    assert_eq!(RATE + 2 * N, 200);
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(RATE);
    for chunk in &mut chunks {
        for (lane, bytes) in state.iter_mut().zip(chunk.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        keccak_f1600(&mut state);
    }
    let rest = chunks.remainder();
    let mut last = [0u8; RATE];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = 0x06;
    last[RATE - 1] |= 0x80;
    for (lane, bytes) in state.iter_mut().zip(last.chunks_exact(8)) {
        *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; N];
    for (chunk, lane) in out.chunks_exact_mut(8).zip(state.iter()) {
        chunk.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// SHA3-256 one-shot (FIPS 202, 136-byte rate).
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    sha3_fixed::<32, 136>(data)
}

/// SHA3-384 one-shot (FIPS 202, 104-byte rate).
/// Availability of this primitive does not change the active SHA-256 protocol.
pub fn sha3_384(data: &[u8]) -> [u8; 48] {
    sha3_fixed::<48, 104>(data)
}

/// SHA3-512 one-shot (FIPS 202, 72-byte rate).
/// Availability of this primitive does not change the active SHA-256 protocol.
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    sha3_fixed::<64, 72>(data)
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
    fn sha3_all_widths_independent_rate_boundary_vectors() {
        // Python 3 hashlib/OpenSSL reference: bytes[i] = i mod 256.
        // Covers exact block lengths and padding on either side of every rate.
        let data: Vec<u8> = (0..0).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(hex(&sha3_384(&data)), "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004");
        assert_eq!(hex(&sha3_512(&data)), "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
        let data: Vec<u8> = (0..3).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "1186d49a4ad620618f760f29da2c593b2ec2cc2ced69dc16817390d861e62253"
        );
        assert_eq!(hex(&sha3_384(&data)), "427eb9311db30f28bc248174a913c1e5a7948abf0859e522d5b99e29672b3dbbc45fb0f538ee3c98b728cc47396f6998");
        assert_eq!(hex(&sha3_512(&data)), "123119ad1d6e168e0f20a3af1fb2e29c76bc3f83711cf3ee3122ae37ef6a1c2e094bd4bc53b7f9a45c9db1f900f87a3759327a659de341ef1a7b1787afbe9ebc");
        let data: Vec<u8> = (0..71).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "881ad9ffbd7f090efa51cbdfe93da23a0401f4446f7adf150d1c226851cbfff2"
        );
        assert_eq!(hex(&sha3_384(&data)), "4bb4db01ac1c1d1a5de657436aca5275e4cae772bd6ab9b358e0ed094202be9600724a5bdfef0461ba7f1dc2427cf155");
        assert_eq!(hex(&sha3_512(&data)), "3ccc850d53a1287af7b4560b2ef0d43eb5d9a80d62a0e9cf1dbc040135921104d4395168e90bfc871773ebb34bca1bd67056e1cc7dc7a48ff7c3167d389f117c");
        let data: Vec<u8> = (0..72).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "fe58866b2893c6c40ee832ce40fb6eb4c70ff7c4794380d95c2ebeec62decd31"
        );
        assert_eq!(hex(&sha3_384(&data)), "240914a09175ad5bed4cc2486f1cb2160ee182e3b71e17efe5b82dfc0c8f0a8ad30c1e1a03ce42f31e5ea64074cd6f66");
        assert_eq!(hex(&sha3_512(&data)), "5d63f2bbe971a983ac6847480106e4e1264ee3a0befd79954914e1d86e795b2e18238f12fc5e46cb9cc78efdec610a93647cc04e1c23d8caaa6a58c21dd26c07");
        let data: Vec<u8> = (0..73).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "797061b3aad8e724740c79dc697ef3de4c96c4db4483dba4e56f852222c72474"
        );
        assert_eq!(hex(&sha3_384(&data)), "8f8ead15c47cd6f89ed7110d454759903df4e1ff3e2229597893776cff5195de326080b897a3833c20325a3a127f9064");
        assert_eq!(hex(&sha3_512(&data)), "921d9b7b2b0f3066a1646dbb058c979cb3925dec0f8c269faaa7f9648e73465ae55ec527257d5d5e1cfdbf5d6799bea1004b6186f5108c74e3b92fe924166558");
        let data: Vec<u8> = (0..103).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "120a055c592d237c0f535eebfc05673374fe4a50e1330293ef2c1ab611e0d0ba"
        );
        assert_eq!(hex(&sha3_384(&data)), "1f91ee551ad18f268876d1fc262f137fe196580216c5193819a95ec5222537d2a658dd129c3d8080e65ec7460f1f4704");
        assert_eq!(hex(&sha3_512(&data)), "c2204bc64deef9249ab2e29187e31db863002b0ab130c1189d76d8e41f40aab95606b1cc3955788fd6e377d438c2c88c4aecf8f2096a5c8d214863cfbaa3ef5e");
        let data: Vec<u8> = (0..104).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "22892ec826b20680c8462ed416e15d402e567ff4e084b08274d702fd2411f40a"
        );
        assert_eq!(hex(&sha3_384(&data)), "5b8d0d5cf8b41be507be8fcbfcbdbac3a28eb368d430fed6780aaa78a93a8da4a6c50485949ca344f228be91a96005a3");
        assert_eq!(hex(&sha3_512(&data)), "d29281937684621d1473a7e7edb80b7c9d80b0842e9d801b718a13b847b9ec4f17d1082e90ef5244d2df629786d1f0f3f4abf9c457b348d899a66d389d91d6f7");
        let data: Vec<u8> = (0..105).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "1d867e60b657511e28c15c100b07b62af37cb4240c67354ca29373029b55babd"
        );
        assert_eq!(hex(&sha3_384(&data)), "4a2f0a8f2f1f4cc4605cc2537e0be28cf8b465c30f0a54b494a7128ec54ee4e85706b5e47a5697344d15cbf85680cd40");
        assert_eq!(hex(&sha3_512(&data)), "0a320f94ba79aede56d0574064050a247d8f2dfffb8e00980c7a2523b879ca2e6a077b66db538bb707372f81da453072ea7c1972bdaa968974945058b768ff14");
        let data: Vec<u8> = (0..135).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2"
        );
        assert_eq!(hex(&sha3_384(&data)), "25d2be1f5a681f8135992e0cc18a7b0758d1a880eb3c64d9c722f80d68b744bb3a89c223a0c38164cf4a423f91f8a533");
        assert_eq!(hex(&sha3_512(&data)), "d942df0df09ac042cd3b641144c98d8fda0980bb037fc5c0e7f2e9a073b073dc4bb8a8c1f4cb5b45f5805c6523741ed0571d6779b15829b2faa280fc60b50645");
        let data: Vec<u8> = (0..136).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"
        );
        assert_eq!(hex(&sha3_384(&data)), "ced899b993a69f66251a7872fbb87f8be5967857b2693e3feb032b3440dd94b78cab782debfa10956642ae536a8241e9");
        assert_eq!(hex(&sha3_512(&data)), "ad8edff4f1b7aa1c63bbe49728ab9b165f7245b3d7102e6f99c261fc15d2d0bf6afef6a491720454a1349fbf5d848854875ac83a1156fd7f6e2a37af26c07fb2");
        let data: Vec<u8> = (0..137).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "ce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca"
        );
        assert_eq!(hex(&sha3_384(&data)), "ef446c45f31f98fe3aa92392ee4198d8c797128cb87da84ad008aad1e1d972d0c6d98ef74e99b4bc5b97ae92be53ee27");
        assert_eq!(hex(&sha3_512(&data)), "3f827e5d7ddbd54ea1dba28cae0154eb5ff8d8d973770865861b7cdf5f091040889d55c0e74b672cead274fac1d4a559fd9185be898ab8969b5e78681527660d");
        let data: Vec<u8> = (0..200).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "5f728f63bf5ee48c77f453c0490398fa645b8d4c4e56be9a41cfec344d6ca899"
        );
        assert_eq!(hex(&sha3_384(&data)), "b13febb1b3c54a7c6b69367f693a1d1f3145709b6ddef23ff15874133ea1fb9cfa48ee7ff4ec9aa987dea641e33ccdf7");
        assert_eq!(hex(&sha3_512(&data)), "ea5d05f19348dd589793354793a15f37a73b4c0bb4e750b9a00757dfce2f8b65a64191bb9b137de00feef6474cfd47abf7880efbc51614a5715df12cfe0caee3");
        let data: Vec<u8> = (0..4096).map(|i| i as u8).collect();
        assert_eq!(
            hex(&sha3_256(&data)),
            "eeb3b4cee65cffa2a31365e3e7c38701109cbbf44ec146e098431e87ca70ec83"
        );
        assert_eq!(hex(&sha3_384(&data)), "12fe2585e7ea54aaa053e8d59acd3d3fbdc39ec1ad1c0c06c6d2fb362c620e644e964196430deafba1b97010def08751");
        assert_eq!(hex(&sha3_512(&data)), "29d131eb6fae7e2a457ba8e36852c3e763b282edbd93e6767715b7f0fca916e897cb691c2393708efde7f9e4f357c5de291552c386d5848e63e39c8ac657c9cf");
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
