//! Wire formats — little-endian, canonical, versioned (ARCHITECTURE.md §Wire formats).
//!
//! vk.bin:
//!   magic "MAGV" (4 bytes) | u32 version | u16 security_bits | u8 flags
//!   | program_sha256 [32] | cm_ROM [32] | u32 log_rows_rom | u32 cols_rom
//!   | cm_RAM0 [32] | u32 log_words_ram | u32 entry_micro_pc
//!   | machine_config_hash [32]
//!   Total fixed size = 4+4+2+1+32+32+4+4+32+4+4+32 = 155 bytes (< 4096).
//!
//! proof.bin:
//!   magic "MAGP" (4 bytes) | u32 version | u32 log2_T | u32 retired
//!   | then sections in protocol order, each: u32 len || len bytes.
//!   Field elements inside sections are 16-byte LE canonical bytes.
//!
//! public.json:
//!   {"program": "<hex of program sha256>", "input": "<hex-64 of 32-byte input>",
//!    "output": "<hex of output bytes>"}

pub const VK_MAGIC: &[u8; 4] = b"MAGV";
pub const PROOF_MAGIC: &[u8; 4] = b"MAGP";
pub const VK_VERSION: u32 = 1;
pub const PROOF_VERSION: u32 = 1;
pub const VK_SERIALIZED_LEN: usize = 155;

/// Actual `c3_to_bytes` order, including the tape-scan link. These names
/// describe framing only; inspecting a proof does not verify its claims.
pub const C3_SECTION_NAMES: [&str; 10] = [
    "virtual_spartan", "twist_regs", "twist_ram", "twist_tape", "tape_scan",
    "twist_state", "router_shift", "router_store", "shout", "mosaic",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionSpan {
    pub name: &'static str,
    pub prefix_offset: usize,
    pub payload_offset: usize,
    pub payload_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C3Anatomy {
    pub log2_t: u32,
    pub retired: u32,
    pub file_bytes: usize,
    pub sections: Vec<SectionSpan>,
}

/// Account for every byte of the C3 envelope, refusing missing sections,
/// truncated lengths/payloads and any trailing bytes. No codec or verifier
/// behavior is changed by this read-only instrumentation.
pub fn inspect_c3_framing(bytes: &[u8]) -> Result<C3Anatomy, WireError> {
    let (mut reader, log2_t, retired) = ProofReader::new(bytes)?;
    let mut offset = 16usize;
    let mut sections = Vec::with_capacity(C3_SECTION_NAMES.len());
    for name in C3_SECTION_NAMES {
        let payload = reader.next_section().ok_or(WireError::Truncated)??;
        sections.push(SectionSpan {
            name,
            prefix_offset: offset,
            payload_offset: offset + 4,
            payload_bytes: payload.len(),
        });
        offset += 4 + payload.len();
    }
    if reader.remaining() != 0 || offset != bytes.len() {
        return Err(WireError::BadLength);
    }
    Ok(C3Anatomy { log2_t, retired, file_bytes: bytes.len(), sections })
}

use mfield::tower256::F256;
use mfield::K;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vk {
    pub security_bits: u16,
    pub flags: u8,
    pub program_sha256: [u8; 32],
    pub cm_rom: [u8; 32],
    pub log_rows_rom: u32,
    pub cols_rom: u32,
    pub cm_ram0: [u8; 32],
    pub log_words_ram: u32,
    pub entry_micro_pc: u32,
    pub machine_config_hash: [u8; 32],
}

#[derive(Debug)]
pub enum WireError {
    Truncated,
    BadMagic,
    BadVersion(u32),
    BadLength,
    Utf8,
    Json,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::Truncated => write!(f, "truncated input"),
            WireError::BadMagic => write!(f, "bad magic"),
            WireError::BadVersion(v) => write!(f, "bad version {v}"),
            WireError::BadLength => write!(f, "bad length field"),
            WireError::Utf8 => write!(f, "invalid utf-8"),
            WireError::Json => write!(f, "invalid json"),
        }
    }
}

impl Vk {
    /// C3 semantic gate (referee finding 3 @ rc7): range/consistency checks
    /// on every vk field the verifier consumes downstream, so a corrupt key
    /// is a clean Err instead of the Layout::new / params_for_log_len
    /// asserts. `from_bytes` stays structural only (the flags=0 audit keys
    /// share it); the C3 path calls this before touching layout/params.
    pub fn check_c3(&self) -> Result<(), String> {
        if self.flags & !1 != 0 {
            return Err(format!("vk flags {:#x} has unknown bits", self.flags));
        }
        if self.security_bits != 120 {
            return Err(format!(
                "vk security_bits {} != 120 (the achieved ledger level)",
                self.security_bits
            ));
        }
        if !(1..=30).contains(&self.log_rows_rom) {
            return Err(format!(
                "vk log_rows_rom {} outside the micro-pc width sanity range 1..=30",
                self.log_rows_rom
            ));
        }
        let cols = mvm::rom::RomRow::width_bits(self.log_rows_rom) as u32;
        if self.cols_rom != cols {
            return Err(format!(
                "vk cols_rom {} != ROM row width {} for log_rows_rom {}",
                self.cols_rom, cols, self.log_rows_rom
            ));
        }
        if self.entry_micro_pc >= (1u32 << self.log_rows_rom) {
            return Err(format!(
                "vk entry_micro_pc {:#x} does not fit the {}-bit micro-pc space",
                self.entry_micro_pc, self.log_rows_rom
            ));
        }
        // RAM0 opening geometry: the committed bit table is 2^(log_words+6)
        // bits and the Ligerito params index is log_words - 1, which must
        // land in the proven envelope [6, MAX_LOG_LEN].
        if !(7..=34).contains(&self.log_words_ram) {
            return Err(format!(
                "vk log_words_ram {} outside the RAM0 envelope 7..=34",
                self.log_words_ram
            ));
        }
        // The machine-config digest is a PURE function of a_rom (protocol3::
        // machine_constraint_hash) — recompute and compare so bytes 123-154
        // are live in the key (referee: 41 of 155 vk bytes were
        // cryptographically dead; this closes the last one on the C3 path).
        let want = crate::protocol3::machine_constraint_hash(self.log_rows_rom);
        if self.machine_config_hash != want {
            return Err(
                "vk machine_config_hash does not match the constraint set for log_rows_rom".into(),
            );
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(VK_SERIALIZED_LEN);
        b.extend_from_slice(VK_MAGIC);
        b.extend_from_slice(&VK_VERSION.to_le_bytes());
        b.extend_from_slice(&self.security_bits.to_le_bytes());
        b.push(self.flags);
        b.extend_from_slice(&self.program_sha256);
        b.extend_from_slice(&self.cm_rom);
        b.extend_from_slice(&self.log_rows_rom.to_le_bytes());
        b.extend_from_slice(&self.cols_rom.to_le_bytes());
        b.extend_from_slice(&self.cm_ram0);
        b.extend_from_slice(&self.log_words_ram.to_le_bytes());
        b.extend_from_slice(&self.entry_micro_pc.to_le_bytes());
        b.extend_from_slice(&self.machine_config_hash);
        b
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Vk, WireError> {
        if bytes.len() != VK_SERIALIZED_LEN {
            return Err(WireError::Truncated);
        }
        let mut p = 0usize;
        let mut take = |n: usize| -> &[u8] {
            let s = &bytes[p..p + n];
            p += n;
            s
        };
        if take(4) != VK_MAGIC {
            return Err(WireError::BadMagic);
        }
        let ver = u32::from_le_bytes(take(4).try_into().unwrap());
        if ver != VK_VERSION {
            return Err(WireError::BadVersion(ver));
        }
        let security_bits = u16::from_le_bytes(take(2).try_into().unwrap());
        let flags = take(1)[0];
        let program_sha256: [u8; 32] = take(32).try_into().unwrap();
        let cm_rom: [u8; 32] = take(32).try_into().unwrap();
        let log_rows_rom = u32::from_le_bytes(take(4).try_into().unwrap());
        let cols_rom = u32::from_le_bytes(take(4).try_into().unwrap());
        let cm_ram0: [u8; 32] = take(32).try_into().unwrap();
        let log_words_ram = u32::from_le_bytes(take(4).try_into().unwrap());
        let entry_micro_pc = u32::from_le_bytes(take(4).try_into().unwrap());
        let machine_config_hash: [u8; 32] = take(32).try_into().unwrap();
        Ok(Vk {
            security_bits,
            flags,
            program_sha256,
            cm_rom,
            log_rows_rom,
            cols_rom,
            cm_ram0,
            log_words_ram,
            entry_micro_pc,
            machine_config_hash,
        })
    }
}

/// Canonical writer for proofs: header + length-prefixed sections.
pub struct ProofWriter {
    buf: Vec<u8>,
}

/// Section identifiers in protocol order (Construction 3 transcript order,
/// with the v2.1 state-tape Twist inserted after the tape Twist).
pub const SECTION_VS: u32 = 1;
pub const SECTION_TWIST_REGS: u32 = 2;
pub const SECTION_TWIST_RAM: u32 = 3;
pub const SECTION_TWIST_TAPE: u32 = 4;
pub const SECTION_TWIST_STATE: u32 = 5;
pub const SECTION_ROUTER_SHIFT: u32 = 6;
pub const SECTION_ROUTER_STORE: u32 = 7;
pub const SECTION_SHOUT: u32 = 8;
pub const SECTION_MOSAIC: u32 = 9;

impl ProofWriter {
    pub fn new(log2_t: u32, retired: u32) -> ProofWriter {
        let mut buf = Vec::with_capacity(1 << 16);
        buf.extend_from_slice(PROOF_MAGIC);
        buf.extend_from_slice(&PROOF_VERSION.to_le_bytes());
        buf.extend_from_slice(&log2_t.to_le_bytes());
        buf.extend_from_slice(&retired.to_le_bytes());
        ProofWriter { buf }
    }

    /// A section's bytes are written as u32 len || bytes. `build` must be pure.
    pub fn section(&mut self, build: impl FnOnce(&mut Vec<u8>)) {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_le_bytes());
        build(&mut self.buf);
        let len = (self.buf.len() - start - 4) as u32;
        self.buf[start..start + 4].copy_from_slice(&len.to_le_bytes());
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
pub fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
pub fn put_field(b: &mut Vec<u8>, v: K) {
    b.extend_from_slice(&v.canonical_bytes());
}
pub fn put_fields(b: &mut Vec<u8>, vs: &[K]) {
    for v in vs {
        put_field(b, *v);
    }
}
/// F256 codec (D6): 32 canonical bytes, lo||hi (same layout as
/// mhash Transcript::absorb_field256).
pub fn put_field256(b: &mut Vec<u8>, v: F256) {
    b.extend_from_slice(&v.canonical_bytes());
}
pub fn put_fields256(b: &mut Vec<u8>, vs: &[F256]) {
    for v in vs {
        put_field256(b, *v);
    }
}
pub fn put_bytes(b: &mut Vec<u8>, vs: &[u8]) {
    put_u32(b, vs.len() as u32);
    b.extend_from_slice(vs);
}

/// Reader over a serialized proof; errors on any structural anomaly.
pub struct ProofReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProofReader<'a> {
    pub fn new(buf: &'a [u8]) -> Result<(ProofReader<'a>, u32, u32), WireError> {
        if buf.len() < 16 {
            return Err(WireError::Truncated);
        }
        if &buf[0..4] != PROOF_MAGIC {
            return Err(WireError::BadMagic);
        }
        let ver = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        if ver != PROOF_VERSION {
            return Err(WireError::BadVersion(ver));
        }
        let log2_t = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let retired = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        Ok((ProofReader { buf, pos: 16 }, log2_t, retired))
    }

    pub fn next_section(&mut self) -> Option<Result<&'a [u8], WireError>> {
        if self.pos == self.buf.len() {
            return None;
        }
        if self.pos + 4 > self.buf.len() {
            return Some(Err(WireError::Truncated));
        }
        let len = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap()) as usize;
        self.pos += 4;
        if self.pos + len > self.buf.len() {
            return Some(Err(WireError::Truncated));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Some(Ok(s))
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

pub struct SectionReader<'a> {
    pub buf: &'a [u8],
    pub pos: usize,
}

impl<'a> SectionReader<'a> {
    pub fn new(buf: &'a [u8]) -> SectionReader<'a> {
        SectionReader { buf, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.pos + n > self.buf.len() {
            return Err(WireError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn field(&mut self) -> Result<K, WireError> {
        Ok(K::from_canonical_bytes(self.take(16)?.try_into().unwrap()))
    }
    pub fn fields(&mut self, n: usize) -> Result<Vec<K>, WireError> {
        (0..n).map(|_| self.field()).collect()
    }
    pub fn field256(&mut self) -> Result<F256, WireError> {
        Ok(F256::from_canonical_bytes(
            self.take(32)?.try_into().unwrap(),
        ))
    }
    pub fn fields256(&mut self, n: usize) -> Result<Vec<F256>, WireError> {
        (0..n).map(|_| self.field256()).collect()
    }
    pub fn byte_blob(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u32()? as usize;
        self.take(len)
    }
    pub fn done(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// public.json model; the verifier binds every field via the proof, never by
/// trusting the JSON.
#[derive(Clone, Debug, Default)]
pub struct PublicJson {
    pub program_hex: String,
    pub input_hex: String,
    pub output_hex: String,
}

impl PublicJson {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"program\": \"{}\", \"input\": \"{}\", \"output\": \"{}\"}}",
            self.program_hex, self.input_hex, self.output_hex
        )
    }

    /// Minimal std-only parser for the exact shape we write (order fixed).
    pub fn from_json(s: &str) -> Result<PublicJson, WireError> {
        let get = |key: &str| -> Result<String, WireError> {
            let pat = format!("\"{key}\": \"");
            let i = s.find(&pat).ok_or(WireError::Json)? + pat.len();
            let j = s[i..].find('"').ok_or(WireError::Json)? + i;
            Ok(s[i..j].to_string())
        };
        Ok(PublicJson {
            program_hex: get("program")?,
            input_hex: get("input")?,
            output_hex: get("output")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vk() -> Vk {
        Vk {
            security_bits: 1,
            flags: 0,
            program_sha256: [1; 32],
            cm_rom: [2; 32],
            log_rows_rom: 12,
            cols_rom: 8,
            cm_ram0: [3; 32],
            log_words_ram: 20,
            entry_micro_pc: 7,
            machine_config_hash: [4; 32],
        }
    }

    #[test]
    fn vk_roundtrip() {
        let v = vk();
        let b = v.to_bytes();
        assert_eq!(b.len(), VK_SERIALIZED_LEN);
        assert_eq!(Vk::from_bytes(&b).unwrap(), v);
        assert!(Vk::from_bytes(&b[..b.len() - 1]).is_err());
        let mut bad = b.clone();
        bad[0] = b'X';
        assert!(matches!(Vk::from_bytes(&bad), Err(WireError::BadMagic)));
        let mut bad = b.clone();
        bad[4] = 9;
        assert!(matches!(
            Vk::from_bytes(&bad),
            Err(WireError::BadVersion(_))
        ));
    }

    #[test]
    fn proof_roundtrip() {
        let mut w = ProofWriter::new(12, 4090);
        w.section(|b| {
            put_u32(b, 77);
            put_field(b, K(0x42));
        });
        w.section(|b| put_bytes(b, &[9, 9, 9]));
        let bytes = w.finish();
        let (mut r, log2t, retired) = ProofReader::new(&bytes).unwrap();
        assert_eq!((log2t, retired), (12, 4090));
        let s1 = r.next_section().unwrap().unwrap();
        let mut sr = SectionReader::new(s1);
        assert_eq!(sr.u32().unwrap(), 77);
        assert_eq!(sr.field().unwrap(), K(0x42));
        assert!(sr.done());
        let s2 = r.next_section().unwrap().unwrap();
        let mut sr2 = SectionReader::new(s2);
        assert_eq!(sr2.byte_blob().unwrap(), &[9, 9, 9]);
        assert!(r.next_section().is_none());
        // trailing garbage is a structural error, not silence
        let mut truncated = bytes.clone();
        truncated.truncate(truncated.len() - 2);
        let (mut r2, _, _) = ProofReader::new(&truncated).unwrap();
        assert!(r2.next_section().unwrap().is_ok()); // section 1 intact
        assert!(matches!(r2.next_section(), Some(Err(WireError::Truncated))));
    }

    #[test]
    fn c3_anatomy_accounts_and_rejects_degraded_envelopes() {
        let mut w = ProofWriter::new(12, 4090);
        for (i, _) in C3_SECTION_NAMES.iter().enumerate() {
            w.section(|b| b.extend(vec![i as u8; i + 1]));
        }
        let bytes = w.finish();
        let a = inspect_c3_framing(&bytes).unwrap();
        assert_eq!(16 + a.sections.iter().map(|s| 4 + s.payload_bytes).sum::<usize>(), bytes.len());
        for cut in 0..bytes.len() {
            assert!(inspect_c3_framing(&bytes[..cut]).is_err(), "accepted prefix {cut}");
        }
        for suffix in [&[0u8][..], &[0u8; 4][..]] {
            let mut bad = bytes.clone();
            bad.extend(suffix);
            assert!(inspect_c3_framing(&bad).is_err());
        }
        let mut bad = bytes.clone();
        bad[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(inspect_c3_framing(&bad).is_err());
        let mut bad = bytes.clone();
        bad[0] ^= 1;
        assert!(inspect_c3_framing(&bad).is_err());
        let mut bad = bytes;
        bad[4] ^= 1;
        assert!(inspect_c3_framing(&bad).is_err());
    }

    #[test]
    fn public_json_roundtrip() {
        let p = PublicJson {
            program_hex: "ab".repeat(32),
            input_hex: "00".repeat(32),
            output_hex: "deadbeef".to_string(),
        };
        let q = PublicJson::from_json(&p.to_json()).unwrap();
        assert_eq!(q.program_hex, p.program_hex);
        assert_eq!(q.input_hex, p.input_hex);
        assert_eq!(q.output_hex, p.output_hex);
        assert!(PublicJson::from_json("{\"nope\": 1}").is_err());
    }
}
