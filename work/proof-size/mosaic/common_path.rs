//! Isolated MCP1 transport experiment; never changes the native proof format.
//! Decode bytes first, then call the unchanged native cryptographic verifier.
//! Every decoded slot (including repeated digests) is restored in input order.
use std::collections::BTreeMap;
use std::{env, fs};

const MAGIC: &[u8; 4] = b"MCP1";
const MAX_BYTES: usize = 64 << 20;
const MAX_BLOCKS: usize = 4096;
type Error = &'static str;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hint {
    Raw = 0,
    Fields16 = 1,
    Digests32 = 2,
}

impl Hint {
    fn parse(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Fields16),
            2 => Ok(Self::Digests32),
            _ => Err("bad hint"),
        }
    }
    fn validate(self, n: usize) -> Result<(), Error> {
        if n == 0 || n > MAX_BYTES {
            return Err("bad decoded length");
        }
        let width = match self {
            Self::Raw => 1,
            Self::Fields16 => 16,
            Self::Digests32 => 32,
        };
        if n % width != 0 {
            return Err("partial element");
        }
        Ok(())
    }
}

/// Caller-supplied, contiguous spans from the independently owned anatomy parser.
#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub hint: Hint,
    pub start: usize,
    pub end: usize,
}

fn bit(mask: &[u8], i: usize) -> bool {
    mask[i / 8] >> (i % 8) & 1 != 0
}
fn set(mask: &mut [u8], i: usize) {
    mask[i / 8] |= 1 << (i % 8);
}
fn mask_len(n: usize) -> usize {
    (n + 7) / 8
}
fn check_mask(mask: &[u8], n: usize) -> Result<(), Error> {
    if n % 8 != 0 && mask.last().copied().unwrap_or(0) >> (n % 8) != 0 {
        return Err("nonzero unused mask bits");
    }
    Ok(())
}

fn zero_encode(b: &[u8]) -> Vec<u8> {
    let n = b.len() / 16;
    let mut out = vec![0; mask_len(n)];
    for (i, x) in b.chunks_exact(16).enumerate() {
        if x.iter().any(|&v| v != 0) {
            set(&mut out[..mask_len(n)], i);
            out.extend_from_slice(x);
        }
    }
    out
}

fn trim_encode(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for x in b.chunks_exact(16) {
        let len = x.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
        out.push(len as u8);
        out.extend_from_slice(&x[..len]);
    }
    out
}

/// First occurrences inline; later occurrences use a backward u16 index.
/// Indexes name byte strings, never query positions or tree coordinates.
fn dict_encode(b: &[u8]) -> Option<Vec<u8>> {
    let n = b.len() / 32;
    let mut out = vec![0; mask_len(n)];
    let mut table = BTreeMap::<[u8; 32], u16>::new();
    for (i, x) in b.chunks_exact(32).enumerate() {
        let x: [u8; 32] = x.try_into().ok()?;
        if let Some(idx) = table.get(&x) {
            out.extend_from_slice(&idx.to_le_bytes());
        } else {
            let idx = u16::try_from(table.len()).ok()?;
            table.insert(x, idx);
            set(&mut out[..mask_len(n)], i);
            out.extend_from_slice(&x);
        }
    }
    Some(out)
}

/// Strict improvement wins; ties choose raw, then zero mask, then trim.
fn best(hint: Hint, b: &[u8]) -> (u8, Vec<u8>) {
    let mut best = (0, b.to_vec());
    let mut offer = |mode, candidate: Vec<u8>| {
        if candidate.len() < best.1.len() {
            best = (mode, candidate);
        }
    };
    match hint {
        Hint::Raw => (),
        Hint::Fields16 => {
            offer(1, zero_encode(b));
            offer(2, trim_encode(b));
        }
        Hint::Digests32 => {
            if let Some(d) = dict_encode(b) {
                offer(3, d);
            }
        }
    }
    best
}

fn u32_put(out: &mut Vec<u8>, n: usize) -> Result<(), Error> {
    out.extend_from_slice(&u32::try_from(n).map_err(|_| "u32 overflow")?.to_le_bytes());
    Ok(())
}

/// MCP1 | decoded size:u32 | blocks:u32 | blocks.
/// Block = hint:u8 | mode:u8 | decoded bytes:u32 | payload bytes:u32 | payload.
/// The format is canonical per supplied maximal span plan, not a new protocol.
pub fn encode(b: &[u8], spans: &[Span]) -> Result<Vec<u8>, Error> {
    if b.is_empty() || b.len() > MAX_BYTES || spans.is_empty() || spans.len() > MAX_BLOCKS {
        return Err("envelope bounds");
    }
    let mut out = MAGIC.to_vec();
    u32_put(&mut out, b.len())?;
    u32_put(&mut out, spans.len())?;
    let mut pos = 0;
    let mut previous = None;
    for s in spans {
        if s.start != pos || s.end <= s.start || s.end > b.len() {
            return Err("noncontiguous span");
        }
        if previous == Some(s.hint) {
            return Err("unmerged adjacent hints");
        }
        previous = Some(s.hint);
        let raw = &b[s.start..s.end];
        s.hint.validate(raw.len())?;
        let (mode, payload) = best(s.hint, raw);
        out.extend_from_slice(&[s.hint as u8, mode]);
        u32_put(&mut out, raw.len())?;
        u32_put(&mut out, payload.len())?;
        out.extend_from_slice(&payload);
        pos = s.end;
    }
    if pos != b.len() {
        return Err("incomplete spans");
    }
    Ok(out)
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let b = self.b.get(self.pos..end).ok_or("truncated")?;
        self.pos = end;
        Ok(b)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<usize, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| "u32")?) as usize)
    }
    fn done(&self) -> bool {
        self.pos == self.b.len()
    }
}

fn unpack(mode: u8, hint: Hint, n: usize, payload: &[u8]) -> Result<Vec<u8>, Error> {
    hint.validate(n)?;
    if mode == 0 {
        if payload.len() != n {
            return Err("raw length");
        }
        return Ok(payload.to_vec());
    }
    let mut r = Reader { b: payload, pos: 0 };
    let mut out = Vec::new();
    match (hint, mode) {
        (Hint::Fields16, 1) => {
            let count = n / 16;
            let mask = r.take(mask_len(count))?;
            check_mask(mask, count)?;
            for i in 0..count {
                if bit(mask, i) {
                    let x = r.take(16)?;
                    if x.iter().all(|&v| v == 0) {
                        return Err("explicit zero alias");
                    }
                    out.extend_from_slice(x);
                } else {
                    out.extend_from_slice(&[0; 16]);
                }
            }
        }
        (Hint::Fields16, 2) => {
            for _ in 0..n / 16 {
                let len = r.byte()? as usize;
                if len > 16 {
                    return Err("bad field width");
                }
                let x = r.take(len)?;
                if len > 0 && x[len - 1] == 0 {
                    return Err("nonminimal field width");
                }
                out.extend_from_slice(x);
                out.resize(out.len() + 16 - len, 0);
            }
        }
        (Hint::Digests32, 3) => {
            let count = n / 32;
            let mask = r.take(mask_len(count))?;
            check_mask(mask, count)?;
            let mut table = Vec::<[u8; 32]>::new();
            let mut seen = BTreeMap::new();
            for i in 0..count {
                let x = if bit(mask, i) {
                    let x: [u8; 32] = r.take(32)?.try_into().map_err(|_| "digest")?;
                    if table.len() > u16::MAX as usize || seen.insert(x, ()).is_some() {
                        return Err("duplicate or oversized dictionary");
                    }
                    table.push(x);
                    x
                } else {
                    let idx =
                        u16::from_le_bytes(r.take(2)?.try_into().map_err(|_| "index")?) as usize;
                    *table
                        .get(idx)
                        .ok_or("forward or out-of-range dictionary index")?
                };
                out.extend_from_slice(&x);
            }
        }
        _ => return Err("bad mode for hint"),
    }
    if !r.done() || out.len() != n {
        return Err("block trailing or length mismatch");
    }
    Ok(out)
}

pub fn decode(b: &[u8]) -> Result<Vec<u8>, Error> {
    if b.len() > MAX_BYTES + 12 + 10 * MAX_BLOCKS {
        return Err("encoded bounds");
    }
    let mut r = Reader { b, pos: 0 };
    if r.take(4)? != MAGIC {
        return Err("bad version");
    }
    let total = r.u32()?;
    let count = r.u32()?;
    if total == 0
        || total > MAX_BYTES
        || count == 0
        || count > MAX_BLOCKS
        || count > b.len().saturating_sub(12) / 10
    {
        return Err("envelope bounds");
    }
    let mut out = Vec::new();
    let mut previous = None;
    for _ in 0..count {
        let hint = Hint::parse(r.byte()?)?;
        let mode = r.byte()?;
        if previous == Some(hint) {
            return Err("unmerged adjacent hints");
        }
        previous = Some(hint);
        let n = r.u32()?;
        let len = r.u32()?;
        if n > total.saturating_sub(out.len()) || len > n {
            return Err("block bounds");
        }
        let payload = r.take(len)?;
        let raw = unpack(mode, hint, n, payload)?;
        let expected = best(hint, &raw);
        if expected.0 != mode || expected.1 != payload {
            return Err("noncanonical block");
        }
        out.extend_from_slice(&raw);
    }
    if out.len() != total || !r.done() {
        return Err("envelope trailing or length mismatch");
    }
    Ok(out)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = env::args().collect();
    if a.len() < 4 {
        return Err("usage: codec encode INPUT PLAN OUTPUT | codec decode INPUT OUTPUT".into());
    }
    if fs::metadata(&a[2])?.len() > (MAX_BYTES + 12 + 10 * MAX_BLOCKS) as u64 {
        return Err("input too large".into());
    }
    let b = fs::read(&a[2])?;
    let (result, output) = match a[1].as_str() {
        "encode" if a.len() == 5 => {
            let mut spans = Vec::new();
            for line in fs::read_to_string(&a[3])?.lines() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() != 3 {
                    return Err("plan syntax".into());
                }
                spans.push(Span {
                    hint: Hint::parse(fields[0].parse()?)?,
                    start: fields[1].parse()?,
                    end: fields[2].parse()?,
                });
            }
            (encode(&b, &spans)?, &a[4])
        }
        "decode" if a.len() == 4 => (decode(&b)?, &a[3]),
        _ => return Err("bad command".into()),
    };
    fs::write(output, &result)?;
    println!("MCP1 {} input={} output={}", a[1], b.len(), result.len());
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("MCP1 REJECT: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn nx(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }
    fn single(hint: Hint, b: &[u8]) -> Vec<u8> {
        encode(
            b,
            &[Span {
                hint,
                start: 0,
                end: b.len(),
            }],
        )
        .unwrap()
    }
    fn envelope(hint: Hint, mode: u8, n: usize, p: &[u8]) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        u32_put(&mut b, n).unwrap();
        u32_put(&mut b, 1).unwrap();
        b.extend_from_slice(&[hint as u8, mode]);
        u32_put(&mut b, n).unwrap();
        u32_put(&mut b, p.len()).unwrap();
        b.extend_from_slice(p);
        b
    }
    #[test]
    fn randomized_exact_roundtrip() {
        let mut seed = 0x4321654987;
        for hint in [Hint::Raw, Hint::Fields16, Hint::Digests32] {
            for trial in 0..200 {
                let width = if hint == Hint::Raw {
                    1
                } else if hint == Hint::Fields16 {
                    16
                } else {
                    32
                };
                let mut b = vec![0; width * (1 + nx(&mut seed) as usize % 150)];
                for x in b.chunks_mut(width) {
                    if trial % 4 == 0 {
                        continue;
                    }
                    for v in x.iter_mut() {
                        *v = (nx(&mut seed) % if trial % 4 == 1 { 3 } else { 256 }) as u8;
                    }
                    if trial % 4 == 2 {
                        for v in &mut x[width / 2..] {
                            *v = 0;
                        }
                    }
                    if hint == Hint::Digests32 && trial % 3 == 0 {
                        x.fill((trial % 7) as u8);
                    }
                }
                let e = single(hint, &b);
                assert_eq!(decode(&e).unwrap(), b);
                assert_eq!(single(hint, &decode(&e).unwrap()), e);
            }
        }
    }

    #[test]
    fn arbitrary_inputs_and_mutations_never_panic() {
        let mut seed = 0x3159_abcd;
        let base = single(Hint::Digests32, &[7; 128]);
        for i in 0..2000 {
            let mut b = if i % 2 == 0 {
                vec![0; (nx(&mut seed) as usize) % 300]
            } else {
                base.clone()
            };
            if i % 2 == 0 {
                for v in &mut b {
                    *v = nx(&mut seed) as u8;
                }
            } else {
                let n = nx(&mut seed) as usize % b.len();
                b[n] ^= (nx(&mut seed) as u8) | 1;
            }
            let result = std::panic::catch_unwind(|| decode(&b));
            assert!(result.is_ok());
            if let Ok(raw) = result.unwrap() {
                assert!(raw.len() <= MAX_BYTES);
            }
        }
    }
    #[test]
    fn malformed_truncated_trailing_bounds_and_versions() {
        for h in [Hint::Raw, Hint::Fields16, Hint::Digests32] {
            let e = single(h, &[0; 128]);
            for n in 0..e.len() {
                assert!(decode(&e[..n]).is_err(), "truncation {h:?}/{n}");
            }
            let mut bad = e.clone();
            bad.push(0);
            assert!(decode(&bad).is_err());
            for off in [0, 4, 8, 12, 13, 14, 18] {
                let mut bad = e.clone();
                bad[off] = 255;
                assert!(decode(&bad).is_err(), "offset {off}");
            }
        }
    }
    #[test]
    fn dictionary_aliases_indices_and_mask_rejected() {
        let mut p = vec![1];
        p.extend_from_slice(&[8; 32]);
        p.extend_from_slice(&0u16.to_le_bytes());
        assert!(decode(&envelope(Hint::Digests32, 3, 64, &p)).is_ok());
        let mut bad = p.clone();
        bad[33..35].copy_from_slice(&1u16.to_le_bytes());
        assert!(decode(&envelope(Hint::Digests32, 3, 64, &bad)).is_err());
        bad = p.clone();
        bad[0] = 0;
        assert!(decode(&envelope(Hint::Digests32, 3, 64, &bad)).is_err());
        bad = p.clone();
        bad[0] |= 128;
        assert!(decode(&envelope(Hint::Digests32, 3, 64, &bad)).is_err());
        // Distinct slots may legally reference one digest; a second INLINE copy is an alias.
        let mut alias = vec![3];
        alias.extend_from_slice(&[8; 32]);
        alias.extend_from_slice(&[8; 32]);
        assert!(decode(&envelope(Hint::Digests32, 3, 64, &alias)).is_err());
        assert!(unpack(3, Hint::Digests32, 64, &alias).is_err());
    }
    #[test]
    fn zero_and_width_aliases_rejected() {
        let mut p = vec![1];
        p.extend_from_slice(&[0; 16]);
        assert!(unpack(1, Hint::Fields16, 16, &p).is_err());
        assert!(unpack(1, Hint::Fields16, 16, &[128]).is_err());
        assert!(unpack(2, Hint::Fields16, 16, &[17]).is_err());
        assert!(unpack(2, Hint::Fields16, 16, &[2, 1, 0]).is_err());
        assert!(decode(&envelope(Hint::Fields16, 0, 128, &[0; 128])).is_err());
    }
    #[test]
    fn span_gaps_overlap_duplicate_spans_and_partial_elements_rejected() {
        let b = [0; 64];
        for spans in [
            vec![Span {
                hint: Hint::Raw,
                start: 1,
                end: 64,
            }],
            vec![
                Span {
                    hint: Hint::Raw,
                    start: 0,
                    end: 32,
                },
                Span {
                    hint: Hint::Raw,
                    start: 0,
                    end: 32,
                },
            ],
            vec![
                Span {
                    hint: Hint::Raw,
                    start: 0,
                    end: 32,
                },
                Span {
                    hint: Hint::Raw,
                    start: 32,
                    end: 64,
                },
            ],
            vec![Span {
                hint: Hint::Fields16,
                start: 0,
                end: 63,
            }],
            vec![Span {
                hint: Hint::Raw,
                start: 0,
                end: 32,
            }],
        ] {
            assert!(encode(&b, &spans).is_err());
        }
    }
}
