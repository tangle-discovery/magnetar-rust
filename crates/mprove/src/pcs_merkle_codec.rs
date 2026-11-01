//! Lossless canonical dictionary encoding of the joint PCS authentication paths.
//!
//! This codec changes no PCS statement, query, transcript or verifier equation.
//! It restores the exact native `TotalProof` encoding before its existing parser
//! and verifier run. All non-path bytes (including every disclosed codeword and
//! the repaired bottom vector) remain literal. The dictionary is strictly sorted,
//! unique and fully used; reference width is determined by dictionary cardinality.
//! Geometry comes only from verifier-owned statements, never wire allocations.

use mpcs::commit::LigeritoParams;
use mpcs::evalarg::total::{self, Statement, TotalProof};
use std::ops::Range;

const MAGIC: &[u8; 8] = b"MPCSD001";
const HEADER: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accounting {
    pub native_bytes: usize,
    pub native_path_bytes: usize,
    pub literal_bytes: usize,
    pub dictionary_bytes: usize,
    pub index_bytes: usize,
    pub framing_bytes: usize,
    pub encoded_bytes: usize,
}

struct Layout {
    paths: Vec<Range<usize>>,
    nodes: usize,
    native_bytes: usize,
}

fn queries(p: &LigeritoParams, level: usize) -> Option<usize> {
    Some(
        p.queries
            .min(1usize.checked_shl(p.dims[level].0 + p.log_inv_rate)?),
    )
}

fn cols(p: &LigeritoParams, level: usize) -> Option<usize> {
    1usize.checked_shl(p.dims[level].1 + u32::from(level > 0))
}

fn add(offset: &mut usize, n: usize) -> Option<()> {
    *offset = offset.checked_add(n)?;
    Some(())
}

fn path(paths: &mut Vec<Range<usize>>, offset: &mut usize, n: usize) -> Option<()> {
    let start = *offset;
    add(offset, n)?;
    if n > 0 {
        paths.push(start..*offset);
    }
    Some(())
}

fn layout(statements: &[Statement]) -> Option<Layout> {
    // This call validates the complete shape and ordered table list first.
    let breakdown = total::byte_breakdown(statements).ok()?;
    let terminal = total::terminal_params(statements).ok()?;
    let mut paths = Vec::new();
    let mut offset = 40usize; // native joint magic and folded root
    for s in statements {
        let row = cols(&s.params, 0)?.checked_mul(16)?;
        let depth = (s.params.dims[0].0 + s.params.log_inv_rate) as usize;
        for _ in 0..queries(&s.params, 0)? {
            add(&mut offset, row)?;
            path(&mut paths, &mut offset, depth.checked_mul(32)?)?;
        }
    }
    add(
        &mut offset,
        breakdown.joint_rounds.checked_add(breakdown.joint_value)?,
    )?;
    let terminal_start = offset;
    add(&mut offset, terminal.r_levels().checked_mul(32)?)?;
    for i in 0..terminal.dims.len() {
        add(
            &mut offset,
            queries(&terminal, i)?
                .checked_mul(cols(&terminal, i)?)?
                .checked_mul(16)?,
        )?;
    }
    for i in 0..terminal.dims.len() {
        let depth = (terminal.dims[i].0 + terminal.log_inv_rate) as usize;
        path(
            &mut paths,
            &mut offset,
            queries(&terminal, i)?.checked_mul(depth)?.checked_mul(32)?,
        )?;
    }
    // The tail contains sumcheck rounds, the complete bottom vector, and w.
    // Cross-check against the canonical model instead of duplicating its size.
    let terminal_end = terminal_start.checked_add(breakdown.terminal)?;
    if offset > terminal_end || terminal_end != breakdown.total {
        return None;
    }
    let nodes = paths
        .iter()
        .try_fold(0usize, |n, p| n.checked_add(p.len() / 32))?;
    Some(Layout {
        paths,
        nodes,
        native_bytes: breakdown.total,
    })
}

fn index_width(count: usize) -> usize {
    if count <= 256 {
        1
    } else if count <= 65536 {
        2
    } else {
        4
    }
}

fn accounting(l: &Layout, count: usize) -> Option<Accounting> {
    let native_path_bytes = l.nodes.checked_mul(32)?;
    let literal_bytes = l.native_bytes.checked_sub(native_path_bytes)?;
    let dictionary_bytes = count.checked_mul(32)?;
    let index_bytes = l.nodes.checked_mul(index_width(count))?;
    let encoded_bytes = HEADER
        .checked_add(dictionary_bytes)?
        .checked_add(index_bytes)?
        .checked_add(literal_bytes)?;
    Some(Accounting {
        native_bytes: l.native_bytes,
        native_path_bytes,
        literal_bytes,
        dictionary_bytes,
        index_bytes,
        framing_bytes: HEADER,
        encoded_bytes,
    })
}

/// Encode a structurally valid native joint proof. This does not verify it.
pub fn encode(proof: &TotalProof, statements: &[Statement]) -> Option<Vec<u8>> {
    encode_native(&proof.to_bytes(statements)?, statements).map(|x| x.0)
}

/// Useful to an outer codec: only joint native bytes are accepted, never an
/// arbitrary byte stream or a proof-supplied list of path offsets.
pub fn encode_native(native: &[u8], statements: &[Statement]) -> Option<(Vec<u8>, Accounting)> {
    let l = layout(statements)?;
    if native.len() != l.native_bytes {
        return None;
    }
    TotalProof::from_bytes(native, statements)?;
    let mut dict: Vec<[u8; 32]> = l
        .paths
        .iter()
        .flat_map(|r| native[r.clone()].chunks_exact(32))
        .map(|b| b.try_into().unwrap())
        .collect();
    dict.sort_unstable();
    dict.dedup();
    let count = u32::try_from(dict.len()).ok()?;
    let sizes = accounting(&l, dict.len())?;
    let width = index_width(dict.len());
    let mut out = Vec::with_capacity(sizes.encoded_bytes);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for d in &dict {
        out.extend_from_slice(d);
    }
    for r in &l.paths {
        for b in native[r.clone()].chunks_exact(32) {
            let key: &[u8; 32] = b.try_into().unwrap();
            let i = u32::try_from(dict.binary_search(key).ok()?).ok()?;
            out.extend_from_slice(&i.to_le_bytes()[..width]);
        }
    }
    let mut previous = 0;
    for r in &l.paths {
        out.extend_from_slice(&native[previous..r.start]);
        previous = r.end;
    }
    out.extend_from_slice(&native[previous..]);
    if out.len() != sizes.encoded_bytes {
        return None;
    }
    Some((out, sizes))
}

/// Restore exact native bytes. Rejects noncanonical dictionaries, bad indices,
/// unused entries, unsupported geometry, truncation, and every trailing byte.
pub fn decode_native(bytes: &[u8], statements: &[Statement]) -> Option<Vec<u8>> {
    if bytes.get(..8)? != MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
    // Bound proof-controlled cardinality before any dictionary allocation.
    let l = layout(statements)?;
    if count > l.nodes || (count == 0) != (l.nodes == 0) {
        return None;
    }
    let sizes = accounting(&l, count)?;
    if bytes.len() != sizes.encoded_bytes {
        return None;
    }
    let dict_end = HEADER.checked_add(sizes.dictionary_bytes)?;
    let dict = bytes.get(HEADER..dict_end)?;
    if dict
        .chunks_exact(32)
        .zip(dict.chunks_exact(32).skip(1))
        .any(|(a, b)| a >= b)
    {
        return None;
    }
    let width = index_width(count);
    let refs_end = dict_end.checked_add(sizes.index_bytes)?;
    let mut refs = bytes.get(dict_end..refs_end)?.chunks_exact(width);
    let mut literal = refs_end;
    let mut native = Vec::with_capacity(l.native_bytes);
    let mut used = vec![false; count];
    for r in &l.paths {
        let end = literal.checked_add(r.start.checked_sub(native.len())?)?;
        native.extend_from_slice(bytes.get(literal..end)?);
        literal = end;
        for _ in 0..r.len() / 32 {
            let mut raw = [0u8; 4];
            raw[..width].copy_from_slice(refs.next()?);
            let i = u32::from_le_bytes(raw) as usize;
            *used.get_mut(i)? = true;
            native.extend_from_slice(
                dict.get(i.checked_mul(32)?..i.checked_add(1)?.checked_mul(32)?)?,
            );
        }
    }
    if refs.next().is_some() || used.iter().any(|x| !x) {
        return None;
    }
    native.extend_from_slice(bytes.get(literal..)?);
    if native.len() != l.native_bytes {
        return None;
    }
    TotalProof::from_bytes(&native, statements)?;
    Some(native)
}

pub fn decode(bytes: &[u8], statements: &[Statement]) -> Option<TotalProof> {
    TotalProof::from_bytes(&decode_native(bytes, statements)?, statements)
}

#[cfg(test)]
#[path = "pcs_merkle_codec_tests.rs"]
mod tests;
