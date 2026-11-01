//! Source-bound writable-range reduction for the commission's PF_X rule.
//!
//! Static rows describe the canonical dyadic complement of full PF_X memsz
//! intervals: base[32], fixed-bit mask[32], valid[1], zero padding[63].
//! A naturally aligned store must fit one valid block. Its deterministic
//! row index is committed in early G. We sum a random containment residual
//! over (cycle, table row), selecting the latter by the committed index bits.
//! Table-variable rounds have degree3; cycle rounds degree ell+4. Every
//! returned source/index/table scalar MUST be authenticated by joint PCS.
//! This lower seam does not itself modify C3 or claim that PCS is discharged.
use crate::memwire256::{absorb_flds, challenge_vec, StageClaim};
use crate::wire::{put_field256, put_u32, SectionReader};
use marith::{
    cols::Cols,
    layout::Layout,
    visa::{alu_bits, class},
};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mvm::elf::Program;

pub const AUX_PERMISSION_INDEX: u32 = 160;
pub const INDEX_COL_LOG: usize = 5;
pub const STATIC_COL_LOG: usize = 7;
pub const STATIC_COLUMNS: usize = 65;
pub const SOURCE_COLUMNS: usize = 35;
pub const MAX_ROW_LOG: usize = 22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub base: u32,
    pub free_bits: u32,
}
impl Block {
    pub fn mask(self) -> u32 {
        !((1u64 << self.free_bits) - 1) as u32
    }
    pub fn contains_store(self, address: u32, width_log: u32) -> bool {
        self.free_bits >= width_log && address & self.mask() == self.base
    }
}
#[derive(Clone, Debug)]
pub struct PermissionTable {
    pub blocks: Vec<Block>,
    pub log_rows: usize,
}
impl PermissionTable {
    pub fn from_program(program: &Program) -> Result<Self, String> {
        // ELF e_phnum is u16. Bound storage by segment count, not addresses.
        if program.xsegs.len() > u16::MAX as usize {
            return Err("permission segment count".into());
        }
        let mut intervals: Vec<_> = program
            .xsegs
            .iter()
            .filter(|(_, n)| *n != 0)
            .map(|&(s, n)| (s as u64, s as u64 + n as u64))
            .collect();
        intervals.sort_unstable();
        let mut cursor = 0u64;
        let mut blocks = Vec::new();
        for (start, end) in intervals {
            if start < cursor || end > 1u64 << 32 {
                return Err("permission interval geometry".into());
            }
            cover(cursor, start, &mut blocks);
            cursor = end;
        }
        cover(cursor, 1u64 << 32, &mut blocks);
        let log_rows = blocks.len().max(128).next_power_of_two().trailing_zeros() as usize;
        if log_rows > MAX_ROW_LOG {
            return Err("permission table exceeds ELF-derived envelope".into());
        }
        Ok(Self { blocks, log_rows })
    }
    pub fn row(&self, row: usize) -> u128 {
        self.blocks.get(row).map_or(0, |b| {
            b.base as u128 | ((b.mask() as u128) << 32) | (1u128 << 64)
        })
    }
    pub fn packed_table(&self) -> Vec<K> {
        (0..1usize << self.log_rows)
            .map(|i| K(self.row(i)))
            .collect()
    }
    pub fn bit_table(&self) -> Vec<u8> {
        (0..1usize << self.log_rows)
            .flat_map(|i| (0..128).map(move |b| ((self.row(i) >> b) & 1) as u8))
            .collect()
    }
    /// Exact full-byte interval control, separate from the polynomial test.
    pub fn allows(&self, address: u32, width_log: u32) -> bool {
        width_log <= 3
            && address as u64 % (1u64 << width_log) == 0
            && self
                .blocks
                .iter()
                .any(|b| b.contains_store(address, width_log))
    }
    pub fn indices(
        &self,
        layout: &Layout,
        bit: impl Fn(usize, usize) -> u8,
    ) -> Result<Vec<usize>, String> {
        geometry(layout, self.log_rows)?;
        let cols = source_columns(layout);
        (0..1usize << layout.log_t)
            .map(|j| {
                let source: Vec<_> = cols.iter().map(|&c| bit(j, c as usize) & 1).collect();
                if source[32] == 0 {
                    return Ok(0);
                }
                let a = (0..32).fold(0u32, |a, b| a | ((source[b] as u32) << b));
                let w = source[33] as u32 + 2 * source[34] as u32;
                if a as u64 % (1u64 << w) != 0 {
                    return Err("permission witness needs CPU natural alignment".into());
                }
                self.blocks
                    .iter()
                    .position(|b| b.contains_store(a, w))
                    .ok_or_else(|| "store intersects instruction memory".into())
            })
            .collect()
    }
}
fn cover(mut start: u64, end: u64, blocks: &mut Vec<Block>) {
    while start < end {
        let align = start.trailing_zeros().min(32);
        let remain = 63 - (end - start).leading_zeros();
        let free_bits = align.min(remain);
        blocks.push(Block {
            base: start as u32,
            free_bits,
        });
        start += 1u64 << free_bits;
    }
}
fn geometry(layout: &Layout, ell: usize) -> Result<(), String> {
    if layout.a_ram != 32 || layout.log_t > 24 || !(7..=MAX_ROW_LOG).contains(&ell) {
        return Err("permission source geometry".into());
    }
    Ok(())
}
pub fn source_columns(layout: &Layout) -> Vec<u32> {
    let c = Cols::new(layout.clone());
    (0..32)
        .map(|b| c.a(alu_bits::SUM, b))
        .chain([c.fclass(class::STORE), c.fwidth(0), c.fwidth(1)])
        .collect()
}
/// Index bits are column-major within each32-bit cycle row, like ExtraTab.
pub fn index_bit_table(indices: &[usize], ell: usize) -> Result<Vec<u8>, String> {
    if !indices.len().is_power_of_two()
        || !(7..=MAX_ROW_LOG).contains(&ell)
        || indices.iter().any(|&i| i >= 1usize << ell)
    {
        return Err("permission index shape".into());
    }
    Ok(indices
        .iter()
        .flat_map(|&i| (0..32).map(move |b| if b < ell { ((i >> b) & 1) as u8 } else { 0 }))
        .collect())
}
#[derive(Clone, Debug)]
pub struct PermissionProof {
    pub table_rounds: Vec<[F; 4]>,
    pub table: Vec<F>,
    pub cycle_rounds: Vec<Vec<F>>,
    pub source: Vec<F>,
    pub index: Vec<F>,
}
#[derive(Clone)]
pub struct PermissionClaims {
    pub trace: Vec<StageClaim>,
    pub table: Vec<(Vec<F>, F)>,
}
fn prefix(tr: &mut Transcript, layout: &Layout, ell: usize) -> Result<(Vec<F>, Vec<F>), String> {
    geometry(layout, ell)?;
    tr.absorb_bytes(dom::TWIST, b"Magnetar/RAM-permission/dyadic32/source/v1");
    for n in [
        layout.a_rom,
        layout.log_t,
        ell as u32,
        AUX_PERMISSION_INDEX,
        INDEX_COL_LOG as u32,
        STATIC_COL_LOG as u32,
    ] {
        tr.absorb_u32(dom::TWIST, n);
    }
    Ok((
        challenge_vec(tr, dom::TWIST, 36),
        challenge_vec(tr, dom::TWIST, layout.log_t as usize),
    ))
}
fn polynomial(cs: &[F], x: F) -> F {
    cs.iter().rev().fold(F::ZERO, |a, &c| a.mul(x).add(c))
}
fn multiply_linear(poly: &[F], a: F, b: F) -> Vec<F> {
    let mut out = vec![F::ZERO; poly.len() + 1];
    for (i, &c) in poly.iter().enumerate() {
        out[i] = out[i].add(c.mul(a));
        out[i + 1] = out[i + 1].add(c.mul(b));
    }
    out
}
fn residual(s: &[F], t: &[F], g: &[F]) -> F {
    let mut r = g[35].mul(F::ONE.add(t[64]));
    for b in 0..32 {
        r = r.add(g[b].mul(t[32 + b]).mul(s[b].add(t[b])));
    }
    let w01 = s[33].mul(s[34]);
    r.add(g[32].mul(t[32]).mul(s[33].add(s[34]).add(w01)))
        .add(g[33].mul(t[33]).mul(s[34]))
        .add(g[34].mul(t[34]).mul(w01))
}
fn claims(
    layout: &Layout,
    ell: usize,
    cycle: &[F],
    row: &[F],
    p: &PermissionProof,
) -> Result<PermissionClaims, String> {
    let mut trace =
        crate::ram_address::source_claims(layout, &source_columns(layout), cycle, &p.source)?;
    for b in 0..ell {
        let mut point = (0..INDEX_COL_LOG)
            .map(|i| F::from_k(K(((b >> i) & 1) as u128)))
            .collect::<Vec<_>>();
        point.extend_from_slice(cycle);
        trace.push(StageClaim {
            code: AUX_PERMISSION_INDEX,
            point,
            value: p.index[b],
        });
    }
    let table = (0..STATIC_COLUMNS)
        .map(|b| {
            let mut point = (0..STATIC_COL_LOG)
                .map(|i| F::from_k(K(((b >> i) & 1) as u128)))
                .collect::<Vec<_>>();
            point.extend_from_slice(row);
            (point, p.table[b])
        })
        .collect();
    Ok(PermissionClaims { trace, table })
}
/// Prove the source relation. Authenticate both residual sets externally.
pub fn prove(
    tr: &mut Transcript,
    layout: &Layout,
    table: &PermissionTable,
    indices: &[usize],
    bit: impl Fn(usize, usize) -> u8,
) -> Result<(PermissionProof, PermissionClaims), String> {
    let ell = table.log_rows;
    geometry(layout, ell)?;
    let n = layout.log_t as usize;
    let count = 1usize << n;
    if indices.len() != count || indices.iter().any(|&i| i >= 1usize << ell) {
        return Err("permission index dimensions".into());
    }
    let cols = source_columns(layout);
    // Reject invalid source data directly. This is not the verifier's gate:
    // the verifier checks the sumcheck and returns PCS residual obligations.
    for j in 0..count {
        if bit(j, cols[32] as usize) & 1 == 0 {
            continue;
        }
        let a = (0..32).fold(0u32, |a, b| {
            a | (((bit(j, cols[b] as usize) & 1) as u32) << b)
        });
        let w = (bit(j, cols[33] as usize) & 1) as u32 + 2 * (bit(j, cols[34] as usize) & 1) as u32;
        if !table
            .blocks
            .get(indices[j])
            .is_some_and(|b| b.contains_store(a, w))
        {
            return Err("invalid permission source relation".into());
        }
    }
    let (g, rho) = prefix(tr, layout, ell)?;
    let mut weight = mpoly::eq_table256(&rho);
    for j in 0..count {
        if bit(j, cols[32] as usize) & 1 == 0 {
            weight[j] = F::ZERO;
        }
    }
    let mut static_cols: Vec<Vec<F>> = (0..65)
        .map(|b| {
            (0..1usize << ell)
                .map(|i| F::from_k(K((table.row(i) >> b) & 1)))
                .collect()
        })
        .collect();
    let mut table_rounds = Vec::new();
    let mut row_point = Vec::new();
    for b in 0..ell {
        let mut msg = [F::ZERO; 4];
        for j in 0..count {
            let w = weight[j];
            if w == F::ZERO {
                continue;
            }
            let suffix = indices[j] >> (b + 1);
            let a: Vec<_> = static_cols.iter().map(|c| c[2 * suffix]).collect();
            let d: Vec<_> = static_cols
                .iter()
                .map(|c| c[2 * suffix].add(c[2 * suffix + 1]))
                .collect();
            let s: Vec<_> = cols
                .iter()
                .map(|&c| F::from_k(K((bit(j, c as usize) & 1) as u128)))
                .collect();
            let r0 = residual(&s, &a, &g);
            let mut r1 = g[35].mul(d[64]);
            let mut r2 = F::ZERO;
            for k in 0..32 {
                r1 = r1.add(g[k].mul(d[32 + k].mul(s[k].add(a[k])).add(a[32 + k].mul(d[k]))));
                r2 = r2.add(g[k].mul(d[32 + k]).mul(d[k]));
            }
            let w01 = s[33].mul(s[34]);
            r1 = r1
                .add(g[32].mul(d[32]).mul(s[33].add(s[34]).add(w01)))
                .add(g[33].mul(d[33]).mul(s[34]))
                .add(g[34].mul(d[34]).mul(w01));
            let h = if (indices[j] >> b) & 1 == 0 {
                F::ONE
            } else {
                F::ZERO
            };
            for (k, v) in [h.mul(r0), r0.add(h.mul(r1)), r1.add(h.mul(r2)), r2]
                .into_iter()
                .enumerate()
            {
                msg[k] = msg[k].add(w.mul(v));
            }
        }
        absorb_flds(tr, dom::TWIST, &msg);
        let r = challenge_vec(tr, dom::TWIST, 1)[0];
        row_point.push(r);
        table_rounds.push(msg);
        for j in 0..count {
            weight[j] = weight[j].mul(if (indices[j] >> b) & 1 == 0 {
                F::ONE.add(r)
            } else {
                r
            });
        }
        for c in &mut static_cols {
            mpoly::mle_bind256(c, r);
        }
    }
    let terminal_table: Vec<_> = static_cols.iter().map(|c| c[0]).collect();
    absorb_flds(tr, dom::TWIST, &terminal_table);
    // Cycle factors: eq(rho,j), STORE, ell index factors, compressed address
    // residual, width0, width1. Their product has degree at most ell+4.
    let mut factors = vec![mpoly::eq_table256(&rho), vec![F::ZERO; count]];
    factors.extend((0..ell + 3).map(|_| vec![F::ZERO; count]));
    for j in 0..count {
        let s: Vec<_> = cols
            .iter()
            .map(|&c| F::from_k(K((bit(j, c as usize) & 1) as u128)))
            .collect();
        factors[1][j] = s[32];
        for b in 0..ell {
            factors[2 + b][j] = F::ONE
                .add(row_point[b])
                .add(F::from_k(K(((indices[j] >> b) & 1) as u128)));
        }
        let mut address = g[35].mul(F::ONE.add(terminal_table[64]));
        for b in 0..32 {
            address = address.add(
                g[b].mul(terminal_table[32 + b])
                    .mul(s[b].add(terminal_table[b])),
            );
        }
        factors[ell + 2][j] = address;
        factors[ell + 3][j] = s[33];
        factors[ell + 4][j] = s[34];
    }
    let k0 = g[32].mul(terminal_table[32]);
    let k1 = k0.add(g[33].mul(terminal_table[33]));
    let k01 = k0.add(g[34].mul(terminal_table[34]));
    let mut cycle_rounds = Vec::new();
    let mut cycle = Vec::new();
    for _ in 0..n {
        let mut msg = vec![F::ZERO; ell + 5];
        for j in 0..factors[0].len() / 2 {
            let lin = |i: usize| {
                [
                    factors[i][2 * j],
                    factors[i][2 * j].add(factors[i][2 * j + 1]),
                ]
            };
            let l = lin(ell + 2);
            let w0 = lin(ell + 3);
            let w1 = lin(ell + 4);
            let mut p = vec![
                l[0].add(k0.mul(w0[0]))
                    .add(k1.mul(w1[0]))
                    .add(k01.mul(w0[0]).mul(w1[0])),
                l[1].add(k0.mul(w0[1]))
                    .add(k1.mul(w1[1]))
                    .add(k01.mul(w0[0].mul(w1[1]).add(w0[1].mul(w1[0])))),
                k01.mul(w0[1]).mul(w1[1]),
            ];
            for i in 0..ell + 2 {
                let f = lin(i);
                p = multiply_linear(&p, f[0], f[1]);
            }
            for (i, v) in p.into_iter().enumerate() {
                msg[i] = msg[i].add(v);
            }
        }
        absorb_flds(tr, dom::TWIST, &msg);
        let r = challenge_vec(tr, dom::TWIST, 1)[0];
        cycle.push(r);
        cycle_rounds.push(msg);
        for f in &mut factors {
            mpoly::mle_bind256(f, r);
        }
    }
    let e = mpoly::eq_table256(&cycle);
    let source = cols
        .iter()
        .map(|&c| {
            (0..count)
                .filter(|&j| bit(j, c as usize) & 1 == 1)
                .fold(F::ZERO, |a, j| a.add(e[j]))
        })
        .collect();
    let index = (0..ell)
        .map(|b| {
            (0..count)
                .filter(|&j| (indices[j] >> b) & 1 == 1)
                .fold(F::ZERO, |a, j| a.add(e[j]))
        })
        .collect();
    let p = PermissionProof {
        table_rounds,
        table: terminal_table,
        cycle_rounds,
        source,
        index,
    };
    absorb_flds(tr, dom::TWIST, &p.source);
    absorb_flds(tr, dom::TWIST, &p.index);
    let out = claims(layout, ell, &cycle, &row_point, &p)?;
    Ok((p, out))
}
pub fn verify(
    tr: &mut Transcript,
    layout: &Layout,
    ell: usize,
    p: &PermissionProof,
) -> Result<PermissionClaims, String> {
    geometry(layout, ell)?;
    if p.table_rounds.len() != ell
        || p.table.len() != 65
        || p.cycle_rounds.len() != layout.log_t as usize
        || p.cycle_rounds.iter().any(|r| r.len() != ell + 5)
        || p.source.len() != 35
        || p.index.len() != ell
    {
        return Err("permission proof dimensions".into());
    }
    let (g, rho) = prefix(tr, layout, ell)?;
    let mut expected = F::ZERO;
    let mut row = Vec::new();
    let mut cycle = Vec::new();
    for msg in &p.table_rounds {
        absorb_flds(tr, dom::TWIST, msg);
        if msg[0].add(polynomial(msg, F::ONE)) != expected {
            return Err("permission table sumcheck".into());
        }
        let r = challenge_vec(tr, dom::TWIST, 1)[0];
        row.push(r);
        expected = polynomial(msg, r);
    }
    absorb_flds(tr, dom::TWIST, &p.table);
    for msg in &p.cycle_rounds {
        absorb_flds(tr, dom::TWIST, msg);
        if msg[0].add(polynomial(msg, F::ONE)) != expected {
            return Err("permission cycle sumcheck".into());
        }
        let r = challenge_vec(tr, dom::TWIST, 1)[0];
        cycle.push(r);
        expected = polynomial(msg, r);
    }
    absorb_flds(tr, dom::TWIST, &p.source);
    absorb_flds(tr, dom::TWIST, &p.index);
    let chi = p
        .index
        .iter()
        .zip(&row)
        .fold(F::ONE, |a, (&i, &k)| a.mul(F::ONE.add(i).add(k)));
    let final_value = mpoly::eq_points256(&rho, &cycle)
        .mul(p.source[32])
        .mul(chi)
        .mul(residual(&p.source, &p.table, &g));
    if expected != final_value {
        return Err("permission source terminal".into());
    }
    claims(layout, ell, &cycle, &row, p)
}
pub fn to_bytes(p: &PermissionProof) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, 1);
    put_u32(&mut out, p.table_rounds.len() as u32);
    put_u32(&mut out, p.cycle_rounds.len() as u32);
    for msg in &p.table_rounds {
        for &x in msg {
            put_field256(&mut out, x);
        }
    }
    for &x in &p.table {
        put_field256(&mut out, x);
    }
    for msg in &p.cycle_rounds {
        for &x in msg {
            put_field256(&mut out, x);
        }
    }
    for &x in p.source.iter().chain(&p.index) {
        put_field256(&mut out, x);
    }
    out
}
pub fn from_bytes(bytes: &[u8], n: usize, ell: usize) -> Result<PermissionProof, String> {
    if n > 24
        || !(7..=MAX_ROW_LOG).contains(&ell)
        || bytes.len() != 12 + 32 * (5 * ell + (ell + 5) * n + 100)
    {
        return Err("permission codec size".into());
    }
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 1
        || sr.u32().map_err(|e| e.to_string())? as usize != ell
        || sr.u32().map_err(|e| e.to_string())? as usize != n
    {
        return Err("permission codec header".into());
    }
    let mut take = |count: usize| -> Result<Vec<F>, String> {
        (0..count)
            .map(|_| sr.field256().map_err(|e| e.to_string()))
            .collect()
    };
    let table_rounds = (0..ell)
        .map(|_| take(4).map(|v| [v[0], v[1], v[2], v[3]]))
        .collect::<Result<_, _>>()?;
    let table = take(65)?;
    let cycle_rounds = (0..n).map(|_| take(ell + 5)).collect::<Result<_, _>>()?;
    let source = take(35)?;
    let index = take(ell)?;
    Ok(PermissionProof {
        table_rounds,
        table,
        cycle_rounds,
        source,
        index,
    })
}
