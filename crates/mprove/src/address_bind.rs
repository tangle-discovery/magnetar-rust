//! Bind BinaryTwist address-bit evaluations to the arithmetic trace.
//! Collision/nonempty arguments prove one-hotness; this reduction proves
//! WHICH cell each one-hot selects. Its residual column claims require the
//! shared PCS or the owning virtual consumer, just like other C3 claims.

use crate::memstages::{RecordingBridge, ScProof};
use marith::{
    cols::Cols,
    layout::{flags_bits, Layout},
    trace::PackedBits,
    visa::{alu_bits, class},
};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::CFactor;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub trait TraceBits {
    fn rows(&self) -> usize;
    fn w_vars(&self) -> usize;
    fn bit(&self, row: usize, column: usize) -> u8;
}
impl TraceBits for PackedBits {
    fn rows(&self) -> usize {
        self.rows()
    }
    fn w_vars(&self) -> usize {
        self.w_vars()
    }
    fn bit(&self, row: usize, column: usize) -> u8 {
        self.bit(row, column)
    }
}
impl TraceBits for mspartan::WitnessBits {
    fn rows(&self) -> usize {
        self.rows()
    }
    fn w_vars(&self) -> usize {
        self.w_vars()
    }
    fn bit(&self, row: usize, column: usize) -> u8 {
        self.bit(row, column)
    }
}

fn field(x: usize) -> F {
    F::from_k(K(x as u128))
}

#[derive(Clone, Copy, Debug)]
pub enum Port {
    RegisterRead(usize),
    RegisterWrite,
    RamRead,
    RamWrite,
    /// Compressed byte-address query on virtual RamWa. `bits` contains
    /// its single claimed value; gamma holds the 32 column weights.
    RamWriteByte,
}

#[derive(Clone, Debug)]
pub struct AddressQuery {
    pub port: Port,
    /// The verifier reconstructs this point inside the Twist transcript.
    pub point: Vec<F>,
    pub bits: Vec<F>,
    /// Drawn after bits, before the Twist bit-binding sumcheck.
    pub gamma: Vec<F>,
}

#[derive(Clone)]
pub struct AddressProof {
    pub sc: ScProof,
    /// Evaluations of the verifier's sorted set of absolute trace columns.
    pub columns: Vec<F>,
}

#[derive(Clone)]
struct Expr {
    constant: F,
    terms: Vec<(u32, F)>,
}
impl Expr {
    fn constant(x: F) -> Self {
        Self {
            constant: x,
            terms: Vec::new(),
        }
    }
    fn column(col: u32) -> Self {
        Self {
            constant: F::ZERO,
            terms: vec![(col, F::ONE)],
        }
    }
    fn complement(mut self) -> Self {
        self.constant = self.constant.add(F::ONE);
        self
    }
    fn at(&self, mut get: impl FnMut(u32) -> F) -> F {
        self.terms
            .iter()
            .fold(self.constant, |v, &(c, w)| v.add(w.mul(get(c))))
    }
}

fn weighted(start: u32, gamma: &[F]) -> Expr {
    Expr {
        constant: F::ZERO,
        terms: gamma
            .iter()
            .enumerate()
            .map(|(i, &w)| (start + i as u32, w))
            .collect(),
    }
}
fn packed_constant(gamma: &[F], index: usize) -> F {
    gamma
        .iter()
        .enumerate()
        .filter(|&(i, _)| index >> i & 1 != 0)
        .fold(F::ZERO, |sum, (_, &g)| sum.add(g))
}

/// Public polynomial structure. Only existing trace columns occur here;
/// no witness-provided gate, one-hot index or arithmetic address is trusted.
fn expressions(layout: &Layout, query: &AddressQuery) -> Result<Vec<Vec<Expr>>, String> {
    let c = Cols::new(layout.clone());
    let ecall = Expr::column(c.fclass(class::ECALL));
    let weff = Expr::column(c.fl(flags_bits::WEFF));
    let g = &query.gamma;
    if query.point.len() != layout.log_t as usize
        || if matches!(query.port, Port::RamWriteByte) { query.bits.len() != 1 }
           else { query.bits.len() != g.len() } {
        return Err("address binding query shape".into());
    }
    match query.port {
        Port::RegisterRead(port) if g.len() == 6 && port < 2 => {
            let raw = weighted(if port == 0 { c.frs1(0) } else { c.frs2(0) }, g);
            let mut correction = raw.clone();
            correction.constant = packed_constant(g, if port == 0 { 17 } else { 10 });
            Ok(vec![vec![raw], vec![ecall, correction]])
        }
        // An architectural third ECALL port is reserved for a1. Outside
        // ECALL it reads the never-written zero register.
        Port::RegisterRead(2) if g.len() == 6 => {
            Ok(vec![vec![ecall, Expr::constant(packed_constant(g, 11))]])
        }
        Port::RegisterWrite if g.len() == 6 => {
            let raw = weighted(c.frd(0), g);
            let mut tmp = vec![
                weff.clone(),
                ecall.clone().complement(),
                Expr::constant(g[5]),
            ];
            // Compute eq6(rd,0) here, rather than assuming an auxiliary
            // zero-test tree has the needed width or was correctly pinned.
            tmp.extend((0..6).map(|i| Expr::column(c.frd(i)).complement()));
            Ok(vec![
                vec![weff.clone(), ecall.clone().complement(), raw],
                tmp,
                vec![weff, ecall, Expr::constant(packed_constant(g, 10))],
            ])
        }
        Port::RamRead if g.len() == crate::ram_init::SELECTOR_BITS => {
            let load = Expr::column(c.fclass(class::LOAD));
            let store = Expr::column(c.fclass(class::STORE));
            let idle = Expr {
                constant: F::ONE,
                terms: vec![
                    (c.fclass(class::LOAD), F::ONE),
                    (c.fclass(class::STORE), F::ONE),
                ],
            };
            Ok(vec![
                vec![load, weighted(c.a(alu_bits::SUM, 3), &g[..29])],
                vec![store, weighted(c.a(alu_bits::SUM, 3), &g[..29])],
                vec![idle, Expr::constant(g[29])],
            ])
        }
        Port::RamWrite if g.len() == crate::ram_init::SELECTOR_BITS => {
            let store = Expr::column(c.fl(flags_bits::STORE_EN));
            Ok(vec![
                vec![store.clone(), weighted(c.a(alu_bits::SUM, 3), &g[..29])],
                vec![store.complement(), Expr::constant(g[29])],
            ])
        }
        Port::RamWriteByte if g.len() == 32 => Ok(vec![vec![
            Expr::column(c.fclass(class::STORE)),
            weighted(c.a(alu_bits::SUM, 3), &g[3..]),
        ]]),
        _ => Err("unsupported address binding port or width".into()),
    }
}

fn column_set(products: &[Vec<Expr>]) -> Vec<u32> {
    products
        .iter()
        .flatten()
        .flat_map(|e| e.terms.iter().map(|&(c, _)| c))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
fn bind(ts: &mut Transcript, layout: &Layout, q: &AddressQuery) {
    let port = match q.port {
        Port::RegisterRead(i) => i as u64,
        Port::RegisterWrite => 3,
        Port::RamRead => 4,
        Port::RamWrite => 5,
        Port::RamWriteByte => 6,
    };
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"twist-address-trace-binding-v1",
        &[layout.a_rom as u64, layout.log_t as u64, port],
        0,
        &[q.point.as_slice(), q.bits.as_slice(), q.gamma.as_slice()].concat(),
    );
}
fn absorb_final(ts: &mut Transcript, proof: &AddressProof) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"twist-address-trace-finals-v1",
        &[],
        0,
        &[proof.sc.finals.as_slice(), proof.columns.as_slice()].concat(),
    );
}
fn claim(q: &AddressQuery) -> F {
    if matches!(q.port, Port::RamWriteByte) { return q.bits[0]; }
    q.bits
        .iter()
        .zip(&q.gamma)
        .fold(F::ZERO, |s, (&b, &g)| s.add(b.mul(g)))
}

/// Convert a verifier-owned [cycle,byte-address-bit] query into the
/// Store-gated, aligned 32-bit SUM projection. This discharges RamWa
/// without citing RamWa again or committing a second copy of its bits.
pub fn ram_write_byte_query(layout: &Layout, point: &[F], value: F)
    -> Result<AddressQuery, String>
{
    let n = layout.log_t as usize;
    if point.len() != n + 5 { return Err("RamWa query geometry".into()); }
    Ok(AddressQuery { port: Port::RamWriteByte, point: point[..n].to_vec(),
        bits: vec![value], gamma: mpoly::eq_table256(&point[n..]) })
}

/// Prove the port-selection relation at the address argument's own query.
pub fn prove(
    layout: &Layout,
    trace: &impl TraceBits,
    query: &AddressQuery,
    ts: &mut Transcript,
) -> Result<(AddressProof, Vec<(u32, Vec<F>, F)>), String> {
    let expressions = expressions(layout, query)?;
    let n = layout.log_t as usize;
    if trace.rows() != 1 << n || trace.w_vars() != layout.total_cols() as usize {
        return Err("address binding trace geometry".into());
    }
    let eq = mpoly::eq_table256(&query.point);
    let expected = (0..trace.rows()).fold(F::ZERO, |sum, j| {
        let value = expressions.iter().fold(F::ZERO, |s, prod| {
            s.add(prod.iter().fold(F::ONE, |p, expr| {
                p.mul(expr.at(|c| field(trace.bit(j, c as usize) as usize)))
            }))
        });
        sum.add(eq[j].mul(value))
    });
    if expected != claim(query) {
        return Err("Twist address does not select arithmetic trace port".into());
    }
    bind(ts, layout, query);
    let pos: Vec<_> = (0..n).collect();
    let products = expressions
        .iter()
        .map(|prod| {
            let mut fs = vec![CFactor::Eq {
                pt: query.point.clone(),
                pos: pos.clone(),
                scalar: F::ONE,
            }];
            fs.extend(prod.iter().map(|expr| {
                CFactor::Tab {
                    src: Arc::new(
                        (0..trace.rows())
                            .map(|j| expr.at(|c| field(trace.bit(j, c as usize) as usize)))
                            .collect(),
                    ),
                    pos: pos.clone(),
                }
            }));
            fs
        })
        .collect();
    let mut bridge = RecordingBridge {
        ts,
        chal: Vec::new(),
        dom: dom::TWIST,
    };
    let (rounds, finals) = msumcheck::prove_compact(products, n, &mut bridge, dom::TWIST, 1)
        .map_err(|e| format!("address binding sumcheck: {e:?}"))?;
    let rho = bridge.chal;
    let columns: Vec<_> = column_set(&expressions)
        .iter()
        .map(|&c| {
            let values: Vec<_> = (0..trace.rows())
                .map(|j| field(trace.bit(j, c as usize) as usize))
                .collect();
            mpoly::fold_table256(&values, &rho)
        })
        .collect();
    let proof = AddressProof {
        sc: ScProof {
            rounds,
            finals: finals.into_iter().flatten().collect(),
        },
        columns,
    };
    let residual = column_claims(layout, &column_set(&expressions), &rho, &proof.columns)?;
    absorb_final(ts, &proof);
    Ok((proof, residual))
}

pub fn verify(
    layout: &Layout,
    query: &AddressQuery,
    proof: &AddressProof,
    ts: &mut Transcript,
) -> Result<Vec<(u32, Vec<F>, F)>, String> {
    let expressions = expressions(layout, query)?;
    let cols = column_set(&expressions);
    let total: usize = expressions.iter().map(|p| p.len() + 1).sum();
    if proof.columns.len() != cols.len() || proof.sc.finals.len() != total {
        return Err("address binding final shape".into());
    }
    bind(ts, layout, query);
    let mut i = 0;
    let closing = expressions.iter().fold(F::ZERO, |sum, prod| {
        let mut value = F::ONE;
        for _ in 0..=prod.len() {
            value = value.mul(proof.sc.finals[i]);
            i += 1;
        }
        sum.add(value)
    });
    let degree = expressions.iter().map(|p| p.len() + 1).max().unwrap();
    let rho = msumcheck::verify_sched(
        claim(query),
        &proof.sc.rounds,
        &vec![degree; layout.log_t as usize],
        closing,
        ts,
        dom::TWIST,
    )
    .map_err(|e| format!("address binding sumcheck: {e:?}"))?;
    let values: BTreeMap<_, _> = cols
        .iter()
        .copied()
        .zip(proof.columns.iter().copied())
        .collect();
    let eq = mpoly::eq_points256(&query.point, &rho);
    let mut fi = 0;
    for prod in &expressions {
        if proof.sc.finals[fi] != eq {
            return Err("address binding equality kernel".into());
        }
        fi += 1;
        for expr in prod {
            if proof.sc.finals[fi] != expr.at(|col| values[&col]) {
                return Err("address binding factor differs from trace columns".into());
            }
            fi += 1;
        }
    }
    absorb_final(ts, proof);
    column_claims(layout, &cols, &rho, &proof.columns)
}

fn column_claims(
    layout: &Layout,
    cols: &[u32],
    rho: &[F],
    values: &[F],
) -> Result<Vec<(u32, Vec<F>, F)>, String> {
    cols.iter()
        .zip(values)
        .map(|(&column, &value)| {
            let (index, cube) = layout
                .seg_subcubes()
                .into_iter().enumerate()
                .find(|(_, sc)| {
                    sc.id.is_some()
                        && column as u64 >= sc.start
                        && (column as u64) < sc.start + (1 << sc.log_len)
                })
                .ok_or("address binding trace column outside layout")?;
            let offset = column as u64 - cube.start;
            let mut point: Vec<_> = (0..cube.log_len)
                .map(|i| field(((offset >> i) & 1) as usize))
                .collect();
            point.extend_from_slice(rho);
            // Preserve full-layout indices even if the eventual PCS omits
            // virtual components. Its verifier must explicitly remap them.
            // A segment id and local width cannot identify repeated Alu cubes.
            Ok((EXACT_COMPONENT | index as u32, point, value))
        })
        .collect()
}

/// Access the existing full-layout source-column adapter. Callers derive
/// absolute columns from their public relation; this does not compact or
/// change the root-owned exact-component identity policy.
pub fn trace_column_claims(layout: &Layout, columns: &[u32], rho: &[F], values: &[F])
    -> Result<Vec<(u32, Vec<F>, F)>, String>
{
    if columns.len() != values.len() || rho.len() != layout.log_t as usize {
        return Err("source trace-column dimensions".into());
    }
    column_claims(layout, columns, rho, values)
}

/// Shared with the root's already checked A1 component-selector ABI.
pub const EXACT_COMPONENT: u32 = 0x8000_0000;
