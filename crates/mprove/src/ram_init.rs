//! Sparse initial RAM over the entire 32-bit byte address space.
//!
//! The preprocessing commitment holds 128-bit records, never an address-sized
//! array: value bits 0..64, actual word-index bits 64..93, then zero padding.
//! The sorted records are fixed by the ELF, with zero-valued padding records.
//! An initial-memory query reduces to evaluations of this same bit table.
//! No address remapping or unproved dictionary lookup enters the reduction.

use crate::memstages::{RecordingBridge, ScProof};
use mfield::tower256::F256 as F;
use mhash::{dom, Transcript};
use msumcheck::CFactor;
use mvm::elf::Program;
use std::collections::BTreeMap;
use std::sync::Arc;

fn field(value: u128) -> F {
    F::from_k(mfield::K(value))
}

pub const WORD_BITS: usize = 29;
/// Three equal 10-bit components. The extra bit selects an isolated idle cell.
pub const SELECTOR_BITS: usize = 30;
pub const IDLE_CELL: usize = 1 << WORD_BITS;
pub const MIN_SLOTS: usize = 64;
pub type InitClaim = (Vec<F>, F);

#[derive(Clone, Debug)]
pub struct SparseRam0 {
    /// Strictly increasing real word indices and nonzero little-endian words.
    pub entries: Vec<(usize, u64)>,
}

impl SparseRam0 {
    pub fn from_program(prog: &Program) -> Result<Self, String> {
        let mut words = BTreeMap::<usize, u64>::new();
        for (base, bytes) in &prog.dsegs {
            if u64::from(*base) + bytes.len() as u64 > 1u64 << 32 {
                return Err("initial data segment exceeds 32-bit byte addresses".into());
            }
            for (i, &byte) in bytes.iter().enumerate() {
                if byte != 0 {
                    let address = *base as usize + i;
                    *words.entry(address >> 3).or_default() |=
                        u64::from(byte) << (8 * (address & 7));
                }
            }
        }
        Ok(Self {
            entries: words.into_iter().collect(),
        })
    }

    pub fn slots(&self) -> usize {
        self.entries.len().max(MIN_SLOTS).next_power_of_two()
    }

    pub fn log_slots(&self) -> usize {
        self.slots().trailing_zeros() as usize
    }

    pub fn bit_table(&self) -> Vec<u8> {
        let mut table = vec![0; 128 * self.slots()];
        for (slot, &(address, value)) in self.entries.iter().enumerate() {
            for bit in 0..64 {
                table[128 * slot + bit] = ((value >> bit) & 1) as u8;
            }
            for bit in 0..WORD_BITS {
                table[128 * slot + 64 + bit] = ((address >> bit) & 1) as u8;
            }
        }
        table
    }

    /// Initial memory MLE at [value-bit point (6), selector point (30)].
    /// The spare selector coordinate is zero for every initialized real cell.
    pub fn eval(&self, address: &[F], value: &[F]) -> Result<F, String> {
        shape(address, value, self.log_slots())?;
        let weights = mpoly::eq_table256(value);
        Ok(self.entries.iter().fold(F::ZERO, |sum, &(index, word)| {
            let compressed = (0..64)
                .filter(|&i| word >> i & 1 != 0)
                .fold(F::ZERO, |acc, i| acc.add(weights[i]));
            sum.add(eq_index(address, index).mul(compressed))
        }))
    }
}

fn shape(address: &[F], value: &[F], log_slots: usize) -> Result<(), String> {
    if address.len() != SELECTOR_BITS || value.len() != 6 || !(6..=29).contains(&log_slots) {
        return Err("sparse RAM0 query geometry".into());
    }
    Ok(())
}

fn eq_index(point: &[F], index: usize) -> F {
    point.iter().enumerate().fold(F::ONE, |acc, (bit, &r)| {
        acc.mul(F::ONE.add(r).add(field(((index >> bit) & 1) as u128)))
    })
}

fn bind_query(ts: &mut Transcript, log_slots: usize, address: &[F], value: &[F], claim: F) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"sparse-initial-ram-v1",
        &[log_slots as u64, WORD_BITS as u64, 128],
        0,
        &[address, value, &[claim]].concat(),
    );
}

fn absorb_finals(ts: &mut Transcript, log_slots: usize, finals: &[F]) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"sparse-initial-ram-finals-v1",
        &[log_slots as u64, WORD_BITS as u64, 128],
        0,
        finals,
    );
}

fn claims(address: &[F], value: &[F], rho: &[F], finals: &[F]) -> Vec<InitClaim> {
    let mut out = Vec::with_capacity(WORD_BITS + 1);
    for bit in 0..WORD_BITS {
        let mut point: Vec<_> = (0..7)
            .map(|i| field((((64 + bit) >> i) & 1) as u128))
            .collect();
        point.extend_from_slice(rho);
        out.push((point, finals[bit].add(F::ONE).add(address[bit])));
    }
    let mut point = value.to_vec();
    point.push(F::ZERO); // record column 0..63: the value, not the index
    point.extend_from_slice(rho);
    out.push((point, finals[WORD_BITS]));
    out
}

/// Prove M0(address,value)=claim using only O(number of initialized words)
/// storage. The 29 address factors and compressed value have degree 30 per
/// slot variable; no interpolation in a subfield restricts the challenges.
/// All returned claims MUST be opened against preprocessing cm_RAM0.
pub fn prove(
    ram: &SparseRam0,
    address: &[F],
    value: &[F],
    claim: F,
    ts: &mut Transcript,
) -> Result<(ScProof, Vec<InitClaim>), String> {
    let n = ram.log_slots();
    shape(address, value, n)?;
    if ram.eval(address, value)? != claim {
        return Err("sparse RAM0 claimed evaluation differs from initial image".into());
    }
    bind_query(ts, n, address, value, claim);
    let slots = ram.slots();
    let pos: Vec<_> = (0..n).collect();
    let mut product = Vec::with_capacity(WORD_BITS + 2);
    for bit in 0..WORD_BITS {
        let mut table = vec![F::ONE.add(address[bit]); slots];
        for (slot, &(index, _)) in ram.entries.iter().enumerate() {
            table[slot] = table[slot].add(field(((index >> bit) & 1) as u128));
        }
        product.push(CFactor::Tab {
            src: Arc::new(table),
            pos: pos.clone(),
        });
    }
    let weights = mpoly::eq_table256(value);
    let mut table = vec![F::ZERO; slots];
    for (slot, &(_, word)) in ram.entries.iter().enumerate() {
        table[slot] = (0..64)
            .filter(|&bit| word >> bit & 1 != 0)
            .fold(F::ZERO, |acc, bit| acc.add(weights[bit]));
    }
    product.push(CFactor::Tab {
        src: Arc::new(table),
        pos,
    });
    product.push(CFactor::Const {
        v: F::ONE.add(address[WORD_BITS]),
    });
    let mut bridge = RecordingBridge {
        ts,
        chal: Vec::new(),
        dom: dom::TWIST,
    };
    let (rounds, finals) = msumcheck::prove_compact(vec![product], n, &mut bridge, dom::TWIST, 1)
        .map_err(|e| format!("sparse RAM0 sumcheck: {e:?}"))?;
    let rho = bridge.chal;
    let proof = ScProof {
        rounds,
        finals: finals.into_iter().flatten().collect(),
    };
    absorb_finals(ts, n, &proof.finals);
    let residual = claims(address, value, &rho, &proof.finals);
    Ok((proof, residual))
}

/// Verifier performs O(log(number of sparse slots)) field work, independent
/// of the highest initialized address. This returns PCS obligations, never a
/// verdict that treats prover-supplied factor evaluations as authenticated.
pub fn verify(
    log_slots: usize,
    address: &[F],
    value: &[F],
    claim: F,
    proof: &ScProof,
    ts: &mut Transcript,
) -> Result<Vec<InitClaim>, String> {
    shape(address, value, log_slots)?;
    if proof.finals.len() != WORD_BITS + 2 {
        return Err("sparse RAM0 final factor count".into());
    }
    if proof.finals[WORD_BITS + 1] != F::ONE.add(address[WORD_BITS]) {
        return Err("sparse RAM0 idle-cell factor".into());
    }
    bind_query(ts, log_slots, address, value, claim);
    let closing = proof.finals.iter().fold(F::ONE, |acc, &f| acc.mul(f));
    let rho = msumcheck::verify_sched(
        claim,
        &proof.rounds,
        &vec![WORD_BITS + 1; log_slots],
        closing,
        ts,
        dom::TWIST,
    )
    .map_err(|e| format!("sparse RAM0 sumcheck: {e:?}"))?;
    absorb_finals(ts, log_slots, &proof.finals);
    Ok(claims(address, value, &rho, &proof.finals))
}
