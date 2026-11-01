//! Verifier-built bit relations. No prover-selected factors or Derived roots.
use super::*;

fn term(coefficient: F256, atoms: Vec<Atom>) -> Term {
    Term { coefficient, atoms }
}
fn one() -> F256 {
    F256::ONE
}

pub(super) fn templates(c: &Cols, input: &[u8; 32]) -> (Vec<Term>, Vec<Term>) {
    let full_point = vec![F256::ZERO; c.layout.log_t as usize + 7];
    let tape = tape(c, &full_point).terms;
    let equations = equations(c, input);
    (tape, equations.into_iter().flatten().collect())
}

/// The byte mask is the XOR of the disjoint one-hot lengths j+1..8.
/// Components69..127 do not occur, so their entire polynomial is exactly0.
pub(super) fn tape(c: &Cols, point: &[F256]) -> Relation {
    let cw = mpoly::eq_table256(&point[..7]);
    let emit = Atom::bit(c.fl(flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT));
    let mut terms = Vec::new();
    for j in 0..8u32 {
        for b in 0..8u32 {
            for k in j..8u32 {
                terms.push(term(
                    cw[(8 * j + b) as usize],
                    vec![Atom::bit(c.rs2v + 8 * j + b), Atom::bit(c.a(ab::TAPEOH, k))],
                ));
            }
        }
    }
    for i in 0..4u32 {
        terms.push(term(
            cw[64 + i as usize],
            vec![emit, Atom::bit(c.a(ab::EC_A1, i))],
        ));
    }
    terms.push(term(cw[68], vec![emit]));
    Relation {
        row: point[7..].to_vec(),
        terms,
    }
}

/// Exact equations over fixed Boolean source columns, before random mixing.
/// The ECIN relation is unmasked and therefore also applies OFF READ.
fn equations(c: &Cols, input: &[u8; 32]) -> Vec<Vec<Term>> {
    let bit = Atom::bit;
    let not = Atom::not;
    let emit = bit(c.fl(flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT));
    let mut equations = Vec::new();
    for k in 0..8u32 {
        let mut atoms = vec![emit];
        for i in 0..4 {
            atoms.push(if ((k + 1) >> i) & 1 == 0 {
                not(c.a(ab::EC_A1, i))
            } else {
                bit(c.a(ab::EC_A1, i))
            });
        }
        equations.push(vec![
            term(one(), vec![bit(c.a(ab::TAPEOH, k))]),
            term(one(), atoms),
        ]);
    }
    // An emitted length is exactly1..8; all high60 a1 bits are constrained.
    let mut valid_length = vec![term(one(), vec![emit])];
    for k in 0..8 {
        valid_length.push(term(one(), vec![bit(c.a(ab::TAPEOH, k))]));
    }
    equations.push(valid_length);
    for i in 4..64 {
        equations.push(vec![term(one(), vec![emit, bit(c.a(ab::EC_A1, i))])]);
    }
    // Writes cannot occur in halted padding or on non-retiring micro rows.
    equations.push(vec![term(one(), vec![emit, bit(c.fl(flags_bits::HALTED))])]);
    equations.push(vec![term(one(), vec![emit, not(c.fl(flags_bits::VALID))])]);
    equations.push(vec![term(one(), vec![emit, not(c.fretire())])]);
    equations.push(vec![
        term(one(), vec![bit(c.fl(flags_bits::HALTED))]),
        term(one(), vec![bit(c.st_in_halted())]),
    ]);
    // Full u64 input offset: zero test on bits6..63, followed by bit5.
    equations.push(vec![
        term(one(), vec![bit(c.a(ab::OFFZ, 0))]),
        term(one(), vec![not(c.rs2v + 6), not(c.rs2v + 7)]),
    ]);
    for i in 1..57u32 {
        equations.push(vec![
            term(one(), vec![bit(c.a(ab::OFFZ, i))]),
            term(one(), vec![bit(c.a(ab::OFFZ, i - 1)), not(c.rs2v + 7 + i)]),
        ]);
    }
    equations.push(vec![
        term(one(), vec![bit(c.a(ab::OFFLO, 0))]),
        term(one(), vec![not(c.rs2v + 5), bit(c.a(ab::OFFZ, 56))]),
    ]);
    for k in 0..32u32 {
        let mut address = vec![bit(c.a(ab::OFFLO, 0))];
        for i in 0..5 {
            address.push(if (k >> i) & 1 == 0 {
                not(c.rs2v + i)
            } else {
                bit(c.rs2v + i)
            });
        }
        equations.push(vec![
            term(one(), vec![bit(c.a(ab::OHR, k))]),
            term(one(), address),
        ]);
    }
    // With the exact one-hot-or-zero OHR these are equivalent to every
    // ecall.window/window0/zero constraint, including OOB and off-read rows.
    // No input offset accumulator or monotonicity condition is introduced.
    for j in 0..8u32 {
        for b in 0..8u32 {
            let mut e = vec![term(one(), vec![bit(c.a(ab::ECIN, 8 * j + b))])];
            for k in 0..32u32 {
                if k + j < 32 && ((input[(k + j) as usize] >> b) & 1) != 0 {
                    e.push(term(one(), vec![bit(c.a(ab::OHR, k))]));
                }
            }
            equations.push(e);
        }
    }
    equations
}

pub(super) fn semantics(c: &Cols, input: &[u8; 32], ts: &mut Transcript) -> Relation {
    ts.absorb_bytes(dom::TWIST, b"Tape128-semantic-equations-v1");
    let row = (0..c.layout.log_t)
        .map(|_| ts.challenge_field256(dom::TWIST))
        .collect();
    let mut terms = Vec::new();
    for equation in equations(c, input) {
        let mixing = ts.challenge_field256(dom::TWIST);
        for mut t in equation {
            t.coefficient = t.coefficient.mul(mixing);
            terms.push(t);
        }
    }
    // Merge terms with the same monomial. Coefficients may be zero; keep
    // their columns so source identities and degree are statement-derived.
    let mut pooled: BTreeMap<Vec<Atom>, F256> = BTreeMap::new();
    for t in terms {
        let value = pooled.entry(t.atoms).or_insert(F256::ZERO);
        *value = value.add(t.coefficient);
    }
    Relation {
        row,
        terms: pooled
            .into_iter()
            .map(|(atoms, coefficient)| Term { coefficient, atoms })
            .collect(),
    }
}
