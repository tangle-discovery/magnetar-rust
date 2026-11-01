//! Keep the residual selector tensor factored after cycle binding.
//!
//! The shared compact engine still computes the original scheduled
//! polynomials. Its internal suffix round index is translated to the
//! original tape round frame before the existing Transcript absorbs it.
//! Every coefficient and full F256 challenge is unchanged.
use super::{Claims, Prepared};
use crate::memstages::{FacKind, ScProof, ScSpec};
use mfield::{tower256::F256, K};
use mhash::Transcript;
use msumcheck::{CFactor, ChallengeSource};
use std::collections::HashMap;
use std::sync::Arc;

fn public_after_cycles(cf: &CFactor, lt: usize, equality: F256) -> CFactor {
    let shifted = |pos: &[usize]| {
        pos.iter()
            .map(|&p| p.checked_sub(lt).expect("suffix position"))
            .collect::<Vec<_>>()
    };
    match cf {
        CFactor::Eq { pt, pos, scalar } => {
            let (point, positions): (Vec<_>, Vec<_>) = pos
                .iter()
                .zip(pt)
                .filter(|(&p, _)| p >= lt)
                .map(|(&p, &x)| (x, p - lt))
                .unzip();
            let cycle = pos.iter().any(|&p| p < lt);
            CFactor::Eq {
                pt: point,
                pos: positions,
                scalar: if cycle { scalar.mul(equality) } else { *scalar },
            }
        }
        CFactor::Tab { src, pos } => CFactor::Tab {
            src: src.clone(),
            pos: shifted(pos),
        },
        CFactor::Tab8 { src, pos } => CFactor::Tab8 {
            src: src.clone(),
            pos: shifted(pos),
        },
        CFactor::Tab8p { src, pos } => CFactor::Tab8p {
            src: src.clone(),
            pos: shifted(pos),
        },
        CFactor::Sparse8 { sup, pos } => CFactor::Sparse8 {
            sup: sup.clone(),
            pos: shifted(pos),
        },
        CFactor::Bits {
            pos,
            weights,
            offset,
        } => CFactor::Bits {
            pos: shifted(pos),
            weights: weights.clone(),
            offset: *offset,
        },
        CFactor::Const { v } => CFactor::Const { v: *v },
    }
}

/// Adapter for an internal prover composition, not a new wire format.
/// Parse and validate the compact engine's canonical round frame and call
/// its original public framing function with the original round numbers.
struct Bridge<'a> {
    ts: &'a mut Transcript,
    domain: u32,
    total: usize,
    offset: usize,
    degrees: &'a [usize],
    challenges: Vec<F256>,
    pending: bool,
}
impl Bridge<'_> {
    fn word(bytes: &[u8], at: &mut usize) -> usize {
        let value = u64::from_le_bytes(bytes[*at..*at + 8].try_into().unwrap());
        *at += 8;
        usize::try_from(value).unwrap()
    }
}
impl ChallengeSource for Bridge<'_> {
    fn absorb_bytes(&mut self, domain: u32, bytes: &[u8]) {
        assert_eq!(domain, self.domain);
        assert!(!self.pending, "one suffix message per challenge");
        let prefix = b"MAGNETAR-FS-FRAME-V1";
        assert!(bytes.starts_with(prefix));
        let mut at = prefix.len();
        assert_eq!(
            u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()),
            domain
        );
        at += 4;
        let context_len = Self::word(bytes, &mut at);
        assert_eq!(&bytes[at..at + context_len], b"sumcheck-round-v1");
        at += context_len;
        assert_eq!(Self::word(bytes, &mut at), 2);
        assert_eq!(Self::word(bytes, &mut at), self.total - self.offset);
        let r = self.challenges.len();
        let degree = Self::word(bytes, &mut at);
        assert_eq!(degree, self.degrees[r]);
        assert_eq!(Self::word(bytes, &mut at), r);
        let n = Self::word(bytes, &mut at);
        assert_eq!(n, degree + 1);
        assert_eq!(bytes.len() - at, n * 32);
        let coefficients: Vec<_> = bytes[at..]
            .chunks_exact(32)
            .map(|b| F256 {
                lo: K(u128::from_le_bytes(b[..16].try_into().unwrap())),
                hi: K(u128::from_le_bytes(b[16..].try_into().unwrap())),
            })
            .collect();
        msumcheck::absorb_round(
            self.ts,
            domain,
            self.total,
            self.offset + r,
            degree,
            &coefficients,
        );
        self.pending = true;
    }
    fn challenge_field(&mut self, _domain: u32) -> K {
        panic!("tape suffix must draw the full F256 challenge")
    }
    fn challenge_field256(&mut self, domain: u32) -> F256 {
        assert_eq!(domain, self.domain);
        assert!(self.pending);
        let challenge = self.ts.challenge_field256(domain);
        self.challenges.push(challenge);
        self.pending = false;
        challenge
    }
}

pub(super) fn finish(
    spec: &ScSpec,
    lt: usize,
    prepared: &Prepared,
    equality: F256,
    mut rho: Vec<F256>,
    mut rounds: Vec<Vec<F256>>,
    ts: &mut Transcript,
) -> (ScProof, Claims) {
    let mut pool: HashMap<(Vec<usize>, Vec<usize>), Arc<Vec<F256>>> = HashMap::new();
    let products = spec
        .products
        .iter()
        .zip(&prepared.views)
        .map(|(product, views)| {
            product
                .iter()
                .zip(views)
                .map(|(factor, view)| match view {
                    super::View::Public { .. } => public_after_cycles(&factor.cf, lt, equality),
                    super::View::Witness {
                        columns,
                        suffix_pos,
                    } => {
                        let key = (columns.clone(), suffix_pos.clone());
                        let src = pool
                            .entry(key)
                            .or_insert_with(|| {
                                Arc::new(
                                    columns
                                        .iter()
                                        .map(|&id| prepared.columns[id][0].1)
                                        .collect(),
                                )
                            })
                            .clone();
                        CFactor::Tab {
                            src,
                            pos: suffix_pos.iter().map(|&p| p - lt).collect(),
                        }
                    }
                })
                .collect()
        })
        .collect();
    let mut bridge = Bridge {
        ts,
        domain: spec.domv,
        total: spec.num_vars,
        offset: lt,
        degrees: &prepared.degrees[lt..],
        challenges: Vec::new(),
        pending: false,
    };
    let (suffix_rounds, finals) = msumcheck::prove_compact(
        products,
        spec.num_vars - lt,
        &mut bridge,
        spec.domv,
        msumcheck::engine_threads(),
    )
    .expect("compact tape suffix");
    assert!(!bridge.pending);
    assert_eq!(bridge.challenges.len(), spec.num_vars - lt);
    rho.extend_from_slice(&bridge.challenges);
    rounds.extend(suffix_rounds);
    let finals: Vec<_> = finals.into_iter().flatten().collect();
    let mut claims = Vec::new();
    for (factor, &value) in spec.products.iter().flatten().zip(&finals) {
        if let FacKind::Base(code, pos) = &factor.kind {
            claims.push((*code, pos.iter().map(|&p| rho[p]).collect(), value));
        }
    }
    (ScProof { rounds, finals }, claims)
}
