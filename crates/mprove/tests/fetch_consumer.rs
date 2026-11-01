#[path = "../src/fetch_consumer.rs"]
mod fetch_consumer;
mod wire {
    pub use mprove::wire::Vk;
}

use fetch_consumer::*;
use marith::layout::SegId;
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mpoly::{PolyId, VirtualClaim};
use msumcheck::BitTab;
use std::sync::Arc;

fn point(n: usize, salt: u128) -> Vec<F256> {
    (0..n)
        .map(|i| F256 {
            lo: K(salt + 17 * i as u128 + 1),
            hi: K(salt + 53 * i as u128 + 9),
        })
        .collect()
}
// Independent Lagrange sum, with NO fold/equality helpers from production.
fn direct(bits: &BitTab, r: &[F256]) -> F256 {
    assert_eq!(bits.bits, 1usize << r.len());
    (0..bits.bits)
        .filter(|&i| bits.bit(i))
        .fold(F256::ZERO, |s, i| {
            s + r.iter().enumerate().fold(F256::ONE, |v, (k, &x)| {
                v * if (i >> k) & 1 == 1 { x } else { F256::ONE + x }
            })
        })
}
struct ReferenceParents {
    pc: Arc<BitTab>,
    rom: Arc<BitTab>,
    spec: FetchSpec,
}
impl FetchParentVerifier for ReferenceParents {
    fn verify_parent(&mut self, p: &FetchParent) -> Result<FetchParent, FetchError> {
        let good = match p {
            FetchParent::Pc { cube, claim } => {
                if *cube != self.spec.pc_cube() || claim.poly != PolyId::Segment(SegId::Pc.code()) {
                    false
                } else {
                    let n = self.spec.log_cycles();
                    let pt: Vec<_> = claim.point[n..]
                        .iter()
                        .chain(&claim.point[..n])
                        .copied()
                        .collect();
                    direct(&self.pc, &pt) == claim.value
                }
            }
            FetchParent::Rom {
                table,
                point,
                value,
            } => table == self.spec.rom_identity() && direct(&self.rom, point) == *value,
        };
        if good {
            Ok(p.clone())
        } else {
            Err(FetchError::ParentRejected(0))
        }
    }
}
fn addi(rd: u32, rs: u32, imm: i32) -> u32 {
    ((imm as u32 & 4095) << 20) | (rs << 15) | (rd << 7) | 0x13
}
fn bne_back(rs: u32) -> u32 {
    let o = (-4i32 as u32) & 0x1fff;
    (((o >> 12) & 1) << 31)
        | (((o >> 5) & 63) << 25)
        | (((o >> 1) & 15) << 8)
        | (((o >> 11) & 1) << 7)
        | (rs << 15)
        | (1 << 12)
        | 0x63
}
fn generated_program(variant: i32) -> mvm::elf::Program {
    let words = [
        addi(5, 0, 3 + variant),
        addi(5, 5, -1),
        bne_back(5),
        addi(17, 0, 93),
        addi(10, 0, 0),
        0x73,
    ];
    let code = words.iter().flat_map(|x| x.to_le_bytes()).collect();
    let elf = mvm::elf::testutil::build_test_elf(
        0x1000,
        &[(0x1000, mvm::elf::PF_R | mvm::elf::PF_X, code)],
    );
    mvm::elf::load(&elf).unwrap()
}
fn generated(variant: i32) -> (FetchSpec, Arc<BitTab>, Arc<BitTab>, BitTab) {
    let prog = generated_program(variant);
    let pp = mprove::preprocess::preprocess(&prog).unwrap();
    let dual = mprove::protocol3::build_dual(&prog, [0; 32], 32, 30).unwrap();
    let spec = FetchSpec::new(&pp.vk, dual.log_t as usize).unwrap();
    let lp = spec.pc_cube().log_len;
    let lw = spec.fetch_cube().log_len;
    let layout = marith::layout::Layout::new(pp.vk.log_rows_rom, 30, dual.log_t);
    let n = dual.log_t as usize;
    let mut pc = BitTab::zeroed(1usize << (n + lp));
    let mut fetch = BitTab::zeroed(1usize << (n + lw));
    for u in 0..1usize << n {
        for c in 0..1usize << lp {
            if dual.w_bits.bit(u, layout.col_base(SegId::Pc) as usize + c) != 0 {
                pc.set_bit(c + (u << lp));
            }
        }
        for c in 0..1usize << lw {
            if dual
                .w_bits
                .bit(u, layout.col_base(SegId::Fetch) as usize + c)
                != 0
            {
                fetch.set_bit(u + (c << n));
            }
        }
    }
    let rom = mprove::preprocess::build_rom(&prog).unwrap();
    let rom = Arc::new(BitTab::from_bytes(&mprove::memstages::rom_bit_table(&rom)));
    // Check every actual decoded field and every allocated padding lane.
    let a = spec.rom_identity().address_vars;
    let mut addresses = vec![];
    for u in 0..1usize << n {
        let m = (0..a).fold(0, |m, i| m | ((pc.bit(i + (u << lp)) as usize) << i));
        addresses.push(m);
        for c in 0..1usize << lw {
            assert_eq!(
                fetch.bit(u + (c << n)),
                rom.bit(m + (c << a)),
                "u={u} c={c}"
            );
            if c >= spec.rom_identity().logical_columns {
                assert!(!fetch.bit(u + (c << n)));
            }
        }
    }
    assert!(
        addresses.windows(2).any(|v| v[1] < v[0]),
        "backward PC exercised"
    );
    assert!(
        addresses.windows(2).any(|v| v[1] == v[0]),
        "halted rows repeat"
    );
    assert!(spec.rom_identity().logical_columns < 1usize << lw);
    (spec, Arc::new(pc), rom, fetch)
}

#[test]
fn real_vs_fetch_point_and_original_roots_share_one_total_argument() {
    // Compatibility gate for CURRENT producer endpoints. Current production
    // still commits Pc/Fetch; this test does not activate zero-slot coverage.
    // Root must replace Pc openings by its computing consumer recursively.
    use mprove::pcs::{
        self,
        total::{self, ProgramClaims, ProgramTable},
    };
    use mprove::protocol3::{build_vs, prove_vs, verify_vs};
    let program = generated_program(0);
    let seed = [0u8; 32];
    let pp = mprove::preprocess::preprocess(&program).unwrap();
    let sys = build_vs(&program, &seed, 32).unwrap();
    let spec = FetchSpec::new(&pp.vk, sys.log_t as usize).unwrap();
    let prepared = pcs::prepare_pcs(&sys.w_rows, sys.a_rom, sys.log_t, Vec::new()).unwrap();
    let cm = prepared.cm_g;
    let prefix = || {
        let mut ts = Transcript::new("fetch-current-producer-total-v1");
        ts.absorb_bytes(mhash::dom::PROOF_INIT, &pp.vk.to_bytes());
        ts.absorb_bytes(mhash::dom::PROOF_INIT, &seed);
        ts.absorb_bytes(mhash::dom::PCS, &cm);
        ts
    };
    let mut tp = prefix();
    let mut tv = prefix();
    let (vsp, _) = prove_vs(&sys, &seed, &mut tp).unwrap();
    let vs = verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut tv).unwrap();
    let input = vs.iter().find(|c| c.poly == spec.fetch_cube().id).unwrap();
    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let (n, lp) = (spec.log_cycles(), spec.pc_cube().log_len);
    let mut pc = BitTab::zeroed(1usize << (n + lp));
    for u in 0..1usize << n {
        for c in 0..1usize << lp {
            if sys.w_rows.bit(u, layout.col_base(SegId::Pc) as usize + c) != 0 {
                pc.set_bit(c + (u << lp));
            }
        }
    }
    let rom = mprove::preprocess::build_rom(&program).unwrap();
    let rom_bits = mprove::memstages::rom_bit_table(&rom);
    let ram_bits =
        mprove::preprocess::ram0_bit_table(&mprove::preprocess::ram0_word_list(&program).unwrap());
    let fp = spec
        .prove(
            input,
            Arc::new(pc),
            Arc::new(BitTab::from_bytes(&rom_bits)),
            &mut tp,
        )
        .unwrap();
    let pending = spec.verify(input, &fp, &mut tv).unwrap();
    assert_eq!(pending.input().point, input.point);
    let mut stage = vec![];
    let mut rc = vec![];
    for parent in pending.parents() {
        match parent {
            FetchParent::Pc { cube, claim } => {
                assert_eq!(*cube, spec.pc_cube());
                let point = claim.point[n..]
                    .iter()
                    .chain(&claim.point[..n])
                    .copied()
                    .collect();
                stage.push((SegId::Pc.code(), point, claim.value));
            }
            FetchParent::Rom {
                table,
                point,
                value,
            } => {
                assert_eq!(table, spec.rom_identity());
                rc.push((point.clone(), *value));
            }
        }
    }
    let an = ram_bits.len().trailing_zeros() - 7;
    let rn = rom_bits.len().trailing_zeros() - 7;
    let ar = vec![F256::ZERO; ram_bits.len().trailing_zeros() as usize];
    let ac = vec![(ar.clone(), direct(&BitTab::from_bytes(&ram_bits), &ar))];
    let proof = total::open(
        prepared,
        &vs,
        &stage,
        ProgramTable {
            bits: &rom_bits,
            claims: &rc,
            params_log_len: rn,
            root: pp.vk.cm_rom,
        },
        ProgramTable {
            bits: &ram_bits,
            claims: &ac,
            params_log_len: an,
            root: pp.vk.cm_ram0,
        },
        &mut tp,
    )
    .unwrap();
    let wire = total::to_bytes(&proof, sys.a_rom, sys.log_t, &[], rn, an).unwrap();
    let proof = total::from_bytes(&wire, sys.a_rom, sys.log_t, &[], rn, an).unwrap();
    let check =
        |root, st: &[(u32, Vec<F256>, F256)], rs: &[(Vec<F256>, F256)], ts: &mut Transcript| {
            total::verify(
                sys.a_rom,
                sys.log_t,
                &[],
                &vs,
                st,
                ProgramClaims {
                    claims: rs,
                    params_log_len: rn,
                    root,
                },
                ProgramClaims {
                    claims: &ac,
                    params_log_len: an,
                    root: pp.vk.cm_ram0,
                },
                &proof,
                ts,
            )
        };
    check(pp.vk.cm_rom, &stage, &rc, &mut tv).unwrap();
    assert_eq!(
        tp.challenge_field256(mhash::dom::PCS),
        tv.challenge_field256(mhash::dom::PCS)
    );
    let replay = || {
        let mut t = prefix();
        verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut t).unwrap();
        spec.verify(input, &fp, &mut t).unwrap();
        t
    };
    let mut wrongroot = pp.vk.cm_rom;
    wrongroot[0] ^= 1;
    assert!(check(wrongroot, &stage, &rc, &mut replay()).is_err());
    assert!(check(pp.vk.cm_rom, &stage, &[], &mut replay()).is_err());
    let mut wrong = stage.clone();
    wrong[0].1[0].hi = wrong[0].1[0].hi + K::ONE;
    assert!(check(pp.vk.cm_rom, &wrong, &rc, &mut replay()).is_err());
    let mut wrong = stage.clone();
    wrong[0].0 = SegId::Fetch.code();
    assert!(check(pp.vk.cm_rom, &wrong, &rc, &mut replay()).is_err());
    let mut wrong = rc.clone();
    wrong[0].0[0].hi = wrong[0].0[0].hi + K::ONE;
    assert!(check(pp.vk.cm_rom, &stage, &wrong, &mut replay()).is_err());
    println!("FETCH_REAL_PRODUCER exact_vs_point=1 original_roots=1 terminal_arguments=1 vk_bytes={} total_pcs_bytes={} recursive_pc_activation=OPEN",pp.vk.to_bytes().len(),wire.len());
}
#[test]
fn generated_full_fetch_reduces_to_exact_original_parents() {
    for variant in [0, 1] {
        let (spec, pc, rom, fetch) = generated(variant);
        let r = point(
            spec.log_cycles() + spec.fetch_cube().log_len,
            123 + variant as u128,
        );
        assert!(r.iter().all(|x| x.hi != K::ZERO));
        let input = VirtualClaim {
            poly: PolyId::Segment(SegId::Fetch.code()),
            value: direct(&fetch, &r),
            point: r,
        };
        let proof = spec
            .prove(
                &input,
                pc.clone(),
                rom.clone(),
                &mut Transcript::new("fetch-test"),
            )
            .unwrap();
        let pending = spec
            .verify(&input, &proof, &mut Transcript::new("fetch-test"))
            .unwrap();
        assert_eq!(spec.encode(&proof).unwrap().len(), spec.proof_bytes());
        let bytes = spec.encode(&proof).unwrap();
        let decoded = spec.decode(&bytes).unwrap();
        assert_eq!(bytes, spec.encode(&decoded).unwrap());
        assert!(spec.decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(spec.decode(&extra).is_err());
        spec.verify(&input, &decoded, &mut Transcript::new("fetch-test"))
            .unwrap();
        println!("FETCH variant={variant} n={} a={} fields={} alloc={} bytes={} parents={} local_error={}/2^256",
            spec.log_cycles(),spec.rom_identity().address_vars,spec.rom_identity().logical_columns,
            1usize<<spec.fetch_cube().log_len,bytes.len(),pending.parents().len(),spec.local_error_numerator());
        assert_eq!(
            pending.parents().len(),
            spec.rom_identity().address_vars + 2
        );
        let mut reference = ReferenceParents {
            pc,
            rom,
            spec: spec.clone(),
        };
        for p in pending.parents() {
            reference.verify_parent(p).unwrap();
        }
        let checked = pending.authenticate(&mut reference).unwrap();
        assert_eq!(checked.input().point, input.point);
        assert_eq!(
            checked.parents().len(),
            spec.rom_identity().address_vars + 2
        );
        let mut wrong = input.clone();
        wrong.value = wrong.value + F256::ONE;
        assert!(spec
            .verify(&wrong, &proof, &mut Transcript::new("fetch-test"))
            .is_err());
        let mut wrong = input.clone();
        wrong.point[0].hi = wrong.point[0].hi + K::ONE;
        assert!(spec
            .verify(&wrong, &proof, &mut Transcript::new("fetch-test"))
            .is_err());
        let mut wrong = input.clone();
        wrong.poly = PolyId::Segment(SegId::Pc.code());
        assert!(spec
            .verify(&wrong, &proof, &mut Transcript::new("fetch-test"))
            .is_err());
        let mut wrong = proof.clone();
        wrong.rom_value.hi = wrong.rom_value.hi + K::ONE;
        assert!(spec
            .verify(&input, &wrong, &mut Transcript::new("fetch-test"))
            .is_err());
        for i in 0..proof.pc_values.len() {
            let mut wrong = proof.clone();
            wrong.pc_values[i].hi = wrong.pc_values[i].hi + K::ONE;
            assert!(spec
                .verify(&input, &wrong, &mut Transcript::new("fetch-test"))
                .is_err());
        }
        let mut wrong = proof.clone();
        wrong.boolean_pc.hi = wrong.boolean_pc.hi + K::ONE;
        assert!(spec
            .verify(&input, &wrong, &mut Transcript::new("fetch-test"))
            .is_err());
        let mut wrong = input.clone();
        wrong.point.swap(0, spec.log_cycles());
        assert!(spec
            .verify(&wrong, &proof, &mut Transcript::new("fetch-test"))
            .is_err());
        let mut wrong = input.clone();
        wrong.point[spec.log_cycles()].hi = wrong.point[spec.log_cycles()].hi + K::ONE;
        assert!(spec
            .verify(&wrong, &proof, &mut Transcript::new("fetch-test"))
            .is_err());
    }
}

#[test]
fn roots_and_parent_identity_fail_closed() {
    let (spec, pc, rom, fetch) = generated(0);
    let r = point(spec.log_cycles() + spec.fetch_cube().log_len, 391);
    let input = VirtualClaim {
        poly: spec.fetch_cube().id,
        value: direct(&fetch, &r),
        point: r,
    };
    let proof = spec
        .prove(
            &input,
            pc.clone(),
            rom.clone(),
            &mut Transcript::new("fetch-test"),
        )
        .unwrap();
    let pending = spec
        .verify(&input, &proof, &mut Transcript::new("fetch-test"))
        .unwrap();
    struct Missing;
    impl FetchParentVerifier for Missing {
        fn verify_parent(&mut self, _: &FetchParent) -> Result<FetchParent, FetchError> {
            Err(FetchError::MissingParent(0))
        }
    }
    assert!(matches!(
        pending.clone().authenticate(&mut Missing),
        Err(FetchError::MissingParent(0))
    ));
    let mut reference = ReferenceParents {
        pc,
        rom,
        spec: spec.clone(),
    };
    for parent in pending.parents() {
        assert!(parent.same_identity_and_value(parent));
        let mut bad = parent.clone();
        match &mut bad {
            FetchParent::Pc { cube, claim } => {
                cube.suffix ^= 1;
                claim.poly = PolyId::Segment(2);
            }
            FetchParent::Rom { table, .. } => {
                table.root[0] ^= 1;
            }
        }
        assert!(!parent.same_identity_and_value(&bad));
        assert!(reference.verify_parent(&bad).is_err());
        let mut bad = parent.clone();
        match &mut bad {
            FetchParent::Pc { claim, .. } => {
                claim.point[0].hi = claim.point[0].hi + K::ONE;
            }
            FetchParent::Rom { point, .. } => {
                point[0].hi = point[0].hi + K::ONE;
            }
        }
        assert!(!parent.same_identity_and_value(&bad));
    }
    // A producer response at a different point is rejected EVEN if that
    // polynomial is constant and both evaluations happen to be equal.
    struct WrongPoint(ReferenceParents);
    impl FetchParentVerifier for WrongPoint {
        fn verify_parent(&mut self, p: &FetchParent) -> Result<FetchParent, FetchError> {
            let mut bad = p.clone();
            match &mut bad {
                FetchParent::Pc { claim, .. } => {
                    claim.point[0].hi = claim.point[0].hi + K::ONE;
                }
                FetchParent::Rom { point, .. } => {
                    point[0].hi = point[0].hi + K::ONE;
                }
            }
            self.0.verify_parent(&bad)
        }
    }
    assert!(pending.authenticate(&mut WrongPoint(reference)).is_err());
    // A different generated program gives a different original ROM root;
    // copying this proof across that trusted key must reject.
    let (other, ..) = generated(1);
    assert_ne!(spec.rom_identity().root, other.rom_identity().root);
    assert!(other
        .verify(&input, &proof, &mut Transcript::new("fetch-test"))
        .is_err());
}
