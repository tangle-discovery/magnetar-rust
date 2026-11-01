// Diagnostic integration against retained Pc consumer source, no C3 edits.
// The runner supplies fetch_consumer and wire modules by exact source path.
use fetch_consumer::*;
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use mprove::{
    pcs::{
        self,
        total::{self, ProgramClaims, ProgramTable},
    },
    protocol3::{self, VsSystem},
};
use mspartan::{
    projection_consumer::{Projection, ProjectionInputs},
    Segment, WitnessBits,
};
use msumcheck::BitTab;
use std::sync::Arc;

fn addi(rd: u32, rs: u32, imm: i32) -> u32 {
    ((imm as u32 & 4095) << 20) | (rs << 15) | (rd << 7) | 0x13
}
fn source(sys: &VsSystem, layout: &Layout, id: SegId) -> Arc<BitTab> {
    let width = layout.alloc_width(id) as usize;
    let mut data = BitTab::zeroed((1usize << sys.log_t) * width);
    for j in 0..1usize << sys.log_t {
        for b in 0..width {
            if sys.w_rows.bit(j, layout.col_base(id) as usize + b) == 1 {
                data.set_bit(b + j * width);
            }
        }
    }
    Arc::new(data)
}
// This can be constructed only in this diagnostic AFTER all actual computing
// reductions and the joint PCS have verified. Production gets no such adapter.
struct CheckedParents {
    endpoints: Vec<FetchParent>,
}
impl FetchParentVerifier for CheckedParents {
    fn verify_parent(&mut self, p: &FetchParent) -> Result<FetchParent, FetchError> {
        self.endpoints
            .iter()
            .find(|v| p.same_identity_and_value(v))
            .cloned()
            .ok_or(FetchError::MissingParent(0))
    }
}
#[test]
fn uncommitted_fetch_to_computing_pc_to_incstate_and_original_rom() {
    if let Ok(dir) = std::env::var("FETCH_VERIFY_ONLY_DIR") {
        verify_saved(std::path::Path::new(&dir));
        return;
    }
    let o = (-4i32 as u32) & 8191;
    let branch = (((o >> 12) & 1) << 31)
        | (((o >> 5) & 63) << 25)
        | (((o >> 1) & 15) << 8)
        | (((o >> 11) & 1) << 7)
        | (5 << 15)
        | (1 << 12)
        | 0x63;
    let words = [
        addi(5, 0, 3),
        addi(5, 5, -1),
        branch,
        addi(17, 0, 93),
        addi(10, 0, 0),
        0x73,
    ];
    let code = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let elf = mvm::elf::testutil::build_test_elf(
        0x1000,
        &[(0x1000, mvm::elf::PF_R | mvm::elf::PF_X, code)],
    );
    let prog = mvm::elf::load(&elf).unwrap();
    let seed = [0u8; 32];
    let pp = mprove::preprocess::preprocess(&prog).unwrap();
    let sys = protocol3::build_vs(&prog, &seed, 32).unwrap();
    let layout = Layout::new(sys.a_rom, 30, sys.log_t);
    let spec = FetchSpec::new(&pp.vk, sys.log_t as usize).unwrap();
    let n = sys.log_t as usize;
    let mut projected = vec![vec![0u8; sys.w_rows.w_vars()]; sys.w_rows.rows()];
    let mut erased = 0;
    for (j, row) in projected.iter_mut().enumerate() {
        for (c, v) in row.iter_mut().enumerate() {
            let is_virtual = [SegId::Pc, SegId::Fetch].iter().any(|&id| {
                c >= layout.col_base(id) as usize
                    && c < (layout.col_base(id) + layout.alloc_width(id) as u64) as usize
            });
            let b = sys.w_rows.bit(j, c);
            if is_virtual {
                erased += b as usize;
            } else {
                *v = b;
            }
        }
    }
    assert!(erased > 0);
    let projected = WitnessBits::from_bits(&projected, sys.w_rows.w_vars());
    let prepared = pcs::prepare_pcs(&projected, sys.a_rom, sys.log_t, vec![]).unwrap();
    let cm = prepared.cm_g;
    let start = || {
        let mut t = Transcript::new("fetch-recursive-partial-zero-slots-v1");
        t.absorb_bytes(dom::PROOF_INIT, &pp.vk.to_bytes());
        t.absorb_bytes(dom::PROOF_INIT, &seed);
        t.absorb_bytes(dom::PCS, &cm);
        // Verifier-owned conditional mapping. All OTHER segments remain
        // directly committed here; no full virtual coverage claim is made.
        t.absorb_bytes(
            dom::PCS,
            b"zero-Pc-zero-Fetch-only;all-other-segments-direct-v1",
        );
        t
    };
    let mut tp = start();
    let mut tv = start();
    let (vsp, _) = protocol3::prove_vs(&sys, &seed, &mut tp).unwrap();
    let claims = protocol3::verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut tv).unwrap();
    let incoming = claims
        .iter()
        .find(|c| c.poly == spec.fetch_cube().id)
        .unwrap();
    let rom = mprove::preprocess::build_rom(&prog).unwrap();
    let rom_bits = mprove::memstages::rom_bit_table(&rom);
    let ram_bits =
        mprove::preprocess::ram0_bit_table(&mprove::preprocess::ram0_word_list(&prog).unwrap());
    let fp = spec
        .prove(
            incoming,
            source(&sys, &layout, SegId::Pc),
            Arc::new(BitTab::from_bytes(&rom_bits)),
            &mut tp,
        )
        .unwrap();
    let pending = spec.verify(incoming, &fp, &mut tv).unwrap();
    let width = layout.alloc_width(SegId::IncState) as usize;
    let inc = Segment {
        id: PolyId::Segment(SegId::IncState.code()),
        log_len: width.trailing_zeros() as usize,
        suffix: layout.col_base(SegId::IncState) >> width.trailing_zeros(),
        padding: false,
    };
    let initial = (0..width)
        .map(|b| {
            if b < sys.a_rom as usize {
                ((pp.vk.entry_micro_pc >> b) & 1) as u8
            } else {
                0
            }
        })
        .collect();
    let pc_spec = Projection::prefix(
        spec.pc_cube(),
        inc,
        n,
        (0..sys.a_rom as usize).map(|b| (b, b)).collect(),
        initial,
    )
    .unwrap();
    let data = ProjectionInputs {
        source: source(&sys, &layout, SegId::IncState),
        gate: None,
    };
    let mut pc_proofs = vec![];
    let mut stage = vec![];
    let mut rc = vec![];
    let mut checked = vec![];
    for parent in pending.parents() {
        match parent {
            FetchParent::Pc { cube, claim } => {
                assert_eq!(*cube, spec.pc_cube());
                let p = pc_spec.prove(claim, &data, &mut tp).unwrap();
                let r = pc_spec.verify(claim, &p, &mut tv).unwrap();
                let leaves = r.projection_residuals().unwrap();
                assert_eq!(leaves.len(), 1);
                for (target, leaf) in leaves {
                    assert_eq!(target, inc);
                    stage.push((
                        SegId::IncState.code(),
                        leaf.point[n..]
                            .iter()
                            .chain(&leaf.point[..n])
                            .copied()
                            .collect(),
                        leaf.value,
                    ));
                }
                pc_proofs.push((claim.clone(), p));
                checked.push(parent.clone());
            }
            FetchParent::Rom {
                table,
                point,
                value,
            } => {
                assert_eq!(table, spec.rom_identity());
                rc.push((point.clone(), *value));
                checked.push(parent.clone());
            }
        }
    }
    // Also discharge the ORIGINAL VS Pc input through the same computing
    // consumer, so neither zeroed segment gets a commitment fallback.
    let pc_vs = claims.iter().find(|c| c.poly == spec.pc_cube().id).unwrap();
    let p = pc_spec.prove(pc_vs, &data, &mut tp).unwrap();
    let r = pc_spec.verify(pc_vs, &p, &mut tv).unwrap();
    for (target, leaf) in r.projection_residuals().unwrap() {
        assert_eq!(target, inc);
        stage.push((
            SegId::IncState.code(),
            leaf.point[n..]
                .iter()
                .chain(&leaf.point[..n])
                .copied()
                .collect(),
            leaf.value,
        ));
    }
    pc_proofs.push((pc_vs.clone(), p));
    let direct: Vec<VirtualClaim> = claims
        .iter()
        .filter(|c| c.poly != spec.pc_cube().id && c.poly != spec.fetch_cube().id)
        .cloned()
        .collect();
    assert_eq!(direct.len() + 2, claims.len());
    let ar = vec![F256::ZERO; ram_bits.len().trailing_zeros() as usize];
    let ac = vec![(ar, F256::from_k(K(ram_bits[0] as u128)))];
    let rn = rom_bits.len().trailing_zeros() - 7;
    let an = ram_bits.len().trailing_zeros() - 7;
    let proof = total::open(
        prepared,
        &direct,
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
        |root, st: &[(u32, Vec<F256>, F256)], rom: &[(Vec<F256>, F256)], t: &mut Transcript| {
            total::verify(
                sys.a_rom,
                sys.log_t,
                &[],
                &direct,
                st,
                ProgramClaims {
                    claims: rom,
                    params_log_len: rn,
                    root,
                },
                ProgramClaims {
                    claims: &ac,
                    params_log_len: an,
                    root: pp.vk.cm_ram0,
                },
                &proof,
                t,
            )
        };
    check(pp.vk.cm_rom, &stage, &rc, &mut tv).unwrap();
    assert_eq!(
        tp.challenge_field256(dom::PCS),
        tv.challenge_field256(dom::PCS)
    );
    let receipt = pending
        .authenticate(&mut CheckedParents { endpoints: checked })
        .unwrap();
    assert_eq!(receipt.input().point, incoming.point);
    let replay = || {
        let mut t = start();
        protocol3::verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut t).unwrap();
        spec.verify(incoming, &fp, &mut t).unwrap();
        for (claim, p) in &pc_proofs {
            pc_spec.verify(claim, p, &mut t).unwrap();
        }
        t
    };
    let mut root = pp.vk.cm_rom;
    root[0] ^= 1;
    assert!(check(root, &stage, &rc, &mut replay()).is_err());
    assert!(check(pp.vk.cm_rom, &stage, &[], &mut replay()).is_err());
    assert!(check(pp.vk.cm_rom, &stage[..stage.len() - 1], &rc, &mut replay()).is_err());
    let mut wrong = stage.clone();
    wrong[0].0 = SegId::Pc.code();
    assert!(check(pp.vk.cm_rom, &wrong, &rc, &mut replay()).is_err());
    let mut wrong = stage.clone();
    wrong[0].1[0].hi = wrong[0].1[0].hi + K::ONE;
    assert!(check(pp.vk.cm_rom, &wrong, &rc, &mut replay()).is_err());
    println!("FETCH_RECURSIVE_AUTHENTICATED n={n} a={} pc_fetch_erased_ones={erased} fetch_parents={} recursive_pc_proofs={} incstate_leaves={} terminal_arguments=1 vk_bytes=155 total_pcs_bytes={} full_virtual_coverage=OPEN",
        sys.a_rom,receipt.parents().len(),pc_proofs.len(),stage.len(),wire.len());
    if let Ok(dir) = std::env::var("FETCH_BUNDLE_DIR") {
        let dir = std::path::Path::new(&dir);
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("vk.bin"), pp.vk.to_bytes()).unwrap();
        std::fs::write(dir.join("seed.bin"), seed).unwrap();
        std::fs::write(dir.join("vs.bin"), protocol3::vs_proof_to_bytes(&vsp)).unwrap();
        std::fs::write(dir.join("fetch.bin"), spec.encode(&fp).unwrap()).unwrap();
        let mut pb = vec![];
        for (_, p) in &pc_proofs {
            pb.extend(pc_spec.encode(p).unwrap());
        }
        std::fs::write(dir.join("pc.bin"), pb).unwrap();
        std::fs::write(dir.join("total.bin"), wire).unwrap();
        assert!(!dir.join("program.elf").exists());
    }
}

// Key/proof-only verification: no Program, Rom, trace, witness or executor.
// This diagnostic's public shape is fixed n=4; root C3 owns general cycles.
fn verify_saved(dir: &std::path::Path) {
    let vk = mprove::Vk::from_bytes(&std::fs::read(dir.join("vk.bin")).unwrap()).unwrap();
    let seed: [u8; 32] = std::fs::read(dir.join("seed.bin"))
        .unwrap()
        .try_into()
        .unwrap();
    let wire = std::fs::read(dir.join("total.bin")).unwrap();
    let n = 4usize;
    let layout = Layout::new(vk.log_rows_rom, 30, n as u32);
    let spec = FetchSpec::new(&vk, n).unwrap();
    let rn = spec.rom_identity().physical_vars as u32 - 7;
    let an = vk.log_words_ram + 6 - 7;
    let proof = total::from_bytes(&wire, vk.log_rows_rom, n as u32, &[], rn, an).unwrap();
    let mut tv = Transcript::new("fetch-recursive-partial-zero-slots-v1");
    tv.absorb_bytes(dom::PROOF_INIT, &vk.to_bytes());
    tv.absorb_bytes(dom::PROOF_INIT, &seed);
    tv.absorb_bytes(dom::PCS, &proof.witness.cm_g);
    tv.absorb_bytes(
        dom::PCS,
        b"zero-Pc-zero-Fetch-only;all-other-segments-direct-v1",
    );
    let vs = protocol3::vs_proof_from_bytes(&std::fs::read(dir.join("vs.bin")).unwrap()).unwrap();
    let claims = protocol3::verify_vs(vk.log_rows_rom, n as u32, &seed, &vs, &mut tv).unwrap();
    let incoming = claims
        .iter()
        .find(|c| c.poly == spec.fetch_cube().id)
        .unwrap();
    let fp = spec
        .decode(&std::fs::read(dir.join("fetch.bin")).unwrap())
        .unwrap();
    let pending = spec.verify(incoming, &fp, &mut tv).unwrap();
    let width = layout.alloc_width(SegId::IncState) as usize;
    let inc = Segment {
        id: PolyId::Segment(SegId::IncState.code()),
        log_len: width.trailing_zeros() as usize,
        suffix: layout.col_base(SegId::IncState) >> width.trailing_zeros(),
        padding: false,
    };
    let initial = (0..width)
        .map(|b| {
            if b < vk.log_rows_rom as usize {
                ((vk.entry_micro_pc >> b) & 1) as u8
            } else {
                0
            }
        })
        .collect();
    let pc_spec = Projection::prefix(
        spec.pc_cube(),
        inc,
        n,
        (0..vk.log_rows_rom as usize).map(|b| (b, b)).collect(),
        initial,
    )
    .unwrap();
    let pb = std::fs::read(dir.join("pc.bin")).unwrap();
    let psize = pc_spec.proof_bytes();
    assert_eq!(pb.len(), (vk.log_rows_rom as usize + 2) * psize);
    let mut pcs = pb.chunks_exact(psize);
    let mut stage = vec![];
    let mut rc = vec![];
    let mut checked = vec![];
    for parent in pending.parents() {
        match parent {
            FetchParent::Pc { cube, claim } => {
                assert_eq!(*cube, spec.pc_cube());
                let p = pc_spec.decode(pcs.next().unwrap()).unwrap();
                let r = pc_spec.verify(claim, &p, &mut tv).unwrap();
                for (target, leaf) in r.projection_residuals().unwrap() {
                    assert_eq!(target, inc);
                    stage.push((
                        SegId::IncState.code(),
                        leaf.point[n..]
                            .iter()
                            .chain(&leaf.point[..n])
                            .copied()
                            .collect(),
                        leaf.value,
                    ));
                }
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
        checked.push(parent.clone());
    }
    let pc_vs = claims.iter().find(|c| c.poly == spec.pc_cube().id).unwrap();
    let p = pc_spec.decode(pcs.next().unwrap()).unwrap();
    let r = pc_spec.verify(pc_vs, &p, &mut tv).unwrap();
    for (target, leaf) in r.projection_residuals().unwrap() {
        assert_eq!(target, inc);
        stage.push((
            SegId::IncState.code(),
            leaf.point[n..]
                .iter()
                .chain(&leaf.point[..n])
                .copied()
                .collect(),
            leaf.value,
        ));
    }
    assert!(pcs.next().is_none());
    let direct: Vec<VirtualClaim> = claims
        .into_iter()
        .filter(|c| c.poly != spec.pc_cube().id && c.poly != spec.fetch_cube().id)
        .collect();
    let ac = vec![(
        vec![F256::ZERO; (vk.log_words_ram + 6) as usize],
        F256::ZERO,
    )];
    total::verify(
        vk.log_rows_rom,
        n as u32,
        &[],
        &direct,
        &stage,
        ProgramClaims {
            claims: &rc,
            params_log_len: rn,
            root: vk.cm_rom,
        },
        ProgramClaims {
            claims: &ac,
            params_log_len: an,
            root: vk.cm_ram0,
        },
        &proof,
        &mut tv,
    )
    .unwrap();
    pending
        .authenticate(&mut CheckedParents { endpoints: checked })
        .unwrap();
    assert!(!dir.join("program.elf").exists());
    println!("FETCH_PROGRAM_FREE_VERIFY_PASS no_program=1 computing_pc=1 original_rom=1 terminal_arguments=1 full_virtual_coverage=OPEN");
}
