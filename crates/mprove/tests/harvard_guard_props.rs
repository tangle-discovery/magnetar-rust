//! Standalone immutable-image relation, authenticated by existing canonical
//! direct witness and static-table reductions in ONE total terminal proof.
//! The proposed image root is not activated in the production VK/C3 ABI.
use marith::{
    cols::Cols,
    layout::{flags_bits, Layout},
    trace::PackedBits,
};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mpcs::{
    commit::commit, evalarg::total as joint, params::params_for_log_len_lagrange, ringswitch,
};
use mpoly::{PolyId, VirtualClaim};
use mprove::{harvard_guard as guard, pcs};
use mvm::elf::{load, testutil::build_test_elf, Program, PF_R, PF_X};

fn put(row: &mut [u8], base: u32, value: u64, width: usize) {
    for b in 0..width {
        row[base as usize + b] = ((value >> b) & 1) as u8;
    }
}
fn trace(addresses: &[u32], widths: &[u32]) -> (Layout, PackedBits) {
    let n = addresses.len().trailing_zeros();
    let l = Layout::new(4, 30, n);
    let c = Cols::new(l.clone());
    let mut rows = PackedBits::new(addresses.len(), l.total_cols() as usize);
    for (j, (&a, &w)) in addresses.iter().zip(widths).enumerate() {
        let mut row = vec![0; l.total_cols() as usize];
        row[c.fl(flags_bits::STORE_EN) as usize] = 1;
        put(&mut row, c.a(marith::visa::alu_bits::SUM, 0), a as u64, 32);
        put(&mut row, c.low_addr(0), (a & 7) as u64, 3);
        put(&mut row, c.width_mode(0), w as u64, 2);
        rows.pack_row(j, &row);
    }
    (l, rows)
}
fn system(rows: &PackedBits) -> mspartan::WitnessBits {
    let (w, r, n, v) = rows.clone().into_parts();
    mspartan::WitnessBits::from_packed(w, r, n, v)
}
fn source_vs(l: &Layout, rows: &PackedBits) -> Vec<VirtualClaim> {
    let full = l.seg_subcubes();
    let geometry = pcs::direct::Geometry::new(l.a_rom, l.log_t, &[]).unwrap();
    full.iter()
        .enumerate()
        .filter(|(i, _)| geometry.full_to_direct(*i).is_some())
        .map(|(_, c)| VirtualClaim {
            poly: PolyId::Segment(c.id.unwrap().code()),
            point: vec![F::ZERO; c.log_len as usize + l.log_t as usize],
            value: F::from_k(K(rows.bit(0, c.start as usize) as u128)),
        })
        .collect()
}
fn image() -> guard::InstructionImage {
    guard::InstructionImage::from_program(&Program {
        xsegs: vec![(0x1000, 0xa1), (0xffff_fff9, 7)],
        ximgs: vec![],
        dsegs: vec![],
        entry: 0x1000,
        sha256: [0; 32],
    })
    .unwrap()
}
fn stages(r: &guard::Residual) -> Vec<(u32, Vec<F>, F)> {
    r.direct
        .iter()
        .map(|c| (c.code, c.point.clone(), c.value))
        .collect()
}

#[test]
fn immutable_image_guard_has_authenticated_sources_and_one_terminal_pcs() {
    let (l, rows) = trace(&[0, 0x8000_0000], &[3, 2]);
    let image = image();
    let bits = image.bit_table();
    let image_params = params_for_log_len_lagrange(image.log_slots() as u32);
    let image_root = commit(&ringswitch::pack_bits(&bits), &image_params).0;
    let key = guard::ImageKey {
        root: image_root,
        log_slots: image.log_slots(),
    };
    let direct = pcs::direct::prepare(&system(&rows), l.a_rom, l.log_t, vec![]).unwrap();
    let geometry = direct.geometry().clone();
    let root = direct.commitment();
    let vs = source_vs(&l, &rows);
    let mut tp = Transcript::new("immutable-store-property");
    tp.absorb_bytes(dom::PCS, &root);
    tp.absorb_bytes(dom::PCS, &image_root);
    let (proof, residual) = guard::prove(&mut tp, &l, &rows, &image, &key).unwrap();
    let bytes = guard::to_bytes(&l, &key, &proof).unwrap();
    let proof = guard::from_bytes(&l, &key, &bytes).unwrap();
    assert_eq!(residual.direct.len(), 35);
    assert_eq!(residual.image.len(), 65);
    let (wp, wi) = pcs::direct::reduce(direct, &vs, &stages(&residual), &mut tp).unwrap();
    // Generic static-table seam in this isolated two-oracle relation. This
    // does not repurpose production cm_RAM0; root must approve image keying.
    let (ip, ii) = pcs::total::reduce_program_table(
        pcs::total::RAM0,
        pcs::total::ProgramTable {
            bits: &bits,
            claims: &residual.image,
            params_log_len: image.log_slots() as u32,
            root: image_root,
        },
        &mut tp,
    )
    .unwrap();
    let total = joint::open(vec![wi, ii], &mut tp).unwrap();
    assert_eq!(total.top.len(), 2);
    let accepts = |proof: &guard::GuardProof,
                   key: &guard::ImageKey,
                   total: &joint::TotalProof|
     -> Result<(), String> {
        let mut tv = Transcript::new("immutable-store-property");
        tv.absorb_bytes(dom::PCS, &root);
        tv.absorb_bytes(dom::PCS, &key.root);
        let residual = guard::verify(&mut tv, &l, key, proof)?;
        let ws = pcs::direct::verify_reduction(&geometry, &vs, &stages(&residual), &wp, &mut tv)?;
        let is = pcs::total::verify_program_table(
            pcs::total::RAM0,
            pcs::total::ProgramClaims {
                claims: &residual.image,
                params_log_len: key.log_slots as u32,
                root: key.root,
            },
            &ip,
            &mut tv,
        )?;
        if !joint::verify(&[ws, is], total, &mut tv) {
            return Err("joint guard PCS".into());
        }
        Ok(())
    };
    accepts(&proof, &key, &total).unwrap();
    for i in 0..35 {
        let mut changed = proof.clone();
        changed.trace_values[i] = changed.trace_values[i] + F::ONE;
        assert!(accepts(&changed, &key, &total).is_err(), "trace {i}");
    }
    for i in 0..65 {
        let mut changed = proof.clone();
        changed.image_values[i] = changed.image_values[i] + F::ONE;
        assert!(accepts(&changed, &key, &total).is_err(), "image {i}");
    }
    for r in 0..proof.rounds.len() {
        for c in 0..proof.rounds[r].len() {
            let mut changed = proof.clone();
            changed.rounds[r][c] = changed.rounds[r][c] + F::ONE;
            assert!(
                accepts(&changed, &key, &total).is_err(),
                "round {r} coefficient {c}"
            );
        }
    }
    let mut changed = key.clone();
    changed.root[0] ^= 1;
    assert!(accepts(&proof, &changed, &total).is_err());
    let mut changed = total.clone();
    changed.terminal_value = changed.terminal_value + F::ONE;
    assert!(accepts(&proof, &key, &changed).is_err());
    let mut changed = bytes.clone();
    changed.push(0);
    assert!(guard::from_bytes(&l, &key, &changed).is_err());
    assert!(guard::from_bytes(&l, &key, &bytes[..bytes.len() - 1]).is_err());
    println!("HARVARD_GUARD source_columns=35 image_columns=65 altered_finals=100_REJECT one_total_pcs=PASS terminal=BOUND production_activation=PENDING");
}

#[test]
fn every_store_width_rejects_any_immutable_byte_including_partial_tails() {
    let image = image();
    let bits = image.bit_table();
    let key = guard::ImageKey {
        root: commit(
            &ringswitch::pack_bits(&bits),
            &params_for_log_len_lagrange(image.log_slots() as u32),
        )
        .0,
        log_slots: image.log_slots(),
    };
    let mut rejected = 0;
    for mode in 0..4u32 {
        let width = 1u32 << mode;
        for address in [0x1000, 0x10a0, 0xffff_fff8] {
            let address = address & !(width - 1);
            let (l, rows) = trace(&[address, 0], &[mode, mode]);
            let expected = Program {
                xsegs: vec![(0x1000, 0xa1), (0xffff_fff9, 7)],
                ximgs: vec![],
                dsegs: vec![],
                entry: 0,
                sha256: [0; 32],
            }
            .x_intersect(address, width as u8);
            let result = guard::prove(
                &mut Transcript::new("immutable-width"),
                &l,
                &rows,
                &image,
                &key,
            );
            assert_eq!(result.is_err(), expected, "mode={mode} addr={address:#x}");
            rejected += usize::from(expected);
        }
    }
    assert_eq!(rejected, 11); // byte0xfffffff8 is legal; wider stores touch the tail.
    println!("HARVARD_WIDTHS forbidden=11_REJECT legal_adjacent=PASS partial_tail=BOUND modulo32=UNCHANGED");
}

#[test]
fn existing_keyed_tables_do_not_describe_executable_partial_tail_bytes() {
    let code: Vec<u8> = [0x05d0_0893u32, 0x0000_0513, 0x0000_0073]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let ordinary = build_test_elf(0x1000, &[(0x1000, PF_R | PF_X, code)]);
    let mut extended = ordinary.clone();
    // First phdr p_memsz is at ELF64 offset64+40. Add one immutable BSS byte.
    let old = u64::from_le_bytes(extended[104..112].try_into().unwrap());
    extended[104..112].copy_from_slice(&(old + 1).to_le_bytes());
    let a = load(&ordinary).unwrap();
    let b = load(&extended).unwrap();
    let pa = mprove::preprocess::preprocess(&a).unwrap();
    let pb = mprove::preprocess::preprocess(&b).unwrap();
    assert_eq!(pa.vk.cm_rom, pb.vk.cm_rom);
    assert_eq!(pa.vk.cm_ram0, pb.vk.cm_ram0);
    assert_eq!(pa.vk.machine_config_hash, pb.vk.machine_config_hash);
    assert_ne!(pa.vk.program_sha256, pb.vk.program_sha256);
    assert!(!a.x_intersect(0x1000 + old as u32, 1));
    assert!(b.x_intersect(0x1000 + old as u32, 1));
    assert_ne!(
        guard::InstructionImage::from_program(&a)
            .unwrap()
            .bit_table(),
        guard::InstructionImage::from_program(&b)
            .unwrap()
            .bit_table()
    );
    println!("HARVARD_METADATA same_ROM=YES same_RAM0=YES different_forbidden_tail=YES explicit_keyed_image_premise=REQUIRED");
}
