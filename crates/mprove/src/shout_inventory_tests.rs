use super::*;
use super::indices::{IndexInputs, PortCapture};
use mfield::K;
use mspartan::WitnessBits;

fn point(n: usize, seed: u128) -> Vec<F> {
    (0..n).map(|j| F { lo: K((1 << 127) | (seed + 7 * j as u128 + 2)),
        hi: K((1 << 127) | (seed * 17 + 11 * j as u128 + 3)) }).collect()
}

fn evaluate(catalog: &Catalog, w: &WitnessBits, component: usize, p: &[F]) -> F {
    let c = &catalog.components[component];
    let k = c.column_vars.unwrap();
    let start = c.column_start.unwrap() as usize;
    let table: Vec<_> = (0..1 << c.local_vars).map(|i| K(w.bit(i >> k, start + (i & ((1 << k) - 1))) as u128)).collect();
    mpoly::mle_eval256(&table, p)
}

struct Case {
    catalog: Catalog, st: ShoutStage, witness: WitnessBits, rom: Vec<u8>, support: Vec<u64>,
    vs: Vec<VirtualClaim>, indices: IndexInputs,
}

fn case() -> Case {
    let catalog = Catalog::current(3, 3, &[(super::super::AUX_OHF, 6)], [7; 32], [11; 32]).unwrap();
    let layout = catalog.layout();
    let st = ShoutStage::new(3, 3, mvm::rom::RomRow::width_bits(3) as u32);
    let mut rows = vec![vec![0u8; layout.total_cols() as usize]; 8];
    let mut rom = vec![0u8; 1 << (st.la + st.lw)];
    let mut addresses = [[0usize; 8]; 3];
    for u in 0..8 {
        let ecall = u < 3;
        let mut row = mvm::rom::RomRow::zeroed(if ecall { mvm::rom::class_lane::ECALL } else { mvm::rom::class_lane::ALU });
        row.rd = [0, 0, 0, 3, 0, 4, 31, 6][u];
        row.rs1 = [0, 3, 32, 7, 2, 11, 14, 19][u];
        row.rs2 = [1, 4, 31, 8, 0, 12, 15, 20][u];
        row.imm = 0xa5a5_1234_8000_0000 ^ u as u64;
        row.set_routing((u % 4) as u8, (u * 7) as u8);
        let weff = u != 2 && u != 5;
        for (b, bit) in row.to_bits(3).into_iter().enumerate() {
            rom[u + (b << st.la)] = bit;
            rows[u][layout.col_base(SegId::Fetch) as usize + b] = bit;
        }
        for b in 0..3 { rows[u][layout.col_base(SegId::Pc) as usize + b] = (u >> b & 1) as u8; }
        let flags = layout.col_base(SegId::Flags) as usize;
        rows[u][flags + marith::layout::flags_bits::WEFF as usize] = weff as u8;
        rows[u][flags + marith::layout::flags_bits::ECALL_OH as usize + 1] = (u == 0) as u8;
        rows[u][flags + marith::layout::flags_bits::ECALL_OH as usize + 2] = (u == 1) as u8;
        addresses[0][u] = if ecall { 17 } else { row.rs1 as usize };
        addresses[1][u] = if ecall { 10 } else { row.rs2 as usize };
        addresses[2][u] = if u < 2 { 10 } else if weff { if row.rd == 0 { 32 } else { row.rd as usize } } else { 0 };
        // Distinguish equal-size Alu subcubes with nontrivial bit tables.
        for col in layout.col_base(SegId::Alu)..layout.seg_end(SegId::Alu) {
            rows[u][col as usize] = ((col * 13 + col / 128 + u as u64 * 7 + (col >> (u % 5))) & 1) as u8;
        }
    }
    let witness = WitnessBits::from_bits(&rows, layout.total_cols() as usize);
    let cycle = point(3, 0x12345678);
    let cols = point(layout.log_total_cols() as usize, 0x87654321);
    let vs = catalog.components[..catalog.segment_count].iter().map(|c| {
        let k = c.column_vars.unwrap();
        let mut p = cols[..k].to_vec(); p.extend_from_slice(&cycle);
        VirtualClaim { poly: PolyId::Segment(c.code), point: [cycle.clone(), cols[..k].to_vec()].concat(),
            value: evaluate(&catalog, &witness, c.index, &p) }
    }).collect();
    let indices = IndexInputs { ports: std::array::from_fn(|port| {
        let cycle = point(3, 0x343490 + port as u128 * 251);
        let bits = std::array::from_fn(|b| mpoly::mle_eval256(
            &addresses[port].iter().map(|a| K((a >> b & 1) as u128)).collect::<Vec<_>>(), &cycle));
        PortCapture { cycle, bits }
    }) };
    Case { catalog, st, witness, rom, support: (0..8).map(|u| u + (u << 3)).collect(), vs, indices }
}

fn owners<'a>(vs: &'a [VirtualClaim], stages: &'a [NativeClaim], bridge: &'a [NativeClaim]) -> OwnerInputs<'a> {
    OwnerInputs { vs, registers: stages, ram: stages, tape: stages, scan: stages, state: stages,
        a1: stages, continuity: stages, router_shift: stages, router_store: stages, index_bridge: bridge, assembly: &[] }
}

fn prior(c: &Case, seg: SegId, seed: u128) -> NativeClaim {
    let component = c.catalog.components.iter().find(|x| x.code == seg.code()).unwrap();
    let p = point(component.local_vars, seed);
    let v = evaluate(&c.catalog, &c.witness, component.index, &p);
    (seg.code(), p, v)
}

fn terminal_discharge(c: &Case, common: &[NativeClaim], rom: &[(Vec<F>, F)]) -> bool {
    let ohf: Vec<_> = (0..64).map(|i| K(c.support.contains(&i) as u128)).collect();
    common.iter().all(|(code, p, v)| *code == super::super::AUX_OHF && mpoly::mle_eval256(&ohf, p) == *v)
        && rom.iter().all(|(p, v)| mpoly::mle_eval256(&c.rom.iter().map(|b| K(*b as u128)).collect::<Vec<_>>(), p) == *v)
}

#[test]
fn shout_inventory_complete_fullwidth_owner_bridge_and_every_final() {
    let c = case();
    let (bridge, bp) = indices::prove(&c.catalog, &c.indices, &c.witness, &mut Transcript::new("index-composition")).unwrap();
    let bv = indices::verify(&c.catalog, &c.indices, &bridge, &mut Transcript::new("index-composition")).unwrap();
    assert_eq!(bp, bv);
    for (code, p, value) in &bv {
        let component = c.catalog.resolve(*code, p).unwrap();
        assert_eq!(evaluate(&c.catalog, &c.witness, component.index, p), *value);
    }
    let stages = vec![prior(&c, SegId::Pc, 123), prior(&c, SegId::Fetch, 456)];
    let inventory = Inventory::derive(&c.catalog, owners(&c.vs, &stages, &bv)).unwrap();
    assert_eq!(inventory.entries.len(), c.vs.len() + 18 + bv.len());
    assert!(inventory.virtuals.pc.len() > 3 && inventory.virtuals.fetch.len() > 18);
    assert!(inventory.virtuals.pc.iter().flat_map(|x| &x.point).all(|x| x.hi != K::ZERO));
    assert!(inventory.virtuals.fetch.iter().any(|x| x.value.hi != K::ZERO));
    inventory.check_manifest(inventory.entries()).unwrap();
    let (proof, cp, rp) = inventory.prove(&c.st, &c.support, &c.rom, &mut Transcript::new("owner-composition")).unwrap();
    let bytes = super::super::shout_folded_to_bytes(&proof);
    let proof = super::super::shout_folded_from_bytes(&bytes).unwrap();
    let (cv, rv) = inventory.verify(&c.st, &proof, &mut Transcript::new("owner-composition")).unwrap();
    assert_eq!(cp, cv); assert_eq!(rp, rv);
    assert_eq!(cv.len(), 5 + inventory.virtuals.pc.len() + inventory.virtuals.fetch.len());
    assert_eq!(rv.len(), 1);
    assert!(terminal_discharge(&c, &cv, &rv));
    let discharge = inventory.discharge(&cv, &rv).unwrap();
    assert_eq!(discharge.common().len(), inventory.retained.len() + cv.len());
    assert_eq!(discharge.roots(), ([7;32], [11;32]));
    assert_eq!(discharge.rom()[0].0.len(), 13);
    assert!(inventory.discharge(&cv[..cv.len()-1], &rv).is_err());
    assert!(inventory.discharge(&cv, &[]).is_err());
    for (component, p, value) in inventory.retained() {
        assert_eq!(evaluate(&c.catalog, &c.witness, *component, p), *value);
    }
    println!("SHOUT_OWNER_COMPOSITION_ALL_FINALS_PASS entries={} pc={} fetch={} retained={} ohf={} rom={} stage_B={}",
        inventory.entries.len(), inventory.virtuals.pc.len(), inventory.virtuals.fetch.len(), inventory.retained.len(), cv.len(), rv.len(), bytes.len());
}

#[test]
fn shout_inventory_native_split_identity_and_zero_padding() {
    let c = case();
    let group = c.catalog.components.iter().find_map(|a| c.catalog.components.iter()
        .find(|b| b.index > a.index && a.code == b.code && a.local_vars == b.local_vars)
        .map(|b| (a, b))).expect("actual repeated split component pair");
    let p = point(group.0.local_vars, 654);
    assert!(c.catalog.resolve(group.0.code, &p).is_err());
    for component in [group.0, group.1] {
        let code = crate::ecall_a1::EXACT_COMPONENT | component.index as u32;
        assert_eq!(c.catalog.resolve(code, &p).unwrap(), component);
    }
    assert_ne!(group.0.column_start, group.1.column_start);
    assert_ne!(group.0.suffix, group.1.suffix);
    let pc = c.catalog.components.iter().find(|x| x.code == SegId::Pc.code()).unwrap();
    let zero = c.catalog.column(SegId::Pc, 3, &point(3, 54), F::ZERO).unwrap();
    assert_eq!(evaluate(&c.catalog, &c.witness, pc.index, &zero.1), F::ZERO);
    let p = point(c.st.la + c.st.lw, 7642);
    let value = mpoly::mle_eval256(&c.rom.iter().map(|b| K(*b as u128)).collect::<Vec<_>>(), &p);
    let (lifted, value) = lift_rom_final(c.st.la, c.st.lw, 13, &p, value).unwrap();
    let mut padded: Vec<_> = c.rom.iter().map(|b| K(*b as u128)).collect(); padded.resize(8192, K::ZERO);
    assert_eq!(mpoly::mle_eval256(&padded, &lifted), value);
    let mut changed = lifted; changed[12] = point(1, 42)[0];
    assert_ne!(mpoly::mle_eval256(&padded, &changed), value);
    assert!(lift_rom_final(c.st.la, c.st.lw, 10, &p, value).is_err());
    println!("SHOUT_ACTUAL_SPLIT_HIGHZERO_LIFT_PASS components={}/{}", group.0.index, group.1.index);
}

#[test]
fn shout_inventory_omitted_changed_reordered_duplicated_and_roots_reject() {
    let c = case();
    let stages = vec![prior(&c, SegId::Pc, 123), prior(&c, SegId::Fetch, 456), prior(&c, SegId::Fetch, 789)];
    let inventory = Inventory::derive(&c.catalog, owners(&c.vs, &stages, &[])).unwrap();
    let (proof, _, _) = inventory.prove(&c.st, &c.support, &c.rom, &mut Transcript::new("inventory-controls")).unwrap();
    for axis in 0..6 {
        let mut manifest = inventory.entries.clone();
        match axis {
            0 => { manifest.remove(0); },
            1 => manifest[1].value = manifest[1].value + F { lo: K::ZERO, hi: K(1 << 127) },
            2 => manifest.swap(0, 1),
            3 => manifest.insert(0, manifest[0].clone()),
            4 => manifest[0].component.index += 1,
            _ => manifest[0].point[0].hi = K::ZERO,
        }
        assert!(inventory.check_manifest(&manifest).is_err(), "manifest axis {axis}");
    }
    for axis in 0..5 {
        let mut changed = stages.clone();
        match axis {
            0 => { changed.remove(1); },
            1 => changed[0].2 = changed[0].2 + F { lo: K::ZERO, hi: K(1 << 127) },
            2 => changed.swap(1, 2),
            3 => changed.insert(0, changed[0].clone()),
            _ => changed[1].1[0].hi = K::ZERO,
        }
        let bad = Inventory::derive(&c.catalog, owners(&c.vs, &changed, &[])).unwrap();
        assert!(bad.verify(&c.st, &proof, &mut Transcript::new("inventory-controls")).is_err(), "producer axis {axis}");
    }
    assert!(Inventory::derive(&c.catalog, owners(&c.vs[..c.vs.len()-1], &stages, &[])).is_err());
    for root in 0..2 {
        let catalog = Catalog::current(3, 3, &[(super::super::AUX_OHF, 6)], if root == 0 { [9;32] } else { [7;32] },
            if root == 1 { [9;32] } else { [11;32] }).unwrap();
        let bad = Inventory::derive(&catalog, owners(&c.vs, &stages, &[])).unwrap();
        assert!(bad.verify(&c.st, &proof, &mut Transcript::new("inventory-controls")).is_err());
    }
    println!("SHOUT_COMPLETE_INVENTORY_MUTATIONS_PASS");
}

#[test]
fn shout_inventory_effective_indices_all_bits_points_and_finals_reject() {
    let c = case();
    let (proof, _) = indices::prove(&c.catalog, &c.indices, &c.witness, &mut Transcript::new("index-controls")).unwrap();
    for port in 0..3 { for bit in 0..6 {
        let mut bad = c.indices.clone();
        bad.ports[port].bits[bit] = bad.ports[port].bits[bit] + F { lo: K::ZERO, hi: K(1 << 127) };
        assert!(indices::verify(&c.catalog, &bad, &proof, &mut Transcript::new("index-controls")).is_err());
    } }
    for port in 0..3 {
        let mut bad = c.indices.clone(); bad.ports[port].cycle[0].hi = K::ZERO;
        assert!(indices::verify(&c.catalog, &bad, &proof, &mut Transcript::new("index-controls")).is_err());
    }
    for i in 0..proof.finals.len() {
        let mut bad = proof.clone(); bad.finals[i] = bad.finals[i] + F::ONE;
        let accepted = indices::verify(&c.catalog, &c.indices, &bad, &mut Transcript::new("index-controls"))
            .is_ok_and(|claims| claims.iter().all(|(code,p,v)| {
                let component = c.catalog.resolve(*code,p).unwrap();
                evaluate(&c.catalog, &c.witness, component.index, p) == *v
            }));
        assert!(!accepted, "terminal {i}");
    }
    for axis in 0..3 {
        let mut bad = proof.clone();
        match axis { 0 => { bad.finals.pop(); }, 1 => bad.finals.swap(0, 1), _ => bad.finals.insert(0, bad.finals[0]) }
        assert!(indices::verify(&c.catalog, &c.indices, &bad, &mut Transcript::new("index-controls")).is_err());
    }
    println!("SHOUT_EFFECTIVE_INDEX_ALL18_AND_ALL_FINALS_PASS finals={}", proof.finals.len());
}

#[test]
fn shout_inventory_exactone_boolean_lookup_failure_controls() {
    let c = case();
    let inventory = Inventory::derive(&c.catalog, owners(&c.vs, &[], &[])).unwrap();
    for support in [vec![], vec![0, 8], vec![0, 8, 16]] {
        let (proof, _, _) = inventory.prove(&c.st, &support, &c.rom, &mut Transcript::new("bad-support")).unwrap();
        let accepted = inventory.verify(&c.st, &proof, &mut Transcript::new("bad-support"))
            .is_ok_and(|(cp, rp)| terminal_discharge(&c, &cp, &rp));
        assert!(!accepted);
    }
    for support in [vec![0,0], vec![64], vec![2,1]] {
        assert!(inventory.prove(&c.st, &support, &c.rom, &mut Transcript::new("bad-support")).is_err());
    }
    let mut bad = c.rom.clone(); bad[0] = 2;
    assert!(inventory.prove(&c.st, &c.support, &bad, &mut Transcript::new("bad-rom")).is_err());
    let mut bad = c.rom.clone(); bad[0] ^= 1;
    let (proof, _, _) = inventory.prove(&c.st, &c.support, &bad, &mut Transcript::new("bad-rom")).unwrap();
    assert!(!inventory.verify(&c.st, &proof, &mut Transcript::new("bad-rom"))
        .is_ok_and(|(cp, rp)| terminal_discharge(&c, &cp, &rp)));
    println!("SHOUT_INVENTORY_EMPTY_MULTIHOT_BOOLEAN_LOOKUP_REJECT_PASS");
}

#[test]
fn shout_inventory_owned_composition_wire_and_complete_public_discharge() {
    let c = case();
    let stage = vec![prior(&c, SegId::Fetch, 871), prior(&c, SegId::Pc, 197)];
    let owners = || PriorOwners { vs: &c.vs, assembly: &stage, a1: &[], continuity: &[], scan: &[] };
    let (proof, cp) = prove_owned(&c.catalog, &c.st, owners(), &c.indices, &c.witness,
        &c.support, &c.rom, &mut Transcript::new("owned-composition")).unwrap();
    assert_eq!(proof.indices.finals.len(), 185);
    assert!(proof.indices.rounds.iter().all(|r| r.len() == 10));
    let bytes = owner_to_bytes(&proof);
    let decoded = owner_from_bytes(&bytes, 3).unwrap();
    assert_eq!(owner_to_bytes(&decoded), bytes);
    let cv = verify_owned(&c.catalog, &c.st, owners(), &c.indices, &decoded,
        &mut Transcript::new("owned-composition")).unwrap();
    assert_eq!(cp.common(), cv.common()); assert_eq!(cp.rom(), cv.rom());
    for (component, p, value) in cv.common() {
        let identity = &c.catalog.components[*component];
        let expected = if identity.code == super::super::AUX_OHF {
            mpoly::mle_eval256(&(0..64).map(|i| K(c.support.contains(&i) as u128)).collect::<Vec<_>>(), p)
        } else { evaluate(&c.catalog, &c.witness, *component, p) };
        assert_eq!(expected, *value);
    }
    let mut rom: Vec<_> = c.rom.iter().map(|b| K(*b as u128)).collect(); rom.resize(8192, K::ZERO);
    for (p,v) in cv.rom() { assert_eq!(mpoly::mle_eval256(&rom, p), *v); }
    for n in 0..bytes.len() { assert!(owner_from_bytes(&bytes[..n], 3).is_err(), "truncation {n}"); }
    let mut bad = bytes.clone(); bad.push(0); assert!(owner_from_bytes(&bad, 3).is_err());
    assert!(owner_from_bytes(&bytes, 2).is_err());
    let mut legacy = bytes.clone(); legacy[0..4].copy_from_slice(b"SHF1");
    assert!(owner_from_bytes(&legacy, 3).is_err());
    let mut noindex = proof.clone(); noindex.indices.finals.remove(0);
    assert!(verify_owned(&c.catalog, &c.st, owners(), &c.indices, &noindex,
        &mut Transcript::new("owned-composition")).is_err());
    println!("SHOUT_OWNED_COMPOSITION_WIRE_PASS total_B={} framing_B=12 index_B={} folded_B={} common={} keyed_rom={}",
        bytes.len(), super::super::sc_to_bytes(&proof.indices).len(), super::super::shout_folded_to_bytes(&proof.folded).len(),
        cv.common().len(), cv.rom().len());
}
