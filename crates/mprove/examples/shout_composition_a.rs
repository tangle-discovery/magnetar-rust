//! Independent Shout -> canonical Mosaic/ring-switch/Ligerito composition.
//! Synthetic rows are a Shout relation fixture, not a CPU execution proof.
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use mprove::{memstages::*, pcs};

fn prefix(g: &[u8; 32], rom: &[u8; 32]) -> Transcript {
    let mut tr = Transcript::new("Shout-independent-canonical-PCS-a");
    tr.absorb_bytes(dom::PROOF_INIT, rom);
    tr.absorb_bytes(dom::PCS, g);
    tr
}

fn canonical_composition() -> Result<(), String> {
    let (a, n) = (6u32, 3u32);
    let layout = Layout::new(a, 30, n);
    let lw = layout.alloc_width(SegId::Fetch).trailing_zeros() as usize;
    let pa = layout.alloc_width(SegId::Pc).trailing_zeros() as usize;
    let width = mvm::rom::RomRow::width_bits(a);
    let st = ShoutStage::new(n, a, width as u32);
    let rom: Vec<u8> = (0..1usize << (a as usize + lw))
        .map(|i| if (i >> a) < width {
            ((i ^ (i >> 3) ^ (i >> 7)).count_ones() & 1) as u8
        } else { 0 })
        .collect();
    let mut rows = vec![vec![0; layout.total_cols() as usize]; 1usize << n];
    for (u, row) in rows.iter_mut().enumerate() {
        let m = (u * 7 + 5) % (1usize << a);
        for b in 0..a as usize {
            row[layout.col_base(SegId::Pc) as usize + b] = ((m >> b) & 1) as u8;
        }
        for b in 0..1usize << lw {
            row[layout.col_base(SegId::Fetch) as usize + b] = rom[m + (b << a)];
        }
    }
    let witness = mspartan::WitnessBits::from_bits(&rows, layout.total_cols() as usize);
    let (fetch, pc) = shout_witness_bits(&witness, a, n,
        layout.col_base(SegId::Pc) as usize, layout.col_base(SegId::Fetch) as usize);
    let sup = build_ohf_support(&pc, a, n);
    let extras = || vec![(AUX_OHF, pcs::ExtraTab::Ohf {
        sup: sup.clone(), log_len: (n + a) as usize,
    })];
    let lenses = vec![(AUX_OHF, (n + a) as usize)];
    let (ml, codes, _) = pcs::mosaic_layout_for(a, n, &lenses)?;
    let (components, _) = pcs::g_components(&rows, a, n, extras())?;
    // Canonical PCS requires coverage of every witness segment. These exact
    // source-table evaluations assert no CPU relation and add no commitment.
    let coverage: Vec<VirtualClaim> = layout.seg_subcubes().iter().enumerate()
        .map(|(i, cube)| {
            let point: Vec<F256> = (0..ml.log_len(i)).map(|j| F256 {
                lo: K((3 + 19 * i + 7 * j) as u128),
                hi: K((5 + 11 * i + 13 * j) as u128),
            }).collect();
            let tab: Vec<K> = components[i].iter().map(|&b| K(b as u128)).collect();
            let value = mpoly::mle_eval256(&tab, &point);
            let c = cube.log_len as usize;
            VirtualClaim { poly: PolyId::Segment(codes[i]),
                point: [point[c..].to_vec(), point[..c].to_vec()].concat(), value }
        }).collect();
    // Both roots are fixed before Shout's first draw. ROM is public key data.
    let prepared = pcs::prepare_pcs(&witness, a, n, extras())?;
    let cm_g = prepared.cm_g;
    let rom_log = rom.len().trailing_zeros();
    let rom_params = mpcs::params::params_for_log_len_lagrange(rom_log - 7);
    let (cm_rom, _) = mpcs::commit::commit(&mpcs::ringswitch::pack_bits(&rom), &rom_params);
    let mut tp = prefix(&cm_g, &cm_rom);
    let (sp, claims, rom_claims) = prove_shout(&st, &fetch, &pc, &sup, &rom,
        SegId::Fetch.code(), lw, SegId::Pc.code(), pa, &mut tp)?;
    assert_eq!(claims.len(), 8);
    assert_eq!(rom_claims.len(), 1);
    // Discharge against actual canonical packed mosaic, not a separate OHF
    // oracle. This checks the component code, dimensions and point ordering.
    let pp = pcs::open_prepared_pcs(prepared, &coverage, &claims, &mut tp)?;
    let (rop, opened_rom) = pcs::open_bit_table_claims(&rom, &rom_claims, rom_log - 7, &mut tp)?;
    assert_eq!(cm_rom, opened_rom);
    let replay = || -> Result<(Transcript, Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
        let mut tv = prefix(&cm_g, &cm_rom);
        let (cs, rs) = verify_shout(&st, pa, lw, SegId::Pc.code(), SegId::Fetch.code(),
            rom_log as usize, &sp, &mut tv)?;
        Ok((tv, cs, rs))
    };
    let (mut tv, cv, rv) = replay()?;
    assert_eq!(claims, cv);
    assert_eq!(rom_claims, rv);
    pcs::verify_pcs_after_commit(a, n, &lenses, &coverage, &cv, &pp, &mut tv)?;
    pcs::verify_bit_table_claims(&rv, &cm_rom, &rop, rom_log - 7, &mut tv)?;
    assert_eq!(tp.challenge_field256(dom::PCS), tv.challenge_field256(dom::PCS));
    for (name, index) in [("collision-OHF", 0), ("lookup-OHF", 4), ("Pc", 5), ("Fetch", 6)] {
        let (mut tv, mut cs, _) = replay()?;
        cs[index].2 = cs[index].2 + F256 { lo: K::ZERO, hi: K::ONE };
        assert!(pcs::verify_pcs_after_commit(a, n, &lenses, &coverage, &cs, &pp, &mut tv).is_err(),
            "canonical PCS accepted changed {name} terminal");
        println!("REJECT canonical-PCS-{name}");
    }
    let (mut tv, mut cs, _) = replay()?;
    cs[0].1.swap(0, n as usize);
    assert!(pcs::verify_pcs_after_commit(a, n, &lenses, &coverage, &cs, &pp, &mut tv).is_err());
    println!("REJECT canonical-PCS-OHF-coordinate-order");
    let (mut tv, cs, mut rs) = replay()?;
    pcs::verify_pcs_after_commit(a, n, &lenses, &coverage, &cs, &pp, &mut tv)?;
    rs[0].1 = rs[0].1 + F256 { lo: K::ZERO, hi: K::ONE };
    assert!(pcs::verify_bit_table_claims(&rs, &cm_rom, &rop, rom_log - 7, &mut tv).is_err());
    println!("REJECT canonical-PCS-ROM-metadata");
    println!("SHOUT_CANONICAL_COMPOSITION_PASS raw_component_claims=8 raw_ROM_claims=1 fixture_evalargs=2 Shout_bytes={}",
        shout_stage_to_bytes(&sp).len());
    Ok(())
}

fn inspect_native(key: &str, proof: &str) -> Result<(), String> {
    let key = mprove::Vk::from_bytes(&std::fs::read(key).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let bytes = std::fs::read(proof).map_err(|e| e.to_string())?;
    let p = mprove::c3::c3_from_bytes(&bytes)?;
    let a = key.log_rows_rom;
    let extra = mprove::c3::stage_extra_lens(p.log2_t, p.log_l2, a);
    let (_, _, l) = pcs::mosaic_layout_for(a, p.log2_t, &extra)?;
    let rom_log = (a + key.cols_rom.next_power_of_two().trailing_zeros()).max(13);
    let g_end = pcs::pcs_wire_len(&p.mosaic_section, l, rom_log as usize + 6)?;
    let g = pcs::pcs_proof_from_bytes(&p.mosaic_section[..g_end], p.log2_t, a, &extra)?;
    let rom_size = u32::from_le_bytes(p.mosaic_section[g_end..g_end + 4].try_into().unwrap()) as usize;
    let r_end = g_end + 4 + rom_size;
    let r = pcs::bit_table_opening_from_bytes(&p.mosaic_section[g_end + 4..r_end], rom_log - 7, rom_log as usize)?;
    let ram_log = key.log_words_ram + 6;
    let ram = pcs::bit_table_opening_from_bytes(&p.mosaic_section[r_end..], ram_log - 7, ram_log as usize)?;
    let arguments = [&g.lig, &r.lig, &ram.lig];
    println!("NATIVE_PCS_COUNTS evalargs={} online_witness_roots=1 key_table_roots=2 a_ROM={} width_vars={} l_G={} l_ROM={} l_RAM0={} G_bytes={} ROM_bytes={} RAM0_bytes={} opening_length_prefix=4",
        arguments.len(), a, key.cols_rom.next_power_of_two().trailing_zeros(), l, rom_log, ram_log,
        g_end, rom_size, p.mosaic_section.len() - r_end);
    for (name, arg) in ["G", "ROM", "RAM0"].iter().zip(arguments) {
        println!("NATIVE_LIGERITO name={} recursive_roots={} round_polynomials={} opened_rows={} opened_K_values={} path_hashes={}",
            name, arg.roots.len(), arg.rounds.len(), arg.rows.iter().map(Vec::len).sum::<usize>(),
            arg.rows.iter().flatten().map(Vec::len).sum::<usize>(),
            arg.paths.iter().flatten().map(Vec::len).sum::<usize>());
    }
    assert_eq!(g_end + 4 + rom_size + p.mosaic_section.len() - r_end, p.mosaic_section.len());
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 {
        inspect_native(&args[1], &args[2])
    } else {
        canonical_composition()
    }
}
