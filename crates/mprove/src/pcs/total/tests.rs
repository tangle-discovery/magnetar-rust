use super::*;
use crate::protocol3::{build_vs, prove_vs, verify_vs};

#[test]
fn real_guest_vs_and_preprocessed_tables_share_one_argument() {
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guests/committed/fibonacci.elf"),
    )
    .unwrap();
    let program = mvm::elf::load(&bytes).unwrap();
    let seed = [0x25u8; 32];
    let pp = crate::preprocess::preprocess(&program).unwrap();
    let sys = build_vs(&program, &seed, 4096).unwrap();
    let prepared = prepare_pcs(&sys.w_rows, sys.a_rom, sys.log_t, Vec::new()).unwrap();
    let cm = prepared.cm_g;
    let prefix = || {
        let mut t = Transcript::new("total-pcs-real-guest-v1");
        t.absorb_bytes(dom::PROOF_INIT, &pp.vk.to_bytes());
        t.absorb_bytes(dom::PROOF_INIT, &seed);
        t.absorb_bytes(dom::PCS, &cm);
        t
    };
    let mut tp = prefix();
    let mut tv = prefix();
    let (vsp, _) = prove_vs(&sys, &seed, &mut tp).unwrap();
    let vs = verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut tv).unwrap();
    let rom = crate::preprocess::build_rom(&program).unwrap();
    let rom_bits = crate::memstages::rom_bit_table(&rom);
    let words = crate::preprocess::ram0_word_list(&program).unwrap();
    let ram_bits = crate::preprocess::ram0_bit_table(&words);
    let tables = [&rom_bits, &ram_bits];
    let mut all_claims = Vec::new();
    for bits in tables {
        let n = bits.len().trailing_zeros() as usize;
        let point: Vec<_> = (0..n).map(|_| tp.challenge_field256(dom::MOSAIC)).collect();
        let point_v: Vec<_> = (0..n).map(|_| tv.challenge_field256(dom::MOSAIC)).collect();
        assert_eq!(point, point_v);
        let oracle: Vec<_> = bits.iter().map(|&b| K(b as u128)).collect();
        all_claims.push(vec![(point.clone(), mpoly::mle_eval256(&oracle, &point))]);
    }
    let rn = rom_bits.len().trailing_zeros() - 7;
    let an = ram_bits.len().trailing_zeros() - 7;
    // The preprocessor must return exactly the committed vectors, not legacy views.
    assert_eq!(pp.rom_table, mpcs::ringswitch::pack_bits(&rom_bits));
    assert_eq!(pp.ram_table, mpcs::ringswitch::pack_bits(&ram_bits));
    let proof = open(
        prepared,
        &vs,
        &[],
        ProgramTable {
            bits: &rom_bits,
            claims: &all_claims[0],
            params_log_len: rn,
            root: pp.vk.cm_rom,
        },
        ProgramTable {
            bits: &ram_bits,
            claims: &all_claims[1],
            params_log_len: an,
            root: pp.vk.cm_ram0,
        },
        &mut tp,
    )
    .unwrap();
    let wire = to_bytes(&proof, sys.a_rom, sys.log_t, &[], rn, an).unwrap();
    assert_eq!(&wire[..32], &cm);
    let decoded = from_bytes(&wire, sys.a_rom, sys.log_t, &[], rn, an).unwrap();
    assert_eq!(
        wire,
        to_bytes(&decoded, sys.a_rom, sys.log_t, &[], rn, an).unwrap()
    );
    let verify_at = |rroot,
                     aroot,
                     rc: &[(Vec<F256>, F256)],
                     ac: &[(Vec<F256>, F256)],
                     p: &TotalPcsProof,
                     t: &mut Transcript| {
        verify(
            sys.a_rom,
            sys.log_t,
            &[],
            &vs,
            &[],
            ProgramClaims {
                claims: rc,
                params_log_len: rn,
                root: rroot,
            },
            ProgramClaims {
                claims: ac,
                params_log_len: an,
                root: aroot,
            },
            p,
            t,
        )
    };
    // Clone the replay point by reconstructing VS/static point draws.
    let replay = || {
        let mut t = prefix();
        verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut t).unwrap();
        for c in &all_claims {
            for _ in &c[0].0 {
                t.challenge_field256(dom::MOSAIC);
            }
        }
        t
    };
    verify_at(
        pp.vk.cm_rom,
        pp.vk.cm_ram0,
        &all_claims[0],
        &all_claims[1],
        &decoded,
        &mut tv,
    )
    .unwrap();
    assert_eq!(
        tp.challenge_field256(dom::PCS),
        tv.challenge_field256(dom::PCS)
    );
    let mut root = pp.vk.cm_rom;
    root[0] ^= 1;
    assert!(verify_at(
        root,
        pp.vk.cm_ram0,
        &all_claims[0],
        &all_claims[1],
        &decoded,
        &mut replay()
    )
    .is_err());
    let mut root = pp.vk.cm_ram0;
    root[1] ^= 1;
    assert!(verify_at(
        pp.vk.cm_rom,
        root,
        &all_claims[0],
        &all_claims[1],
        &decoded,
        &mut replay()
    )
    .is_err());
    let mut bad = all_claims[0].clone();
    bad[0].0[0].hi = bad[0].0[0].hi.add(K::ONE);
    assert!(verify_at(
        pp.vk.cm_rom,
        pp.vk.cm_ram0,
        &bad,
        &all_claims[1],
        &decoded,
        &mut replay()
    )
    .is_err());
    assert!(verify_at(
        pp.vk.cm_rom,
        pp.vk.cm_ram0,
        &[],
        &all_claims[1],
        &decoded,
        &mut replay()
    )
    .is_err());
    let mut bad = wire.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(
        !from_bytes(&bad, sys.a_rom, sys.log_t, &[], rn, an).is_ok_and(|p| verify_at(
            pp.vk.cm_rom,
            pp.vk.cm_ram0,
            &all_claims[0],
            &all_claims[1],
            &p,
            &mut replay()
        )
        .is_ok())
    );
    assert!(from_bytes(&wire[..wire.len() - 1], sys.a_rom, sys.log_t, &[], rn, an).is_err());
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(from_bytes(&trailing, sys.a_rom, sys.log_t, &[], rn, an).is_err());
    assert_eq!(pp.vk.to_bytes().len(), 155);
    eprintln!("TOTALPCS_REAL_GUEST witness+ROM+RAM0=3 terminal_arguments=1 vk_bytes=155 total_section_bytes={}",wire.len());
}
