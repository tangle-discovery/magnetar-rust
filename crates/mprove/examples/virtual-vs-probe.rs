//! Real execution -> both SIMD relations -> actual VS instances -> consumers.
//! Residuals are checked against source data, not an integrated PCS proof.
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mpoly::{PolyId, VirtualClaim};
use mprove::{
    memstages as ms, memwire256 as tw, memwire_stages256 as sh, virtual_discharge as vd,
    virtual_pullback as vp,
};

fn bits_eval(bits: &[u8], point: &[F256]) -> F256 {
    mpoly::fold_table256(
        &bits
            .iter()
            .map(|&v| F256::from_k(K(v as u128)))
            .collect::<Vec<_>>(),
        point,
    )
}
fn main() {
    let argv = std::env::args().collect::<Vec<_>>();
    let program = mvm::elf::load(&std::fs::read(&argv[1]).unwrap()).unwrap();
    let seed: [u8; 32] = std::fs::read(&argv[2]).unwrap().try_into().unwrap();
    let exp = mvm::virt::expand(&program).unwrap();
    let (records, _) = mprove::protocol3::run_guest_with_end(&program, &exp, seed, 4096).unwrap();
    let sys = mprove::protocol3::build_vs_with_records(&program, &records, &seed).unwrap();
    let n = sys.log_t as usize;
    let layout = Layout::new(sys.a_rom, 30, sys.log_t);
    let t = 1usize << n;
    eprintln!("VS_GEOMETRY a_rom={} log_t={} T={} log_m={} segment_subcubes={} requested_cycles=4096 reduction_field_degree=256",
        sys.a_rom,sys.log_t,t,sys.dual.log_m(),sys.seg.segments.len());
    let proof = mprove::protocol3::prove_vs(&sys, &seed, &mut Transcript::new("virtual-vs-input"))
        .unwrap()
        .0;
    let claims = mprove::protocol3::verify_vs(
        sys.a_rom,
        sys.log_t,
        &seed,
        &proof,
        &mut Transcript::new("virtual-vs-input"),
    )
    .unwrap();
    let (direct_claims, virtual_claims) = vd::partition_vs_claims(&layout, &claims).unwrap();
    assert_eq!(virtual_claims.len(), 11);
    let direct_geometry = vd::direct_witness_geometry(&layout);
    let resolved = vd::resolve_final_residuals(&layout, &direct_claims, &direct_geometry).unwrap();
    let direct_sources = vd::direct_witness_subcubes(&layout);
    for (i, point, value) in resolved {
        let sc = direct_sources[i];
        let k = sc.log_len as usize;
        let bits = (0..1usize << point.len())
            .map(|v| {
                sys.w_rows
                    .bit_padded(v >> k, sc.start as usize + (v & ((1usize << k) - 1)))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            bits_eval(&bits, &point),
            value,
            "located direct VS residual differs from exact source subcube"
        );
    }
    let get = |id: SegId| {
        claims
            .iter()
            .find(|c| c.poly == PolyId::Segment(id.code()))
            .unwrap()
            .clone()
    };
    let word = |id: SegId, j: usize| {
        (0..64).fold(0u64, |v, i| {
            v | ((sys.w_rows.bit_padded(j, layout.col_base(id) as usize + i) as u64) << i)
        })
    };
    let mut mem = tw::build_mem_witness(&records, sys.log_t);
    let words = mprove::preprocess::ram0_word_list(&program).unwrap();
    let lw = words.len().trailing_zeros() as usize;
    tw::attach_ram0(&mut mem, &words, lw);
    let rp = tw::TwistStageParams {
        a: 6,
        d: 2,
        n,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: tw::AUX_INC_REGS,
        prior_row_low: false,
    };
    let mp = tw::TwistStageParams {
        a: 27,
        d: 3,
        n,
        p: 1,
        log_words: lw,
        regs: false,
        inc_code: tw::AUX_INC_RAM,
        prior_row_low: false,
    };
    let (q, j) = (
        get(SegId::Rs1v).point[n..].to_vec(),
        get(SegId::Rs1v).point[..n].to_vec(),
    );
    let regs = tw::twist_stage_prove_at(
        &mut Transcript::new("vs-regs"),
        &mem.regs,
        &rp,
        &[],
        vec![SegId::Rs1v.code(), SegId::Rs2v.code(), SegId::Rdv.code()],
        &q,
        &j,
    )
    .unwrap();
    let ram = tw::twist_stage_prove_at(
        &mut Transcript::new("vs-ram"),
        &mem.ram,
        &mp,
        &words,
        vec![SegId::RamR.code(), SegId::RamWv.code()],
        &q,
        &j,
    )
    .unwrap();
    let rb = ms::shout_witness_bits(
        &sys.w_rows,
        sys.a_rom,
        sys.log_t,
        layout.col_base(SegId::Pc) as usize,
        layout.col_base(SegId::Fetch) as usize,
    );
    let support = ms::build_ohf_support(&rb.1, sys.a_rom, sys.log_t);
    let rom = ms::rom_bit_table(&mvm::rom::Rom::build(&exp));
    let mut oh = vec![0u8; 1usize << (n + sys.a_rom as usize)];
    for &i in &support {
        oh[i as usize] = 1;
    }
    let inc_width = layout.alloc_width(SegId::IncState) as usize;
    let inc = (0..t * inc_width)
        .map(|i| {
            sys.w_rows.bit_padded(
                i / inc_width,
                layout.col_base(SegId::IncState) as usize + i % inc_width,
            )
        })
        .collect::<Vec<_>>();
    let address_components = (0..3)
        .map(|i| {
            ram.aux
                .iter()
                .find(|(code, _)| *code == tw::AUX_OH_RAMW + i)
                .unwrap()
                .1
                .clone()
        })
        .collect::<Vec<_>>();
    let src = (0..t).map(|j| word(SegId::Rs1v, j)).collect::<Vec<_>>();
    let dst = (0..t).map(|j| word(SegId::ShiftOut, j)).collect::<Vec<_>>();
    let lanes = (0..t)
        .map(|j| {
            let base = layout.col_base(SegId::Fetch) as usize + 98 + 2 * sys.a_rom as usize;
            let lo = (0..16).fold(0, |v, i| {
                v | ((sys.w_rows.bit_padded(j, base + i) as u16) << i)
            });
            let hi = (0..16).fold(0, |v, i| {
                v | ((sys.w_rows.bit_padded(j, base + 16 + i) as u16) << i)
            });
            (lo, hi)
        })
        .collect::<Vec<_>>();
    let shift_claim = get(SegId::ShiftOut);
    let shift = sh::shift_stage_prove_at(
        &mut Transcript::new("vs-shift"),
        &src,
        &dst,
        &lanes,
        n,
        &shift_claim.point[n..],
        &shift_claim.point[..n],
    )
    .unwrap();
    let source_check = |c: &VirtualClaim| -> bool {
        match c.poly {
            PolyId::Aux(code) if code == ms::AUX_OHF => bits_eval(&oh, &c.point) == c.value,
            PolyId::Aux(code) => {
                let table = regs
                    .aux
                    .iter()
                    .chain(&ram.aux)
                    .find(|(id, b)| *id == code && b.bits == 1usize << c.point.len())
                    .unwrap();
                bits_eval(&table.1.to_bytes(), &c.point) == c.value
            }
            PolyId::Rom(0) => bits_eval(&rom, &c.point) == c.value,
            PolyId::Segment(code) => {
                let id = SegId::from_code(code).unwrap();
                let cols = c.point.len() - n;
                let cubes = layout
                    .seg_subcubes()
                    .into_iter()
                    .filter(|s| s.id == Some(id) && s.log_len as usize == cols)
                    .collect::<Vec<_>>();
                assert_eq!(
                    cubes.len(),
                    1,
                    "this probe's remaining witness targets must be pinned"
                );
                let bits = (0..1usize << c.point.len())
                    .map(|i| {
                        sys.w_rows.bit_padded(
                            i >> cols,
                            cubes[0].start as usize + (i & ((1 << cols) - 1)),
                        )
                    })
                    .collect::<Vec<_>>();
                bits_eval(&bits, &c.point) == c.value
            }
            PolyId::Ram0 => {
                let bits = (0..64 * words.len())
                    .map(|i| ((words[i >> 6] >> (i & 63)) & 1) as u8)
                    .collect::<Vec<_>>();
                bits_eval(&bits, &c.point) == c.value
            }
            _ => false,
        }
    };
    println!("case\tconsumer_accept\tresidual_mismatches");
    for id in [
        SegId::Pc,
        SegId::Fetch,
        SegId::Rs1v,
        SegId::Rs2v,
        SegId::Rdv,
        SegId::RamR,
        SegId::RamWa,
        SegId::RamWv,
        SegId::ShiftOut,
        SegId::StateIn,
        SegId::StateOut,
    ] {
        let incoming = get(id);
        let verify = |c: &VirtualClaim| -> Result<Vec<VirtualClaim>, String> {
            match id {
                SegId::Rs1v | SegId::Rs2v | SegId::Rdv => {
                    let r = vd::verify_twist_values(
                        &mut Transcript::new("vs-regs"),
                        &rp,
                        std::slice::from_ref(c),
                        &regs.proof,
                    )?;
                    Ok(r.pcs.into_iter().chain(r.ram0).collect())
                }
                SegId::RamR | SegId::RamWv => {
                    let r = vd::verify_twist_values(
                        &mut Transcript::new("vs-ram"),
                        &mp,
                        std::slice::from_ref(c),
                        &ram.proof,
                    )?;
                    Ok(r.pcs.into_iter().chain(r.ram0).collect())
                }
                SegId::ShiftOut => vd::verify_shift_output(
                    &mut Transcript::new("vs-shift"),
                    &layout,
                    c,
                    &shift.proof,
                ),
                _ => unreachable!(),
            }
        };
        let linear = match id {
            SegId::Pc | SegId::Fetch => Some(
                vp::prove_shout_claim(
                    &mut Transcript::new(id.name()),
                    &layout,
                    &incoming,
                    &support,
                    &rom,
                )
                .unwrap(),
            ),
            SegId::RamWa => Some(
                vp::prove_ram_address_claim(
                    &mut Transcript::new(id.name()),
                    &layout,
                    &incoming,
                    &address_components,
                )
                .unwrap(),
            ),
            SegId::StateIn | SegId::StateOut => Some(
                vp::prove_state_claim(
                    &mut Transcript::new(id.name()),
                    &layout,
                    &incoming,
                    exp.entry_micro_pc,
                    &inc,
                )
                .unwrap(),
            ),
            _ => None,
        };
        for bad in [false, true] {
            let mut c = incoming.clone();
            if bad {
                c.value = c.value + F256::ONE;
            }
            let result = if let Some(p) = &linear {
                match id {
                    SegId::Pc | SegId::Fetch => {
                        vp::verify_shout_claim(&mut Transcript::new(id.name()), &layout, &c, p)
                    }
                    SegId::RamWa => vp::verify_ram_address_claim(
                        &mut Transcript::new(id.name()),
                        &layout,
                        &c,
                        p,
                    ),
                    _ => vp::verify_state_claim(
                        &mut Transcript::new(id.name()),
                        &layout,
                        &c,
                        exp.entry_micro_pc,
                        p,
                    ),
                }
            } else {
                verify(&c)
            };
            let name = if bad { "changed_value" } else { "honest" };
            match result {
                Err(_) => println!("{}_{}\tfalse\t0", id.name(), name),
                Ok(residuals) => println!(
                    "{}_{}\ttrue\t{}",
                    id.name(),
                    name,
                    residuals.iter().filter(|c| !source_check(c)).count()
                ),
            }
        }
    }
}
