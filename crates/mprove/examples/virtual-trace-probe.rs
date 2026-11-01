//! Native real-trace check of effective-address linkage, separate from C3.
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mpoly::PolyId;
use mprove::{memwire256 as tw, virtual_discharge::AddressObligation, virtual_pullback as vp};

fn main() {
    let argv = std::env::args().collect::<Vec<_>>();
    let elf = std::fs::read(&argv[1]).unwrap();
    let input = std::fs::read(&argv[2]).unwrap();
    let seed: [u8; 32] = input.try_into().unwrap();
    let program = mvm::elf::load(&elf).unwrap();
    let exp = mvm::virt::expand(&program).unwrap();
    let (records, _) = mprove::protocol3::run_guest_with_end(&program, &exp, seed, 4096).unwrap();
    let sys = mprove::protocol3::build_vs_with_records(&program, &records, &seed).unwrap();
    let layout = Layout::new(sys.a_rom, 30, sys.log_t);
    let n = sys.log_t as usize;
    let mem = tw::build_mem_witness(&records, sys.log_t);
    println!("case\tconsumer_accept\tresidual_mismatches");
    for regs in [true, false] {
        let (trace, a, d, p, inc_code) = if regs {
            (&mem.regs, 6, 2, 2, tw::AUX_INC_REGS)
        } else {
            (&mem.ram, 27, 3, 1, tw::AUX_INC_RAM)
        };
        let params = tw::TwistStageParams {
            a,
            d,
            n,
            p,
            log_words: 0,
            regs,
            inc_code,
            prior_row_low: false,
        };
        let seqs = trace
            .read_addrs
            .iter()
            .chain(std::iter::once(&trace.write_addrs));
        for (sequence, addresses) in seqs.enumerate() {
            let mut rng = Transcript::new("trace-address-point");
            rng.absorb_u32(77, sequence as u32);
            rng.absorb_u32(77, regs as u32);
            let cycle = (0..n)
                .map(|_| rng.challenge_field256(77))
                .collect::<Vec<_>>();
            let bits = (0..a)
                .map(|i| {
                    let vals = addresses
                        .iter()
                        .map(|&address| F256::from_k(K(((address >> i) & 1) as u128)))
                        .collect::<Vec<_>>();
                    mpoly::fold_table256(&vals, &cycle)
                })
                .collect();
            let obligation = AddressObligation {
                sequence,
                cycle_point: cycle,
                bits,
            };
            let label = if regs { "regs" } else { "ram" };
            let proof = vp::prove_twist_address_link(
                &mut Transcript::new("trace-address-link"),
                &layout,
                &params,
                &obligation,
                &sys.w_rows,
            )
            .unwrap();
            let check = |name: &str,
                         address: &AddressObligation,
                         proof: &mprove::memstages::ScProof| {
                match vp::verify_twist_address_link(
                    &mut Transcript::new("trace-address-link"),
                    &layout,
                    &params,
                    address,
                    proof,
                ) {
                    Err(_) => println!("{label}_{sequence}_{name}\tfalse\t0"),
                    Ok(claims) => {
                        let mismatches = claims
                            .iter()
                            .filter(|located| {
                                let c = &located.claim;
                                let PolyId::Segment(code) = c.poly else {
                                    return true;
                                };
                                let id = SegId::from_code(code).unwrap();
                                let cols = c.point.len() - n;
                                let location = located
                                    .witness_subcube
                                    .expect("CPU columns need exact public subcube location");
                                let cubes = layout
                                    .seg_subcubes()
                                    .into_iter()
                                    .filter(|s| {
                                        s.id == Some(id)
                                            && s.log_len as usize == cols
                                            && s.start == location.start
                                            && s.log_len == location.log_columns
                                    })
                                    .collect::<Vec<_>>();
                                assert_eq!(
                                    cubes.len(),
                                    1,
                                    "canonical component geometry must identify the source subcube"
                                );
                                let offset = c.point[..cols]
                                    .iter()
                                    .enumerate()
                                    .fold(0, |v, (i, &x)| v | ((x == F256::ONE) as usize) << i);
                                let values = (0..1usize << n)
                                    .map(|j| {
                                        F256::from_k(K(sys
                                            .w_rows
                                            .bit_padded(j, cubes[0].start as usize + offset)
                                            as u128))
                                    })
                                    .collect::<Vec<_>>();
                                mpoly::fold_table256(&values, &c.point[cols..]) != c.value
                            })
                            .count();
                        println!("{label}_{sequence}_{name}\ttrue\t{mismatches}");
                    }
                }
            };
            check("honest", &obligation, &proof);
            let mut bad = AddressObligation {
                sequence,
                cycle_point: obligation.cycle_point.clone(),
                bits: obligation.bits.clone(),
            };
            bad.bits[0] = bad.bits[0] + F256::ONE;
            check("changed_bit", &bad, &proof);
            let mut bad = proof.clone();
            bad.rounds[0][0] = bad.rounds[0][0] + F256::ONE;
            check("changed_round", &obligation, &bad);
        }
    }
}
