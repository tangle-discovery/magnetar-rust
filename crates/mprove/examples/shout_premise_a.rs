//! Independent source-premise exercise; no protocol code is changed.
use mfield::K;
use mhash::Transcript;
use mprove::memstages::{prove_shout, verify_shout, ShoutStage, AUX_OHF};

fn main() {
    let mut cases = 0;
    for (n, a, lw) in [(2u32, 3u32, 2u32), (3, 4, 3), (4, 3, 4)] {
        let (t, m, width) = (1usize << n, 1usize << a, 1usize << lw);
        let pa = (a as usize).next_power_of_two().trailing_zeros() as usize;
        let mut pc = vec![0u8; t * (1usize << pa)];
        let mut fetch = vec![0u8; t * width];
        let mut oh = vec![0u8; t * m];
        let rom: Vec<u8> = (0..m * width)
            .map(|i| (((i % m) * 7 + (i / m) * 11) & 1) as u8)
            .collect();
        let mut support = vec![];
        for u in 0..t {
            let address = (u * 3 + 1) % m;
            let index = u + address * t;
            support.push(index as u64);
            oh[index] = 1;
            for b in 0..a as usize {
                pc[u + b * t] = ((address >> b) & 1) as u8;
            }
            for b in 0..width {
                fetch[u + b * t] = rom[address + b * m];
            }
        }
        support.sort_unstable();
        let st = ShoutStage::new(n, a, width as u32);
        let mut tp = Transcript::new("proof-size-shout-premise-a");
        let (proof, claims, rom_claims) = prove_shout(
            &st, &fetch, &pc, &support, &rom, 5, lw as usize, 6, pa, &mut tp,
        )
        .unwrap();
        let mut tv = Transcript::new("proof-size-shout-premise-a");
        let (vclaims, vrom) = verify_shout(
            &st, pa, lw as usize, 6, 5, (a + lw) as usize, &proof, &mut tv,
        )
        .unwrap();
        assert_eq!(claims, vclaims);
        assert_eq!(rom_claims, vrom);
        for (code, point, value) in &claims {
            let (table, point) = match *code {
                AUX_OHF => (&oh, point.clone()),
                5 | 6 => {
                    let alloc = if *code == 5 { lw as usize } else { pa };
                    let p = point[alloc..]
                        .iter()
                        .chain(&point[..alloc])
                        .copied()
                        .collect();
                    (if *code == 5 { &fetch } else { &pc }, p)
                }
                _ => panic!("unexpected component {code}"),
            };
            let dense: Vec<K> = table.iter().map(|&x| K(x as u128)).collect();
            assert_eq!(mpoly::mle_eval256(&dense, &point), *value);
        }
        let dense_rom: Vec<K> = rom.iter().map(|&x| K(x as u128)).collect();
        for (point, value) in &rom_claims {
            assert_eq!(mpoly::mle_eval256(&dense_rom, point), *value);
        }
        let degrees: Vec<Vec<usize>> = proof
            .scs
            .iter()
            .map(|sc| sc.rounds.iter().map(|r| r.len() - 1).collect())
            .collect();
        assert_eq!(degrees[0], vec![4; n as usize]);
        assert_eq!(degrees[1], vec![2; (n + a + lw) as usize]);
        assert!(claims.iter().any(|(_, p, v)|
            v.hi != K::ZERO || p.iter().any(|x| x.hi != K::ZERO)));
        // A transcript suffix check confirms prove/verify replay agrees.
        assert_eq!(tp.challenge_field256(0xfeed0001), tv.challenge_field256(0xfeed0001));
        println!("SHOUT_PREMISE n={n} a={a} lw={lw} collision_degree_sum={} lookup_degree_sum={} component_claims={} rom_claims={} dense_discharge=PASS full_field=PASS replay=PASS",
            degrees[0].iter().sum::<usize>(), degrees[1].iter().sum::<usize>(), claims.len(), rom_claims.len());
        cases += 1;
    }
    println!("SHOUT_SOURCE_PREMISE_PASS cases={cases}; COMMON_PCS_AND_COMPOSITION_OPEN");
}
