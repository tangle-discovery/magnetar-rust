//! Deliberately dense independent cube enumeration for the compact construction.
use super::*;
use mfield::K;

fn weight(r: &[F256], index: usize) -> F256 {
    r.iter().enumerate().fold(F256::ONE, |v, (k, &x)| {
        v * if (index >> k) & 1 == 1 {
            x
        } else {
            F256::ONE + x
        }
    })
}
fn fixture() -> (FetchSpec, VirtualClaim, Arc<BitTab>, Arc<BitTab>) {
    let vk = Vk {
        security_bits: 120,
        flags: 1,
        program_sha256: [2; 32],
        cm_rom: [1; 32],
        log_rows_rom: 2,
        cols_rom: 218,
        cm_ram0: [3; 32],
        log_words_ram: 7,
        entry_micro_pc: 0,
        machine_config_hash: [4; 32],
    };
    let spec = FetchSpec::new(&vk, 2).unwrap();
    let mut pc = BitTab::zeroed(8);
    let addrs = [2, 1, 2, 0];
    for (u, &m) in addrs.iter().enumerate() {
        for i in 0..2 {
            if (m >> i) & 1 == 1 {
                pc.set_bit(i + 2 * u);
            }
        }
    }
    let mut rom = BitTab::zeroed(8192);
    for m in 0..4 {
        for b in 0..218 {
            if (m * 73 + b * 17 + (m ^ b) * 11) % 7 < 3 {
                rom.set_bit(m + 4 * b);
            }
        }
    }
    let r: Vec<_> = (0..10)
        .map(|i| F256 {
            lo: K(13 + 17 * i),
            hi: K(31 + 19 * i),
        })
        .collect();
    let mut value = F256::ZERO;
    for (u, &m) in addrs.iter().enumerate() {
        for b in 0..256 {
            if rom.bit(m + 4 * b) {
                value = value + weight(&r[..2], u) * weight(&r[2..], b);
            }
        }
    }
    (
        spec.clone(),
        VirtualClaim {
            poly: spec.fetch.id,
            point: r,
            value,
        },
        Arc::new(pc),
        Arc::new(rom),
    )
}

#[test]
fn every_lookup_coefficient_matches_independent_full_domain() {
    let (spec, input, pc, rom) = fixture();
    let proof = spec
        .prove(
            &input,
            pc.clone(),
            rom.clone(),
            &mut Transcript::new("dense-reference"),
        )
        .unwrap();
    // Independent materialization of every factor over the ENTIRE cube.
    let (a, n, lw) = (2, 2, 8);
    let mut factors = vec![vec![F256::ZERO; 1 << (a + n + lw)]; a + 3];
    for e in 0..1usize << (a + n + lw) {
        let (m, u, b) = (e & 3, (e >> a) & 3, e >> (a + n));
        factors[0][e] = weight(&input.point[..n], u);
        factors[1][e] = weight(&input.point[n..], b);
        for i in 0..a {
            factors[2 + i][e] =
                F256::from_k(K((1 ^ ((m >> i) & 1) ^ pc.bit(i + 2 * u) as usize) as u128));
        }
        factors[2 + a][e] = if rom.bit(m + (b << a)) {
            F256::ONE
        } else {
            F256::ZERO
        };
    }
    let mut dense = msumcheck::SumcheckBuilder::new256(vec![factors]);
    assert_eq!(dense.total(), input.value);
    let mut ts = Transcript::new("dense-reference");
    spec.bind(&input, &mut ts);
    let tau: Vec<_> = (0..3).map(|_| ts.challenge_field256(dom::SHOUT)).collect();
    let mut boolean = SumcheckVerifier::new(F256::ZERO, 3);
    for p in &proof.boolean_rounds {
        boolean.round_with(&mut ts, dom::SHOUT, p, 3).unwrap();
    }
    boolean
        .final_check(
            mpoly::eq_points256(&tau, &boolean.challenges)
                * (proof.boolean_pc.square() + proof.boolean_pc),
        )
        .unwrap();
    spec.terminal(&mut ts, 0, &[proof.boolean_pc]);
    let mut rho = vec![];
    for (i, p) in proof.lookup_rounds.iter().enumerate() {
        let d = spec.lookup_degrees()[i];
        let expected = dense.round_polynomial();
        assert!(expected[d + 1..].iter().all(|&v| v == F256::ZERO));
        assert_eq!(&expected[..d + 1], p, "round {i}");
        msumcheck::absorb_round(&mut ts, dom::SHOUT, a + n + lw, i, d, p);
        let r = ts.challenge_field256(dom::SHOUT);
        rho.push(r);
        dense.bind(r);
    }
    let finals = dense.finish();
    assert_eq!(
        finals[0][0],
        mpoly::eq_points256(&input.point[..n], &rho[a..a + n])
    );
    assert_eq!(
        finals[0][1],
        mpoly::eq_points256(&input.point[n..], &rho[a + n..])
    );
    for i in 0..a {
        assert_eq!(finals[0][2 + i], F256::ONE + rho[i] + proof.pc_values[i]);
    }
    assert_eq!(finals[0][a + 2], proof.rom_value);
    spec.verify(&input, &proof, &mut Transcript::new("dense-reference"))
        .unwrap();
    println!(
        "FETCH_DENSE_REFERENCE full_cube={} rounds={} coefficients=all finals=all",
        1 << (a + n + lw),
        a + n + lw
    );
}

#[test]
fn invalid_boolean_relation_and_each_coefficient_reject() {
    let (spec, input, pc, rom) = fixture();
    let proof = spec
        .prove(&input, pc, rom, &mut Transcript::new("invalid-relations"))
        .unwrap();
    let mut ts = Transcript::new("invalid-relations");
    spec.bind(&input, &mut ts);
    let tau: Vec<_> = (0..3).map(|_| ts.challenge_field256(dom::SHOUT)).collect();
    let mut nonboolean = vec![F256::ZERO; 8];
    nonboolean[1] = F256 { lo: K(5), hi: K(7) };
    let p = CFactor::Tab {
        src: Arc::new(nonboolean),
        pos: (0..3).collect(),
    };
    let e = CFactor::eq256(tau, (0..3).collect());
    let (rounds, finals) = msumcheck::prove_compact(
        vec![vec![e.clone(), p.clone(), p.clone()], vec![e, p]],
        3,
        &mut ts,
        dom::SHOUT,
        1,
    )
    .unwrap();
    let mut invalid = proof.clone();
    invalid.boolean_rounds = rounds;
    invalid.boolean_pc = finals[0][1];
    assert!(spec
        .verify(&input, &invalid, &mut Transcript::new("invalid-relations"))
        .is_err());
    let bytes = spec.encode(&proof).unwrap();
    for limb in 0..bytes.len() / 32 {
        let mut changed = bytes.clone();
        changed[32 * limb + 16] ^= 1;
        let changed = spec.decode(&changed).unwrap();
        assert!(
            spec.verify(&input, &changed, &mut Transcript::new("invalid-relations"))
                .is_err(),
            "field {limb}"
        );
    }
    println!(
        "FETCH_REJECT invalid_boolean_relation=1 high_limb_mutations={}",
        bytes.len() / 32
    );
}

#[test]
fn scalar_cycle_and_larger_address_geometry_preserve_full_padding() {
    for (a, n) in [(1usize, 0usize), (4, 1), (6, 2)] {
        let mut vk = Vk {
            security_bits: 0,
            flags: 1,
            program_sha256: [2; 32],
            cm_rom: [1; 32],
            log_rows_rom: a as u32,
            cols_rom: 214 + 2 * a as u32,
            cm_ram0: [3; 32],
            log_words_ram: 7,
            entry_micro_pc: 0,
            machine_config_hash: [4; 32],
        };
        let spec = FetchSpec::new(&vk, n).unwrap();
        let (lp, lw) = (spec.pc.log_len, spec.fetch.log_len);
        let mut pc = BitTab::zeroed(1usize << (n + lp));
        let mut rom = BitTab::zeroed(1usize << spec.rom.physical_vars);
        let addresses: Vec<_> = (0..1usize << n)
            .map(|u| (u * 31 + 7) & ((1 << a) - 1))
            .collect();
        for (u, &m) in addresses.iter().enumerate() {
            for b in 0..a {
                if (m >> b) & 1 == 1 {
                    pc.set_bit(b + (u << lp));
                }
            }
        }
        for m in 0..1usize << a {
            for b in 0..spec.rom.logical_columns {
                if ((m * 137 + b * 71 + (m ^ b) * 17) >> ((m + b) % 5)) & 1 == 1 {
                    rom.set_bit(m + (b << a));
                }
            }
        }
        let r: Vec<_> = (0..n + lw)
            .map(|i| F256 {
                lo: K(97 + 31 * i as u128),
                hi: K(101 + 79 * i as u128),
            })
            .collect();
        let eval = |r: &[F256]| {
            let mut v = F256::ZERO;
            for (u, &m) in addresses.iter().enumerate() {
                for b in 0..1usize << lw {
                    if rom.bit(m + (b << a)) {
                        v = v + weight(&r[..n], u) * weight(&r[n..], b);
                    }
                }
            }
            v
        };
        let input = VirtualClaim {
            poly: spec.fetch.id,
            value: eval(&r),
            point: r,
        };
        let pc = Arc::new(pc);
        let rom = Arc::new(rom);
        let p = spec
            .prove(
                &input,
                pc.clone(),
                rom.clone(),
                &mut Transcript::new("shape"),
            )
            .unwrap();
        let pending = spec
            .verify(&input, &p, &mut Transcript::new("shape"))
            .unwrap();
        for parent in pending.parents() {
            match parent {
                FetchParent::Pc { claim, .. } => {
                    let pt: Vec<_> = claim.point[n..]
                        .iter()
                        .chain(&claim.point[..n])
                        .copied()
                        .collect();
                    let actual = (0..pc.bits)
                        .filter(|&i| pc.bit(i))
                        .fold(F256::ZERO, |v, i| v + weight(&pt, i));
                    assert_eq!(claim.value, actual);
                }
                FetchParent::Rom { point, value, .. } => {
                    let actual = (0..rom.bits)
                        .filter(|&i| rom.bit(i))
                        .fold(F256::ZERO, |v, i| v + weight(point, i));
                    assert_eq!(*value, actual);
                }
            }
        }
        // All allocated padding columns participate, including with a fresh
        // non-Boolean cycle point. A nonzero claim on the padding rejects.
        let col = spec.rom.logical_columns;
        let mut point = input.point[..n].to_vec();
        point.extend((0..lw).map(|b| {
            if (col >> b) & 1 == 1 {
                F256::ONE
            } else {
                F256::ZERO
            }
        }));
        let mut padding = VirtualClaim {
            poly: spec.fetch.id,
            point,
            value: F256::ZERO,
        };
        let p = spec
            .prove(&padding, pc, rom, &mut Transcript::new("padding"))
            .unwrap();
        spec.verify(&padding, &p, &mut Transcript::new("padding"))
            .unwrap();
        padding.value = F256::ONE;
        assert!(spec
            .verify(&padding, &p, &mut Transcript::new("padding"))
            .is_err());
        vk.cm_rom = [0; 32];
        assert!(FetchSpec::new(&vk, n).is_err());
        println!(
            "FETCH_SHAPE n={n} a={a} fields={} padding_checked=1",
            spec.rom.logical_columns
        );
    }
}
