//! M2 seam test: full MosaicPCS pipeline — mosaic batch -> ring switch -> ONE
//! Ligerito evaluation argument against cm_G, with the packed table committed
//! exactly as the protocol commits it (docs/pcs-design.md §6-7).

use mfield::tower256::F256;
use mfield::K;
use mhash::{dom, Transcript};
use mpcs::commit::{commit, LigeritoParams};
use mpcs::evalarg::{verify, LigeritoProver};
use mpcs::mosaic::{build_g, lift_claim, prove_batch, verify_batch, MosaicLayout};
use mpcs::ringswitch::{check_ringswitch, prove_ringswitch_with_eval};
use mpoly::mle_eval256;

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E3779B97F4A7C15);
    let z = *s;
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
}

fn rand_bits(s: &mut u64, n: usize) -> Vec<u8> {
    (0..n).map(|_| (splitmix(s) & 1) as u8).collect()
}

fn rand_k(s: &mut u64) -> K {
    K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
}

fn rand_f256(s: &mut u64) -> F256 {
    F256 {
        lo: rand_k(s),
        hi: rand_k(s),
    }
}

fn bits_as_k(bits: &[u8]) -> Vec<K> {
    bits.iter().map(|&b| K::from_bool(b == 1)).collect()
}

fn pack_bits(bits: &[u8]) -> Vec<K> {
    assert_eq!(bits.len() % 128, 0);
    let mut out = Vec::with_capacity(bits.len() / 128);
    for chunk in bits.chunks_exact(128) {
        let mut v = 0u128;
        for (j, &b) in chunk.iter().enumerate() {
            if b == 1 {
                v |= 1u128 << j;
            }
        }
        out.push(K(v));
    }
    out
}

/// Full pipeline on a random 22-component mosaic of mixed sizes at l = 14
/// (packed table P_G has 2^7 = 128 elements), committed with a single-level
/// Ligerito schedule; every component claim is opened through the ONE argument.
#[test]
fn mosaic_ringswitch_single_argument_e2e() {
    let mut s = 0xA11CEu64;
    let comp_lens: Vec<usize> = vec![
        11, 10, 9, 9, 8, 8, 8, 7, 7, 7, 7, 6, 6, 6, 6, 5, 5, 4, 4, 3, 3, 2,
    ];
    assert!(comp_lens.len() >= 20, "20+ components");
    let layout = MosaicLayout::new(&comp_lens).expect("layout builds");
    let comps: Vec<Vec<u8>> = comp_lens
        .iter()
        .map(|&n| rand_bits(&mut s, 1 << n))
        .collect();
    let g_bits = build_g(
        &layout,
        &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>(),
    );
    let l = layout.l();
    assert_eq!(g_bits.len(), 1usize << l);
    let p_g = pack_bits(&g_bits);
    let l_prime = l - 7;
    assert_eq!(p_g.len(), 1usize << l_prime);

    // component claims: v_i = phat_i(r_i); lift exactness checked inline
    let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
    for (i, &n) in comp_lens.iter().enumerate() {
        let r_i: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v_i = mle_eval256(&bits_as_k(&comps[i]), &r_i);
        let lifted = lift_claim(&layout, i, &r_i);
        assert_eq!(
            mle_eval256(&bits_as_k(&g_bits), &lifted),
            v_i,
            "free lift (Eq 4) for component {i}"
        );
        claims.push((i, r_i, v_i));
    }

    // ONE commitment of P_G
    assert!(l_prime >= 4, "table big enough for a 2-level chop");
    let params = LigeritoParams::new(vec![(l_prime as u32 - 2, 2)], 12);
    let (cm, _) = commit(&p_g, &params);

    // statement absorbed by the "caller"
    let absorb_stmt = |tr: &mut Transcript| {
        tr.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            tr.absorb_u32(dom::MOSAIC, *i as u32);
            for x in r_i {
                tr.absorb_field256(dom::MOSAIC, *x);
            }
            tr.absorb_field256(dom::MOSAIC, *v_i);
        }
    };
    let mut tr = Transcript::new("mpcs-e2e-m2");
    absorb_stmt(&mut tr);

    // 1) batching
    let batch = prove_batch(&mut tr, &layout, &g_bits, &claims);

    // 2) ring switching: the pair claim folds to the single P_G eval claim
    let (rs, r_eval, v_eval) = prove_ringswitch_with_eval(&mut tr, &g_bits, &batch.r_G, batch.v_G);

    // 3) ONE Ligerito evaluation argument at (r_eval, v_eval)
    let mut prover = LigeritoProver::new(params.clone(), p_g.clone());
    let lig = prover.open(&mut tr, &r_eval, v_eval);

    // ---- verifier replay on an identically-seeded transcript ----
    let mut vt = Transcript::new("mpcs-e2e-m2");
    absorb_stmt(&mut vt);
    verify_batch(&mut vt, &layout, &claims, &batch.round_msgs, batch.v_G)
        .expect("mosaic batch verifies");
    let (r_eval_v, v_eval_v) =
        check_ringswitch(&mut vt, &batch.r_G, batch.v_G, &rs).expect("ring switch verifies");
    assert_eq!(r_eval_v, r_eval);
    assert_eq!(v_eval_v, v_eval);
    // cross-check: v_eval is the true MLE of the packed table at r_eval
    assert_eq!(
        v_eval,
        mle_eval256(&p_g, &r_eval),
        "v_eval == MLE_P_G(gamma||rho)"
    );
    assert!(
        verify(&params, &cm, &r_eval, v_eval, &lig, &mut vt),
        "evalarg verifies"
    );
}

/// Tamper one bit of one component AFTER the commitment: a "prover" that proves
/// with the tampered table but the original claims must be rejected somewhere in
/// the chain (batch first-round identity, ring-switch eq check, or the argument).
#[test]
fn tampered_component_rejected_end_to_end() {
    let mut s = 0xB0BAu64;
    let comp_lens: Vec<usize> = vec![9, 8, 7, 6, 5, 4, 3];
    let layout = MosaicLayout::new(&comp_lens).expect("layout");
    let comps: Vec<Vec<u8>> = comp_lens
        .iter()
        .map(|&n| rand_bits(&mut s, 1 << n))
        .collect();
    let g_bits = build_g(
        &layout,
        &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>(),
    );
    let l = layout.l();
    let p_g = pack_bits(&g_bits);

    let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
    for (i, &n) in comp_lens.iter().enumerate() {
        let r_i: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v_i = mle_eval256(&bits_as_k(&comps[i]), &r_i);
        claims.push((i, r_i, v_i));
    }

    // honest commitment and claims
    let params = LigeritoParams::new(vec![((l - 7 - 2) as u32, 2)], 12);
    let (cm, _) = commit(&p_g, &params);

    // tamper: flip a bit INSIDE component 2's region of the table the prover uses
    let mut bad_bits = g_bits.clone();
    let base = layout.block_start(2);
    bad_bits[base] ^= 1;

    let absorb_stmt = |tr: &mut Transcript| {
        tr.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            tr.absorb_u32(dom::MOSAIC, *i as u32);
            for x in r_i {
                tr.absorb_field256(dom::MOSAIC, *x);
            }
            tr.absorb_field256(dom::MOSAIC, *v_i);
        }
    };
    let mut tr = Transcript::new("mpcs-e2e-m2-tamper");
    absorb_stmt(&mut tr);
    // dishonest prover: batch over the tampered table, original claims
    let batch = prove_batch(&mut tr, &layout, &bad_bits, &claims);
    let bad_vg = mle_eval256(&bits_as_k(&bad_bits), &batch.r_G);
    let (rs, r_eval, v_eval) = prove_ringswitch_with_eval(&mut tr, &bad_bits, &batch.r_G, bad_vg);
    let mut prover = LigeritoProver::new(params.clone(), pack_bits(&bad_bits));
    let lig = prover.open(&mut tr, &r_eval, v_eval);

    let mut vt = Transcript::new("mpcs-e2e-m2-tamper");
    absorb_stmt(&mut vt);
    // The chain must fail: batch identity first (claims no longer match the table).
    let batch_ok = verify_batch(&mut vt, &layout, &claims, &batch.round_msgs, batch.v_G).is_ok();
    let rs_res = check_ringswitch(&mut vt, &batch.r_G, batch.v_G, &rs);
    let rs_ok = rs_res.is_ok();
    let lig_ok = rs_ok
        && verify(
            &params,
            &cm,
            &rs_res.as_ref().unwrap().0,
            rs_res.as_ref().unwrap().1,
            &lig,
            &mut vt,
        );
    assert!(
        !(batch_ok && rs_ok && lig_ok),
        "tampered component accepted end-to-end"
    );
}

/// Determinism of the full pipeline: two identical runs produce byte-identical
/// ring-switch + Ligerito proofs.
#[test]
fn full_pipeline_determinism() {
    let mut s = 0x5EED5u64;
    let comp_lens: Vec<usize> = vec![8, 7, 6, 5];
    let layout = MosaicLayout::new(&comp_lens).expect("layout");
    let comps: Vec<Vec<u8>> = comp_lens
        .iter()
        .map(|&n| rand_bits(&mut s, 1 << n))
        .collect();
    let g_bits = build_g(
        &layout,
        &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>(),
    );
    let l = layout.l();
    let p_g = pack_bits(&g_bits);
    let claims: Vec<(usize, Vec<F256>, F256)> = comp_lens
        .iter()
        .enumerate()
        .map(|(i, &n)| {
            let r_i: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let v_i = mle_eval256(&bits_as_k(&comps[i]), &r_i);
            (i, r_i, v_i)
        })
        .collect();

    let params = LigeritoParams::new(vec![((l - 7 - 2) as u32, 2)], 8);
    let (cm, _) = commit(&p_g, &params);

    let run = || {
        let mut tr = Transcript::new("mpcs-e2e-det");
        tr.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            tr.absorb_u32(dom::MOSAIC, *i as u32);
            for x in r_i {
                tr.absorb_field256(dom::MOSAIC, *x);
            }
            tr.absorb_field256(dom::MOSAIC, *v_i);
        }
        let batch = prove_batch(&mut tr, &layout, &g_bits, &claims);
        let (rs, r_eval, v_eval) =
            prove_ringswitch_with_eval(&mut tr, &g_bits, &batch.r_G, batch.v_G);
        let mut prover = LigeritoProver::new(params.clone(), p_g.clone());
        let lig = prover.open(&mut tr, &r_eval, v_eval);
        (rs.to_bytes(), lig.to_bytes(&params))
    };

    let (rs1, lig1) = run();
    let (rs2, lig2) = run();
    assert_eq!(rs1, rs2, "ring-switch proof deterministic");
    assert_eq!(lig1, lig2, "Ligerito proof deterministic");
}
