//! A real sumcheck and PCS opening of full-width sparse initialization.
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mprove::{
    pcs,
    ram_init::{self, SparseRam0},
};

fn field(x: u128) -> F {
    F::from_k(K(x))
}
fn point(seed: u128, n: usize) -> Vec<F> {
    (0..n)
        .map(|i| F {
            lo: K(seed + i as u128 * 31),
            hi: K(seed * 13 + i as u128),
        })
        .collect()
}

#[test]
fn sparse_initial_image_full_width_and_authenticated_queries() {
    let prog = mvm::elf::Program {
        xsegs: vec![],
        ximgs: vec![],
        entry: 0,
        sha256: [0; 32],
        dsegs: vec![
            (0, vec![1, 2, 3, 4, 5, 6, 7, 8]),
            (0x4000_0000, vec![9; 8]),
            (0x8000_0000, vec![10; 8]),
            (0xffff_fff8, vec![11; 8]),
        ],
    };
    let ram = SparseRam0::from_program(&prog).unwrap();
    assert_eq!(ram.entries.len(), 4);
    assert_eq!(ram.slots(), 64, "highest address must not grow storage");
    assert_eq!(ram.bit_table().len(), 8192);
    let value = point(13, 6);
    let address = point(71, 30);
    let claim = ram.eval(&address, &value).unwrap();
    let mut p = Transcript::new("sparse-init-contract");
    let (proof, pclaims) = ram_init::prove(&ram, &address, &value, claim, &mut p).unwrap();
    let bits = ram.bit_table();
    let (opening, cm) =
        pcs::open_bit_table_claims(&bits, &pclaims, ram.log_slots() as u32, &mut p).unwrap();
    let check = |address: &[F],
                 value: &[F],
                 claim: F,
                 proof: &mprove::memstages::ScProof,
                 root: &[u8; 32]| {
        let mut v = Transcript::new("sparse-init-contract");
        let residual = ram_init::verify(ram.log_slots(), address, value, claim, proof, &mut v)?;
        pcs::verify_bit_table_claims(&residual, root, &opening, ram.log_slots() as u32, &mut v)
    };
    check(&address, &value, claim, &proof, &cm).expect("honest sparse initializer + PCS");
    // Every protocol factor, including each real address bit, is live.
    for i in 0..proof.finals.len() {
        let mut changed = proof.clone();
        changed.finals[i] = changed.finals[i].add(F::ONE);
        assert!(
            check(&address, &value, claim, &changed, &cm).is_err(),
            "factor {i}"
        );
    }
    let mut changed_root = cm;
    changed_root[0] ^= 1;
    assert!(check(&address, &value, claim, &proof, &changed_root).is_err());
    assert!(check(&address, &value, claim.add(F::ONE), &proof, &cm).is_err());
    let mut changed_request = address.clone();
    changed_request[28] = changed_request[28].add(F::ONE);
    assert!(check(&changed_request, &value, claim, &proof, &cm).is_err());
    // The isolated inactive port cannot alias real initialized address zero.
    for &(index, word) in &ram.entries {
        let boolean: Vec<_> = (0..30).map(|i| field(((index >> i) & 1) as u128)).collect();
        let want = (0..64)
            .filter(|&i| word >> i & 1 != 0)
            .fold(F::ZERO, |acc, i| acc.add(mpoly::eq_table256(&value)[i]));
        assert_eq!(ram.eval(&boolean, &value).unwrap(), want);
    }
    let mut idle = vec![F::ZERO; 30];
    idle[29] = F::ONE;
    assert_eq!(ram.eval(&idle, &value).unwrap(), F::ZERO);
    println!("SPARSE_RAM0 honest=PASS modified_proof=REJECT modified_output=REJECT modified_key=REJECT modified_request=REJECT high_address=0xfffffff8 slots=64");
}
