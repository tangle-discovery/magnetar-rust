use super::*;
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpcs::{commit::commit, evalarg::total::ProverInput, params::params_for_log_len};

fn transcript() -> Transcript {
    let mut t = Transcript::new("canonical-path-dictionary-e");
    t.absorb_bytes(
        dom::PROOF_INIT,
        b"program/key/input/output/request-bound-prefix",
    );
    t
}

#[test]
fn native_joint_roundtrip_canonical_rejections_and_binding() {
    // A partial witness oracle and two fully opened static oracles. Production
    // query count, bases and terminal schedule are used without weakening them.
    let inputs: Vec<_> = [16u32, 7, 6]
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            let params = if i == 0 {
                params_for_log_len(n)
            } else {
                params_for_log_len(n).lagrange()
            };
            let table: Vec<K> = (0..1usize << n)
                .map(|j| K((j as u128 + 17).wrapping_mul(0x9e3779b97f4a7c15)))
                .collect();
            let point: Vec<F256> = (0..n)
                .map(|j| F256 {
                    lo: K((j + 19) as u128),
                    hi: K((j + 23) as u128),
                })
                .collect();
            let (root, matrix) = commit(&table, &params);
            let statement = Statement {
                label: i as u32,
                value: mpoly::mle_eval256(&table, &point),
                point,
                root,
                params,
            };
            ProverInput {
                statement,
                table,
                matrix,
            }
        })
        .collect();
    let statements: Vec<_> = inputs.iter().map(|i| i.statement.clone()).collect();
    let mut pt = transcript();
    let proof = total::open(inputs, &mut pt).unwrap();
    let native = proof.to_bytes(&statements).unwrap();
    let (encoded, a) = encode_native(&native, &statements).unwrap();
    assert!(encoded.len() < native.len());
    assert_eq!(a.literal_bytes + a.native_path_bytes, native.len());
    assert_eq!(
        a.literal_bytes + a.dictionary_bytes + a.index_bytes + a.framing_bytes,
        encoded.len()
    );
    assert_eq!(decode_native(&encoded, &statements).unwrap(), native);
    assert_eq!(
        encode(&decode(&encoded, &statements).unwrap(), &statements).unwrap(),
        encoded
    );
    let restored = decode(&encoded, &statements).unwrap();
    let mut vt = transcript();
    assert!(total::verify(&statements, &restored, &mut vt));
    assert_eq!(
        pt.challenge_field256(dom::PCS),
        vt.challenge_field256(dom::PCS)
    );
    // Repaired terminal vector is byte-for-byte retained and still enforced.
    assert_eq!(proof.terminal.terminal, restored.terminal.terminal);
    let mut bad = restored.clone();
    bad.terminal.terminal[0] = bad.terminal.terminal[0].add(F256::ONE);
    assert!(!total::verify(&statements, &bad, &mut transcript()));
    for i in 0..statements.len() {
        let mut bad = statements.clone();
        bad[i].root[0] ^= 1;
        assert!(!total::verify(&bad, &restored, &mut transcript()));
        bad = statements.clone();
        bad[i].value = bad[i].value.add(F256::ONE);
        assert!(!total::verify(&bad, &restored, &mut transcript()));
        bad = statements.clone();
        bad[i].point[0] = bad[i].point[0].add(F256::ONE);
        assert!(!total::verify(&bad, &restored, &mut transcript()));
    }
    let mut wrong_prefix = transcript();
    wrong_prefix.absorb_bytes(dom::PROOF_INIT, b"modified request");
    assert!(!total::verify(&statements, &restored, &mut wrong_prefix));

    let count = u32::from_le_bytes(encoded[8..12].try_into().unwrap()) as usize;
    assert!(count > 2);
    let mut bad = encoded.clone();
    bad[44..76].copy_from_slice(&encoded[12..44]); // duplicate entry
    assert!(decode(&bad, &statements).is_none());
    bad = encoded.clone();
    bad[12..44].copy_from_slice(&encoded[44..76]);
    bad[44..76].copy_from_slice(&encoded[12..44]); // out-of-order entries
    assert!(decode(&bad, &statements).is_none());
    bad = encoded.clone();
    bad.extend_from_slice(&[0]);
    assert!(decode(&bad, &statements).is_none());
    assert!(decode(&encoded[..encoded.len() - 1], &statements).is_none());
    bad = encoded.clone();
    let refs = HEADER + count * 32;
    let width = index_width(count);
    // Install an out-of-range index without altering adjacent packed indices.
    for j in 0..width {
        bad[refs + j / 8] = (bad[refs + j / 8] & !(1 << (j % 8)))
            | (((count >> j) & 1) as u8) << (j % 8);
    }
    assert!(decode(&bad, &statements).is_none());
    assert!(a.index_padding_bits > 0); // this native scenario crosses byte edges
    bad = encoded.clone();
    bad[refs + a.index_bytes - 1] |= 0x80;
    assert!(decode(&bad, &statements).is_none());
    bad = encoded.clone();
    bad[..8].copy_from_slice(b"MPCSD001");
    assert!(decode(&bad, &statements).is_none());
    // All references point to entry zero: every other dictionary entry unused.
    bad = encoded.clone();
    bad[refs..refs + a.index_bytes].fill(0);
    assert!(decode(&bad, &statements).is_none());
    bad = encoded.clone();
    bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode(&bad, &statements).is_none());
    // A changed dictionary entry can be structurally canonical but must fail
    // native authentication; the codec never substitutes for verification.
    bad = encoded.clone();
    bad[12] ^= 1;
    if let Some(p) = decode(&bad, &statements) {
        assert!(!total::verify(&statements, &p, &mut transcript()));
    }
    let mut malformed = statements.clone();
    malformed[1].label = malformed[0].label;
    assert!(decode(&encoded, &malformed).is_none());
    malformed[1].label = 1;
    malformed[0].params.dims.clear();
    assert!(decode(&encoded, &malformed).is_none());

    // Exercise the singleton (zero index bits) and each low cardinality width
    // boundary through the complete native grammar. These path mutations are
    // only codec fixtures: native cryptographic verification must still reject.
    let shape = layout(&statements).unwrap();
    for cardinality in [1usize, 2, 3, 255, 256, 257] {
        let mut changed = native.clone();
        let mut j = 0;
        for path in &shape.paths {
            for node in changed[path.clone()].chunks_exact_mut(32) {
                node.fill(0);
                node[..8].copy_from_slice(&((j % cardinality) as u64).to_le_bytes());
                j += 1;
            }
        }
        let (wire, sizes) = encode_native(&changed, &statements).unwrap();
        assert_eq!(u32::from_le_bytes(wire[8..12].try_into().unwrap()) as usize, cardinality);
        assert_eq!(sizes.index_bits, shape.nodes * index_width(cardinality));
        assert_eq!(sizes.index_bytes * 8, sizes.index_bits + sizes.index_padding_bits);
        assert_eq!(decode_native(&wire, &statements).unwrap(), changed);
        assert_eq!(encode_native(&changed, &statements).unwrap().0, wire);
        assert!(!total::verify(&statements, &decode(&wire, &statements).unwrap(), &mut transcript()));
        if sizes.index_padding_bits != 0 {
            let mut bad = wire;
            bad[HEADER + sizes.dictionary_bytes + sizes.index_bytes - 1] |= 0x80;
            assert!(decode_native(&bad, &statements).is_none());
        }
    }
    println!("canonical Merkle PASS: native={} encoded={} literal={} dictionary={} indices={} framing={}",
        a.native_bytes, a.encoded_bytes, a.literal_bytes, a.dictionary_bytes, a.index_bytes, a.framing_bytes);
}

#[test]
fn packed_index_boundaries_are_fixed_low_bit_first() {
    // Explicit wire known answer and cross-byte boundaries, independently read
    // one bit at a time here. Production helpers never choose width from wire.
    let mut known = [0u8];
    let mut bit = 0;
    for i in 0..4 { put_index(&mut known, &mut bit, 2, i).unwrap(); }
    assert_eq!(known, [0xe4]);
    for count in [1usize, 2, 3, 255, 256, 257, 65535, 65536, 65537, u32::MAX as usize] {
        let width = index_width(count);
        let values = [0u32, (count / 2) as u32, (count - 1) as u32];
        let mut bytes = vec![0u8; (values.len() * width + 7) / 8];
        let mut bit = 0;
        for v in values { put_index(&mut bytes, &mut bit, width, v).unwrap(); }
        let mut bit = 0;
        for v in values {
            let start = bit;
            assert_eq!(get_index(&bytes, &mut bit, width), Some(v as usize));
            let independent: u32 = (0..width).map(|j|
                (((bytes[(start+j)/8] >> ((start+j)%8)) & 1) as u32) << j
            ).fold(0, |a, b| a | b);
            assert_eq!(independent, v);
        }
        if width > 0 {
            assert!(get_index(&bytes[..bytes.len()-1], &mut (2*width), width).is_none());
        }
    }
}
