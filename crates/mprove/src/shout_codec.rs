// Lossless, canonical terminal dictionary. Round messages retain their exact
// order and all 32 bytes. Every terminal occurrence is reconstructed before
// the existing verifier sees it: no public-factor, duplicate-base, common
// commitment or terminal check is removed or inferred from prover validity.
// No transcript routine or challenge draw changes with this wire format.
//
// SHS1 | two (u32 nr, [u32 nc, nc F256]*nr, u32 nf, nf u16 refs)
//      | u32 nd | nd F256 dictionary values, in first-occurrence order.
// Legacy Shout sections are intentionally refused; retain their source ref.
const SHOUT_SPARSE_MAGIC: &[u8; 4] = b"SHS1";
const SHOUT_MAX_ROUNDS: usize = 72; // lt<=30, la<=30, lw<=12
const SHOUT_MAX_FINALS: usize = 4 * (4096 + 3);

fn shout_sparse_encode(p: &ShoutStageProof) -> Vec<u8> {
    assert_eq!(p.scs.len(), 2);
    let mut b = SHOUT_SPARSE_MAGIC.to_vec();
    let mut dictionary = Vec::new();
    let mut indices = std::collections::BTreeMap::new();
    for sc in &p.scs {
        assert!(sc.rounds.len() <= SHOUT_MAX_ROUNDS && sc.finals.len() <= SHOUT_MAX_FINALS);
        put_u32(&mut b, sc.rounds.len() as u32);
        for round in &sc.rounds {
            assert!(!round.is_empty() && round.len() <= 5);
            put_u32(&mut b, round.len() as u32);
            put_fields256(&mut b, round);
        }
        put_u32(&mut b, sc.finals.len() as u32);
        for &value in &sc.finals {
            let next = u16::try_from(dictionary.len()).expect("Shout dictionary bound");
            let index = *indices.entry(value.canonical_bytes()).or_insert_with(|| {
                dictionary.push(value);
                next
            });
            b.extend_from_slice(&index.to_le_bytes());
        }
    }
    put_u32(&mut b, dictionary.len() as u32);
    put_fields256(&mut b, &dictionary);
    b
}

fn shout_sparse_decode(bytes: &[u8]) -> Result<ShoutStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    if sr.take(4).map_err(|e| e.to_string())? != SHOUT_SPARSE_MAGIC {
        return Err("shout sparse version".into());
    }
    let mut parts = Vec::with_capacity(2);
    let mut reference_count = 0;
    for _ in 0..2 {
        let nr = sr.u32().map_err(|e| e.to_string())? as usize;
        if nr > SHOUT_MAX_ROUNDS { return Err("shout round count bound".into()); }
        let mut rounds = Vec::with_capacity(nr);
        for _ in 0..nr {
            let nc = sr.u32().map_err(|e| e.to_string())? as usize;
            if !(1..=5).contains(&nc) { return Err("shout coefficient count bound".into()); }
            rounds.push(sr.fields256(nc).map_err(|e| e.to_string())?);
        }
        let nf = sr.u32().map_err(|e| e.to_string())? as usize;
        if nf > SHOUT_MAX_FINALS { return Err("shout terminal count bound".into()); }
        reference_count += nf;
        let refs = sr.take(nf * 2).map_err(|e| e.to_string())?
            .chunks_exact(2).map(|r| u16::from_le_bytes(r.try_into().unwrap()) as usize).collect::<Vec<_>>();
        parts.push((rounds, refs));
    }
    let nd = sr.u32().map_err(|e| e.to_string())? as usize;
    if nd > reference_count || nd > u16::MAX as usize + 1 {
        return Err("shout dictionary count bound".into());
    }
    let dictionary = sr.fields256(nd).map_err(|e| e.to_string())?;
    if !sr.done() { return Err("shout trailing bytes".into()); }
    let mut unique = std::collections::BTreeSet::new();
    if dictionary.iter().any(|v| !unique.insert(v.canonical_bytes())) {
        return Err("shout duplicate dictionary entry".into());
    }
    let mut next = 0;
    let mut seen = vec![false; nd];
    let mut scs = Vec::with_capacity(2);
    for (rounds, refs) in parts {
        let mut finals = Vec::with_capacity(refs.len());
        for index in refs {
            let value = *dictionary.get(index).ok_or("shout dictionary reference bound")?;
            if !seen[index] {
                if index != next { return Err("shout noncanonical dictionary order".into()); }
                seen[index] = true;
                next += 1;
            }
            finals.push(value);
        }
        scs.push(ScProof { rounds, finals });
    }
    if next != nd { return Err("shout unused dictionary entry".into()); }
    Ok(ShoutStageProof { scs })
}
