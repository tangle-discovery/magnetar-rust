// The paper's combined-ROM Phi construction, with an explicit terminal
// consumer. Main lookup: only cycle/address variables. Derived ROM-column
// combinations are fixed before a fresh batch and ONE bit-index sumcheck
// reduces all of them to the keyed ROM. No derived final is left unbound.

#[derive(Clone)]
pub struct ShoutFoldedProof {
    pub core: ShoutStageProof,
    pub rom_consumer: ScProof,
}

fn shout_fix_finals(tag: &[u8], proof: &ScProof, ts: &mut Transcript) {
    let mut frame = tag.to_vec();
    put_u32(&mut frame, proof.finals.len() as u32);
    put_fields256(&mut frame, &proof.finals);
    ts.absorb_bytes(dom::SHOUT, &frame);
}

fn folded_lookup_spec(
    st: &ShoutStage,
    pc_alloc: usize,
    claims: &ShoutVirtualClaims,
    alpha0: F256,
    beta_pc: &[F256],
    beta_fetch: &[F256],
    rho: Vec<F256>,
    source: Option<(&[u64], &[u8])>,
) -> (ShoutSpec, Vec<usize>) {
    let cube = st.lt + st.la;
    let up = pref(st.lt);
    let mp: Vec<_> = (st.lt..cube).collect();
    let eq = ShoutPublic::Eq(rho, up.clone());
    let oh = fac(FacKind::Base(AUX_OHF, pref(cube)),
        msumcheck::CFactor::sparse8(source.map_or_else(Vec::new, |(s, _)| s.to_vec()), pref(cube)));
    let mut s = ShoutSpec::new(cube, source.is_some());
    s.product(vec![Err(eq.clone()), Ok(oh.clone()), Err(ShoutPublic::Const(alpha0))]);
    s.product(vec![Err(eq), Err(ShoutPublic::Delta(mp.clone())), Err(ShoutPublic::Const(alpha0))]);
    for (claim, &beta) in claims.pc.iter().zip(beta_pc) {
        let weights = mpoly::eq_table256(&claim.point[..pc_alloc]);
        s.product(vec![
            Err(ShoutPublic::Eq(claim.point[pc_alloc..].to_vec(), up.clone())),
            Ok(oh.clone()),
            Err(ShoutPublic::Linear(weights[..st.la].iter().map(|&w| beta * w).collect(), F256::ZERO, mp.clone())),
        ]);
    }
    let mut slots = vec![];
    for (claim, &beta) in claims.fetch.iter().zip(beta_fetch) {
        let phi = source.map_or_else(Vec::new, |(_, rom)| {
            let weights = mpoly::eq_table256(&claim.point[..st.lw]);
            let mut table = vec![F256::ZERO; 1 << st.la];
            for (b, &weight) in weights.iter().enumerate() {
                for (m, value) in table.iter_mut().enumerate() {
                    if rom[m + (b << st.la)] == 1 { *value = *value + beta * weight; }
                }
            }
            table
        });
        slots.push(s.sc.products.iter().map(Vec::len).sum::<usize>() + 2);
        s.product(vec![
            Err(ShoutPublic::Eq(claim.point[st.lw..].to_vec(), up.clone())),
            Ok(oh.clone()),
            Ok(fac(FacKind::Derived(mp.clone()), tab256(phi, mp.clone()))),
        ]);
    }
    let rhs = claims.pc.iter().zip(beta_pc).chain(claims.fetch.iter().zip(beta_fetch))
        .fold(F256::ZERO, |sum, (c, &beta)| sum + beta * c.value);
    s.product(vec![Err(ShoutPublic::Delta(up)), Err(ShoutPublic::Delta(mp.clone())), Err(ShoutPublic::Const(rhs))]);
    if let Some((support, _)) = source {
        let oh_hint = Some(msumcheck::CFactor::sparse8(support.to_vec(), pref(cube)));
        s.sc.drivers.push(oh_hint.clone());
        s.sc.drivers.push(Some(msumcheck::CFactor::sparse8(vec![0], mp)));
        for _ in 0..claims.pc.len() + claims.fetch.len() { s.sc.drivers.push(oh_hint.clone()); }
        s.sc.drivers.push(Some(msumcheck::CFactor::sparse8(vec![0], pref(cube))));
    }
    (s, slots)
}

fn folded_rom_spec(
    st: &ShoutStage,
    claims: &ShoutVirtualClaims,
    beta: &[F256],
    eta: &[F256],
    phi: &[F256],
    address: &[F256],
    rom: Option<&[u8]>,
) -> ShoutSpec {
    let mut weights = vec![F256::ZERO; 1 << st.lw];
    for ((claim, &beta), &eta) in claims.fetch.iter().zip(beta).zip(eta) {
        for (value, w) in weights.iter_mut().zip(mpoly::eq_table256(&claim.point[..st.lw])) {
            *value = *value + eta * beta * w;
        }
    }
    let table = rom.map_or_else(Vec::new, |rom| {
        let addr_weights = mpoly::eq_table256(address);
        (0..1 << st.lw).map(|b| {
            addr_weights.iter().enumerate().fold(F256::ZERO, |v, (m, &w)|
                if rom[m + (b << st.la)] == 1 { v + w } else { v })
        }).collect()
    });
    let mut s = ShoutSpec::new(st.lw, rom.is_some());
    s.expected_sum = eta.iter().zip(phi).fold(F256::ZERO, |v, (&e, &p)| v + e * p);
    s.product(vec![
        Ok(fac(FacKind::Base(999, pref(st.lw)), tab256(table, pref(st.lw)))),
        Err(ShoutPublic::Small(weights, pref(st.lw))),
    ]);
    s
}

/// Source-faithful folded alternative. The caller still owns the complete
/// prior claim inventory and the early Boolean OHF/keyed ROM commitments.
pub fn prove_shout_virtual_folded(
    st: &ShoutStage,
    pc_alloc: usize,
    claims: &ShoutVirtualClaims,
    support: &[u64],
    rom: &[u8],
    ts: &mut Transcript,
) -> Result<(ShoutFoldedProof, Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    geometry(st, pc_alloc, st.lw)?;
    if rom.len() < 1 << (st.la + st.lw) || rom.iter().any(|&v| v > 1)
        || support.windows(2).any(|p| p[0] >= p[1])
        || support.iter().any(|&i| i >= 1 << (st.lt + st.la))
    { return Err("shout folded malformed Boolean source".into()); }
    bind_shout_virtual_claims(st, pc_alloc, claims, ts)?;
    ts.absorb_bytes(dom::SHOUT, b"SHOUT-VIRTUAL-FOLDED-V1");
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    let wr = mpoly::eq_table256(&r);
    let wp = mpoly::eq_table256(&rp);
    let t = 1usize << st.lt;
    let mut a = vec![F256::ZERO; t]; let mut ap = a.clone();
    for &idx in support {
        let u = idx as usize & (t - 1); let m = idx as usize >> st.lt;
        a[u] = a[u] + wr[m]; ap[u] = ap[u] + wp[m];
    }
    let collision = collision_spec(st, a, ap, rho, c);
    let (collision, cls) = sc_prove(&collision.sc, None, ts);
    let mut out = collision_claims(cls, &r, &rp);
    shout_fix_finals(b"SHOUT-FOLDED-COLLISION-FINALS-V1", &collision, ts);
    let alpha0 = shout_nonzero(ts);
    let beta_pc = shout_point(claims.pc.len(), ts);
    let beta_fetch = shout_point(claims.fetch.len(), ts);
    let rho = shout_point(st.lt, ts);
    let (lookup, slots) = folded_lookup_spec(st, pc_alloc, claims, alpha0, &beta_pc, &beta_fetch, rho, Some((support, rom)));
    let (lookup, cls) = sc_prove(&lookup.sc, None, ts);
    let address = cls[0].1[st.lt..].to_vec();
    out.extend(cls);
    let phi: Vec<_> = slots.iter().map(|&i| lookup.finals[i]).collect();
    shout_fix_finals(b"SHOUT-FOLDED-LOOKUP-FINALS-V1", &lookup, ts);
    let eta = shout_point(claims.fetch.len(), ts);
    let consumer = folded_rom_spec(st, claims, &beta_fetch, &eta, &phi, &address, Some(rom));
    let (rom_consumer, cls) = sc_prove(&consumer.sc, None, ts);
    shout_fix_finals(b"SHOUT-FOLDED-ROM-FINALS-V1", &rom_consumer, ts);
    let rom_claims = cls.into_iter().map(|(_, p, v)| {
        let mut point = address.clone(); point.extend(p); (point, v)
    }).collect();
    Ok((ShoutFoldedProof { core: ShoutStageProof { scs: vec![collision, lookup] }, rom_consumer }, out, rom_claims))
}

pub fn verify_shout_virtual_folded(
    st: &ShoutStage,
    pc_alloc: usize,
    claims: &ShoutVirtualClaims,
    proof: &ShoutFoldedProof,
    ts: &mut Transcript,
) -> Result<(Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    if proof.core.scs.len() != 2 { return Err("shout folded core count".into()); }
    bind_shout_virtual_claims(st, pc_alloc, claims, ts)?;
    ts.absorb_bytes(dom::SHOUT, b"SHOUT-VIRTUAL-FOLDED-V1");
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    let spec = collision_spec(st, vec![], vec![], rho, c);
    let cls = spec.verify(&proof.core.scs[0], ts)?;
    let mut out = collision_claims(cls, &r, &rp);
    shout_fix_finals(b"SHOUT-FOLDED-COLLISION-FINALS-V1", &proof.core.scs[0], ts);
    let alpha0 = shout_nonzero(ts);
    let beta_pc = shout_point(claims.pc.len(), ts);
    let beta_fetch = shout_point(claims.fetch.len(), ts);
    let rho = shout_point(st.lt, ts);
    let (spec, slots) = folded_lookup_spec(st, pc_alloc, claims, alpha0, &beta_pc, &beta_fetch, rho, None);
    let cls = spec.verify(&proof.core.scs[1], ts)?;
    let address = cls[0].1[st.lt..].to_vec();
    out.extend(cls);
    let phi: Vec<_> = slots.iter().map(|&i| proof.core.scs[1].finals[i]).collect();
    shout_fix_finals(b"SHOUT-FOLDED-LOOKUP-FINALS-V1", &proof.core.scs[1], ts);
    let eta = shout_point(claims.fetch.len(), ts);
    let spec = folded_rom_spec(st, claims, &beta_fetch, &eta, &phi, &address, None);
    let cls = spec.verify(&proof.rom_consumer, ts)?;
    shout_fix_finals(b"SHOUT-FOLDED-ROM-FINALS-V1", &proof.rom_consumer, ts);
    let rom_claims = cls.into_iter().map(|(_, p, v)| {
        let mut point = address.clone(); point.extend(p); (point, v)
    }).collect();
    Ok((out, rom_claims))
}

pub fn shout_folded_to_bytes(proof: &ShoutFoldedProof) -> Vec<u8> {
    let mut out = b"SHF1".to_vec();
    let core = shout_stage_to_bytes(&proof.core);
    let consumer = sc_to_bytes(&proof.rom_consumer);
    put_u32(&mut out, core.len() as u32); out.extend(core);
    put_u32(&mut out, consumer.len() as u32); out.extend(consumer);
    out
}

pub fn shout_folded_from_bytes(bytes: &[u8]) -> Result<ShoutFoldedProof, String> {
    let mut sr = SectionReader::new(bytes);
    if sr.take(4).map_err(|e| e.to_string())? != b"SHF1" { return Err("shout folded version".into()); }
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let core = shout_stage_from_bytes(sr.take(n).map_err(|e| e.to_string())?)?;
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut consumer = SectionReader::new(sr.take(n).map_err(|e| e.to_string())?);
    let nr = consumer.u32().map_err(|e| e.to_string())? as usize;
    if nr > 12 { return Err("shout folded ROM rounds bound".into()); }
    let mut rounds = vec![];
    for _ in 0..nr {
        let nc = consumer.u32().map_err(|e| e.to_string())? as usize;
        if nc != 3 { return Err("shout folded ROM degree".into()); }
        rounds.push(consumer.fields256(nc).map_err(|e| e.to_string())?);
    }
    if consumer.u32().map_err(|e| e.to_string())? != 2 { return Err("shout folded ROM finals".into()); }
    let finals = consumer.fields256(2).map_err(|e| e.to_string())?;
    if !consumer.done() || !sr.done() { return Err("shout folded trailing bytes".into()); }
    Ok(ShoutFoldedProof { core, rom_consumer: ScProof { rounds, finals } })
}
