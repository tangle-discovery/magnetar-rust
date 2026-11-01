// BinaryShout consumers for Virtual Spartan's prior PC/Fetch evaluations.
// Source: Magnetar 2026/2423, Sections 4.4, 5.3 and Construction 3.
// These inputs are claims, never prover-created replacement tables. Both
// points use the canonical Mosaic segment order: bit coordinates, then cycle.

#[derive(Clone)]
pub struct ShoutVirtualClaim {
    pub point: Vec<F256>,
    pub value: F256,
}

#[derive(Clone)]
pub struct ShoutVirtualClaims {
    /// Canonical caller order, retained on the transcript. Includes PC
    /// consumers from Virtual Spartan and subsequent memory reductions.
    pub pc: Vec<ShoutVirtualClaim>,
    /// All prior bytecode-field consumers, including router selectors and
    /// register indices once lifted to the Fetch segment's bit coordinates.
    pub fetch: Vec<ShoutVirtualClaim>,
}

fn bind_shout_virtual_claims(
    st: &ShoutStage,
    pc_alloc: usize,
    claims: &ShoutVirtualClaims,
    ts: &mut Transcript,
) -> Result<(), String> {
    geometry(st, pc_alloc, st.lw)?;
    if claims.pc.len() + claims.fetch.len() > 4096
        || claims.pc.iter().any(|c| c.point.len() != pc_alloc + st.lt)
        || claims.fetch.iter().any(|c| c.point.len() != st.lw + st.lt)
    {
        return Err("shout virtual consumer point shape".into());
    }
    let mut frame = b"SHOUT-VIRTUAL-CONSUMERS-V1".to_vec();
    for n in [st.lt, st.la, st.lw, pc_alloc] {
        put_u32(&mut frame, n as u32);
    }
    for group in [&claims.pc, &claims.fetch] {
        put_u32(&mut frame, group.len() as u32);
        for claim in group {
            put_fields256(&mut frame, &claim.point);
            put_field256(&mut frame, claim.value);
        }
    }
    ts.absorb_bytes(dom::SHOUT, &frame);
    Ok(())
}

fn virtual_lookup_spec(
    st: &ShoutStage,
    pc_alloc: usize,
    claims: &ShoutVirtualClaims,
    alpha0: F256,
    beta_pc: &[F256],
    beta_fetch: &[F256],
    rho: Vec<F256>,
    source: Option<(&[u64], &[u8])>,
) -> ShoutSpec {
    let cube = st.lt + st.la + st.lw;
    let up: Vec<_> = (0..st.lt).collect();
    let mp: Vec<_> = (st.lt..st.lt + st.la).collect();
    let bp: Vec<_> = (st.lt + st.la..cube).collect();
    let dm = ShoutPublic::Delta(mp.clone());
    let db = ShoutPublic::Delta(bp.clone());
    let oh = fac(
        FacKind::Base(AUX_OHF, (0..st.lt + st.la).collect()),
        msumcheck::CFactor::sparse8(
            source.map_or_else(Vec::new, |(sup, _)| sup.to_vec()),
            (0..st.lt + st.la).collect(),
        ),
    );
    let rom_pos: Vec<_> = mp.iter().chain(&bp).copied().collect();
    let rom = fac(
        FacKind::Base(999, rom_pos.clone()),
        source.map_or(msumcheck::CFactor::Const { v: F256::ZERO }, |(_, rom)| {
            msumcheck::CFactor::tab8(rom, rom_pos)
        }),
    );
    let mut s = ShoutSpec::new(cube, source.is_some());
    // Exact-one, not just odd parity: the preceding collision reduction
    // proves at-most-one for the same committed Boolean OHF. This identity
    // rejects the zero row; no extra non-emptiness argument is needed.
    let eq = ShoutPublic::Eq(rho, up.clone());
    s.product(vec![
        Err(eq.clone()), Ok(oh.clone()), Err(db.clone()),
        Err(ShoutPublic::Const(alpha0)),
    ]);
    s.product(vec![
        Err(eq), Err(dm.clone()), Err(db.clone()),
        Err(ShoutPublic::Const(alpha0)),
    ]);
    // Pc(bit,cycle) is virtual: at a Boolean cycle it is the selected
    // address bit, including zero padding above la. Sum over its bit point
    // analytically, retaining full F256 weights and the incoming cycle point.
    for (claim, &beta) in claims.pc.iter().zip(beta_pc) {
        let weights = mpoly::eq_table256(&claim.point[..pc_alloc]);
        s.product(vec![
            Err(ShoutPublic::Eq(claim.point[pc_alloc..].to_vec(), up.clone())),
            Ok(oh.clone()), Err(db.clone()),
            Err(ShoutPublic::Linear(
                weights[..st.la].iter().map(|&w| beta * w).collect(),
                F256::ZERO, mp.clone(),
            )),
        ]);
    }
    // Fetch(bit,cycle) is virtual: the only value factor is the public
    // preprocessed ROM. No Fetch or Pc commitment is used by this path.
    for (claim, &beta) in claims.fetch.iter().zip(beta_fetch) {
        s.product(vec![
            Err(ShoutPublic::Eq(claim.point[st.lw..].to_vec(), up.clone())),
            Ok(oh.clone()), Ok(rom.clone()),
            Err(ShoutPublic::Small(
                mpoly::eq_table256(&claim.point[..st.lw])
                    .into_iter().map(|w| beta * w).collect(), bp.clone(),
            )),
        ]);
    }
    let rhs = claims.pc.iter().zip(beta_pc).chain(claims.fetch.iter().zip(beta_fetch))
        .fold(F256::ZERO, |sum, (claim, &beta)| sum + beta * claim.value);
    s.product(vec![
        Err(ShoutPublic::Delta(up)), Err(dm), Err(db),
        Err(ShoutPublic::Const(rhs)),
    ]);
    if let Some((support, _)) = source {
        // Exact disjoint-coordinate products; valid also for partially
        // bound pairs and invalid multihot witnesses. Hints are not factors
        // in the relation and do not replace any public or PCS obligation.
        let sparse = |sup: Vec<u64>, pos: Vec<usize>| {
            Some(msumcheck::CFactor::sparse8(sup, pos))
        };
        s.sc.drivers.push(sparse(support.to_vec(), (0..cube).collect()));
        s.sc.drivers.push(sparse(vec![0], (st.lt..cube).collect()));
        for _ in &claims.pc {
            s.sc.drivers.push(sparse(support.to_vec(), (0..cube).collect()));
        }
        for _ in &claims.fetch {
            s.sc.drivers.push(sparse(support.to_vec(), (0..st.lt + st.la).collect()));
        }
        s.sc.drivers.push(sparse(vec![0], (0..cube).collect()));
    }
    s
}

/// Consume prior Virtual Spartan claims, preserving collision, exact-one,
/// PC and ROM metadata checks. Returned OHF claims must all be discharged
/// against the SAME early Boolean commitment; ROM claims against the key.
/// This reduction alone is not a PCS or a complete proof of execution.
pub fn prove_shout_virtual(
    st: &ShoutStage,
    pc_alloc: usize,
    claims: &ShoutVirtualClaims,
    support: &[u64],
    rom: &[u8],
    ts: &mut Transcript,
) -> Result<(ShoutStageProof, Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    // Validate before touching the transcript. The support codec represents
    // only Boolean coefficients, forbids duplicate indices and bounds every
    // index; it never silently reduces a coefficient modulo two.
    geometry(st, pc_alloc, st.lw)?;
    if rom.len() < 1usize << (st.la + st.lw)
        || rom.iter().any(|&b| b > 1)
        || support.windows(2).any(|p| p[0] >= p[1])
        || support.iter().any(|&i| i >= 1u64 << (st.lt + st.la))
    {
        return Err("shout virtual malformed Boolean tables/support".into());
    }
    bind_shout_virtual_claims(st, pc_alloc, claims, ts)?;
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    let wr = mpoly::eq_table256(&r);
    let wp = mpoly::eq_table256(&rp);
    let t = 1usize << st.lt;
    let mut a = vec![F256::ZERO; t];
    let mut ap = a.clone();
    for &idx in support {
        let u = idx as usize & (t - 1);
        let m = idx as usize >> st.lt;
        a[u] = a[u] + wr[m];
        ap[u] = ap[u] + wp[m];
    }
    let spec = collision_spec(st, a, ap, rho, c);
    let (collision, cls) = sc_prove(&spec.sc, None, ts);
    let mut out = collision_claims(cls, &r, &rp);
    let alpha0 = shout_nonzero(ts);
    let beta_pc = shout_point(claims.pc.len(), ts);
    let beta_fetch = shout_point(claims.fetch.len(), ts);
    let rho = shout_point(st.lt, ts);
    let spec = virtual_lookup_spec(st, pc_alloc, claims, alpha0, &beta_pc, &beta_fetch, rho,
        Some((support, &rom[..1usize << (st.la + st.lw)])));
    let (lookup, cls) = sc_prove(&spec.sc, None, ts);
    let mut rom_claims = vec![];
    for (code, pt, v) in cls {
        if code == 999 { rom_claims.push((pt, v)); }
        else { out.push((code, pt, v)); }
    }
    Ok((ShoutStageProof { scs: vec![collision, lookup] }, out, rom_claims))
}

pub fn verify_shout_virtual(
    st: &ShoutStage,
    pc_alloc: usize,
    claims: &ShoutVirtualClaims,
    proof: &ShoutStageProof,
    ts: &mut Transcript,
) -> Result<(Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    if proof.scs.len() != 2 { return Err("shout virtual sumcheck count".into()); }
    bind_shout_virtual_claims(st, pc_alloc, claims, ts)?;
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    let spec = collision_spec(st, vec![], vec![], rho, c);
    let cls = spec.verify(&proof.scs[0], ts)?;
    let mut out = collision_claims(cls, &r, &rp);
    let alpha0 = shout_nonzero(ts);
    let beta_pc = shout_point(claims.pc.len(), ts);
    let beta_fetch = shout_point(claims.fetch.len(), ts);
    let rho = shout_point(st.lt, ts);
    let spec = virtual_lookup_spec(st, pc_alloc, claims, alpha0, &beta_pc, &beta_fetch, rho, None);
    let cls = spec.verify(&proof.scs[1], ts)?;
    let mut rom_claims = vec![];
    for (code, pt, v) in cls {
        if code == 999 { rom_claims.push((pt, v)); }
        else { out.push((code, pt, v)); }
    }
    Ok((out, rom_claims))
}

#[cfg(test)]
#[path = "shout_e_tests.rs"]
mod shout_e_tests;
