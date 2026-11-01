// ================= SHOUT: fetch -> ROM binding =================

/// The ROM bit table: rows x width_bits, row-major, zero-padded to a pow2
/// >= 2^13 (packing minimum). Shared by preprocess (cm_ROM) and the prover.
/// ROM bit table in the (m low, b high) layout: idx = m + (b << a_rom),
/// padded to a power-of-two length (packing minimum 2^13).
pub fn rom_bit_table(rom: &mvm::rom::Rom) -> Vec<u8> {
    let a = rom.a_rom as usize;
    let rows = rom.rows.len().max(1usize << a);
    let w = mvm::rom::RomRow::width_bits(rom.a_rom) as usize;
    let wp = w.next_power_of_two();
    let mut bits = vec![0u8; rows * wp];
    for (m, row) in rom.rows.iter().enumerate() {
        for (b, &bit) in row.to_bits(rom.a_rom).iter().enumerate() {
            bits[m + (b << a)] = bit;
        }
    }
    let min = 1usize << 13;
    let target = bits.len().next_power_of_two().max(min);
    bits.resize(target, 0);
    bits
}

/// The witness-side fetch line per cycle: width_bits bits from the Fetch
/// segment (cols [base, base+width)). Returns (fetch_bits, pc_bits).
pub fn shout_witness_bits(
    w_bits: &mspartan::WitnessBits,
    a_rom: u32,
    log_t: u32,
    pc_base: usize,
    fetch_base: usize,
) -> (Vec<u8>, Vec<u8>) {
    let t = 1usize << log_t;
    let w = mvm::rom::RomRow::width_bits(a_rom) as usize;
    let wp = w.next_power_of_two();
    let mut fb = vec![0u8; t * wp];
    let ap = (a_rom as usize).next_power_of_two();
    let mut pb = vec![0u8; t * ap];
    for u in 0..t {
        for b in 0..w {
            fb[u + (b << log_t as usize)] = w_bits.bit_padded(u, fetch_base + b) & 1;
        }
        for m in 0..a_rom as usize {
            pb[u + (m << log_t as usize)] = w_bits.bit_padded(u, pc_base + m) & 1;
        }
    }
    (fb, pb)
}

/// One-hot fetch placement: OHF(u, m) = 1 iff pc(u) == m.
/// Dense form (t·2^a_rom bytes) — tests/harnesses only; the prover uses
/// [`build_ohf_support`] (the t nonzeros, [w3-ohf]).
pub fn build_ohf(pc_bits: &[u8], a_rom: u32, log_t: u32) -> Vec<u8> {
    let t = 1usize << log_t as usize;
    let a = a_rom as usize;
    let mut ohf = vec![0u8; t * (1usize << a)];
    for u in 0..t {
        let mut m = 0usize;
        for i in 0..a {
            m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
        }
        ohf[u + (m << log_t as usize)] = 1;
    }
    ohf
}

/// [w3-ohf] The OHF table's NONZERO support (sparse source): exactly one
/// entry per u — own index u + (pc(u) << lt) — ascending. Same function
/// values as [`build_ohf`]'s dense table at O(t log t) time and 8·t bytes,
/// with no 2^a_rom factor anywhere (the dense table is the sha-scale
/// shout breaker: 51x/doubling, 2^29 B at the 2^17 point).
pub fn build_ohf_support(pc_bits: &[u8], a_rom: u32, log_t: u32) -> Vec<u64> {
    let t = 1usize << log_t as usize;
    let a = a_rom as usize;
    let mut sup = Vec::with_capacity(t);
    for u in 0..t {
        let mut m = 0usize;
        for i in 0..a {
            m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
        }
        sup.push((u + (m << log_t as usize)) as u64);
    }
    sup.sort_unstable();
    sup
}

// Source: Magnetar §4.4, pp22–25. d=1 (one full address component).
// Bits are committed before these draws. Collision and lookup terminal
// claims are discharged against the SAME OHF/Pc/Fetch/ROM commitments.
// No PF/Fy/Ry prover-derived factor is accepted without a consumer.
#[derive(Clone)]
pub struct ShoutStageProof {
    pub scs: Vec<ScProof>,
}

pub struct ShoutStage {
    pub lt: usize,
    pub la: usize,
    pub lw: usize,
}
impl ShoutStage {
    pub fn new(log_t: u32, a_rom: u32, width_bits: u32) -> Self {
        Self {
            lt: log_t as usize,
            la: a_rom as usize,
            lw: (width_bits as usize).next_power_of_two().trailing_zeros() as usize,
        }
    }
}

// Reuse the common compact engine, F256, MLE folds and wire codec. A local
// public factor carries its exact F256 table; the verifier evaluates only
// the small table or the closed equality/delta form, independent of T.
#[derive(Clone)]
enum ShoutPublic {
    Eq(Vec<F256>, Vec<usize>),
    Delta(Vec<usize>),
    Small(Vec<F256>, Vec<usize>),
    Linear(Vec<F256>, F256, Vec<usize>),
    Const(F256),
}
impl ShoutPublic {
    fn pos(&self) -> Vec<usize> {
        match self {
            Self::Eq(_, p) | Self::Delta(p) | Self::Small(_, p) | Self::Linear(_, _, p) => {
                p.clone()
            }
            Self::Const(_) => vec![],
        }
    }
    fn eval(&self, rho: &[F256]) -> F256 {
        match self {
            Self::Eq(pt, pos) => pos
                .iter()
                .zip(pt)
                .fold(F256::ONE, |v, (&p, &r)| v * (F256::ONE + r + rho[p])),
            Self::Delta(pos) => pos.iter().fold(F256::ONE, |v, &p| v * (F256::ONE + rho[p])),
            Self::Small(tab, pos) => {
                let mut t = tab.clone();
                let pt: Vec<_> = pos.iter().map(|&p| rho[p]).collect();
                mpoly::mle_bind_all256(&mut t, &pt);
                t[0]
            }
            Self::Linear(weights, offset, pos) => weights
                .iter()
                .zip(pos)
                .fold(*offset, |v, (&w, &p)| v + w * rho[p]),
            Self::Const(v) => *v,
        }
    }
    fn factor(&self) -> Factor {
        let pos = self.pos();
        let cf = match self {
            Self::Eq(pt, _) => tab256(mpoly::eq_table256(pt), pos.clone()),
            Self::Delta(_) => msumcheck::CFactor::sparse8(vec![0], pos.clone()),
            Self::Small(t, _) => tab256(t.clone(), pos.clone()),
            Self::Linear(weights, offset, _) => tab256(
                (0..1usize << pos.len())
                    .map(|m| {
                        weights.iter().enumerate().fold(*offset, |v, (i, &a)| {
                            if (m >> i) & 1 == 1 {
                                v + a
                            } else {
                                v
                            }
                        })
                    })
                    .collect(),
                pos.clone(),
            ),
            Self::Const(v) => msumcheck::CFactor::Const { v: *v },
        };
        // The shared verifier derives the degree from positions. Public
        // finals are checked below after replay, using their full F256 data.
        fac(FacKind::Derived(pos), cf)
    }
}
fn tab256(t: Vec<F256>, pos: Vec<usize>) -> msumcheck::CFactor {
    msumcheck::CFactor::Tab {
        src: std::sync::Arc::new(t),
        pos,
    }
}
struct ShoutSpec {
    materialize: bool,
    sc: ScSpec,
    publics: Vec<(usize, ShoutPublic)>,
}
impl ShoutSpec {
    fn new(n: usize, materialize: bool) -> Self {
        Self {
            materialize,
            sc: ScSpec {
                num_vars: n,
                claim: K::ZERO,
                domv: dom::SHOUT,
                products: vec![],
                public_tabs: vec![],
                drivers: vec![],
            },
            publics: vec![],
        }
    }
    fn product(&mut self, factors: Vec<Result<Factor, ShoutPublic>>) {
        let mut flat: usize = self.sc.products.iter().map(Vec::len).sum();
        let mut out = vec![];
        for f in factors {
            out.push(match f {
                Ok(f) => f,
                Err(p) => {
                    let f = if self.materialize {
                        p.factor()
                    } else {
                        fac(
                            FacKind::Derived(p.pos()),
                            msumcheck::CFactor::Const { v: F256::ZERO },
                        )
                    };
                    self.publics.push((flat, p));
                    f
                }
            });
            flat += 1;
        }
        self.sc.products.push(out);
    }
    fn verify(
        &self,
        p: &ScProof,
        ts: &mut Transcript,
    ) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
        let kinds: Vec<_> = self
            .sc
            .products
            .iter()
            .map(|p| p.iter().map(|f| f.kind.clone()).collect())
            .collect();
        let (rho, claims) = sc_verify(
            &kinds,
            self.sc.num_vars,
            self.sc.num_vars,
            F256::ZERO,
            dom::SHOUT,
            &[],
            p,
            ts,
            None,
        )?;
        for (i, tab) in &self.publics {
            if p.finals[*i] != tab.eval(&rho) {
                return Err("shout public F256 factor mismatch".into());
            }
        }
        Ok(claims)
    }
}
fn shout_point(n: usize, ts: &mut Transcript) -> Vec<F256> {
    (0..n).map(|_| ts.challenge_field256(dom::SHOUT)).collect()
}
fn shout_nonzero(ts: &mut Transcript) -> F256 {
    loop {
        let x = ts.challenge_field256(dom::SHOUT);
        if x != F256::ZERO {
            return x;
        }
    }
}
fn collision_points(la: usize, ts: &mut Transcript) -> (Vec<F256>, Vec<F256>, F256) {
    let mut r = vec![];
    let mut rp = vec![];
    let mut cprod = F256::ONE;
    for _ in 0..la {
        loop {
            let x = ts.challenge_field256(dom::SHOUT);
            let c = F256::ONE + x + x.square();
            if c != F256::ZERO {
                r.push(x);
                rp.push(x.square() * x * c.inv());
                cprod = cprod * c;
                break;
            }
        }
    }
    (r, rp, cprod)
}
fn collision_spec(
    st: &ShoutStage,
    a: Vec<F256>,
    ap: Vec<F256>,
    rho: Vec<F256>,
    c: F256,
) -> ShoutSpec {
    let mut s = ShoutSpec::new(st.lt, !a.is_empty());
    let eq = ShoutPublic::Eq(rho, pref(st.lt));
    let f = fac(FacKind::Base(AUX_OHF, pref(st.lt)), tab256(a, pref(st.lt)));
    let fp = fac(FacKind::Base(AUX_OHF, pref(st.lt)), tab256(ap, pref(st.lt)));
    s.product(vec![Err(eq.clone()), Ok(f.clone()), Ok(f.clone()), Ok(f)]);
    s.product(vec![Err(eq), Err(ShoutPublic::Const(c)), Ok(fp)]);
    s
}
fn collision_claims(
    mut cls: Vec<(u32, Vec<F256>, F256)>,
    r: &[F256],
    rp: &[F256],
) -> Vec<(u32, Vec<F256>, F256)> {
    // A(r,u) appears three times, A(r',u) once. Shared commitment checks
    // force repeated occurrences to have the SAME value at the SAME point.
    assert_eq!(cls.len(), 4);
    for (i, (_, pt, _)) in cls.iter_mut().enumerate() {
        pt.extend_from_slice(if i < 3 { r } else { rp });
    }
    cls
}
fn lookup_spec(
    st: &ShoutStage,
    pc_alloc: usize,
    fetch_alloc: usize,
    pc_code: u32,
    fetch_code: u32,
    alpha0: F256,
    alpha: &[F256],
    gamma: &[F256],
    rho: Vec<F256>,
    source: Option<(&[u8], &[u8], &[u64], &[u8])>,
) -> ShoutSpec {
    let (lt, la, lw) = (st.lt, st.la, st.lw);
    let cube = lt + la + lw;
    let up: Vec<_> = (0..lt).collect();
    let mp: Vec<_> = (lt..lt + la).collect();
    let bp: Vec<_> = (lt + la..cube).collect();
    let eq = ShoutPublic::Eq(rho, up.clone());
    let dm = ShoutPublic::Delta(mp.clone());
    let db = ShoutPublic::Delta(bp.clone());
    let pa: Vec<_> = (0..1usize << pc_alloc)
        .map(|i| alpha.get(i).copied().unwrap_or(F256::ZERO))
        .collect();
    let pc_pos: Vec<_> = up
        .iter()
        .copied()
        .chain(bp[..pc_alloc].iter().copied())
        .collect();
    let fetch_pos: Vec<_> = up.iter().copied().chain(bp.iter().copied()).collect();
    let rom_pos: Vec<_> = mp.iter().copied().chain(bp.iter().copied()).collect();
    let (fetch, pc, support, rom) = source.unwrap_or((&[], &[], &[], &[]));
    let bitfactor = |bits: &[u8], pos: Vec<usize>| {
        if source.is_some() {
            msumcheck::CFactor::tab8(bits, pos)
        } else {
            msumcheck::CFactor::Const { v: F256::ZERO }
        }
    };
    let oh = fac(
        FacKind::Base(AUX_OHF, (0..lt + la).collect()),
        msumcheck::CFactor::sparse8(support.to_vec(), (0..lt + la).collect()),
    );
    let pcbit = fac(
        FacKind::Base(
            pc_code,
            bp[..pc_alloc]
                .iter()
                .copied()
                .chain(up.iter().copied())
                .collect(),
        ),
        bitfactor(pc, pc_pos),
    );
    // Map the bit index before cycle variables into Mosaic segment order.
    let fpos: Vec<_> = bp.iter().copied().chain(up.iter().copied()).collect();
    let fbit = fac(FacKind::Base(fetch_code, fpos), bitfactor(fetch, fetch_pos));
    let rbit = fac(FacKind::Base(999, rom_pos.clone()), bitfactor(rom, rom_pos));
    let mut s = ShoutSpec::new(cube, source.is_some());
    s.product(vec![
        Err(eq.clone()),
        Ok(oh.clone()),
        Err(db.clone()),
        Err(ShoutPublic::Linear(alpha.to_vec(), alpha0, mp.clone())),
    ]);
    s.product(vec![
        Err(eq.clone()),
        Err(dm.clone()),
        Err(db),
        Err(ShoutPublic::Const(alpha0)),
    ]);
    s.product(vec![
        Err(eq.clone()),
        Err(dm.clone()),
        Ok(pcbit),
        Err(ShoutPublic::Small(pa, bp[..pc_alloc].to_vec())),
        Err(ShoutPublic::Delta(bp[pc_alloc..].to_vec())),
    ]);
    s.product(vec![
        Err(eq.clone()),
        Err(dm),
        Ok(fbit),
        Err(ShoutPublic::Small(gamma.to_vec(), bp.clone())),
    ]);
    s.product(vec![
        Err(eq),
        Ok(oh),
        Ok(rbit),
        Err(ShoutPublic::Small(gamma.to_vec(), bp)),
    ]);
    let _ = fetch_alloc;
    s
}
// Segment claims map [cycle,index] SC variables to [index,cycle] Mosaic variables.
pub fn seg_positions_public(lt: usize, alloc: usize) -> Vec<usize> {
    (lt..lt + alloc).chain(0..lt).collect()
}
fn geometry(st: &ShoutStage, pa: usize, fa: usize) -> Result<(), String> {
    if st.la == 0
        || st.la > 30
        || st.lt > 30
        || st.lw > 12
        || pa > st.lw
        || fa != st.lw
        || (1usize << pa) < st.la
    {
        return Err("shout invalid geometry".into());
    }
    Ok(())
}

// Component identities are part of the consumer contract. In particular, 999
// is the shared sumcheck layer's ROM sentinel, never a witness component.
fn shout_codes(pc: u32, fetch: u32) -> Result<(), String> {
    if pc == fetch || [pc, fetch].iter().any(|&c| c == AUX_OHF || c == 999) {
        return Err("shout aliased component identity".into());
    }
    Ok(())
}

/// Validate the terminal bundle before routing it to a PCS or virtual consumer.
/// This checks structure and equal occurrences; callers must still discharge
/// EVERY returned claim against the same fixed Boolean tables. It is not a PCS.
pub fn check_shout_bindings(
    st: &ShoutStage,
    pc_alloc: usize,
    fetch_alloc: usize,
    pc_code: u32,
    fetch_code: u32,
    claims: &[(u32, Vec<F256>, F256)],
    rom: &[(Vec<F256>, F256)],
) -> Result<(), String> {
    geometry(st, pc_alloc, fetch_alloc)?;
    shout_codes(pc_code, fetch_code)?;
    // Canonical order: cubic A(r)^3, A(r'); then lookup OHF, PC, Fetch, OHF.
    let expected = [
        (AUX_OHF, st.lt + st.la),
        (AUX_OHF, st.lt + st.la),
        (AUX_OHF, st.lt + st.la),
        (AUX_OHF, st.lt + st.la),
        (AUX_OHF, st.lt + st.la),
        (pc_code, st.lt + pc_alloc),
        (fetch_code, st.lt + fetch_alloc),
        (AUX_OHF, st.lt + st.la),
    ];
    if claims.len() != expected.len()
        || rom.len() != 1
        || rom[0].0.len() != st.la + st.lw
        || claims.iter().zip(expected).any(|((code, pt, _), (want, n))| {
            *code != want || pt.len() != n
        })
    {
        return Err("shout terminal binding shape".into());
    }
    for (i, j) in [(0, 1), (0, 2), (4, 7)] {
        if claims[i] != claims[j] {
            return Err("shout inconsistent repeated OHF claim".into());
        }
    }
    Ok(())
}
pub fn prove_shout(
    st: &ShoutStage,
    fetch: &[u8],
    pc: &[u8],
    support: &[u64],
    rom: &[u8],
    fetch_code: u32,
    fetch_alloc: usize,
    pc_code: u32,
    pc_alloc: usize,
    ts: &mut Transcript,
) -> Result<
    (
        ShoutStageProof,
        Vec<(u32, Vec<F256>, F256)>,
        Vec<(Vec<F256>, F256)>,
    ),
    String,
> {
    geometry(st, pc_alloc, fetch_alloc)?;
    shout_codes(pc_code, fetch_code)?;
    let t = 1usize << st.lt;
    if fetch.len() != t * (1usize << st.lw)
        || pc.len() != t * (1usize << pc_alloc)
        || rom.len() < (1usize << (st.la + st.lw))
        || fetch.iter().chain(pc).chain(rom).any(|&b| b > 1)
        || support.windows(2).any(|s| s[0] >= s[1])
        || support.iter().any(|&i| i >= (1u64 << (st.lt + st.la)))
    {
        return Err("shout malformed Boolean tables/support".into());
    }
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    let wr = mpoly::eq_table256(&r);
    let wp = mpoly::eq_table256(&rp);
    let mut a = vec![F256::ZERO; t];
    let mut ap = a.clone();
    for &idx in support {
        let u = (idx as usize) & (t - 1);
        let m = (idx as usize) >> st.lt;
        a[u] = a[u] + wr[m];
        ap[u] = ap[u] + wp[m];
    }
    let spec = collision_spec(st, a, ap, rho, c);
    let (collision, cls) = sc_prove(&spec.sc, None, ts);
    let mut claims = collision_claims(cls, &r, &rp);
    let alpha0 = shout_nonzero(ts);
    let alpha = shout_point(st.la, ts);
    let gamma = shout_point(1usize << st.lw, ts);
    let rho = shout_point(st.lt, ts);
    let spec = lookup_spec(
        st,
        pc_alloc,
        fetch_alloc,
        pc_code,
        fetch_code,
        alpha0,
        &alpha,
        &gamma,
        rho,
        Some((fetch, pc, support, &rom[..1usize << (st.la + st.lw)])),
    );
    let (lookup, cls) = sc_prove(&spec.sc, None, ts);
    let mut rom_claims = vec![];
    for (code, pt, v) in cls {
        if code == 999 {
            rom_claims.push((pt, v));
        } else {
            claims.push((code, pt, v));
        }
    }
    check_shout_bindings(st, pc_alloc, fetch_alloc, pc_code, fetch_code, &claims, &rom_claims)?;
    Ok((
        ShoutStageProof {
            scs: vec![collision, lookup],
        },
        claims,
        rom_claims,
    ))
}
pub fn verify_shout(
    st: &ShoutStage,
    pc_alloc: usize,
    fetch_alloc: usize,
    pc_code: u32,
    fetch_code: u32,
    _rom_log_len: usize,
    proof: &ShoutStageProof,
    ts: &mut Transcript,
) -> Result<(Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    geometry(st, pc_alloc, fetch_alloc)?;
    shout_codes(pc_code, fetch_code)?;
    if proof.scs.len() != 2 {
        return Err("shout: expected collision and combined lookup sumchecks".into());
    }
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    // Empty witness tables here: only kinds, positions and public factors
    // are needed to verify. No table has length proportional to the trace.
    let spec = collision_spec(st, vec![], vec![], rho, c);
    let cls = spec.verify(&proof.scs[0], ts)?;
    let mut claims = collision_claims(cls, &r, &rp);
    let alpha0 = shout_nonzero(ts);
    let alpha = shout_point(st.la, ts);
    let gamma = shout_point(1usize << st.lw, ts);
    let rho = shout_point(st.lt, ts);
    let spec = lookup_spec(
        st,
        pc_alloc,
        fetch_alloc,
        pc_code,
        fetch_code,
        alpha0,
        &alpha,
        &gamma,
        rho,
        None,
    );
    let cls = spec.verify(&proof.scs[1], ts)?;
    let mut rom_claims = vec![];
    for (code, pt, v) in cls {
        if code == 999 {
            rom_claims.push((pt, v));
        } else {
            claims.push((code, pt, v));
        }
    }
    check_shout_bindings(st, pc_alloc, fetch_alloc, pc_code, fetch_code, &claims, &rom_claims)?;
    Ok((claims, rom_claims))
}
pub fn shout_stage_to_bytes(p: &ShoutStageProof) -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, p.scs.len() as u32);
    for sc in &p.scs {
        let sub = sc_to_bytes(sc);
        put_u32(&mut b, sub.len() as u32);
        b.extend_from_slice(&sub);
    }
    b
}
pub fn shout_stage_from_bytes(bytes: &[u8]) -> Result<ShoutStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    let n = sr.u32().map_err(|e| e.to_string())?;
    if n != 2 {
        return Err("shout: unsupported sumcheck count".into());
    }
    let mut scs = vec![];
    for _ in 0..n {
        let size = sr.u32().map_err(|e| e.to_string())? as usize;
        scs.push(sc_from_bytes(sr.take(size).map_err(|e| e.to_string())?)?);
    }
    if !sr.done() {
        return Err("shout trailing bytes".into());
    }
    Ok(ShoutStageProof { scs })
}
#[cfg(test)]
#[path = "shout_j_tests.rs"]
mod shout_j_tests;
