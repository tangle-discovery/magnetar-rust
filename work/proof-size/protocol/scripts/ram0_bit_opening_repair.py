"""Apply owned toy-stage RAM0 bit-opening repair; shared field/PCS primitives are reused."""
from pathlib import Path
p=Path('crates/mprove/src/memstages_stages.rs');s=p.read_text()
s=s.replace('let wts = twist::word_weights(r_o);\n    let tab: Vec<K> = words','let wts = eq_table(&r_o[..6]);\n    let tab: Vec<K> = words')
needle='/// Tail product of the zero-tail identity:';idx=s.index(needle)
s=s[:idx]+'''// mmem's compression point has 64 coordinates while word bits occupy only
// the first 64 entries of that cube. Separate its known zero-extension tail
// from the six-coordinate bit claim carried to the packed RAM0 opening.
fn word_compression_tail(r_o: &[K]) -> K {
    r_o[6..].iter().fold(ONE, |v, &r| mul(v, add(ONE, r)))
}

'''+s[idx:]
s=s.replace('mul(ram0_tail(&r_k, *log_words), iota)','mul(ram0_tail(&r_k, *log_words), mul(word_compression_tail(&r_o), iota))')
s=s.replace('mul(ram0_tail(r_k, *log_words), iota)','mul(ram0_tail(r_k, *log_words), mul(word_compression_tail(&r_o), iota))')
s=s.replace('&[r_o.clone(), src_points[i][..log_words].to_vec()].concat(),','&[r_o[..6].to_vec(), src_points[i][..log_words].to_vec()].concat(),')
s=s.replace('pub eval_ram0: Vec<(Vec<K>, K, LigeritoProof)>,','pub eval_ram0: Vec<(Vec<K>, K, Ram0Opening)>,')
idx=s.index('/// Verifier-side public inputs: preprocess commitments + params.')
s=s[:idx]+'''/// A raw RAM0 bit claim reduced through the one shared ring-switch argument.
#[derive(Clone)]
pub struct Ram0Opening {
    pub rs: RingSwitchProof,
    pub eval: LigeritoProof,
}
impl Ram0Opening {
    fn to_bytes(&self, params: &LigeritoParams) -> Vec<u8> {
        let rs = self.rs.to_bytes();
        let mut out = Vec::new();
        crate::wire::put_u32(&mut out, rs.len() as u32);
        out.extend_from_slice(&rs);
        out.extend_from_slice(&self.eval.to_bytes(params));
        out
    }
    fn from_bytes(bytes: &[u8], params: &LigeritoParams) -> Option<Self> {
        let mut r = crate::wire::SectionReader::new(bytes);
        let len = r.u32().ok()? as usize;
        let rs = RingSwitchProof::from_bytes(r.take(len).ok()?)?;
        let eval = LigeritoProof::from_bytes(&r.buf[r.pos..], params)?;
        Some(Self { rs, eval })
    }
}

'''+s[idx:]
old='''        let pt = pad_point(point, public.ram0_log_len);
        absorb_flds(tr, dom::RAM0, &pt);
        absorb_fld(tr, dom::RAM0, *value);
        let pt_k: Vec<F256> = pt.iter().map(|&x| x).collect();
        let mut p = LigeritoProver::new(public.ram0_params.clone(), tables.ram0.clone());
        let pf = p.open(tr, &pt_k, *value);
        eval_ram0.push((pt, *value, pf));'''
new='''        let pt = pad_point(point, public.ram0_log_len + 7);
        absorb_flds(tr, dom::RAM0, &pt);
        absorb_fld(tr, dom::RAM0, *value);
        let bits = mpcs::ringswitch::unpack_bits(&tables.ram0);
        let (rs, eval_point, eval_value) = prove_ringswitch_with_eval(tr, &bits, &pt, *value);
        let mut p = LigeritoProver::new(public.ram0_params.clone(), tables.ram0.clone());
        let eval = p.open(tr, &eval_point, eval_value);
        eval_ram0.push((pt, *value, Ram0Opening { rs, eval }));'''
assert old in s;s=s.replace(old,new)
s=s.replace('let want_pt = pad_point(point, public.ram0_log_len);','let want_pt = pad_point(point, public.ram0_log_len + 7);')
old='''        let pt_k: Vec<F256> = pt.iter().map(|&x| x).collect();
        if !eval_verify(&public.ram0_params, &public.cm_ram0, &pt_k, *v, pf, tr) {'''
new='''        let (eval_point, eval_value) = check_ringswitch(tr, pt, *v, &pf.rs)
            .map_err(|e| format!("RAM0 ring switch: {e}"))?;
        if !eval_verify(&public.ram0_params, &public.cm_ram0, &eval_point, eval_value, &pf.eval, tr) {'''
assert old in s;s=s.replace(old,new)
s=s.replace('let pf = LigeritoProof::from_bytes(pb, ram0_params).ok_or(WireError::BadLength)?;','let pf = Ram0Opening::from_bytes(pb, ram0_params).ok_or(WireError::BadLength)?;')
# Visit every field in these stage proofs. Both limb mutations remain separately counted.
a=s.index('impl MosaicStageProof {');b=s.index('// ─── canonical wire serialization',a)
s=s[:a]+'''fn rs_fields_mut<'a>(p: &'a mut RingSwitchProof, out: &mut Vec<&'a mut F256>) {
    out.extend(p.s.iter_mut());
    for round in &mut p.rounds { out.extend(round.iter_mut()); }
    out.push(&mut p.final_value);
}
fn lig_fields_mut<'a>(p: &'a mut LigeritoProof, out: &mut Vec<&'a mut F256>) {
    for round in &mut p.rounds { out.extend(round.iter_mut()); }
    out.push(&mut p.w);
}
impl MosaicStageProof {
    fn fields_mut(&mut self) -> Vec<&mut F256> {
        let mut out = Vec::new();
        for point in &mut self.comp_points { out.extend(point.iter_mut()); }
        out.extend(self.comp_values.iter_mut());
        for round in &mut self.batch.round_msgs { out.extend(round.iter_mut()); }
        out.extend(self.batch.r_G.iter_mut());
        out.push(&mut self.batch.v_G);
        rs_fields_mut(&mut self.rs, &mut out);
        lig_fields_mut(&mut self.eval_g, &mut out);
        for (point, value, opening) in &mut self.eval_rom {
            out.extend(point.iter_mut()); out.push(value);
            lig_fields_mut(opening, &mut out);
        }
        for (point, value, opening) in &mut self.eval_ram0 {
            out.extend(point.iter_mut()); out.push(value);
            rs_fields_mut(&mut opening.rs, &mut out);
            lig_fields_mut(&mut opening.eval, &mut out);
        }
        out
    }
    pub fn messages(&self) -> Vec<K> {
        let mut copy = self.clone();
        copy.fields_mut().into_iter().flat_map(|v| f256_words(*v)).collect()
    }
    pub fn n_messages(&self) -> usize { self.messages().len() }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut fields = self.fields_mut();
        if i / 2 >= fields.len() { return false; }
        flip_f256_limb(fields[i / 2], i % 2);
        true
    }
}

'''+s[b:]
p.write_text(s)
# Standalone RAM0 fixture now uses the same raw-bit committed polynomial.
p=Path('crates/mprove/tests/memstages_props.rs');s=p.read_text()
a=s.index('    let r_low: Vec<K> =',s.index('fn mosaic_standalone_roundtrip_and_tamper'));b=s.index('    // commitments (preprocess stand-in)',a)
s=s[:a]+'''    let r_low: Vec<K> = (0..4).map(|_| r.ek()).collect();
    let r_bit: Vec<K> = (0..6).map(|_| r.ek()).collect();
    let mut ram_bits: Vec<u8> = words.iter().flat_map(|&w| (0..64).map(move |o| ((w >> o) & 1) as u8)).collect();
    let iota = eval_mle(&ram_bits.iter().map(|&b| from_u128(b as u128)).collect::<Vec<_>>(), &[r_bit.clone(), r_low.clone()].concat());
    ram_bits.resize(8192, 0);
    ctx.record(mpoly::PolyId::Ram0, &[r_bit, r_low].concat(), iota, Stage::TwistRam, Stage::Mosaic);

'''+s[b:]
a=s.index('    let ram0_tab: Vec<FK> = {',a);b=s.index('    let ram0_params =',a)
s=s[:a]+'    let ram0_tab: Vec<FK> = mpcs::ringswitch::pack_bits(&ram_bits);\n'+s[b:]
s=s.replace('// RAM0 commitment = the r_o-compressed table committed inside the stage','// RAM0 commitment = the raw packed bit table committed inside the stage')
p.write_text(s)
