from pathlib import Path
root=Path(__file__).resolve().parents[4]
for crate in ['msumcheck','mspartan']:
 p=root/f'crates/{crate}/src/lib.rs'; s=p.read_text()
 s=s.replace('pub trait ChallengeSource {\n','pub trait ChallengeSource {\n    /// Required message absorption; production adapters must forward to Transcript.\n    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]);\n')
 s=s.replace('impl ChallengeSource for mhash::Transcript {\n','impl ChallengeSource for mhash::Transcript {\n    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {\n        mhash::Transcript::absorb_bytes(self, dom, bytes)\n    }\n\n')
 p.write_text(s)
p=root/'crates/msumcheck/src/lib.rs';s=p.read_text();pos=s.index('#[derive(Debug, Clone, Copy, PartialEq, Eq)]')
s=s[:pos]+'''/// Canonical message framing shared by sumcheck and Spartan. The existing
/// mhash Transcript remains the only cryptographic state machine. Every length
/// and shape word is u64 LE; domains are u32 LE inside this frame (the outer
/// Transcript framing is unchanged). F256 bytes are canonical lo||hi, 32 bytes.
pub fn absorb_frame<S: ChallengeSource + ?Sized>(
    ts: &mut S,
    dom: u32,
    context: &[u8],
    shape: &[u64],
    round: u64,
    values: &[F256],
) {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"MAGNETAR-FS-FRAME-V1");
    frame.extend_from_slice(&dom.to_le_bytes());
    frame.extend_from_slice(&(context.len() as u64).to_le_bytes());
    frame.extend_from_slice(context);
    frame.extend_from_slice(&(shape.len() as u64).to_le_bytes());
    for &word in shape {
        frame.extend_from_slice(&word.to_le_bytes());
    }
    frame.extend_from_slice(&round.to_le_bytes());
    frame.extend_from_slice(&(values.len() as u64).to_le_bytes());
    for &value in values {
        frame.extend_from_slice(&value.canonical_bytes());
    }
    ts.absorb_bytes(dom, &frame);
}

/// Bind the complete polynomial before drawing its round challenge. A compact
/// scheduled round uses its actual degree, exactly as verify_sched does.
pub fn absorb_round<S: ChallengeSource + ?Sized>(
    ts: &mut S,
    dom: u32,
    num_rounds: usize,
    round: usize,
    max_deg: usize,
    coeffs: &[F256],
) {
    absorb_frame(ts, dom, b"sumcheck-round-v1",
        &[num_rounds as u64, max_deg as u64], round as u64, coeffs);
}

'''+s[pos:]
s=s.replace('        self.verify_sum(round_poly, max_deg)?;\n        let r =', '''        self.verify_sum(round_poly, max_deg)?;
        absorb_round(ts, dom, self.rounds_left + self.challenges.len(),
            self.challenges.len(), max_deg, round_poly);
        let r =''')
s=s.replace('    for _ in 0..rounds {\n        let rp = b.round_polynomial();\n        rps.push(rp);', '    for round in 0..rounds {\n        let rp = b.round_polynomial();\n        absorb_round(ts, dom, rounds, round, rp.len() - 1, &rp);\n        rps.push(rp);')
p.write_text(s)
p=root/'crates/msumcheck/src/compact.rs';s=p.read_text().replace('        let c = ts.challenge_field256(dom);\n        for f in pool', '        crate::absorb_round(ts, dom, num_vars, r, dr, &rp);\n        let c = ts.challenge_field256(dom);\n        for f in pool');p.write_text(s)
# Spartan bridge delegates the required method; all production paths share helper.
p=root/'crates/mspartan/src/lib.rs';s=p.read_text().replace("impl<S: ChallengeSource + ?Sized> msumcheck::ChallengeSource for ScBridge<'_, S> {\n", "impl<S: ChallengeSource + ?Sized> msumcheck::ChallengeSource for ScBridge<'_, S> {\n    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {\n        self.inner.absorb_bytes(dom, bytes)\n    }\n\n");p.write_text(s)
for file,outer_n,inner_n,tag in [('r1cs.rs','log_m','log_m','SPARTAN'),('simd.rs','n','self.base.log_m','SIMD')]:
 p=root/'crates/mspartan/src'/file;s=p.read_text()
 s=s.replace(f'for _ in 0..{outer_n} {{\n            outer.push(eng.round_polynomial());', f'for round in 0..{outer_n} {{\n            outer.push(eng.round_polynomial());\n            msumcheck::absorb_round(&mut ScBridge {{ inner: ts }}, dom::{tag}_OUTER, {outer_n}, round, 3, outer.last().unwrap());')
 s=s.replace(f'for _ in 0..{inner_n} {{\n            inner.push(eng2.round_polynomial());', f'for round in 0..{inner_n} {{\n            inner.push(eng2.round_polynomial());\n            msumcheck::absorb_round(&mut ScBridge {{ inner: ts }}, dom::{tag}_INNER, {inner_n}, round, 2, inner.last().unwrap());')
 # same insertion before R in both prover and verifier, selected by whether proof.v is used.
 needle=f'        let r = ts.challenge_field256(dom::{tag}_R);'
 a=s.index(needle);s=s[:a]+f'        msumcheck::absorb_frame(&mut ScBridge {{ inner: ts }}, dom::{tag}_R, b"spartan-outer-terminal-v1", &[{outer_n} as u64, {inner_n} as u64], {outer_n} as u64, &v);\n'+s[a:]
 a=s.index(needle,s.index('pub fn verify'));s=s[:a]+f'        msumcheck::absorb_frame(&mut ScBridge {{ inner: ts }}, dom::{tag}_R, b"spartan-outer-terminal-v1", &[{outer_n} as u64, {inner_n} as u64], {outer_n} as u64, &proof.v);\n'+s[a:]
 s=s.replace('        Ok('+('SpartanProof' if tag=='SPARTAN' else 'SimdProof')+' {', f'        msumcheck::absorb_frame(&mut ScBridge {{ inner: ts }}, dom::{tag}_INNER, b"spartan-inner-terminal-v1", &[{outer_n} as u64, {inner_n} as u64], {inner_n} as u64, &[v_w]);\n        Ok('+('SpartanProof' if tag=='SPARTAN' else 'SimdProof')+' {')
 s=s.replace('        Ok('+('SpartanClaim' if tag=='SPARTAN' else 'SimdClaim')+' {', f'        msumcheck::absorb_frame(&mut ScBridge {{ inner: ts }}, dom::{tag}_INNER, b"spartan-inner-terminal-v1", &[{outer_n} as u64, {inner_n} as u64], {inner_n} as u64, &[proof.v_w]);\n        Ok('+('SpartanClaim' if tag=='SPARTAN' else 'SimdClaim')+' {')
 p.write_text(s)
p=root/'crates/mspartan/src/virtual.rs';s=p.read_text()
s=s.replace('        outer[1].push(p1.clone());', '''        outer[1].push(p1.clone());
        // Bind BOTH relations before ANY shared or separate round draw.
        absorb_outer_pair(ts, s, log_m, i, &p0, &p1);''')
s=s.replace('        sv[1].verify_sum(&proof.outer[1][i], 3)?;', '''        sv[1].verify_sum(&proof.outer[1][i], 3)?;
        absorb_outer_pair(ts, s, log_m, i, &proof.outer[0][i], &proof.outer[1][i]);''')
s=s.replace('    // Step 3: verifier-sampled alpha coefficients;', '    absorb_outer_terminal(ts, s, log_m, &v);\n    // Step 3: verifier-sampled alpha coefficients;')
s=s.replace('    // Step 3: alpha coefficients and v*.', '    absorb_outer_terminal(ts, s, log_m, &proof.v);\n    // Step 3: alpha coefficients and v*.')
s=s.replace('    for _ in 0..log_m {\n        inner.push(eng.round_polynomial());', '    for round in 0..log_m {\n        inner.push(eng.round_polynomial());\n        msumcheck::absorb_round(&mut ScBridge { inner: ts }, dom::VS_INNER, log_m, round, 2, inner.last().unwrap());')
s=s.replace('    Ok(VirtualProof {', '    absorb_inner_terminal(ts, s, log_m, layout, v_w, &v_seg);\n    Ok(VirtualProof {')
s=s.replace('    Ok(claims)\n}', '    absorb_inner_terminal(ts, s, log_m, layout, proof.v_w, &proof.v_seg);\n    Ok(claims)\n}')
pos=s.index('pub fn virtual_spartan_prove')
s=s[:pos]+'''// Distinct existing BIN/FLD domains label the two messages even in instance
// rounds where there is only one VS_RINST draw. Both frames precede that draw.
fn absorb_outer_pair<S: ChallengeSource>(ts: &mut S, s: usize, log_m: usize,
    round: usize, bin: &[F256], fld: &[F256]) {
    for (dom, coeffs) in [(dom::VS_RROW_BIN, bin), (dom::VS_RROW_FLD, fld)] {
        msumcheck::absorb_frame(&mut ScBridge { inner: ts }, dom,
            b"virtual-spartan-outer-round-v1", &[s as u64, log_m as u64, 3],
            round as u64, coeffs);
    }
}

fn absorb_outer_terminal<S: ChallengeSource>(ts: &mut S, s: usize, log_m: usize,
    v: &[[F256; 3]; 2]) {
    let values: Vec<F256> = v.iter().flatten().copied().collect();
    msumcheck::absorb_frame(&mut ScBridge { inner: ts }, dom::VS_ALPHA,
        b"virtual-spartan-outer-terminal-v1", &[s as u64, log_m as u64],
        (s + log_m) as u64, &values);
}

fn absorb_inner_terminal<S: ChallengeSource>(ts: &mut S, s: usize, log_m: usize,
    layout: &SegmentLayout, v_w: F256, v_seg: &[F256]) {
    let mut shape = vec![s as u64, log_m as u64, layout.segments.len() as u64];
    for seg in &layout.segments {
        shape.extend_from_slice(&[seg.id as u64, seg.log_len as u64,
            seg.suffix, seg.padding as u64]);
    }
    let mut values = vec![v_w];
    values.extend_from_slice(v_seg);
    msumcheck::absorb_frame(&mut ScBridge { inner: ts }, dom::VS_INNER,
        b"virtual-spartan-inner-terminal-v1", &shape, log_m as u64, &values);
}

'''+s[pos:];p.write_text(s)
# All in-scope recording wrappers forward; fixed-stream algebra oracles remain
# explicitly non-FS and ignore absorption only in tests/examples.
import re
for crate in ['mspartan','msumcheck']:
 for p in (root/f'crates/{crate}').rglob('*.rs'):
  s=p.read_text()
  pat=r'(impl[^\n]*ChallengeSource for [^\n]*\{\n)(?!\s*fn absorb_bytes)'
  def add(m):
   line=m.group(1);indent=re.search(r'(?m)^([ ]*)impl',line).group(1) if line.startswith(' ') else ''
   # Match inherits no leading indent; take indentation from the following fn.
   offset=m.end();n=re.match(r'(\s*)fn ',s[offset:]);ind=n.group(1) if n else '    '
   if 'Rec<S>' in line:
    body='self.inner.absorb_bytes(dom, bytes)'
   else:
    body='// Fixed-challenge algebra oracle, deliberately not a Fiat-Shamir source.\n'+ind+'    let _ = (dom, bytes);'
   return line+ind+'fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {\n'+ind+'    '+body+'\n'+ind+'}\n\n'
  s=re.sub(pat,add,s)
  p.write_text(s)
