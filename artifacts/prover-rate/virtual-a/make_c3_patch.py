#!/usr/bin/env python3
"""Generate focused, UNAPPLIED c3 point-wiring patch for the upstream owner.

This patch is a first integration step, not zero-virtual-commitment closure.
The complete residual/geometry replacement is specified in integration-plan.md.
"""
from pathlib import Path
import difflib

root = Path(__file__).resolve().parents[3]
source = (root / "crates/mprove/src/c3.rs").read_text()
changed = source
def replace(old, new):
    global changed
    if changed.count(old) != 1:
        raise ValueError("upstream context changed: " + old[:100])
    changed = changed.replace(old, new)

replace('pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3-requested-cycles-v2";', '''pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3-incoming-value-points-v3";

// This intermediate integration retains the incumbent PCS geometry. Full
// virtual discharge also requires the claim-taking Shout/state/address phase
// and totalpcs-a's zero-virtual-component builder; see virtual-a handoff.
fn incoming_c3_value<'a>(claims: &'a [mpoly::VirtualClaim], code: u32, rows: usize)
    -> Result<&'a mpoly::VirtualClaim, String>
{
    let mut found=claims.iter().filter(|c|c.poly==mpoly::PolyId::Segment(code));
    let c=found.next().ok_or("missing incoming VS value")?;
    if found.next().is_some() || c.point.len()!=rows+6 {return Err("ambiguous incoming VS value geometry".into());}
    Ok(c)
}
fn check_c3_priors(claims:&[mpoly::VirtualClaim], codes:&[u32], proof:&TwistStageProof, rows:usize)
    -> Result<(),String>
{
    let first=incoming_c3_value(claims,codes[0],rows)?;
    for (i,&code) in codes.iter().enumerate() {
        let c=incoming_c3_value(claims,code,rows)?;
        if c.point!=first.point || c.value!=proof.prior[i] {return Err("Twist incoming VS instance mismatch".into());}
    }
    Ok(())
}''')
replace('let mut regs = memwire::twist_stage_prove(&mut ts, &w_mem.regs, &regs_params, &[], regs_codes);', '''let incoming=incoming_c3_value(&vs_claims,regs_codes[0],log_t)?;
    let mut regs=memwire::twist_stage_prove_at(&mut ts,&w_mem.regs,&regs_params,&[],regs_codes,
        &incoming.point[log_t..],&incoming.point[..log_t])?;''')
replace('let mut ram = memwire::twist_stage_prove(&mut ts, &w_mem.ram, &ram_params, &words, ram_codes);', '''let incoming=incoming_c3_value(&vs_claims,ram_codes[0],log_t)?;
    let mut ram=memwire::twist_stage_prove_at(&mut ts,&w_mem.ram,&ram_params,&words,ram_codes,
        &incoming.point[log_t..],&incoming.point[..log_t])?;''')
replace('let shift = shift_stage_prove(&mut ts, &src_words, &shift_outs, &lanes, log_t);', '''let incoming=incoming_c3_value(&vs_claims,marith::layout::SegId::ShiftOut.code(),log_t)?;
    let shift=crate::memwire_stages256::shift_stage_prove_at(&mut ts,&src_words,&shift_outs,&lanes,log_t,
        &incoming.point[log_t..],&incoming.point[..log_t])?;''')
for prefix, title in [('regs','TwistRegs'),('ram','TwistRam')]:
    replace(f'''let {prefix}_claims = memwire::twist_stage_verify(&mut ts, &{prefix}_params, &{prefix}_codes, &{prefix}_proof)
        .map_err(|e| format!("{title}: {{e}}"))?;''', f'''let incoming=incoming_c3_value(&claims,{prefix}_codes[0],lt)?;
    let {prefix}_checked=memwire::twist_stage_verify_at(&mut ts,&{prefix}_params,&{prefix}_codes,&{prefix}_proof,
        &incoming.point[lt..],&incoming.point[..lt]).map_err(|e|format!("{title}: {{e}}"))?;
    check_c3_priors(&claims,&{prefix}_codes,&{prefix}_proof,lt)?;
    let {prefix}_claims={prefix}_checked.claims;
    // Keep {prefix}_checked.address_points: the CPU address-link phase must consume them.''')
replace('''let sh =
        shift_stage_verify(&mut ts, lt, &shift_proof).map_err(|e| format!("RouterShift: {e}"))?;''', '''let incoming=incoming_c3_value(&claims,marith::layout::SegId::ShiftOut.code(),lt)?;
    if incoming.value!=shift_proof.y_claim {return Err("RouterShift incoming VS value mismatch".into());}
    let sh=crate::memwire_stages256::shift_stage_verify_at(&mut ts,lt,&shift_proof,
        &incoming.point[lt..],&incoming.point[..lt]).map_err(|e|format!("RouterShift: {e}"))?;''')
out=root/'artifacts/prover-rate/virtual-a/c3-value-points.patch'
out.write_text(''.join(difflib.unified_diff(source.splitlines(True),changed.splitlines(True),
    fromfile='a/crates/mprove/src/c3.rs',tofile='b/crates/mprove/src/c3.rs')))
print(out.relative_to(root))
