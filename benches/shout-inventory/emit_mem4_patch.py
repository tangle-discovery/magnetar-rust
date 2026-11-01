#!/usr/bin/env python3
"""Propose the retained owner composition on current MEM4; edit no owner file.

The retained c8d383b proposal remains owner-seam.patch, byte for byte. This
variant uses MEM4's existing ORIGINAL address queries rather than reintroducing
the superseded inner-Twist wrappers or dropping any address/source proof.
"""
import difflib
from pathlib import Path
import emit_owner_patch as retained


def memory_patch(source):
    old = '''pub fn verify(
    ts: &mut Transcript,'''
    wrapper = '''pub fn verify(
    ts: &mut Transcript,
    params: &TwistStageParams,
    codes: &[u32],
    section: &MemorySection,
    layout: &Layout,
    sparse_initial: bool,
) -> Result<(Vec<StageClaim>, Vec<InitClaim>), String> {
    let (claims, initial, _) = verify_with_queries(ts, params, codes, section, layout, sparse_initial)?;
    Ok((claims, initial))
}

pub fn verify_with_queries(
    ts: &mut Transcript,'''
    source = retained.once(source, old, wrapper)
    old = ''') -> Result<(Vec<StageClaim>, Vec<InitClaim>), String> {
    let (mut residual, queries) ='''
    source = retained.once(source, old, ''') -> Result<(Vec<StageClaim>, Vec<InitClaim>, Vec<crate::address_bind::AddressQuery>), String> {
    let (mut residual, queries) =''')
    return retained.once(source, '    Ok((residual, initial_claims))',
                         '    Ok((residual, initial_claims, queries))')


def c3_patch(source):
    # Normalize only in memory so the retained, already-reviewed composition
    # transformation is reused verbatim. No intermediate source is executed.
    current_prove = '''    let (mut regs, regs_section, _) = crate::memory_construction::prove(
        &mut ts, &w_mem.regs, &regs_params, None, regs_codes, &layout, &sys.w_rows)?;'''
    old_prove = '    let mut regs = memwire::twist_stage_prove(&mut ts, &w_mem.regs, &regs_params, &[], regs_codes);'
    current_verify = '''    let (regs_claims, _) = crate::memory_construction::verify(
        &mut ts, &regs_params, &regs_codes, &regs_section, &layout, false)'''
    old_verify = '    let regs_claims = memwire::twist_stage_verify(&mut ts, &regs_params, &regs_codes, &regs_proof)'
    source = retained.once(source, current_prove, old_prove)
    source = retained.once(source, current_verify, old_verify)
    source = retained.c3_patch(source)
    capture = '''
    let reg_indices = crate::memstages::inventory::indices::IndexInputs::from_verified_captures(regs_params.n,
        {queries}.iter().map(|q| Ok(crate::memstages::inventory::indices::PortCapture {{
            cycle: q.point.clone(), bits: q.bits.clone().try_into().map_err(|_| "six register address bits")?,
        }})).collect::<Result<Vec<_>, String>>()?)?;'''
    captured_prove = '    let (mut regs, reg_indices) = memwire::twist_stage_prove_with_indices(&mut ts, &w_mem.regs, &regs_params, &[], regs_codes)?;'
    source = retained.once(source, captured_prove,
        current_prove + capture.format(queries='regs.addresses'))
    captured_verify = '    let (regs_claims, reg_indices) = memwire::twist_stage_verify_with_indices(&mut ts, &regs_params, &regs_codes, &regs_proof)\n        .map_err(|e| format!("TwistRegs: {e}"))?;'
    source = retained.once(source, captured_verify,
        '''    let (regs_claims, _, reg_queries) = crate::memory_construction::verify_with_queries(
        &mut ts, &regs_params, &regs_codes, &regs_section, &layout, false)
        .map_err(|e| format!("TwistRegs: {e}"))?;''' + capture.format(queries='reg_queries'))
    return source


def main():
    out = []
    for name, patcher in [('memory_construction.rs', memory_patch), ('c3.rs', c3_patch)]:
        path = 'crates/mprove/src/' + name
        before = Path(path).read_text()
        after = patcher(before)
        out.extend(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
            fromfile='a/' + path, tofile='b/' + path))
    target = Path('benches/shout-inventory/owner-mem4.patch')
    target.write_text(''.join(out))
    print('SHOUT_MEM4_OWNER_PATCH_EMITTED', target)


if __name__ == '__main__':
    main()
