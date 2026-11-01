#!/usr/bin/env python3
"""Emit an exact REVIEW-ONLY native owner seam; never edits owner source.

Run from repo: python3 benches/shout-inventory/emit_owner_patch.py
The proposed activation retains the current G layout. Removing Pc/Fetch from
G requires the VS/PCS owner's separately reviewed direct-only layout change.
"""
from pathlib import Path
import difflib


def once(source, old, new):
    assert source.count(old) == 1, (old[:100], source.count(old))
    return source.replace(old, new, 1)


def capture_patch(source):
    import_line = 'use crate::memstages::inventory::indices::{IndexInputs, PortCapture};\n'
    source = once(source, 'use mmem::twist::{self, TwistTrace, ELL};',
                  import_line + 'use mmem::twist::{self, TwistTrace, ELL};')
    wrappers = '''pub fn twist_stage_prove(
    tr: &mut Transcript, trace: &TwistTrace, params: &TwistStageParams,
    ram_words: &[u64], prior_codes: Vec<u32>,
) -> TwistStageOut {
    twist_stage_prove_capture(tr, trace, params, ram_words, prior_codes, &mut Vec::new())
}

pub fn twist_stage_prove_with_indices(
    tr: &mut Transcript, trace: &TwistTrace, params: &TwistStageParams,
    ram_words: &[u64], prior_codes: Vec<u32>,
) -> Result<(TwistStageOut, IndexInputs), String> {
    if !params.regs || params.a != 6 || params.p != 2 { return Err("register index capture geometry".into()); }
    let mut captures = Vec::new();
    let out = twist_stage_prove_capture(tr, trace, params, ram_words, prior_codes, &mut captures);
    Ok((out, IndexInputs::from_verified_captures(params.n, captures)?))
}

fn twist_stage_prove_capture('''
    source = once(source, 'pub fn twist_stage_prove(', wrappers)
    source = once(source, '    prior_codes: Vec<u32>,\n) -> TwistStageOut {',
                  '    prior_codes: Vec<u32>,\n    index_captures: &mut Vec<PortCapture>,\n) -> TwistStageOut {')
    source = once(source, '        absorb_flds(tr, dom::TWIST, &bits);\n        let gamma = challenge_vec(tr, dom::TWIST, a);',
                  '''        if params.regs {
            index_captures.push(PortCapture { cycle: rho.clone(),
                bits: bits.clone().try_into().expect("six register address bits") });
        }
        absorb_flds(tr, dom::TWIST, &bits);
        let gamma = challenge_vec(tr, dom::TWIST, a);''')
    wrappers = '''pub fn twist_stage_verify(
    tr: &mut Transcript, params: &TwistStageParams, prior_codes: &[u32], proof: &TwistStageProof,
) -> Result<Vec<StageClaim>, String> {
    twist_stage_verify_capture(tr, params, prior_codes, proof, &mut Vec::new())
}

pub fn twist_stage_verify_with_indices(
    tr: &mut Transcript, params: &TwistStageParams, prior_codes: &[u32], proof: &TwistStageProof,
) -> Result<(Vec<StageClaim>, IndexInputs), String> {
    if !params.regs || params.a != 6 || params.p != 2 { return Err("register index capture geometry".into()); }
    let mut captures = Vec::new();
    let claims = twist_stage_verify_capture(tr, params, prior_codes, proof, &mut captures)?;
    Ok((claims, IndexInputs::from_verified_captures(params.n, captures)?))
}

fn twist_stage_verify_capture('''
    source = once(source, 'pub fn twist_stage_verify(', wrappers)
    source = once(source, '    proof: &TwistStageProof,\n) -> Result<Vec<StageClaim>, String> {',
                  '    proof: &TwistStageProof,\n    index_captures: &mut Vec<PortCapture>,\n) -> Result<Vec<StageClaim>, String> {')
    marker = '''        if wclaim != closed {
            return Err("W claim ≠ Σ γ_t ρ*_t".into());
        }
'''
    source = once(source, marker, marker + '''        if params.regs {
            index_captures.push(PortCapture { cycle: rho,
                bits: bb.bits.clone().try_into().map_err(|_| "six register address bits")? });
        }
''')
    return source


def assembly_block(source, start):
    a = source.index('    let asm = assemble_claims(', start)
    b = source.index('\n    );', a) + len('\n    );\n')
    return a, b, source[a:b]


def c3_patch(source):
    source = once(source, '    let mut regs = memwire::twist_stage_prove(&mut ts, &w_mem.regs, &regs_params, &[], regs_codes);',
        '    let (mut regs, reg_indices) = memwire::twist_stage_prove_with_indices(&mut ts, &w_mem.regs, &regs_params, &[], regs_codes)?;')
    source = once(source, '    let regs_claims = memwire::twist_stage_verify(&mut ts, &regs_params, &regs_codes, &regs_proof)',
        '    let (regs_claims, reg_indices) = memwire::twist_stage_verify_with_indices(&mut ts, &regs_params, &regs_codes, &regs_proof)')
    for prove in [True, False]:
        a, b, block = assembly_block(source, 0 if prove else source.index('    // ---- identical claim assembly ----'))
        source = source[:a] + source[b:]
        if prove:
            a = source.index('    let (shout_proof, shout_claims, rom_claims) = crate::memstages::prove_shout(')
            b = source.index('\n    )?;', a) + len('\n    )?;')
            new = block + '''    use crate::memstages::inventory as shout_owner;
    let a1_owner: Vec<_> = a1_claims.iter().map(f_claim).collect();
    let scan_owner: Vec<_> = scan.claims.iter().map(f_claim).collect();
    let catalog = shout_owner::Catalog::current(sys.a_rom, sys.log_t, &extra_lens, prepared.cm_g, vk.cm_rom)?;
    let (shout_proof, shout_discharge) = shout_owner::prove_owned(
        &catalog, &shout_st, shout_owner::PriorOwners {
            vs: &vs_claims, assembly: &asm.claims, a1: &a1_owner,
            continuity: &continuity_claims, scan: &scan_owner,
        }, &reg_indices, &sys.w_rows, &ohf_sup, &rom_bits, &mut ts)?;'''
        else:
            a = source.index('    let shout_proof = shout_stage_from_bytes(&p.shout_section)?;')
            b = source.index('    tmark("v_shout");', a)
            new = block + '''    use crate::memstages::inventory as shout_owner;
    let a1_owner: Vec<_> = a1_claims.iter().map(f_claim).collect();
    let scan_owner: Vec<_> = scan_claims.iter().map(f_claim).collect();
    let catalog = shout_owner::Catalog::current(a_rom, log_t,
        &stage_extra_lens(log_t, log_l2, a_rom), cm_g, vk.cm_rom)?;
    let shout_proof = shout_owner::owner_from_bytes(&p.shout_section, lt)?;
    let shout_discharge = shout_owner::verify_owned(
        &catalog, &shout_st, shout_owner::PriorOwners {
            vs: &claims, assembly: &asm.claims, a1: &a1_owner,
            continuity: &continuity_claims, scan: &scan_owner,
        }, &reg_indices, &shout_proof, &mut ts)?;
'''
        source = source[:a] + new + source[b:]
        a = source.index('    let mut stage_claims = asm.claims.clone();')
        marker = '    stage_claims.extend(shout_claims.clone());' if prove else '    stage_claims.extend(shout_claims);'
        b = source.index(marker, a) + len(marker)
        source = source[:a] + '    let stage_claims = shout_discharge.exact_common();\n    let rom_claims = shout_discharge.rom();' + source[b:]
    source = once(source, 'shout_section: shout_stage_to_bytes(&shout_proof),',
                  'shout_section: crate::memstages::inventory::owner_to_bytes(&shout_proof),')
    source = once(source, 'crate::pcs::total::open(prepared, &vs_claims, &stage_claims,',
                  'crate::pcs::total::open(prepared, &[], &stage_claims,')
    source = once(source, 'crate::pcs::total::verify(a_rom, log_t, &extra, &claims, &stage_claims,',
                  'crate::pcs::total::verify(a_rom, log_t, &extra, &[], &stage_claims,')
    # Protocol selection/key configuration remains an owner approval item.
    # The proposed decoder requires SHO1 and has no legacy bypass.
    return source


def main():
    out = []
    for name, patcher in [('memwire256.rs', capture_patch), ('c3.rs', c3_patch)]:
        path = 'crates/mprove/src/' + name
        before = Path(path).read_text()
        after = patcher(before)
        out.extend(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                      fromfile='a/' + path, tofile='b/' + path))
    target = Path('benches/shout-inventory/owner-seam.patch')
    target.write_text(''.join(out))
    print('SHOUT_OWNER_PATCH_EMITTED', target)


if __name__ == '__main__':
    main()
