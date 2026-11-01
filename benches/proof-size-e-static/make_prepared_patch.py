#!/usr/bin/env python3
"""Render a proposed parent-only patch; never write shared production files.

Run from repo root. Exact-match edits fail closed after source drift. The result
is an integration proposal for the C3/PCS owner, not an activated protocol or a
whole-proof size result. The typed consumer and native scenarios build alone.
"""
import difflib
from pathlib import Path


def replace_once(text, old, new):
    assert text.count(old) == 1, old[:100]
    return text.replace(old, new, 1)


def main():
    core_path = "crates/mprove/src/pcs/total.rs"
    c3_path = "crates/mprove/src/c3.rs"
    core = Path(core_path).read_text()
    addition = Path("benches/proof-size-e-static/prepared-total-owner.rs").read_text()
    core_after = core + "\n" + addition
    c3 = Path(c3_path).read_text()
    after = replace_once(c3,
        'pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3-requested-cycles-tape-f256-totalpcs-terminal-v5-a1full64-v1";',
        'pub const C3_TRANSCRIPT: &str = crate::static_opening::consumer::C3_DOMAIN;')
    after = replace_once(after,
        '    crate::pcs::total::check_query_budget(vk.log_rows_rom, log_t, &extra, params_logs[1], params_logs[2])?;\n'
        '    let terminal = crate::pcs::total::terminal_parameters(vk.log_rows_rom, log_t, &extra, params_logs[1], params_logs[2])?;',
        '''    let static_plan = crate::static_opening::consumer::StaticPlan::from_vk(vk, log_t, output.len())?;
    let terminal = static_plan.terminal_parameters()?;
    let levels = static_plan.partial_levels()?;
    if mpcs::params::rs_proximity_units(levels, terminal.queries, terminal.log_inv_rate) > 256.0 {
        return Err("prepared static C3: conditional query budget exceeded".into());
    }''')
    after = replace_once(after,
        '    geometry.extend_from_slice(b"MPC3T001");',
        '    geometry.extend_from_slice(b"MPC3S001");')
    after = replace_once(after,
        '    let vk = crate::preprocess::preprocess(prog)?.vk;',
        '''    let pp = crate::preprocess::preprocess(prog)?;
    let vk = pp.vk.clone();
    let static_plan = crate::static_opening::consumer::StaticPlan::from_vk(&vk, sys.log_t, out.len())?;
    let static_wire = static_plan.disclose([&pp.rom_table, &pp.ram_table])?;
    let static_data = static_plan.clone().prepare(&static_wire)?;''')
    after = replace_once(after,
        '    let (vs_proof, _) = prove_vs(&sys, input, &mut ts)?;',
        '''    let static_bound = static_data.bind_prefix(&mut ts, prepared.cm_g)?;
    let (vs_proof, _) = prove_vs(&sys, input, &mut ts)?;''')
    after = replace_once(after,
        '        verify_vs(sys.a_rom, sys.log_t, input, &vs_proof, &mut tv)?',
        '''        let _replay_bound = static_data.bind_prefix(&mut tv, prepared.cm_g)?;
        verify_vs(sys.a_rom, sys.log_t, input, &vs_proof, &mut tv)?''')
    start = after.index('    let total = crate::pcs::total::open(prepared, &vs_claims, &stage_claims,')
    end = after.index('    tmark("serialize");', start)
    after = after[:start] + '''    let static_done = static_bound.discharge_all(
        crate::static_opening::consumer::VerifierClaims::new(&rom_claims, &iota_f), &mut ts)?;
    let total = crate::pcs::total::open_static(prepared, &vs_claims, &stage_claims,
        [&rom_bits, &ram0_bits], static_wire, &static_done, &mut ts)?;
    tmark("pcs_total"); rmark("pcs_total");
    let mosaic = crate::pcs::total::static_to_bytes(&total, &static_plan)?;
''' + after[end:]
    after = replace_once(after,
        '    let mut ts = Transcript::new(C3_TRANSCRIPT);\n    bind_c3_statement(\n        &mut ts,\n        vk,',
        '''    let static_plan = crate::static_opening::consumer::StaticPlan::from_vk(vk, log_t, output.len())?;
    let static_total = crate::pcs::total::static_from_bytes(&p.mosaic_section, &static_plan)?;
    let static_data = static_plan.clone().prepare(&static_total.disclosures)?;
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    bind_c3_statement(
        &mut ts,
        vk,''')
    after = replace_once(after,
        '    let vs_proof = vs_proof_from_bytes(&p.vs_section)?;',
        '''    let static_bound = static_data.bind_prefix(&mut ts, cm_g)?;
    let vs_proof = vs_proof_from_bytes(&p.vs_section)?;''')
    start = after.index('    let total = crate::pcs::total::from_bytes(&p.mosaic_section, a_rom, log_t,')
    end = after.index('    tmark("v_pcs_total");', start)
    after = after[:start] + '''    let static_done = static_bound.discharge_all(
        crate::static_opening::consumer::VerifierClaims::new(&rom_claims, &iota_f), &mut ts)?;
    crate::pcs::total::verify_static(a_rom, log_t, &extra, &claims, &stage_claims,
        &static_done, &static_total, &mut ts)?;
''' + after[end:]
    patch = "".join(difflib.unified_diff(core.splitlines(True), core_after.splitlines(True),
        fromfile="a/"+core_path, tofile="b/"+core_path))
    patch += "".join(difflib.unified_diff(c3.splitlines(True), after.splitlines(True),
        fromfile="a/"+c3_path, tofile="b/"+c3_path))
    Path("benches/proof-size-e-static/prepared-c3-owner.patch").write_text(patch)
    print("PREPARED_STATIC_OWNER_PATCH_RENDERED shared_files_written=0")


if __name__ == "__main__":
    main()
