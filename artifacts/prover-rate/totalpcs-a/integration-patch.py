#!/usr/bin/env python3
"""Produce a focused root-owned c3.rs patch; never edit c3.rs."""
from pathlib import Path
import difflib,hashlib,json
root=Path(__file__).resolve().parents[3];p=root/'crates/mprove/src/c3.rs'
s=p.read_text();out=s
out=out.replace('pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3-requested-cycles-v2";','pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3-requested-cycles-totalpcs-v3";',1)
a=out.index('    check_derived_proof_union(&[&params[0], &params[1], &params[2]])')
b=out.index('\n\n    ts.absorb_bytes(dom::PROOF_INIT',a)
out=out[:a]+'''    crate::pcs::total::check_query_budget(vk.log_rows_rom, log_t, &extra, params_logs[1], params_logs[2])?;
    let terminal = crate::pcs::total::terminal_parameters(vk.log_rows_rom, log_t, &extra, params_logs[1], params_logs[2])?;'''+out[b:]
a=out.index('    ts.absorb_bytes(dom::PROOF_INIT, &geometry);')
out=out[:a]+'''    geometry.extend_from_slice(b"MPC3T001");
    put_u32(&mut geometry, terminal.queries as u32);
    put_u32(&mut geometry, terminal.log_inv_rate);
    put_u32(&mut geometry, 0); // canonical tensor basis of shared terminal
    put_u32(&mut geometry, terminal.dims.len() as u32);
    for &(mu, nu) in &terminal.dims {
        put_u32(&mut geometry, mu);
        put_u32(&mut geometry, nu);
    }
'''+out[a:]
a=out.index('    let pcs = open_prepared_pcs(prepared, &vs_claims, &stage_claims, &mut ts)?;')
b=out.index('    tmark("serialize");',a)
out=out[:a]+'''    let rom_log = rom_bits.len().trailing_zeros() as u32;
    let ram0_bits = crate::preprocess::ram0_bit_table(&words);
    let ram0_log = ram0_bits.len().trailing_zeros() as u32;
    let iota_f: Vec<(Vec<F256>, F256)> = asm.iota.iter()
        .map(|(p,v)| (p.iter().map(|&x| memwire::fk256(x)).collect(), memwire::fk256(*v)))
        .collect();
    let total = crate::pcs::total::open(prepared, &vs_claims, &stage_claims,
        crate::pcs::total::ProgramTable { bits: &rom_bits, claims: &rom_claims,
            params_log_len: rom_log - 7, root: vk.cm_rom },
        crate::pcs::total::ProgramTable { bits: &ram0_bits, claims: &iota_f,
            params_log_len: ram0_log - 7, root: vk.cm_ram0 }, &mut ts)?;
    tmark("pcs_total"); rmark("pcs_total");
    let mosaic = crate::pcs::total::to_bytes(&total, sys.a_rom, sys.log_t,
        &extra_lens, rom_log - 7, ram0_log - 7)?;
'''+out[b:]
a=out.index('    // Row-15 proof-union gate (envelope extension')
b=out.index('    Ok(())\n}',a)
out=out[:a]+'''    let ram0_params_log = vk.log_words_ram - 1;
    let iota_f: Vec<(Vec<F256>, F256)> = asm.iota.iter()
        .map(|(pt,v)| (pt.iter().map(|&x| memwire::fk256(x)).collect(), memwire::fk256(*v)))
        .collect();
    let total = crate::pcs::total::from_bytes(&p.mosaic_section, a_rom, log_t,
        &extra, rom_params_log, ram0_params_log)?;
    crate::pcs::total::verify(a_rom, log_t, &extra, &claims, &stage_claims,
        crate::pcs::total::ProgramClaims { claims: &rom_claims, root: vk.cm_rom,
            params_log_len: rom_params_log },
        crate::pcs::total::ProgramClaims { claims: &iota_f, root: vk.cm_ram0,
            params_log_len: ram0_params_log }, &total, &mut ts)?;
    tmark("v_pcs_total");
'''+out[b:]
patch=''.join(difflib.unified_diff(s.splitlines(True),out.splitlines(True),fromfile='a/crates/mprove/src/c3.rs',tofile='b/crates/mprove/src/c3.rs'))
dest=Path(__file__).resolve().parent
(dest/'c3-integration.patch').write_text(patch)
(dest/'c3-patch-source.json').write_text(json.dumps(dict(target='crates/mprove/src/c3.rs',target_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),patch_sha256=hashlib.sha256(patch.encode()).hexdigest(),scope='Root-only integration proposal. Context checked, not applied or compiled here.'),indent=2)+'\n')
print('C3_PATCH_CREATED_NO_C3_EDIT')
