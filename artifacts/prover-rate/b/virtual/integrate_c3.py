#!/usr/bin/env python3
"""Apply the root-owned C3 integration to a disposable validation checkout."""
import pathlib
ROOT=pathlib.Path(__file__).resolve().parents[4]
dst=ROOT.parent/'validation-virtual'
p=dst/'crates/mprove/src/c3.rs'
s=p.read_text(); mark=s.index('\n#[cfg(test)]\nmod tests')
code,tests=s[:mark],s[mark:]
code=code.replace('magnetar-m3-c3-requested-cycles-totalpcs-v3','magnetar-m3-c3-uncommitted-virtual-totalpcs-v4')
code=code.replace('crate::pcs::mosaic_layout_for(', 'crate::pcs::virtual_boundary::layout_for(')
code=code.replace('crate::pcs::total::check_query_budget(vk.log_rows_rom, log_t, &extra, params_logs[1], params_logs[2])?;',
'''let direct_shapes=crate::pcs::virtual_boundary::shapes(vk.log_rows_rom,log_t,&extra,params_logs[1],params_logs[2])?;
    crate::pcs::virtual_boundary::query_budget(&direct_shapes)?;''')
code=code.replace('crate::pcs::total::terminal_parameters(vk.log_rows_rom, log_t, &extra, params_logs[1], params_logs[2])?',
                  'mpcs::evalarg::total::terminal_params(&direct_shapes)?')
code=code.replace('geometry.extend_from_slice(b"MPC3T001");', '''geometry.extend_from_slice(b"MPC3V001");
    for source in crate::virtual_discharge::direct_witness_subcubes(&marith::layout::Layout::new(vk.log_rows_rom,30,log_t)) {
        crate::wire::put_u64(&mut geometry,source.start);
        put_u32(&mut geometry,source.log_len);
    }''')
code=code.replace('let prepared = prepare_pcs(', 'let prepared = crate::pcs::virtual_boundary::prepare(')
code=code.replace('    drop(w_mem);','    // retained until all virtual CPU-address consumers have run')
needle='    // ---- STAGE 9: PCS + openings ----'
start=code.index(needle)
queue='''    let queue_params=crate::virtual_queue::Parameters {layout:&layout,entry:entry_pc,log_words};
    let mut fetch_addresses=vec![0usize;t];
    for &i in &ohf_sup {fetch_addresses[i as usize & (t-1)]=(i as usize)>>log_t;}
    let inc_width=layout.alloc_width(marith::layout::SegId::IncState) as usize;
    let inc_state:Vec<_>=(0..t*inc_width).map(|i|wb(i/inc_width,inc_base+i%inc_width)).collect();
    let ram_aux=memwire::build_twist_aux(&w_mem.ram,&ram_params);
    let write_components:Vec<_>=(0..memwire::RAM_D).map(|i|ram_aux.iter().find(|(c,_)|*c==memwire::AUX_OH_RAMW+i as u32).unwrap().1.clone()).collect();
    let sources=crate::virtual_queue::Sources {witness:&sys.w_rows,regs:&w_mem.regs,ram:&w_mem.ram,
        ram_words:&words,fetch_addresses:&fetch_addresses,fetch_support:&ohf_sup,rom:&rom_bits,
        inc_state:&inc_state,write_address_components:&write_components,
        shift_source:&src_words,shift_output:&shift_outs,shift_lanes:&lanes};
    let (queue,discharged)=crate::virtual_queue::prove(&mut ts,&queue_params,&sources,
        queue_inputs(&layout,&vs_claims,&stage_claims)?)?;
    let (terminal,qrom,qram)=crate::pcs::virtual_boundary::split(discharged.terminal)?;
    let mut rom_claims=rom_claims;rom_claims.extend(qrom);
    let queue_bytes=queue.to_bytes();
    tmark("virtual_queue");rmark("virtual_queue");
'''
code=code[:start]+queue+code[start:]
code=code.replace('    let iota_f: Vec<(Vec<F256>, F256)> = asm.iota.iter()', '    let mut iota_f: Vec<(Vec<F256>, F256)> = asm.iota.iter()',1)
code=code.replace('    let total = crate::pcs::total::open(prepared, &vs_claims, &stage_claims,',
'''    iota_f.extend(qram);
    let total = crate::pcs::virtual_boundary::open(prepared,sys.a_rom,sys.log_t,&extra_lens,&terminal,''',1)
code=code.replace('    let mosaic = crate::pcs::total::to_bytes(&total, sys.a_rom, sys.log_t,\n        &extra_lens, rom_log - 7, ram0_log - 7)?;',
'''    let shapes=crate::pcs::virtual_boundary::shapes(sys.a_rom,sys.log_t,&extra_lens,rom_log-7,ram0_log-7)?;
    let mosaic=crate::pcs::total::to_bytes_with_shapes(&total,&shapes,rom_log-7,ram0_log-7)?;''')
code=code.replace('shout_section: shout_stage_to_bytes(&shout_proof),','shout_section: pack_shout_queue(&shout_stage_to_bytes(&shout_proof),&queue_bytes),',1)
code=code.replace('    let shout_proof = shout_stage_from_bytes(&p.shout_section)?;',
'''    let(shout_bytes,queue_bytes)=unpack_shout_queue(&p.shout_section)?;
    let shout_proof = shout_stage_from_bytes(shout_bytes)?;''',1)
needle='    // PCS over segments + aux.'
start=code.index(needle)
queue='''    let queue=crate::virtual_queue::QueueProof::from_bytes(queue_bytes)?;
    let qp=crate::virtual_queue::Parameters {layout:&layout,entry:vk.entry_micro_pc,log_words};
    let discharged=crate::virtual_queue::verify(&mut ts,&qp,queue_inputs(&layout,&claims,&stage_claims)?,&queue)?;
    let(terminal,qrom,qram)=crate::pcs::virtual_boundary::split(discharged.terminal)?;
    let mut rom_claims=rom_claims;rom_claims.extend(qrom);
'''
code=code[:start]+queue+code[start:]
# The second iota construction belongs to the verifier.
code=code.replace('    let iota_f: Vec<(Vec<F256>, F256)> = asm.iota.iter()', '    let mut iota_f: Vec<(Vec<F256>, F256)> = asm.iota.iter()',1)
code=code.replace('    let total = crate::pcs::total::from_bytes(&p.mosaic_section, a_rom, log_t,\n        &extra, rom_params_log, ram0_params_log)?;\n    crate::pcs::total::verify(a_rom, log_t, &extra, &claims, &stage_claims,',
'''    iota_f.extend(qram);
    let shapes=crate::pcs::virtual_boundary::shapes(a_rom,log_t,&extra,rom_params_log,ram0_params_log)?;
    let total=crate::pcs::total::from_bytes_with_shapes(&p.mosaic_section,&shapes,rom_params_log,ram0_params_log)?;
    crate::pcs::virtual_boundary::verify(a_rom, log_t, &extra, &terminal,''')
helpers='''
fn queue_inputs(layout:&marith::layout::Layout,vs:&[mpoly::VirtualClaim],stages:&[(u32,Vec<F256>,F256)])
 ->Result<Vec<crate::virtual_discharge::LocatedClaim>,String>{
    let mut out=crate::virtual_queue::inputs_from_vs(layout,vs)?;
    for(code,point,value)in stages{
        let poly=if *code<100{mpoly::PolyId::Segment(*code)}else{mpoly::PolyId::Aux(*code)};
        out.push(crate::virtual_queue::locate_component(layout,mpoly::VirtualClaim{poly,point:point.clone(),value:*value})?);
    }Ok(out)
}
fn pack_shout_queue(shout:&[u8],queue:&[u8])->Vec<u8>{
    let mut out=b"SHVQ0001".to_vec();put_u32(&mut out,shout.len()as u32);out.extend_from_slice(shout);
    put_u32(&mut out,queue.len()as u32);out.extend_from_slice(queue);out
}
fn unpack_shout_queue(bytes:&[u8])->Result<(&[u8],&[u8]),String>{
    let mut r=SectionReader::new(bytes);
    if r.take(8).map_err(|e|e.to_string())?!=b"SHVQ0001"{return Err("uncommitted virtual section version".into());}
    let shout=r.byte_blob().map_err(|e|e.to_string())?;let queue=r.byte_blob().map_err(|e|e.to_string())?;
    if !r.done(){return Err("virtual section trailing bytes".into());}Ok((shout,queue))
}
'''
p.write_text(code+helpers+tests)
print('C3 integration written ONLY in disposable validation-virtual')
