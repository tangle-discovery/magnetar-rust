#!/usr/bin/env python3
"""Source-bound RAM geometry and byte conservation, using honest native proofs.

Reads actual files; a missing row/file, a failed control or a byte mismatch
fails. This is a development check and conditional degree ledger, not a
soundness/extraction certificate or a substitute for root review.
"""
from pathlib import Path
from fractions import Fraction
import hashlib,json,math,subprocess,struct,platform
R=Path(__file__).resolve().parents[2];A=R/'artifacts/ram-address-d'
NAMES=['requested_cycles','VS','registers','RAM','tape','scan','state','shift','store','shout','mosaic']
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def proof(path):
    raw=path.read_bytes();assert raw[:4]==b'MAGP';version,n,retired=struct.unpack_from('<III',raw,4);assert version==1
    offset=16;sections={};blocks={}
    for name in NAMES:
        length=struct.unpack_from('<I',raw,offset)[0];offset+=4
        data=raw[offset:offset+length];assert len(data)==length;sections[name]=length;blocks[name]=data;offset+=length
    assert offset==len(raw);assert len(raw)==16+4*len(NAMES)+sum(sections.values());assert struct.unpack('<I',blocks['requested_cycles'])[0]==4096
    return {'bytes':len(raw),'sha256':sha(path),'log_t':n,'retired':retired,'sections':sections},blocks

def main():
    checked=json.loads((A/'checked-scenarios/receipt.json').read_text());before=json.loads((A/'root-bf-scenarios/receipt.json').read_text())
    exact='2bffde58b6e330266dd2cb6ede39ae9fa2a0bef2';assert checked['source']==exact and checked['diff_sha256']==hashlib.sha256(b'').hexdigest()
    bins={n:sha(R/'target/release'/n) for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify']};assert checked['binary_sha256']==bins
    cases=[]
    for c in checked['cases']:
        assert c['qemu_match'] and c['qemu']==c['expected'];assert c['honest'];assert len(c['commands'])==3 and all(x['exit']==0 for x in c['commands'])
        assert set(c['rejections'])=={'proof','output','request','key'} and all(x['exit']!=0 for x in c['rejections'].values())
        name=c['case'];p,blocks=proof(A/'checked-scenarios'/(name+'.proof'))
        assert p['bytes']==c['proof_bytes'];assert json.loads((A/'checked-scenarios'/(name+'.json')).read_text())['output']==c['expected']
        vk=(A/'checked-scenarios'/(name+'.vk')).read_bytes();assert len(vk)==155 and vk[10]==3;r=struct.unpack_from('<I',vk,115)[0];assert 7<=r<=29
        ram=blocks['RAM'];assert struct.unpack_from('<I',ram)[0]==1;off=4;parts=[]
        for i in range(5):
            length=struct.unpack_from('<I',ram,off)[0];off+=4;assert len(ram[off:off+length])==length;parts.append(length);off+=length
        assert off==len(ram) and len(ram)==24+sum(parts)
        assert parts[1]==8+32*(4*p['log_t']+31) and parts[2]==8+32*(4*p['log_t']+30)
        assert parts[3]==parts[4]==8+32*(31*r+30)
        p.update(case=name,initial_row_log=r,vk_bytes=len(vk),bundle_blocks=dict(zip(['twist','read_source','write_source','initial_read','initial_write'],parts)),bundle_framing=24)
        b=next(x for x in before['cases'] if x['case']==name);assert b['elf_sha256']==c['elf_sha256']
        if b['honest']:
            old,_=proof(A/'root-bf-scenarios'/(name+'.proof'))
            assert old['retired']==p['retired'] and old['log_t']==p['log_t']
            p['before']=old;p['section_delta']={k:p['sections'][k]-old['sections'][k] for k in NAMES};p['delta_bytes']=p['bytes']-old['bytes'];assert sum(p['section_delta'].values())==p['delta_bytes']
        else:p['before_status']='honest baseline rejects this ABI-valid scenario'
        cases.append(p)
    assert {c['case'] for c in cases}=={'distinct-quarters','stack-versus-low','top-word-widths','sparse-initial-zero-bss-high'}
    ref=json.loads((A/'checked-reference/receipt.json').read_text());assert ref['source']==exact and len(ref['rows'])==48 and all(x['qemu_match'] and x['qemu_output']==x['model_output'] and x['native_model']['exit']==0 for x in ref['rows'])
    assert all(ref['binary_sha256'][k]==v for k,v in bins.items());assert len(ref['faults'])==2 and all(x['native']['exit']!=0 and x['prover']['exit']!=0 for x in ref['faults'])
    gates=json.loads((A/'checked-native-gates/gates-receipt.json').read_text());assert gates['source_commit']==exact and gates['development_controls_pass'];assert len(gates['commands'])==4 and all(c['exit']==0 for c in gates['commands'])
    for name,value in bins.items():assert gates['hashes']['target/release/'+name]==value
    test=(A/'final-workspace-tests.log').read_text();assert 'FAILED' not in test and 'error: test failed' not in test
    results=[x for x in test.splitlines() if x.startswith('test result:')];assert results and all('test result: ok.' in x for x in results)
    count=sum(int(x.split()[3]) for x in results)
    layout=[]
    for line in (A/'checked-layout-native.jsonl').read_text().splitlines():
        if line.startswith('{'):layout.append(json.loads(line))
    env=next(x for x in layout if x['kind']=='envelope');assert env['query_budget_rejections']==0 and env['max_joint_partial_levels']==6 and env['queries']==149 and env['log_inv_rate']==3
    Q=1<<256;n=24;r=29
    main_before=4*(4*27+5*n)+2*(4*27+4*n)+6*4*n+6*(9+2*n)
    main_after=4*(5*32+6*n)+2*(5*32+5*n)+8*4*n+8*(8+2*n)
    old_num=main_before+6*n+2;new_num=main_after+16*n+4+60*r
    error_old=Fraction(old_num,Q)+Fraction(162,Q-2);error_new=Fraction(new_num,Q)+Fraction(192,Q-2);delta=error_new-error_old
    query=Fraction(6*9**149,16**149);assert query<Fraction(1,1<<120)
    public_gaps=[{'guest':x['guest'],'retired':x['model_cycles'],'status':x['proof_gate']} for x in ref['rows'] if x.get('proof_gate','').startswith('OPEN')]
    cost=json.loads((A/'cost-probe/receipt.json').read_text());assert cost['rows'][1]['binary_sha256']==bins['magnetar-prove'];assert all(x['exit']==0 for x in cost['rows'])
    assert cost['rows'][0]['proof_sha256']==next(x['before']['sha256'] for x in cases if 'before' in x)
    assert cost['rows'][1]['proof_sha256']==next(x['sha256'] for x in cases if 'before' in x)
    source_files=subprocess.check_output(['git','diff','--name-only','bf01850d',exact,'--','crates','guests','scripts/check-current-binding.rs'],cwd=R,text=True).splitlines()
    summary={'source_commit':exact,'base_commit':before['source'],'established_bits':0,'target_bits':120,'binary_sha256':bins,'source_file_sha256':{f:sha(R/f) for f in source_files},'scenarios':cases,'workspace_tests_passed':count,'workspace_test_groups':len(results),'native_controls_pass':True,'reference_rows':48,'reference_guests':16,'native_guest_proofs_passed':sum(x.get('proof_gate')=='PASS' for x in ref['rows']),'open_guest_gates':public_gaps,'native_outside32_rejections':2,'envelope':env,'ram_component_error':{'scope':'conditional source-degree union only; excludes shared PCS/VS/field/hash/extraction/Fiat-Shamir obligations','Q':str(Q),'max_log_t':n,'max_initial_row_log':r,'main_twist_degree_before':main_before,'main_twist_degree_after':main_after,'before_over_Q':old_num,'before_over_Q_minus_2':162,'after_over_Q':new_num,'after_over_Q_minus_2':192,'delta_over_Q':new_num-old_num,'delta_over_Q_minus_2':30,'after_exact_numerator':str(error_new.numerator),'after_exact_denominator':str(error_new.denominator),'delta_exact_numerator':str(delta.numerator),'delta_exact_denominator':str(delta.denominator),'conditional_bits':-math.log2(float(error_new)),'new_port_degree':3,'new_initial_degree':30,'ram0_bit_domain_log':'r+7','ram0_packed_log':'r','ram0_ring_switch_rounds':'r-1 (F256 packs256 bits)','RAM0_batch_plus_ring_switch_degree_sum':'2(r+7)+2(r-1)=4r+12; independent-weight batching count unchanged','additional_RAM0_batch_plus_ring_switch_degree_vs_dense':'4*(r-log_dense_words+1); joint PCS terminal schedule remains root-reviewed'},'query_error_exact':{'numerator':str(query.numerator),'denominator':str(query.denominator),'bits':-math.log2(float(query))},'initializer_resources':{'minimum_rows':128,'minimum_packed_bytes':2048,'minimum_bit_table_bytes':16384,'minimum_factor_bytes':30*128*32,'factor_bytes_per_row':960,'worst_full_32bit_nonzero_image_factor_GiB':30*32*(1<<29)/(1<<30),'qualification':'Measured high-sparse cases only. Dense/all-nonzero extreme resource use is not validated; no address-span rejection or allocation is used.'},'matched_cost_diagnostic':cost,'receipt_sha256':{str(p.relative_to(A)):sha(p) for p in [A/'checked-scenarios/receipt.json',A/'root-bf-scenarios/receipt.json',A/'checked-reference/receipt.json',A/'checked-native-gates/gates-receipt.json',A/'final-workspace-tests.log',A/'checked-layout-native.jsonl',A/'checked-geometry-native.jsonl']}}
    clean_path=A/'clean-native-receipt.json'
    if clean_path.exists():
        clean=json.loads(clean_path.read_text());assert clean['source']==exact and clean['build_exit']==0 and len(clean['verification'])==5
        summary['clean_checkout_validation']=clean
    summary['hardware']={'host':platform.node(),'platform':platform.platform(),'cpu':subprocess.check_output(['lscpu'],text=True),'rustc':subprocess.check_output(['rustc','-Vv'],text=True),'cgroup':{n:Path('/sys/fs/cgroup',n).read_text().strip() for n in ['cpu.max','memory.max','cpuset.cpus.effective']}}
    summary['provenance']={'sandbox':'sandbox-42b839020e3e','harness':'codex','assigned_model':'gpt-6.1-sol','assigned_effort':'xhigh','assigned_credential_source':'subscription','effective_backend_attestation':'unavailable','own_profile_cli_exit':0,'children':0,'canonical_skill_sha256':{n:sha(R.parent/'.codex/skills'/n/'SKILL.md') for n in ['research-director','be-ambitious','profile-authoring']},'skill_run_log':'command unavailable'}
    (A/'checked-summary.json').write_text(json.dumps(summary,indent=2)+'\n');print('RAM_ADDRESS_CHECKED_PASS tests='+str(count)+' reference_rows=48 honest_RAM_cases=4 controls=PASS; full_system_established_bits=0 target_bits=120')
if __name__=='__main__':main()
