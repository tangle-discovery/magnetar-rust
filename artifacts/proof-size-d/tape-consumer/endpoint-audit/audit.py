"""Fail-closed integration adapter. Registries are independently generated trusted input.

Passing this finite diagnostic never authenticates a prover-chosen registry or event stream.
The production verifier must supply the roots, equations, public evaluations and exact points.
"""
import copy

class Reject(ValueError): pass
def need(x, why):
    if not x: raise Reject(why)
def keyed(rows):
    out={}
    for x in rows:
        need(isinstance(x,dict) and isinstance(x.get('id'),str),'missing endpoint identity')
        need(x['id'] not in out,'duplicate/aliased occurrence')
        out[x['id']]=x
    return out
def consume_current(trusted,candidate):
    expected=keyed(trusted); got=keyed(candidate)
    need(expected.keys()==got.keys(),'missing/unregistered endpoint')
    for ident,e in expected.items():
        c=got[ident]
        need(c==e,'forged/aliased/different-point endpoint '+ident)
        need(c['root']=='W/G','unbound root')
        need(c['value']==c['source_mle'],'not equal to source table')
        need(len(c['point'])==c['g_log_len'],'wrong component geometry')
        if c['type'].endswith('leaf'): need(c['point']==[c['rho'][p] for p in c['positions']],'producer point permutation')
    return len(expected)
def consume_design(trusted,candidate):
    exp=keyed(trusted); got=keyed(candidate)
    need(exp.keys()==got.keys(),'omitted match/leaf endpoint')
    for ident,e in exp.items():
        c=got[ident]
        need(c==e,'forged/aliased/different-point DESIGN endpoint '+ident)
        if c['kind']=='affine':
            need(c.get('equation')=='match=1+rho_q+A','unbound Derived label')
            parent=got.get(c.get('parent'));need(parent is not None,'omitted A final')
            need(parent['kind']=='committed' and parent['root']=='DESIGN-required-G','unbound A parent')
            need(c['parent_point']==parent['point'],'different-point A parent')
            need(int(c['value'],16)==(1^int(c['rho_q'],16)^int(parent['value'],16)),'affine closure')
        elif c['kind']=='committed': need(c['root']=='DESIGN-required-G','unbound mask/address')
        elif c['kind']=='public': need(c['root']=='DESIGN-verifier-public-MLE','unbound public table')
        else: raise Reject('unbound Derived')
    return len(exp)
def cpu_semantics(rows,seed,output,mode='random-access',ecin_binding=True):
    need(mode=='random-access','wrong input sequentialization')
    need(ecin_binding,'masked ECIN substitution has no CPU relation')
    counter=0;read_offsets=[]
    for r in rows:
        k=r['kind'];a0=r['a0'];a1=r['a1']
        need(r['counter_before']==counter,'wrong prefix counter')
        if k==1: need(r['result']==32,'input length')
        elif k==2:
            read_offsets.append(a0)
            want=int.from_bytes(seed[a0:a0+8].ljust(8,b'\0'),'little') if a0<32 else 0
            need(r['result']==want,'random-access result')
        elif k==3:
            need(1<=a1<=8,'write length')
            need(r['tape_len']==a1 and r['tape_val']==a0,'source/len binding')
            need(output[counter:counter+a1]==a0.to_bytes(8,'little')[:a1],'sequential output')
            counter+=a1
        elif k==93: need(a0==0,'exit code')
        else: raise Reject('unknown ECALL')
        need(r['counter_after']==counter,'wrong output successor')
    need(counter==len(output),'wrong final counter')
    need(len(set(read_offsets))<len(read_offsets) and any(b<a for a,b in zip(read_offsets,read_offsets[1:])),'missing reread/backward calibration')
    return counter
def run_controls(rows):
    current=[x for x in rows if x['type'] in ('leaf','direct','c3-leaf','c3-direct')]
    design=[x for x in rows if x['type']=='design']
    cpu=[x for x in rows if x['type']=='cpu']; summary=next(x for x in rows if x['type']=='summary')
    out=bytes.fromhex(summary['output_hex']);seed=bytes(range(32))
    need(consume_current(current,copy.deepcopy(current))==len(current),'honest current')
    need(design,'missing compiled DESIGN factors')
    consume_design(design,copy.deepcopy(design));cpu_semantics(cpu,seed,out)
    outcomes=[]
    def refusal(name,fn):
        try: fn()
        except Reject as e: outcomes.append({'name':name,'reason':str(e)});return
        raise AssertionError('accepted control '+name)
    for i,e in enumerate(current):
        def changed(key,value):
            candidate=copy.deepcopy(current);candidate[i][key]=value
            consume_current(current,candidate)
        refusal(e['id']+':missing',lambda i=i:consume_current(current,current[:i]+current[i+1:]))
        refusal(e['id']+':value',lambda:changed('value',f'{int(e["value"],16)^1:064x}'))
        p=e['point'].copy();p[0]=f'{int(p[0],16)^1:064x}'
        refusal(e['id']+':point',lambda:changed('point',p))
        refusal(e['id']+':component',lambda:changed('component',e['component']+1))
        refusal(e['id']+':root',lambda:changed('root','Derived'))
        refusal(e['id']+':suffix',lambda:changed('g_suffix',e['g_suffix']^1))
    refusal('duplicate-current',lambda:consume_current(current,current+[current[0]]))
    refusal('alias-current',lambda:consume_current(current,[dict(x,id=current[0]['id']) for x in current]))
    for i,e in enumerate(design):
        refusal(e['id']+':missing',lambda i=i:consume_design(design,design[:i]+design[i+1:]))
        for key,value in [('value',f'{int(e["value"],16)^1:064x}'),('root','Derived')]:
            bad=copy.deepcopy(design);bad[i][key]=value
            refusal(e['id']+':'+key,lambda bad=bad:consume_design(design,bad))
        if e['kind']=='affine':
            for key,value in [('parent','forged-parent'),('equation','Derived'),('parent_point',[])]:
                bad=copy.deepcopy(design);bad[i][key]=value
                refusal(e['id']+':'+key,lambda bad=bad:consume_design(design,bad))
    refusal('wrong-input-sequentialization',lambda:cpu_semantics(cpu,seed,out,mode='sequential'))
    refusal('off-read-ECIN-without-CPU-binding',lambda:cpu_semantics(cpu,seed,out,ecin_binding=False))
    bad=copy.deepcopy(cpu);write=next(x for x in bad if x['kind']==3);write['counter_before']+=1
    refusal('wrong-output-sequence',lambda:cpu_semantics(bad,seed,out))
    refusal('wrong-public-output',lambda:cpu_semantics(cpu,seed,bytes([out[0]^1])+out[1:]))
    decomposition=next(x for x in rows if x['type']=='tape-decomposition')
    def consume_tape(candidate):
        need(set(candidate)==set(decomposition),'omitted Tape69 byte/len/valid endpoint')
        need(candidate==decomposition,'different-point/forged Tape69 endpoint')
        need(len(candidate['length_values'])==4 and candidate['padding_zero'] is True,'Tape69 upper/padding')
        need(len(candidate['full_point'])==len(candidate['cycle_point'])+7,'Tape128 full point')
        need(candidate['byte_point']==candidate['full_point'][:6]+candidate['full_point'][7:],'Tape byte point permutation')
    consume_tape(copy.deepcopy(decomposition))
    for key in ['byte_value','length_values','valid_value','cycle_point','padding_zero']:
        bad=copy.deepcopy(decomposition);bad.pop(key)
        refusal('virtual-Tape69-omitted-'+key,lambda bad=bad:consume_tape(bad))
    return {'scope':'current source endpoint controls plus DESIGN integration adapter; no proof of production virtual consumption','current_honest_endpoints':len(current),'design_honest_factors':len(design),'rejected':len(outcomes),'outcomes':outcomes,'full_system_knowledge':'UNKNOWN','established_bits':0,'target':120}
