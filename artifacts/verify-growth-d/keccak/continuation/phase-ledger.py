#!/usr/bin/env python3
"""Audit generated phase lengths; native ELF retirement remains authoritative."""
import hashlib,json,pathlib,runpy,sys
D=pathlib.Path(__file__).resolve().parent;path=D/'gen-final.py';events=[];starts={}
def trace(frame,event,arg):
 if frame.f_code.co_filename!=str(path) or frame.f_code.co_name not in ['round0','chi','iota']:return
 name=frame.f_code.co_name;sim=frame.f_globals.get('sim');lines=frame.f_globals.get('lines')
 if sim is None:return
 if event=='call':starts[id(frame)]=(len(lines),sim.ops)
 elif event=='return':
  before,ops=starts.pop(id(frame));events.append({'phase':name,'round':frame.f_locals.get('rnd',frame.f_globals.get('rnd',0)),'source_start':before,'source_end':len(lines),'logical_instructions':sim.ops-ops})
sys.setprofile(trace);g=runpy.run_path(str(path));sys.setprofile(None)
assert all(x['logical_instructions']==55 for x in events if x['phase']=='chi')
r={'scope':'Counts of generated assembly pseudo-instructions; li expands during assembly. Native final count4759 is authoritative. No universal lower bound.','generator_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'events':events,'logical_total':g['sim'].ops,'native_total':4759,'li_expansion_extra':4759-g['sim'].ops,'full_round_theta_rho':{'parity_xor':20,'parity_spill_store_load':2,'five_theta_rotates_and_xor':20,'lane_theta_xor':25,'rho_rotates':72,'total':139},'full_round_chi':55,'conventional_phase_model_floor_without_spills_or_iota':192,'universal4096_feasibility':'UNKNOWN'}
(D/'phase-ledger.json').write_text(json.dumps(r,indent=2)+'\n');print('PHASE_LEDGER_PASS native=4759 logical='+str(g['sim'].ops)+' chi=55 theta_rho=139 universal4096=UNKNOWN')
