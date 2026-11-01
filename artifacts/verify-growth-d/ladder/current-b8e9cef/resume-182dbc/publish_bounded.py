#!/usr/bin/env python3
"""Admit each bounded new-page proposal once; never retry an uncertain write."""
import hashlib,json,sys
from pathlib import Path
from mcp_call import call
HERE=Path(__file__).resolve().parent
PREFIX='pages/magnetar-rust-sandbox/artifacts/verify-growth-d/ladder/current-b8e9cef/resume-182dbc/'
GROUPS={
 'publication-state': [('pages/magnetar-rust-sandbox/work/verify-growth/ladder-d-resume-182dbc-publication.md','ladder-d-resume-182dbc-publication.md',None)]+[(PREFIX+n+'.md',n,lang) for n,lang in [('publication-state.json','json'),('mcp_call.py','python'),('publish_bounded.py','python')]],
 'text': [('pages/magnetar-rust-sandbox/work/verify-growth/ladder-d-resume-182dbc.md','ladder-d-resume-182dbc.md',None)]+[(PREFIX+n+'.md',n,lang) for n,lang in [('packet-manifest.json','json'),('native-result.json','json'),('knowledge-blocker.json','json'),('final-check.log','text'),('replay.log','text'),('recheck.py','python'),('snapshot-check.py','python'),('snapshot-run_ladder.py','python'),('snapshot-jailer.c','c'),('snapshot-restore_binaries.py','python')]],
 'receipts':[(PREFIX+'final-evidence.json.gz.b64.md','final-evidence.json.gz.b64','text')],
 **{f'e20-{i}':[(PREFIX+f'e20-packet.part{i:03}.b64.md',f'e20-packet.part{i:03}.b64','text')] for i in range(3)}}

def main():
 name=sys.argv[1];items=GROUPS[name];blocks=[]
 for page,local,lang in items:
  content=(HERE/local).read_text()
  if lang is not None:content='```'+lang+'\n'+content.rstrip('\n')+'\n```\n'
  blocks.append('---FILE: '+page+'---\n'+content+'\n---END FILE---\n')
 args={'proposal':''.join(blocks),'expectedPageDigests':{p:None for p,_,_ in items}}
 assert len(json.dumps(args).encode())<400000
 out=HERE/'publication-requests';out.mkdir(exist_ok=True)
 start=out/(name+'-started.json')
 with start.open('x') as f:json.dump({'tool':'knowledge_record','pages':[p for p,_,_ in items],'argument_sha256':hashlib.sha256(json.dumps(args).encode()).hexdigest(),'proposal_bytes':len(args['proposal'].encode()),'never_repeat':'A pending receipt or transport failure does not authorize reissue; read/resolve first.'},f,indent=2)
 (out/(name+'-arguments.json')).write_text(json.dumps(args))
 try:result=call('knowledge_record',args)
 except Exception as e:
  (out/(name+'-error.json')).write_text(json.dumps({'error':type(e).__name__+': '+str(e),'outcome':'UNKNOWN; do not repeat'}));raise
 (out/(name+'-result.json')).write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({'group':name,'pages':len(items),'proposal_bytes':len(args['proposal'].encode()),'result':result}))
if __name__=='__main__':main()
