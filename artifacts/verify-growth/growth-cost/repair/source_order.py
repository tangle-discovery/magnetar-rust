#!/usr/bin/env python3
"""Author-side source certificate. Independent Route A review remains required."""
import hashlib,json,pathlib,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[4];OUT=pathlib.Path(__file__).resolve().parent
source='3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d'
manifest=json.loads((OUT/'source-manifest.json').read_text());cert={'source':source,'independent':False,'checks':[]}
def get(path):
 b=(ROOT/path).read_bytes();assert hashlib.sha256(b).hexdigest()==manifest['source_sha256'][path],path
 return b.decode()
def order(text,needles,path,label):
 pos=-1;lines=[]
 for needle in needles:
  pos=text.index(needle,pos+1);lines.append(text[:pos].count('\n')+1)
 cert['checks'].append({'path':path,'label':label,'snippets':needles,'relative_lines':lines})
for crate in ['msumcheck','mspartan']:
 path=f'crates/{crate}/src/lib.rs';text=get(path)
 assert 'fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]);' in text
 assert 'mhash::Transcript::absorb_bytes(self, dom, bytes)' in text
 if crate=='msumcheck':
  fn=text[text.index('    pub fn round_with'):text.index('    pub fn verify_sum')]
  order(fn,['self.verify_sum(round_poly, max_deg)?','absorb_round(','ts.challenge_field256(dom)','self.fold(round_poly, r)'],path,'generic verifier absorption before challenge')
  fn=text[text.index('pub fn prove('):text.index('pub fn verify(')]
  order(fn,['b.round_polynomial()','absorb_round(','ts.challenge_field256(dom)'],path,'generic prover absorption before challenge')
 else:
  assert 'self.inner.absorb_bytes(dom, bytes)' in text
for file,tag in [('r1cs.rs','SPARTAN'),('simd.rs','SIMD')]:
 path='crates/mspartan/src/'+file;text=get(path);split=text.index('    pub fn verify')
 for label,fn in [('prover',text[:split]),('verifier',text[split:])]:
  order(fn,['b"spartan-outer-terminal-v1"',f'ts.challenge_field256(dom::{tag}_R)'],path,label+' triple before r')
  assert 'b"spartan-inner-terminal-v1"' in fn
path='crates/mspartan/src/virtual.rs';text=get(path);split=text.index('pub fn virtual_spartan_verify')
for label,fn in [('prover',text[text.index('pub fn virtual_spartan_prove'):split]),('verifier',text[split:])]:
 order(fn,['absorb_outer_pair(', 'ts.challenge_field256(dom::VS_RINST)'],path,label+' dual frames before shared draw')
 order(fn,['absorb_outer_pair(', 'ts.challenge_field256(dom::VS_RROW_BIN)','ts.challenge_field256(dom::VS_RROW_FLD)'],path,label+' dual frames before row draws')
 order(fn,['absorb_outer_terminal(', 'ts.challenge_field256(dom::VS_ALPHA)'],path,label+' six terminals before alpha')
 order(fn,['absorb_inner_terminal(', 'Ok('],path,label+' witness and segment claims before return')
path='crates/msumcheck/src/compact.rs';text=get(path);fn=text[text.index('pub fn prove_compact_hinted'):text.index('/// [RS-0] value-wise')]
order(fn,['let rp = vandermonde_pub(&evals)','crate::absorb_round(ts, dom, num_vars, r, dr, &rp)','ts.challenge_field256(dom)'],path,'compact scheduled frame before draw')
cert['source_files_sha256']=manifest['source_sha256'];(OUT/'source-order.json').write_text(json.dumps(cert,indent=2)+'\n')
print('FS_SOURCE_ORDER_CERTIFICATE_PASS author_side=true independent_verdict=UNKNOWN checks='+str(len(cert['checks'])))
