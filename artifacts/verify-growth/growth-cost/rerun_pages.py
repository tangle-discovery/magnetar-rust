"""Run from Knowledge store root; materialize fenced artifacts into a checkout.

The caller supplies a checkout of the reported worker commit as argv[2].
No programs are generated, downloaded or reconstructed from workload names.
"""
import base64,gzip,pathlib,subprocess,sys
store=pathlib.Path.cwd();repo=pathlib.Path(sys.argv[2] if len(sys.argv)>2 else 'repo').resolve()
base=store/'pages/magnetar-rust-sandbox/artifacts/verify-growth/growth-cost'
def content(p):
    s=p.read_text();return s.split('\n',1)[1].rsplit('\n```',1)[0]
if not (repo/'.git').exists():raise SystemExit('Supply a checkout of the reported worker commit as argv[2]')
out=repo/'artifacts/verify-growth/growth-cost';out.mkdir(parents=True,exist_ok=True)
for name in ['probe.rs','build_probe.sh','environment.sh','recheck.sh','shapes.rs','ledger.py']:
    (out/name).write_text(content(base/(name+'.md')))
data=out/'baseline';data.mkdir(exist_ok=True)
for name in ['vk.bin','seed.bin','program.elf']:
    (data/name).write_bytes(base64.b64decode(content(base/'baseline'/(name+'.b64.md'))))
(data/'public.json').write_text(content(base/'baseline/public.json.md'))
(data/'proof.bin').write_bytes(gzip.decompress(base64.b64decode(content(base/'baseline/proof.bin.gz.b64.md'))))
subprocess.run(['bash',str(out/'recheck.sh')],cwd=repo,check=True)
