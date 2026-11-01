#!/usr/bin/env python3
"""Package this worker's checked evidence as namespaced, one-fence code pages."""
import base64,hashlib,json,subprocess,zlib
from pathlib import Path

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
BASE='3beff8ef0b8d29ba2d2b2c958db50aa2d28d4312'
PREFIX='pages/magnetar-rust-sandbox/artifacts/verify-growth/budget-interfaces-j/'
MAIN='pages/magnetar-rust-sandbox/work/verify-growth/budget-interfaces-j.md'
dest=HERE/'publication';dest.mkdir(exist_ok=True)
pages={}
def code(path,text,lang='text'):pages[PREFIX+path+'.md']='````'+lang+'\n'+text+'\n````\n'
def digest(b):return hashlib.sha256(b).hexdigest()
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT,text=True).strip()

d=json.loads((HERE/'checked/receipt.json').read_text())
assert len(d['cases'])==74 and git('rev-parse','refs/remotes/origin/root-main')==BASE
for path,sha in d['source_hashes'].items():
    assert digest(subprocess.check_output(['git','show',BASE+':'+path],cwd=ROOT))==sha,path
    assert digest((ROOT/path).read_bytes())==sha,path
    code('code/'+path,(ROOT/path).read_text(),'rust')
for path in ['check-api.rs','legacy-audit.rs','run-matrix.py','check-receipt.py','prepare-publication.py']:
    code(path,(HERE/path).read_text(),'rust' if path.endswith('.rs') else 'python')
for path in ['build.log','selfcheck.log','binding-driver.log','matrix-checked-driver.log','receipt-checked.log','matrix-driver.log','matrix-v2-driver.log','matrix-v3-driver.log','matrix-final-driver.log']:
    code(path,(HERE/path).read_text())
mapping={}
for folder in ['checked','binding']:
    for f in sorted((HERE/folder).iterdir()):
        if not f.is_file() or f.name in ['check-api','check-binding']:continue
        name=str(f.relative_to(HERE));raw=f.read_bytes();sha=digest(raw)
        if f.suffix in ['.json','.log']:
            code(name,raw.decode(),'json' if f.suffix=='.json' else 'text');page=PREFIX+name+'.md';encoding='utf8-one-fence'
        else:
            page=PREFIX+'bytes/'+sha+'.zlib.b64.md';encoding='base64(zlib(bytes))'
            pages[page]='````text\n'+base64.b64encode(zlib.compress(raw,9)).decode()+'\n````\n'
        mapping[name]=dict(sha256=sha,bytes=len(raw),page=page,encoding=encoding)
code('artifact-map.json',json.dumps(mapping,indent=2),'json')
header=['id','engine','interface','requested_N','encoded_N','retired','active_virtual','unpadded_virtual','padded','exit','rejection_stage']
table='# Executed public interface truth table\n\nAll 74 rows were executed. API exit is the Result convention (Ok=0, Err=1); the API process itself exits 0 after asserting every expected result. Native CLI exit is the actual process status. A dash means no encoded field or no execution; a null external N means this API has no N parameter. Virtual counts on verifier rows are the independently executed fixture trace, not verifier execution. Historical C3 virtual counts remain unknown. Unpadded counts include the one halted row when present.\n\n|'+ '|'.join(header)+'|\n|'+ '|'.join(['---']*len(header))+'|\n'
for r in d['cases']:table+='|'+'|'.join('—' if r.get(k) is None else str(r.get(k,'—')) for k in header)+'|\n'
table+='\nExact messages and argv indices are in [checked receipt](checked/receipt.json.md); each command log is linked through the [artifact map](artifact-map.json.md).\n'
pages[PREFIX+'truth-table.md']=table
prov=dict(root_base=BASE,last_root_fetch=BASE,harness_commit=d['source_commit'],worker='magnetar-rust-sandbox-20261031j:s2:s5',sandbox='sandbox-b1ce8333a218',branch=git('branch','--show-current'),hostname=d['hardware']['uname']['node'],profile=json.loads(Path('/home/agent/inputs/profile-examples/codex.json').read_text())['model'],canonical_skills={p.parent.name:digest(p.read_bytes()) for p in Path('/home/agent/skills').glob('*/SKILL.md') if p.parent.name in ['be-ambitious','research-director','profile-authoring']},mounted_inputs={p:digest((Path('/home/agent/inputs')/p).read_bytes()) for p in ['commission.md','previous.md','claims.json','repository.md','director-plan.md']},gates={'release_build':{'exit':0,'argv':['cargo','build','--release','--offline','--locked'],'log':'build.log'},'selfcheck':{'exit':0,'argv':['bash','scripts/selfcheck.sh'],'result':'PASS=14 FAIL=0 SKIP=0'},'current_binding':{'exit':0,'argv':['python3','scripts/check-current-binding.py','--out','artifacts/verify-growth/budget-interfaces-j/binding','--seed',bytes(range(32)).hex()],'result':'NATIVE_CURRENT_BINDING_PASS'},'matrix':{'exit':0,'argv':['python3','artifacts/verify-growth/budget-interfaces-j/run-matrix.py','--out','artifacts/verify-growth/budget-interfaces-j/checked'],'cases':74,'native_commands':27},'certificate':{'exit':0,'argv':['python3','artifacts/verify-growth/budget-interfaces-j/check-receipt.py','artifacts/verify-growth/budget-interfaces-j/checked/receipt.json'],'degraded_receipts_rejected':4}},environment={'PATH_prefix':['/nix/store/sk6q51mp2b04g21rdl00vfqcfwb7apip-rust-minimal-1.99.1/bin','/nix/store/dy6j7267wrgjlr2z748sbx83zj16vs3c-gcc-wrapper-15.3.0/bin'],'RUSTC_WRAPPER':'unset','MAGNETAR_THREADS':'4','RAYON_NUM_THREADS':'4','MAGNETAR_VERIFY_REPEAT':'unset'},hardware=d['hardware'],versions=d['versions'],shared_production_source_changes=git('diff','--name-only',BASE,'--','crates'),source_hashes=d['source_hashes'],binary_hashes=d['binary_hashes'],harness_hashes={f:digest((HERE/f).read_bytes()) for f in ['check-api.rs','run-matrix.py','check-receipt.py','legacy-audit.rs']},commits=git('log','--format=%H %s',BASE+'..HEAD').splitlines(),publication='Knowledge variant pages only; configured refs/disco branch; root retains theorem and full ledger')
code('provenance.json',json.dumps(prov,indent=2),'json')
extract="def read(p):\n t=Path(p).read_text(); return t.split('\\n',1)[1].rsplit('\\n````',1)[0]\n"
rerun=['python3','-c',"from pathlib import Path; import json\n"+extract+"scope={'__name__':'certificate'}; exec(read('"+PREFIX+"check-receipt.py.md'),scope); scope['check'](json.loads(read('"+PREFIX+"checked/receipt.json.md'))); print('BOUNDED_RECEIPT_CERTIFICATE_PASS 74 cases')"]
artifacts=[PREFIX+p for p in ['check-api.rs.md','run-matrix.py.md','check-receipt.py.md','legacy-audit.rs.md','checked/receipt.json.md','provenance.json.md','artifact-map.json.md','truth-table.md']]
front='---\nkind: result\nevidence_artifacts: '+json.dumps(artifacts)+'\nrerun_command: '+json.dumps(rerun)+'\nrerun_expect: "BOUNDED_RECEIPT_CERTIFICATE_PASS 74 cases"\n---\n'
body='''# Exact requested cycles across public interfaces

The bounded audit passed 74 executed cases and found no budget defect on the fetched root main. Keep the repaired implementation and scope external-budget claims to the APIs that accept the caller’s N. The separate receipt checker passed and rejected four degraded receipts. Full selfcheck passed `PASS=14 FAIL=0 SKIP=0`; native current-binding passed.

External-budget assurance: scoped to interfaces that consume and check the caller-requested N.

`verify_c3_for_cycles(..., N)` checks exact equality with the encoded request and verifies the transcript. `verify_c3(...)` accepts no external N: it verifies the encoded statement. For the honest proof encoding 9, the latter accepts while the former rejects caller N=8. This is the intended contract of the two wrappers, not evidence of external-budget enforcement by the encoded-only wrapper. Neither full verifier accepts the tested coordinated encoded request 9→10 mutation.

Source is **3beff8ef0b8d29ba2d2b2c958db50aa2d28d4312**, fetched at registration and rechecked at 00:09 UTC on 2026-11-01. The final executed harness commit is **HARNESS_COMMIT**. All ten audited production source hashes equal that root commit; no production or c3.rs file changed. [Full provenance](../../artifacts/verify-growth/budget-interfaces-j/provenance.json.md) records commits, source/binary hashes, inputs, argv, tools and hardware.

## Source-call map

Links are immutable variant snapshots at that source, with full hashes in the provenance.

|Public entry|External N contract and call path|Coverage|
|---|---|---|
|Native prove|[CLI](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/bin/magnetar-prove.rs.md) parses u32, rejects zero, uses active Scheme::Construction3 → prove_c3 → verify_c3_for_cycles before writing|Executed|
|Native verify|[CLI](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/bin/magnetar-verify.rs.md) parses u32 and selects [Scheme::for_vk](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/engine.rs.md) by flags bit 0; flags=1 calls C3 budgeted wrapper, flags=0 calls Audit verify|Both engines executed|
|C3 prove and records entry|[c3.rs:591,613](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/c3.rs.md): run_guest_with_end or caller records → CycleBudget → retired check; requested N serialized in first four-byte section and bound before challenges at bind_c3_statement:62|Honest 7,9,u32::MAX; overrun6; records overrun6 and valid9; zero/u64 overflow on ordinary entry executed|
|C3 verify_c3_for_cycles|c3.rs:1295 → CycleBudget::new → shared verify_c3_inner(Some) → exact request/retired checks → bind_c3_statement → same protocol verifier|Executed|
|C3 verify_c3|c3.rs:1289 → shared verify_c3_inner(None); c3_from_bytes checks positive encoded request and retired≤encoded request; transcript uses encoded N|Executed; external N unavailable|
|Audit prove / verify|[audit.rs:316,524](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/audit.rs.md): [CycleBudget](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/budget.rs.md), execution ceiling, exact request section/equality and requested-cycles-v2 Fiat–Shamir index replay|Both public APIs and native verifier executed|
|Guest execution wrappers|[protocol3.rs:27,39,52](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/protocol3.rs.md): run_guest / with_end / from_pc → shared strict micro runner, independent 2^24 virtual cap, padding to next power of two with minimum8|All three at6,7,9 executed|
|Relation builders and lower VM APIs|build_dual/build_vs delegate to run_guest; with_records builders and verify_vs expose partial relations. Lower [micro](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mvm/src/micro.rs.md) APIs include virtual-count interfaces. They are not complete external-budget verification entry points|Source-traced; no separate full-proof assurance claimed|
|Wire readers|[wire.rs:257](../../artifacts/verify-growth/budget-interfaces-j/code/crates/mprove/src/wire.rs.md): common MAGP/version1/header reader is structural; it does not check an external request or verify a proof|Legacy headers decode; full-verifier results below|

## Executed native/API truth table

The fixture retires seven RV64I instructions and emits `2a00000000000000`. Independent architectural execution and raw micro traces count seven active virtual rows plus one halted row; rejected N=6 has six rows and six retirements. Requested N=7,9 and 4294967295 all produce eight padded rows. The independent virtual cap remains 2^24; these short runs do not test cap exhaustion.

|Interface / engine|Caller N|Encoded N|Retired|Unpadded virtual|Padded|Exit|Stage|
|---|---|---|---|---|---|---|---|
|Native prove / C3|6|—|6|6|—|1|Execution ceiling, no proof emitted|
|Native prove and verify / C3|7,9,4294967295|same|7|8|8|0|Accept each exact request|
|Public prove and verify / Audit|7,9,4294967295|same|7|8|8|0|Accept each exact request|
|Native verify / Audit|7,9,4294967295|same|7|8|8|0|flags=0 dispatch accepts|
|Budgeted verify / both|8|9|7|8|8|1|Exact request mismatch|
|Encoded-only C3 verify|unavailable|9|7|8|8|0|Accept encoded statement|
|C3 changed field plus matching API/CLI flag|10|10|7|8|8|1|Cryptographic VS RoundSumMismatch|
|Audit changed field plus matching API/CLI flag|10|10|7|8|8|1|Transcript-derived index replay|
|Native prove / C3 and native verify / both|−1,4294967296|—|—|—|—|2|Argument parser only|
|Native prove / C3 and native verify / both|0|—|—|—|—|1|Positive-budget guard|
|Public C3 prove/budgeted verify|4294967296,u64::MAX|—|—|—|—|Err|Typed u32 range guard|

The [complete 74-row table](../../artifacts/verify-growth/budget-interfaces-j/truth-table.md) names each executed API and CLI case. API exits in that table use Ok=0/Err=1; CLI exits are actual process statuses. Parser, wire, budget and cryptographic rejection stages stay separate. Exact messages, all27 native command argv and SHA-256 identities are in the [checked receipt](../../artifacts/verify-growth/budget-interfaces-j/checked/receipt.json.md). Preserved gates: [release build](../../artifacts/verify-growth/budget-interfaces-j/build.log.md), [complete selfcheck](../../artifacts/verify-growth/budget-interfaces-j/selfcheck.log.md), and [current-binding controls](../../artifacts/verify-growth/budget-interfaces-j/binding-driver.log.md).

## Legacy compatibility

Current flags=0 Audit keys still select Audit in the native verifier. Current Audit proofs at exact N accept. An authentic old Audit proof is generated and accepted by frozen `9d14b0f` Audit code linked to the same hash/wire/interpreter crates; current Audit API and native verification reject it at request-field comparison. The old root’s first four bytes are read as a request (3759100796 in this fixture), not the old floor request8. That rejection is not credited as cryptographic binding.

The unmodified historical C3 proof/key/public from source `948144a2d4f84455742c330318a9c770932569dc` passes the common version1 header reader. Current c3_from_bytes, both public C3 verifier wrappers and native verification reject its first section because it lacks the new four-byte budget section. This is wire-level rejection, not a transcript rejection. Existing keys and common header framing survive; former floor-semantics proofs require regeneration. No legacy-proof acceptance promise follows from keeping wire version1.

## Method, rerun and boundary

Field: zero-knowledge proof engineering. Hypothesis: every external-budget entry preserves exact N while the encoded-only wrapper checks its own statement. Rival: a public engine path substitutes geometry for N. The decisive method uses source tracing, linked public Rust APIs, independent architectural/raw micro counting, native dispatch and coordinated mutations. The outside development pass line is honest acceptance, exact-overrun rejection before proof emission, changed external N rejection, and cryptographic rejection after coordinated field/flag changes. These bounded cases passed. The independent receipt checker rejects missing rows, altered outcomes, absent source hashes and missing native commands.

Native rerun, from the repository at this worker ref, with a fresh output directory:

```sh
RUSTC_WRAPPER= cargo build --release --offline --locked
MAGNETAR_THREADS=4 RAYON_NUM_THREADS=4 bash scripts/selfcheck.sh
MAGNETAR_THREADS=4 RAYON_NUM_THREADS=4 python3 artifacts/verify-growth/budget-interfaces-j/run-matrix.py --out artifacts/verify-growth/budget-interfaces-j/rerun
python3 artifacts/verify-growth/budget-interfaces-j/check-receipt.py artifacts/verify-growth/budget-interfaces-j/rerun/receipt.json
```

Expected: `BOUNDED_PUBLIC_INTERFACE_MATRIX_PASS 74 cases 27 native commands` and `INDEPENDENT_RECEIPT_CHECK_PASS 74 cases; 4 degraded receipts rejected`. The frontmatter argv rechecks the published receipt certificate from the Knowledge store root; it does not rerun native cryptography. [Harness](../../artifacts/verify-growth/budget-interfaces-j/check-api.rs.md), [driver](../../artifacts/verify-growth/budget-interfaces-j/run-matrix.py.md), [independent checker](../../artifacts/verify-growth/budget-interfaces-j/check-receipt.py.md), [frozen legacy source](../../artifacts/verify-growth/budget-interfaces-j/legacy-audit.rs.md), and [artifact byte map](../../artifacts/verify-growth/budget-interfaces-j/artifact-map.json.md) accompany this result. Code pages contain exactly one fenced file. Byte pages hold base64(zlib(original bytes)) with decoded SHA-256 and length in the map; every mapped byte was locally decoded and checked.

Actual machine: AMD EPYC-Genoa, Linux6.8.0-147-generic x86_64, cpuset0–11, eight-core quota,16GiB memory cap, rustc/cargo1.99.1. This is not a performance comparison. Build, selfcheck and current-binding logs are linked in provenance; selfcheck’s short halted guest does not establish true-trace growth. Native verification used a directory without the program, not an OS-enforced read-denial jail.

Worker `magnetar-rust-sandbox-20261031j:s2:s5`, sandbox `sandbox-b1ce8333a218`, configured branch `runs/magnetar-rust-sandbox-20261031j/sandbox-b1ce8333a218`; Codex/OpenAI/gpt-6.1-sol/xhigh/subscription unchanged. Three canonical skill digests match the mounts. Canonical inputs and both prior strict-worker pages were read. Initial path-shaped Knowledge reads were corrected to page IDs; a later shared writer-lock failure recovered once through report_blocked. Local build needed the installed Nix Rust/GCC paths and RUSTC_WRAPPER unset. The first fixture assertion omitted the emitted halted row; its [failed log](../../artifacts/verify-growth/budget-interfaces-j/matrix-driver.log.md) is retained. All credited cases use the corrected committed harness.

No prior tiny/loop/SLL case is counted as new coverage; no Geth/Jolt or growth/guest-fit job was duplicated. No tuning or production repair was attempted. An audit pass is not full scientific acceptance. The complete soundness theorem, required regime gaps, full claim ledger and integration remain root-owned.
'''.replace('HARNESS_COMMIT',d['source_commit'])
pages[MAIN]=front+body
work=ROOT/'work/verify-growth/budget-interfaces-j.md';work.parent.mkdir(parents=True,exist_ok=True);work.write_text(front+body)
for name,text in pages.items():
    p=dest/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
# Decode every binary receipt payload now, rather than trusting packaging.
for name,r in mapping.items():
    text=pages[r['page']];payload=text.split('\n',1)[1].rsplit('\n````',1)[0]
    raw=zlib.decompress(base64.b64decode(payload)) if r['encoding'].startswith('base64') else payload.encode()
    assert len(raw)==r['bytes'] and digest(raw)==r['sha256']
(HERE/'provenance.json').write_text(json.dumps(prov,indent=2)+'\n')
(HERE/'artifact-map.json').write_text(json.dumps(mapping,indent=2)+'\n')
(HERE/'truth-table.md').write_text(table)
(dest/'proposal.txt').write_text(''.join('---FILE: '+p+'---\n'+text+'---END FILE---\n' for p,text in pages.items()))
(dest/'manifest.json').write_text(json.dumps({'pages':list(pages),'rerun':rerun,'main':MAIN},indent=2)+'\n')
print('PUBLICATION_PACKAGE_PASS',len(pages),'pages',len(mapping),'decoded artifacts')
