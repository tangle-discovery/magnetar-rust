#!/usr/bin/env python3
"""Audit published run-j evidence. Reads retained bytes; never proves a workload.

Uses the inherited raw parser after a fresh native decode/verification. This is
independent execution, not a new parser implementation or security theorem.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PRODUCER = '9a12003a149c16b07badc60b36f7f4911c13152e'
TREE = '5d4161788c3fbfeb513b9f2ea1024f366823ee94'
PROTOCOL = '10f3a6930e5a026cbd6ce21c1bbabc46475c0dabac6f1537ddf2915a47c3e1a7'
LEAD = '6b6971a89a47d5c9ec1d52821b55b3d1952e544a'
ACCOUNT = '8ac6c207f4ca5cc43a4b2ed77c32c21a4da3eae3'

def check(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def readj(path): return json.loads(path.read_text())
def run(argv, cwd=None):
    return subprocess.run(list(map(str, argv)), cwd=cwd, text=True, capture_output=True)
def git(root, *args):
    p = run(['git', *args], root)
    check(p.returncode == 0, p.stderr)
    return p.stdout.strip()

def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def plain(s):
    return re.sub(r'\[([^]]+)\]\([^)]+\)', r'\1', s).replace('**', '').replace('`', '').strip()

def numbers(s):
    return [int(x.replace(',', '')) for x in re.findall(r'[+-]?[\d][\d,]*', plain(s))]

def frame(raw, names):
    check(raw[:4] == b'MAGP' and struct.unpack_from('<I', raw, 4)[0] == 1, 'outer magic/version')
    pos, result = 16, []
    for name in names:
        n, = struct.unpack_from('<I', raw, pos)
        check(pos+4+n <= len(raw), 'outer section exceeds file')
        result.append({'name': name, 'start': pos+4, 'bytes': n})
        pos += 4+n
    check(pos == len(raw), 'outer final position')
    return result

def geometry(stdout):
    out = {}
    for line in stdout.splitlines():
        if line.startswith('ACCEPT_ROUNDTRIP '):
            out.update({k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', line)})
        elif line.startswith(('G {', 'ROM {', 'RAM0 {')):
            k, v = line.split(' ', 1); out[k] = json.loads(v)
    check(all(k in out for k in ['log_t','retired','requested_cycles','G','ROM','RAM0']), 'native geometry incomplete')
    return out

def source_conditions(source):
    # These predicates pin a reviewed source fact; they do not prove a theorem.
    mem = (source/'crates/mprove/src/memstages.rs').read_text()
    shout = (source/'crates/mprove/src/shout_stage.rs').read_text()
    sums = (source/'crates/msumcheck/src/lib.rs').read_text()
    check('pub d4: K,' in mem and 'put_field(&mut b, p.d4);' in mem, 'Tape D4 field support changed')
    fresh = mem.split('pub fn fresh_point(',1)[1].split('\n}',1)[0]
    check('Vec<K>' in fresh and 'ts.challenge_field(dom::TWIST)' in fresh, 'Tape outer weighting changed')
    check('let p = fresh_point(st.lt + 6, ts);' in mem, 'Tape D4 outer weighting changed')
    verify = shout.split('pub fn verify_shout(',1)[1].split('pub fn shout_stage_to_bytes',1)[0]
    boundary = verify.split('let cls = spec.verify(&proof.scs[0], ts)?;',1)[1].split('let alpha0 = shout_nonzero(ts);',1)[0]
    check('collision_claims' in boundary and 'absorb' not in boundary, 'Shout boundary absorption changed')
    scheduled = sums.split('pub fn verify_sched(',1)[1].split('\n}',1)[0]
    check('v.final_check(rebuilt_final)?;' in scheduled and 'absorb' not in scheduled, 'sumcheck terminal absorption changed')
    verify_sc = mem.split('pub fn sc_verify(',1)[1].split('\n}',1)[0]
    check('msumcheck::verify_sched(' in verify_sc and 'absorb' not in verify_sc, 'terminal binding path changed')
    return {'Tape_F128_outer_weighting': 'OBSERVED; whole-path F256 pricing UNKNOWN',
            'Tape_D4': 'OBSERVED K/F128, 16-byte wire value',
            'Shout_collision_terminal_before_lookup_absorption': 'ABSENT at reviewed boundary; generic Fiat-Shamir premise UNKNOWN',
            'passing_complete_proof_counterexample': 'UNKNOWN; none claimed',
            'whole_system_theorem': 'UNESTABLISHED'}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ['lead','account','source','decoder','inputs']:
        ap.add_argument('--'+name, type=Path, required=True)
    a = ap.parse_args()
    for k, v in vars(a).items(): setattr(a, k, v.resolve())
    lead = a.lead/'artifacts/proof-size/run-j'
    account = a.account/'artifacts/proof-size/accounting-current-j'
    check(git(a.lead,'rev-parse','HEAD') == LEAD, 'lead evidence ref changed')
    check(git(a.account,'rev-parse','HEAD') == ACCOUNT, 'account evidence ref changed')
    source_receipt = readj(account/'current-small/receipt.json')
    check(git(a.source,'rev-parse','HEAD^{tree}') == TREE == source_receipt['source_tree'], 'recovered tree mismatch')
    for name, expected in source_receipt['source_files'].items():
        b = (a.source/name).read_bytes()
        check(expected == {'bytes':len(b),'sha256':sha(b)}, 'source bytes: '+name)
    h = hashlib.sha256()
    for name in git(a.source,'ls-files','crates','Cargo.toml','Cargo.lock','.cargo','magnetar.json').splitlines():
        h.update(name.encode()+b'\0'+bytes.fromhex(sha((a.source/name).read_bytes())))
    check(h.hexdigest() == PROTOCOL, 'protocol aggregate changed')
    manifest = readj(a.source/'magnetar.json')
    check(manifest['security_bits'] == 0, 'manifest0 violated')

    page = (HERE/'published-run-j.md').read_text()
    links = readj(HERE/'linked-pages.json')
    check(len(links) == 24 and all(r['status']=='resolved' for r in links), 'published destination missing')
    destinations = []
    for row in links:
        p = row['page']; check(row['path'] == p['path'], 'link resolved to different path')
        check(re.fullmatch(r'sha256:[0-9a-f]{64}',p['pageDigest']) is not None, 'missing Knowledge receipt digest')
        name = p['path'].removeprefix('pages/magnetar-rust-sandbox/').removesuffix('.md')
        if name.startswith('artifacts/'):
            m = re.search(r'^```[^\n]*\n(.*?)\n```\s*$', p['text'], re.M|re.S)
            check(m is not None and m[1].encode() == (a.lead/name).read_bytes().rstrip(b'\n'), 'published file/Git mismatch: '+name)
        destinations.append({'path':p['path'],'digest':p['pageDigest'],'git_file_match':name.startswith('artifacts/')})
    current = readj(lead/'current-e20-summary.json')
    full = readj(lead/'current-full-account-review.json')
    opening = readj(lead/'current-e20-opening.json')
    old = readj(lead/'e20-size-summary.json')
    baseline_receipt = readj(account/'baseline-e20/receipt.json')
    baseline_id=baseline_receipt['commit']
    check(baseline_id==current['before']['source']==old['source'],'baseline source identifiers')
    check(git(a.source,'rev-parse',baseline_id+'^{tree}')==baseline_receipt['source_tree'],'baseline source tree')
    requests=[baseline_id+':'+name for name in baseline_receipt['source_files']]
    blobs=subprocess.run(['git','cat-file','--batch'],cwd=a.source,input=('\n'.join(requests)+'\n').encode(),capture_output=True)
    check(blobs.returncode==0,'baseline source object batch')
    pos=0
    for name,expected in baseline_receipt['source_files'].items():
        line_end=blobs.stdout.index(b'\n',pos);head=blobs.stdout[pos:line_end].split();check(len(head)==3 and head[1]==b'blob','baseline source blob')
        size=int(head[2]);pos=line_end+1;raw=blobs.stdout[pos:pos+size];pos+=size+1
        check({'bytes':size,'sha256':sha(raw)}==expected,'baseline source file '+name)
    raw_before = (account/'baseline-e20/proof.bin').read_bytes()
    check(len(raw_before)==914808 and sha(raw_before)==old['proof_sha256']==current['before']['proof_sha256'], 'baseline proof binding')
    old_names = [r['name'] for r in old['sections']]
    old_frames = frame(raw_before, old_names)
    for got, expected in zip(old_frames, old['sections']):
        check(all(got[k]==expected[k] for k in ['name','start','bytes']), 'baseline outer section')
    parser = load(lead/'account-current-parser.py', 'raw_parser')
    check(sha((lead/'account-current-parser.py').read_bytes())==full['parser_sha256'], 'parser identity')
    check(sha((lead/'account-current-decode.rs').read_bytes())==full['decoder_source_sha256'], 'native decoder source identity')
    native = []
    parsed = {}
    for tag, mode in [('e20','native-current-e20'),('small','native-current-small')]:
        folder = lead/mode; receipt = readj(folder/'receipt.json'); raw = (folder/'proof.bin').read_bytes()
        check(receipt['source_commit']==PRODUCER and receipt['protocol_files_sha256']==PROTOCOL, 'producer source binding')
        check(len(raw)==receipt['proof_bytes'] and sha(raw)==receipt['proof_sha256'], 'proof bytes/hash')
        check((folder/'seed.bin').read_bytes().hex()==receipt['input_hex'], 'seed binding')
        public = readj(folder/'public.json')
        check(public['input']==receipt['input_hex'], 'public input binding')
        check(sha((a.source/receipt['guest_path']).read_bytes())==receipt['guest_sha256'], 'ELF binding')
        check(receipt['budget_frame']=='section' and receipt['framing_bytes']==60, 'current outer format')
        check(receipt['manifest_security_bits']==0, 'retained manifest0')
        check(all(c['exit']==0 for c in receipt['commands'][:3]) and len(receipt['commands'][3:])==14 and all(c['exit']!=0 for c in receipt['commands'][3:]), 'retained native results')
        for c in receipt['commands']:
            check((folder/c['log']).is_file(), 'retained command log missing')
        cmd = [a.decoder, folder/'proof.bin', folder/'vk.bin', folder/'public.json']
        p = run(cmd); check(p.returncode==0, p.stderr)
        (HERE/('native-'+tag+'.log')).write_text(p.stdout+p.stderr)
        g = geometry(p.stdout)
        check(g['requested_cycles']==receipt['requested_cycles'] and g['log_t']==receipt['log2_t'] and g['retired']==receipt['retired'],'receipt/native statement geometry')
        parsed[tag] = parser.parse(raw, copy.deepcopy(g))
        stored = readj(account/('lead-current-e20' if tag=='e20' else 'current-small')/'account.json')
        for k in ['format','sections','categories','geometry','leaves','sum_to_length']:
            check(parsed[tag][k]==stored[k], 'raw/native/retained mismatch '+tag+' '+k)
        check(parsed[tag]['proof_bytes']==len(raw) and sum(parsed[tag]['categories'].values())==len(raw), 'byte partition')
        native.append({'proof':mode,'bytes':len(raw),'sha256':sha(raw),'command':list(map(str,cmd)),'exit':p.returncode,'geometry':g})
    check(parsed['e20']['categories']==full['categories'] and len(parsed['e20']['leaves'])==full['leaf_count']==4221, 'published categories/leaves')
    check(parsed['e20']['categories']['field128']==329744, '16-byte wire total')
    check(parsed['e20']['sections'][4]['categories']['field128']==16, 'Tape D4 actual bytes')
    check(parsed['e20']['geometry']['opening_ranges']==opening['opening_ranges'], 'opening offsets')
    current_raw = (lead/'native-current-e20/proof.bin').read_bytes()
    for key, (start,end) in opening['opening_ranges'].items():
        check(end-start==opening['opening_bytes'][key], 'opening byte range')
    check(sum(opening['opening_bytes'].values())+4==566152, 'ROM framing reconciliation')
    # Independent framing walk and linked table read, not a receipt's PASS flag.
    names = [r['name'] for r in current['after']['sections']]
    after_frames = frame(current_raw,names)
    check(after_frames==current['after']['sections'], 'all payload offsets and lengths')
    rows = current['byte_rows']; check(sum(r['delta'] for r in rows)==-9492, 'size delta arithmetic')
    check(sum(r['before_bytes'] for r in rows)==914808 and sum(r['after_bytes'] for r in rows)==905316, 'ledger totals')
    section_table = page.split('## Exact large byte ledger',1)[1].split('## Decoded openings',1)[0]
    table = [l for l in section_table.splitlines() if l.startswith('|')][2:]
    check(len(table)==13,'published byte table shape')
    for text, r in zip(table[:-1],rows):
        expected = [r['before_bytes'],r['after_bytes'],r['delta']]+([r['start']] if 'start' in r else [])
        check(numbers('|'.join(text.split('|')[2:-1]))==expected,'published table values '+r['name'])
    check(numbers('|'.join(table[-1].split('|')[2:-1]))==[914808,905316,-9492], 'published total row')
    check(current['paper_reference_bytes']==599*1024==613376 and current['excess_over_paper_reference_bytes']==905316-613376==291940,'paper conversion/excess')
    check(current['proof_KiB']==905316/1024==884.09765625, 'KiB conversion')
    check(old['input_hex']==current['after']['input_hex'] and old['T']==2**20 and old['retired']==732652, 'large matched execution')
    check((account/'baseline-e20/seed.bin').read_bytes()==(lead/'native-current-e20/seed.bin').read_bytes(), 'large seed match')
    check((account/'baseline-e20/public.json').read_bytes()==(lead/'native-current-e20/public.json').read_bytes(), 'large output match')
    check(baseline_receipt['files'][baseline_receipt['guest']]['sha256']==current['after']['guest_sha256'], 'large guest match')
    check(old['hardware']['cpu_max']==current['after']['hardware']['cpu_max']=='800000 100000', 'CPU quota')
    check(old['hardware']['memory_max']==current['after']['hardware']['memory_max']=='17179869184', 'memory quota')
    check('1.99.1' in old['toolchain'] and '1.90.0' in current['after']['toolchain'], 'compiler distinction')
    check('Rust 1.99.1' in page and 'Rust 1.90.0' in page and 'single observations' in page and 'no speedup' in page, 'benchmark limits visible')

    legacy = load(account/'legacy_account.py','baseline_parser')
    baseline_parsed = legacy.parse(raw_before,copy.deepcopy(old['geometry']))
    for key in ['sections','categories','geometry','sum_to_length']:
        check(baseline_parsed[key]==old[key], 'baseline category/geometry '+key)
    paired=readj(lead/'paired-four-case-review.json')
    small_cases=[]
    for i,mode in enumerate(['native-baseline-range-seed','native-f256-fixed-range-seed','native-shout-range-seed','native-combined-range-seed']):
        r=readj(lead/mode/'receipt.json');raw=(lead/mode/'proof.bin').read_bytes();case=paired['cases'][i]
        check(len(raw)==r['proof_bytes']==case['proof_bytes'] and sha(raw)==r['proof_sha256']==case['proof_sha256'],'small paired bytes/hash')
        for key in ['source_commit','protocol_files_sha256','input_hex','log2_t','retired','manifest_security_bits']:
            check(r[key]==case[key],'small paired identifier '+key)
        check(r['input_hex']==bytes(range(32)).hex() and r['log2_t']==7 and r['retired']==108,'small input/geometry')
        check(r['guest_sha256']==sha((a.source/'guests/fibonacci.elf').read_bytes()),'small ELF')
        fs=frame(raw,[x['name'] for x in r['sections']])
        check(fs==r['sections'],'small frames')
        for row,section in zip(paired['rows'],fs):
            check(row[['baseline','F256','Shout','combined'][i]]==section['bytes'],'small section accounting')
        check(len(raw)==paired['totals'][i] and sum(x['bytes'] for x in fs)+56==len(raw),'small totals/framing')
        small_cases.append({'mode':mode,'bytes':len(raw),'source':r['source_commit'],'proof_sha256':sha(raw),'T':128,'retired':108})
    check([x['bytes'] for x in small_cases]==[462812,462836,457188,457212],'published four-case totals')
    check(len((lead/'native-current-small/proof.bin').read_bytes())==457220,'strict small size')
    # Retained control counts are audited as data, not rerun or promoted to a theorem.
    controls = {}
    for name,count in [('account-controls',63),('table-controls',31),('proof-controls',34),('format-controls',39)]:
        report = readj(account/'lead-current-e20'/(name+'.json')); records=report.get('controls',report.get('records'))
        check(len(records)==report['count']==count, 'control count '+name)
        for r in records:
            if 'result' in r: check(r['result']=='REJECT', 'control result')
            elif 'exit' in r: check((r['exit']==0)==r['expected_accept'], 'native result')
            else: check(r['verifier_exit']!=0 and (r['decoder_exit']==0)==r['decoder_expected_accept'], 'format result')
        controls[name]={'count':count,'scope':'retained results reviewed, not rerun'}
    tests = (lead/'current-tests.log').read_text()
    results = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;',tests)
    check(results==[('77','0','0'),('4','0','0'),('3','0','0')], 'test outcome claims')
    check('PASS=14 FAIL=0 SKIP=0' in (lead/'current-selfcheck.log').read_text(), 'selfcheck outcome')
    extra=readj(lead/'current-extra-tests-summary.json')
    check(extra['log_sha256']==sha((lead/'current-extra-tests.log').read_bytes()), 'extra tests source log')
    premises=readj(lead/'reviewed-premises.json')
    check(premises['remaining_Tape_gap']['whole_path_F256_claim'] is False, 'Tape premise lost')
    check(premises['remaining_Shout_transcript_premise']['passing_complete_proof_counterexample'].startswith('UNKNOWN'), 'Shout premise lost')
    conditions=source_conditions(a.source)
    for required in ['Historical Mosaic opening bytes: UNKNOWN','F128 outer weighting','after lookup coefficients','conditional argument','common-commitment/consumer premises','noninteractive theorem','security_bits=0']:
        check(required in page,'required unknown invisible: '+required)
    paper=(a.inputs/'sources/magnetar-2026-2423.txt').read_text()
    for phrase in ['12 performance cores of an M4 Max MacBook','median of three runs after one warm-up run','120 bits of','599']:
        check(phrase in paper,'mounted benchmark source changed')
    claims=readj(a.inputs/'claims.json')['claims'];check(len(claims)==40 and sum(r['required'] for r in claims)==36,'claim regime inventory')

    # Fix calibration: known-good ten and eleven section proofs; wrong format,
    # truncation, extension, and changed round/final inventories must reject.
    codec=HERE/'check-shout-codec-size.py'; codec_runs=[]
    for folder,fmt in [('native-combined-range-seed','prebudget-ten'),('native-current-small','budget-eleven'),('native-current-e20','budget-eleven')]:
        p=run(['python3',codec,'--format',fmt,lead/folder/'proof.bin']);check(p.returncode==0,p.stderr)
        out=json.loads(p.stdout.splitlines()[0]);check(out['shout_bytes']==out['formula_bytes'],'formula verdict')
        codec_runs.append(out)
    bads=[('wrong-format',current_raw,'prebudget-ten'),('truncated',current_raw[:-1],'budget-eleven'),('extended',current_raw+b'\x00','budget-eleven')]
    # First collision round coefficient count and collision final factor count.
    start=after_frames[9]['start']; b=bytearray(current_raw);struct.pack_into('<I',b,start+12,4);bads.append(('degree-changed',bytes(b),'budget-eleven'))
    length,=struct.unpack_from('<I',current_raw,start+4); b=bytearray(current_raw);struct.pack_into('<I',b,start+4+length-7*32,6);bads.append(('final-inventory-changed',bytes(b),'budget-eleven'))
    with tempfile.TemporaryDirectory(dir=HERE) as td:
        q=Path(td)/'proof.bin'
        for name,raw,fmt in bads:
            q.write_bytes(raw);p=run(['python3',codec,'--format',fmt,q]);check(p.returncode!=0,'codec canary accepted '+name)
    original=run(['python3',lead/'check-shout-codec-size.py',lead/'native-current-e20/proof.bin'])
    check(original.returncode!=0,'original format gap no longer reproduced')
    (HERE/'codec-calibration.log').write_text(json.dumps({'positive':codec_runs,'negative':[r[0] for r in bads],'original_current_exit':original.returncode},indent=2)+'\n')
    inputs={p.name:{'sha256':sha(p.read_bytes()),'bytes':p.stat().st_size} for p in [a.inputs/x for x in ['commission.md','previous.md','claims.json','repository.md','director-plan.md','sources/magnetar-2026-2423.txt']]}
    report={'verdict':'TECHNICAL_ACCOUNTING_PASS_WITH_EVIDENCE_EDITS_REQUIRED',
      'published_snapshot_sha256':sha(page.encode()),'published_page_digest':'sha256:dbe1959cace2502519f71eb65f8c64dbf548bf01daf67010a6b1dc77346c2734',
      'lead_ref':LEAD,'account_ref':ACCOUNT,'worker':'magnetar-rust-sandbox-20261031j:s1:s6','sandbox':'sandbox-16d8d5fa7bf4','hostname':platform.node(),
      'source':{'producer_id':PRODUCER,'recovered_commit':git(a.source,'rev-parse','HEAD'),'full_tree':TREE,'source_files_matched':len(source_receipt['source_files']),'baseline_source_files_matched':len(baseline_receipt['source_files']),'protocol_sha256':PROTOCOL,'original_commit_object':'unavailable; reconstructed full tree retained in source.bundle','original_binaries':'hashes in original receipts; executable bytes unavailable locally'},
      'fresh_decoder':{'sha256':sha(a.decoder.read_bytes()),'source_sha256':full['decoder_source_sha256'],'compiler':run(['rustc','--version']).stdout.strip()},
      'retained_producer_binaries':{'before':baseline_receipt['binaries'],'after':current['after']['binary_sha256']},
      'native_checks':native,'categories':parsed['e20']['categories'],'leaf_count':len(parsed['e20']['leaves']),'controls':controls,
      'small_case_checks':small_cases,'test_geometry_scope':'77+4+3 retained tests; focused Twist fixtures use n3/n4 and state/router small cubes; fresh native n20 proof verification is separate evidence, not a universal geometry theorem','byte_delta':-9492,'paper_reference_bytes':613376,'paper_excess_bytes':291940,'link_destinations':destinations,
      'conditional_unknowns':conditions,'target_bits':120,'manifest_bits':0,
      'regime':'matched ELF/input/public output/geometry byte delta across protocol repairs; different boxes and compilers; no timing/security/paper-regime gain',
      'benchmark_missing':['120-bit whole-system theorem','paper-matched host','warm-up plus three measured repeats','required 2^22 release row'],
      'findings':['linked Shout formula checker hardcodes ten sections and fails current eleven-section proof; isolated format fix provided','linked f256-j/shout-j state pages are historical and precede claimed completed repairs; replacement current states resolved','paper reference conversion present in cited JSON; show 599 KiB=613376 bytes and full benchmark regime explicitly','native source commit IDs are unpushed; source.bundle restores exact source tree; original producer binaries remain receipt-only identities','current-tests.log is a release/offline/locked test run; published sample test command omits those options'],
      'inputs':inputs,'limits':['no new prove','no root recommendation/cold-reader acceptance','no whole-system theorem or security promotion','native negative controls are retained outcomes, not freshly rerun','wire field widths do not determine challenge support']}
    (HERE/'audit-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report['verdict'], '24 links; 905316 bytes; delta -9492; target120/manifest0; Tape and Shout premises UNKNOWN')

if __name__=='__main__': main()
