#!/usr/bin/env python3
"""Emit Knowledge page data; the Runtime tool performs optimistic writes."""
import json
from pathlib import Path
import sys
from capture import ARM, ART

PREFIX='pages/magnetar-rust-sandbox/work/verify-growth/adversarial-references'
CODE=['capture.py','native-forge.rs','native_probes.py','landlock_verify.py','qemu_abi.py','qemu_matrix.py',
      'adapter_canary.py','prove_workloads.py','fips_references.py','evm_references.py','bootstrap_references.py',
      'rerun.sh','package_evidence.py','unpack_evidence.py','export_publication.py','sp1-operation/Cargo.toml',
      'sp1-operation/Cargo.lock','sp1-operation/src/main.rs']
DATA=['artifacts/summary.json','artifacts/hardware.json','artifacts/instrument-hashes.json','artifacts/tool-pins.json','artifacts/tool-inventory.json',
      'artifacts/initial-failures.json','artifacts/native/results.json','artifacts/native/hashes.json',
      'artifacts/qemu/matrix.json','artifacts/workload-proofs/matrix.json','artifacts/adapter-canary.json',
      'artifacts/fips/instrument-calibration.json','artifacts/fips/guest-comparisons.json',
      'artifacts/fips/nist-openssl-kats.json','artifacts/evm/bytecodes.json','artifacts/evm/comparisons.json',
      'artifacts/full-rerun.log','artifacts/commands/fresh-landlock-verify.stdout',
      'artifacts/commands/fresh-forge-initial-entry.stdout','artifacts/commands/fresh-forged-entry-verifier.stderr',
      'artifacts/commands/jolt-delivered-fibonacci.stderr','artifacts/commands/sp1-default-fibonacci.stderr',
      'evidence/manifest.json']

def items():
    result=[(x,x) for x in CODE+DATA]
    parts=sorted((ARM/'evidence').glob('native-evidence.tar.gz.b64.part*'))
    result += [(str(p.relative_to(ARM)),'artifacts/'+p.name) for p in parts]
    return result

def page(index):
    source,target=items()[index]; path=ARM/source
    suffix=path.suffix
    language={'.py':'python','.rs':'rust','.toml':'toml','.json':'json','.sh':'bash'}.get(suffix,'text')
    content='---\nkind: evidence\nstatus: UNKNOWN\n---\n````'+language+'\n'+path.read_text()+'\n````\n'
    return {'path':PREFIX+'/'+target+'.md','text':content}

def main():
    if sys.argv[1]=='list': print(json.dumps([PREFIX+'/'+target+'.md' for source,target in items()]))
    elif sys.argv[1]=='page': print(json.dumps(page(int(sys.argv[2]))))
    elif sys.argv[1]=='main':
        header='---\nkind: evidence\nstatus: UNKNOWN\nreview_pdf_sources: [{"url":"https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA3-256_Msg0.pdf","page":37,"sha256":"72c5a5d37ed639058421b0a292775605a6be1631cfc4c156a2fb4739e68f8e9c"}]\n---\n'
        text=header+(ARM/'README.md').read_text()
        text+='\nPublished rerunnable scripts, matrices, full receipts and native proof archive: [artifact inventory](adversarial-references/artifacts/archive-inventory.md).\n'
        print(json.dumps({'path':PREFIX+'.md','text':text}))
    elif sys.argv[1]=='index':
        text='---\nkind: evidence\nstatus: UNKNOWN\n---\n# Adversarial-reference artifact index\n\n'
        text+='These pages preserve the actual checked scripts and native receipts for a19cd9f. They do not assert full required-claim settlement. Copy a code page\'s one fenced file to its named repository path.\n\n'
        text+='## Scripts and direct receipts\n\n'
        for source,target in [(x,x) for x in CODE+DATA]:
            text+=f'- [{source}](../{target}.md)\n'
        text+='\n## Native evidence archive\n\n'
        manifest=json.loads((ARM/'evidence/manifest.json').read_text())
        text+=f'Archive SHA256: `{manifest["archive"]["sha256"]}`, {manifest["archive"]["bytes"]} bytes, {manifest["uncompressed_files"]} files. The archive includes actual proofs, verifying keys, seeds, generated ELFs, public outputs, primary-source snapshots and exact command stdout/stderr.\n\n'
        text+=f'Extract each following page\'s fenced base64 text to a file with its link label. Run `python3 work/verify-growth/adversarial-references/unpack_evidence.py --parts <part-directory> --root <repo-root>`. The script verifies the archive and every restored file SHA256. Extraction was actually rerun and printed `EVIDENCE_RESTORED {manifest["uncompressed_files"]} files SHA256 MATCH`.\n\n'
        for p in sorted((ARM/'evidence').glob('native-evidence.tar.gz.b64.part*')):
            text+=f'- [{p.name}]({p.name}.md)\n'
        print(json.dumps({'path':PREFIX+'/artifacts/archive-inventory.md','text':text}))
    else: raise ValueError(sys.argv[1])

if __name__=='__main__': main()
