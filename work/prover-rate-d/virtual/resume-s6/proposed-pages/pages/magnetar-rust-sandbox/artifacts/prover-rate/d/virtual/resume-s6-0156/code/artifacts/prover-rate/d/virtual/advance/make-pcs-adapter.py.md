---
kind: evidence
---
# artifacts/prover-rate/d/virtual/advance/make-pcs-adapter.py

Source `84ce12f0`; sha256 `c0bc087bcf78e56d92921aa659a91476089692af74a2b9eeb024cf00602e1a18`. This is checked partial source; root retains integration authority.

```python
#!/usr/bin/env python3
"""Materialize a source-derived diagnostic copy; production PCS is untouched."""
import difflib,hashlib,json,re
from pathlib import Path
source=Path('crates/mprove/src/pcs.rs').read_text()
needle="""    codes
        .iter()
        .zip(comp_lens.iter())
        .position(|(&cc, &cl)| cc == code && cl == pt_len)
        .ok_or_else(|| format!("stage claim on unknown component {code} (pt len {pt_len})"))"""
replace="""    // Diagnostic exact-subcube residual label, constructed only from a
    // sealed receipt and verifier-owned marith layout. Never read from proof.
    if code & 0x80000000 != 0 {
        let index=(code & 0x7fffffff) as usize;
        if index >= codes.len() || comp_lens[index] != pt_len {
            return Err("exact residual component shape".into());
        }
        return Ok(index);
    }
    let matches:Vec<_>=codes.iter().zip(comp_lens).enumerate()
        .filter(|(_,(&cc,&cl))| cc==code && cl==pt_len).map(|(i,_)|i).collect();
    if matches.len()!=1 {return Err("legacy residual component missing or ambiguous".into());}
    Ok(matches[0])"""
assert source.count(needle)==1
patched=source.replace(needle,replace)
out=Path('artifacts/prover-rate/d/virtual/advance')
(out/'root-pcs-exact-residual.patch').write_text(''.join(difflib.unified_diff(source.splitlines(True),patched.splitlines(True),fromfile='a/crates/mprove/src/pcs.rs',tofile='b/crates/mprove/src/pcs.rs')))
# Only diagnostic import and inaccessible timing hooks differ from the patch.
standalone=patched.replace('use crate::wire::','use mprove::wire::')
# RC5 split the root-owned totalPCS implementation into a child module.
# Use that SAME production file at its actual path: no totalPCS fork.
total_path=json.dumps(str(Path('crates/mprove/src/pcs/total.rs').resolve()))
standalone=standalone.replace('pub mod total;\n', f'#[path = {total_path}] pub mod total;\n')
standalone=re.sub(r'^    crate::c3::[tr]mark\([^\n]*\);\n','',standalone,flags=re.M)
(out/'pcs-adapter.rs').write_text(standalone)
(out/'pcs-adapter-provenance.json').write_text(json.dumps({'original_sha256':hashlib.sha256(source.encode()).hexdigest(),'patched_sha256':hashlib.sha256(patched.encode()).hexdigest(),'diagnostic_sha256':hashlib.sha256(standalone.encode()).hexdigest(),'production_modified':False,'total_module_sha256':hashlib.sha256(Path('crates/mprove/src/pcs/total.rs').read_bytes()).hexdigest(),'allowed_additional_changes':['mprove::wire import','remove inaccessible timing/RSS hooks','reference SAME root-owned total module by absolute source path'],'scope':'exact subcube identity adapter; does not implement totalPCS or change terminal'},indent=2)+'\n')
```
