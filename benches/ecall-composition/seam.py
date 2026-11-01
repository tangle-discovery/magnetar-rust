#!/usr/bin/env python3
"""Produce exact owner-review hunks; never edit shared production files."""
import difflib
from pathlib import Path

if not __debug__:
    raise RuntimeError("seam checks require assertions; run without python -O")

ROOT = Path(__file__).resolve().parents[2]

def replace(source, old, new):
    assert source.count(old) == 1, (old, source.count(old))
    return source.replace(old, new)

def main():
    patches = []
    for path in ["crates/mprove/src/ecall_a1.rs", "crates/mprove/src/c3.rs"]:
        old = (ROOT / path).read_text()
        new = old
        if path.endswith("ecall_a1.rs"):
            new = replace(new,
                '    let first = crate::memwire256::twist_stage_to_bytes(regs);\n    let second = a1.to_bytes();',
                '    register_section_bytes(&crate::memwire256::twist_stage_to_bytes(regs), a1)\n}\n\n'
                '/// Frame the complete architectural register section, including MEM4.\n'
                'pub fn register_section_bytes(first: &[u8], a1: &A1Proof) -> Vec<u8> {\n'
                '    let second = a1.to_bytes();')
        else:
            new = replace(new,'v5-a1full64-v1";', 'v5-a1full64-MEM4-v2";')
            new = replace(new,
                '    let mut regs = memwire::twist_stage_prove(&mut ts, &w_mem.regs, &regs_params, &[], regs_codes);',
                '    let (mut regs, regs_arch, regs_initial) = crate::memory_construction::prove(\n'
                '        &mut ts, &w_mem.regs, &regs_params, None, regs_codes, &layout, &sys.w_rows,\n'
                '    )?;\n'
                '    if !regs_initial.is_empty() { return Err("unexpected register initializer claims".into()); }')
            new = replace(new,
                '        regs_section: crate::ecall_a1::register_section(&regs.proof, &a1_proof),',
                '        regs_section: crate::ecall_a1::register_section_bytes(\n'
                '            &crate::memory_construction::to_bytes(&regs_arch), &a1_proof),')
            new = replace(new,
                '    let regs_proof = memwire::twist_stage_from_bytes(regs_bytes)?;',
                '    let regs_arch = crate::memory_construction::from_bytes(regs_bytes)?;')
            new = replace(new,
                '    let regs_claims = memwire::twist_stage_verify(&mut ts, &regs_params, &regs_codes, &regs_proof)\n'
                '        .map_err(|e| format!("TwistRegs: {e}"))?;',
                '    let (regs_claims, regs_initial) = crate::memory_construction::verify(\n'
                '        &mut ts, &regs_params, &regs_codes, &regs_arch, &layout, false,\n'
                '    ).map_err(|e| format!("TwistRegs/MEM4: {e}"))?;\n'
                '    if !regs_initial.is_empty() { return Err("unexpected register initializer claims".into()); }')
        patches.extend(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
            fromfile="a/"+path, tofile="b/"+path))
    (Path(__file__).with_name("integration.patch")).write_text("".join(patches))

if __name__ == "__main__":
    main()
