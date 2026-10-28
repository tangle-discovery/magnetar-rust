#!/usr/bin/env python3
"""Apply attribution-only hooks to a clean, frozen rc3 or rc4 worktree.

Build into a NEW target directory. The original binary remains the timing
comparator. No sampler repair or arithmetic mutation is applied here.
"""
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
target = Path(sys.argv[1]).resolve()
head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
assert head in ["112c26573e242ca91f60ab1f885e1ca956c6faac", "2adaf6dbf3970e26cab0708dea9020fa56364544"]
assert not subprocess.check_output(["git", "status", "--porcelain"], cwd=target), "requires clean owned worktree"


def replace(path, old, new):
    p = target/path
    text = p.read_text()
    assert text.count(old) == 1, (path, old, text.count(old))
    p.write_text(text.replace(old, new))


shutil.copyfile(ROOT/"crates/mpcs/src/tensor_prof.rs", target/"crates/mpcs/src/tensor_prof.rs")
replace("crates/mpcs/src/lib.rs", "pub mod prof;", "pub mod prof;\npub mod tensor_prof;")
for cli in ["prove", "verify"]:
    path = f"crates/mprove/src/bin/magnetar-{cli}.rs"
    replace(path, "use std::process::ExitCode;", "use std::process::ExitCode;\n#[global_allocator]\nstatic ALLOC: mpcs::tensor_prof::CountingAllocator = mpcs::tensor_prof::CountingAllocator;")
    replace(path, "fn main() -> ExitCode {", "fn main() -> ExitCode {\n    mpcs::tensor_prof::init();")
replace("crates/mprove/src/c3.rs", "pub(crate) fn tmark(label: &str) {", "pub(crate) fn tmark(label: &str) {\n    mpcs::tensor_prof::mark(label);")
replace("crates/mprove/src/c3.rs",
        "pub fn verify_c3(vk: &Vk, input: &[u8; 32], output: &[u8], bytes: &[u8]) -> Result<(), String> {",
        "pub fn verify_c3(vk: &Vk, input: &[u8; 32], output: &[u8], bytes: &[u8]) -> Result<(), String> {\n    mpcs::tensor_prof::begin();")
path = "crates/mpcs/src/evalarg.rs"
if head.startswith("112c265"):
    body = '''
    let _span = crate::tensor_prof::Span::new("verify_lag", "lagrange", lvl.k,
        lvl.xs.len(), 1u64 << lvl.k, "domain_points", 0);'''
    old = "fn add_lagrange_terms(g: &mut [F256], xs: &[K], alpha: F256, weight: F256) {"
    replace(path, old, old+'''
    let _span = crate::tensor_prof::Span::new("prover_g_rows", "lagrange", g.len().trailing_zeros() as usize,
        xs.len(), (xs.len()*g.len()) as u64, "row_symbols", (xs.len()*g.len()) as u64);''')
else:
    body = '''
    let tensor = matches!(lvl.basis, PcsBasis::Tensor);
    let _span = crate::tensor_prof::Span::new("verify_lag", if tensor { "tensor" } else { "lagrange" },
        lvl.k, lvl.xs.len(), if tensor { (lvl.xs.len()*lvl.k) as u64 } else { 1u64 << lvl.k },
        if tensor { "rank_factors" } else { "domain_points" }, 0);'''
    old = "fn add_lagrange_terms(g: &mut [F256], xs: &[K], alpha: F256, weight: F256, basis: PcsBasis) {"
    replace(path, old, old+'''
    let _span = crate::tensor_prof::Span::new("prover_g_rows", if matches!(basis, PcsBasis::Tensor) { "tensor" } else { "lagrange" },
        g.len().trailing_zeros() as usize, xs.len(), (xs.len()*g.len()) as u64,
        "row_symbols", (xs.len()*g.len()) as u64);''')
old = "fn lag_level_sum(lvl: &LagLevel, c: &[F256]) -> F256 {"
replace(path, old, old+body)
patch = subprocess.check_output(["git", "diff", "--binary"], cwd=target)
# git diff omits the new module; retain it next to the patch for replay.
(target.parent/("profile-"+head[:7]+".patch")).write_bytes(patch)
print("TENSOR_HISTORICAL_INSTRUMENTED", head, "arithmetic/sampler unchanged")
