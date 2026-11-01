#!/usr/bin/env python3
"""Apply a feature-gated measurement overlay to a CLEAN detached checkout.

No production arithmetic expression is changed. The driver owns the overlay,
not shared field/C3 source. A count binary must never supply release timing.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent

def install(dest, stage_layout='joint'):
    assert not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=dest), 'checkout must be clean'
    def change(file, old, new):
        p = dest/file
        s = p.read_text()
        assert s.count(old) == 1, (file, old, s.count(old))
        p.write_text(s.replace(old,new))
    def hook(file, signature, expression):
        change(file, signature, signature+'\n        #[cfg(feature = "field-accounting")]\n        '+expression)
    p = dest/'crates/mfield/src/field_counter.rs'
    p.write_bytes((HERE/'field_counter.rs').read_bytes())
    change('crates/mfield/Cargo.toml','edition.workspace = true','edition.workspace = true\n\n[features]\nfield-accounting = []')
    change('crates/mprove/Cargo.toml','edition.workspace = true','edition.workspace = true\n\n[features]\nfield-accounting = ["mfield/field-accounting", "marith/field-accounting"]')
    change('crates/marith/Cargo.toml','edition.workspace = true','edition.workspace = true\n\n[features]\nfield-accounting = ["dep:mfield"]')
    change('crates/marith/Cargo.toml','[dependencies]','[dependencies]\nmfield = { path = "../mfield", optional = true }')
    hook('crates/marith/src/kfield.rs','pub fn mul(a: u128, b: u128) -> u128 {','mfield::field_counter::arith_mul(a, b);')
    change('crates/mfield/src/lib.rs','pub mod intrinsics;', '#[cfg(feature = "field-accounting")]\npub mod field_counter;\npub mod intrinsics;')
    f='crates/mfield/src/lib.rs'
    hook(f,'pub fn mul(self, o: K) -> K {','let _count = crate::field_counter::k_mul(self.0, o.0);')
    hook(f,'pub fn square(self) -> K {','crate::field_counter::k_square();')
    hook(f,'pub fn mul_x(self) -> K {','crate::field_counter::k_mul_x();')
    hook(f,'pub fn mul_pow_x(self, j: u32) -> K {','crate::field_counter::k_pow_x(j);')
    hook(f,'pub fn addmul_slice(s: K, src: &[K], dst: &mut [K]) {','crate::field_counter::addmul(s.0, src.len());')
    hook(f,'pub fn mul_portable(a: u128, b: u128) -> u128 {','crate::field_counter::backend(1, a, b);')
    # Current aarch64 K dispatch performs one full PMULL product and shift folds.
    change(f, 'let (hi, lo) = crate::intrinsics::clmul_wide(self.0, o.0);', '#[cfg(feature = "field-accounting")]\n                crate::field_counter::backend(2, self.0, o.0);\n                let (hi, lo) = crate::intrinsics::clmul_wide(self.0, o.0);')
    f='crates/mfield/src/tower256.rs'
    hook(f,'pub fn mul(self, o: F256) -> F256 {','let _count = crate::field_counter::f256_mul(self, o);')
    hook(f,'pub fn square(self) -> F256 {','crate::field_counter::f256_square();')
    hook(f,'pub fn mul_x(self) -> F256 {','crate::field_counter::f256_mul_x();')
    hook(f,'pub fn mul_small(self, t: u64) -> F256 {','crate::field_counter::f256_small(t);')
    f='crates/mfield/src/intrinsics.rs'
    hook(f,'pub unsafe fn mul_pclmul_native(a: u128, b: u128) -> u128 {','crate::field_counter::backend(0, a, b);')
    hook(f,'unsafe fn bf_pair4_pcl(w: [u128; 4], tail: BfTail, buf: &mut [crate::K], stride: usize) {','crate::field_counter::bf_x86(w, tail, stride);')
    # VPCL path is not selected in production; refuse it rather than silently
    # undercount an uninstrumented backend if a future source selects it.
    hook(f,'pub(crate) unsafe fn addmul_slice_vpcl(s: u128, src: &[crate::K], dst: &mut [crate::K]) {','panic!("field-accounting does not cover VPCL pair backend");')
    prefix='guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan state shift store shout assemble '
    stages=(prefix+('pcs_total serialize' if stage_layout=='joint' else 'pcs rom_open ram0_open serialize')).split()
    source_c3=(dest/'crates/mprove/src/c3.rs').read_text()
    assert all('tmark("'+label+'")' in source_c3 for label in stages), 'wrong source stage layout'
    f='crates/mprove/src/c3.rs'
    sig='pub(crate) fn tmark(label: &str) {'
    hook(f,sig,'if '+repr(stages).replace("'",'"')+'.contains(&label) { mfield::field_counter::snapshot(label); }')
    hook('crates/mprove/src/bin/magnetar-prove.rs','fn main() -> ExitCode {','let _field_counts = mfield::field_counter::CliGuard;')
    controls=dest/'crates/mfield/examples/field-count-controls.rs'
    controls.write_bytes((HERE/'field_count_controls.rs').read_bytes())
    # Optional diagnostic dependency must be frozen in the instrumented lock;
    # the clean release checkout keeps the exact production lock unchanged.
    env=__import__('os').environ.copy()
    env['PATH']='/opt/cache/cargo/bin:'+env['PATH']
    env.pop('RUSTC_WRAPPER',None)
    subprocess.run(['cargo','generate-lockfile','--offline'],cwd=dest,env=env,check=True)
    diff=subprocess.check_output(['git','diff','--','crates','Cargo.lock'],cwd=dest)
    return {'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=dest,text=True).strip(),
            'stage_layout':stage_layout,'stage_labels':stages,
            'patch_sha256':hashlib.sha256(diff).hexdigest(),'patch':diff.decode(),
            'counter_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),
            'coverage':'F256/K entry calls; PCLMUL backend incl batched bypasses; scalar specialized products; all registered threads',
            'semantics':'dynamic source-path calls; machine instruction retirement UNKNOWN; no field kernel changes'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('checkout',type=Path)
    p.add_argument('--receipt',required=True,type=Path)
    p.add_argument('--stage-layout',choices=['joint','separate-openings'],default='joint')
    a=p.parse_args()
    a.receipt.write_text(json.dumps(install(a.checkout.resolve(),a.stage_layout),indent=2)+'\n')
    print('FIELD_ACCOUNTING_OVERLAY_INSTALLED')
