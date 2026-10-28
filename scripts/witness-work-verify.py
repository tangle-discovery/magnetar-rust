#!/usr/bin/env python3
"""Count actual lazy/fused VS source events in a disposable workspace copy.

No production Rust is edited. Instrumented wall time is not a performance
measurement. The probe uses the real CPU relation shapes with synthetic bits;
it is an outer-engine differential check, not an honest end-to-end proof.
"""
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile
import time

PINS = {
    "crates/mspartan/src/sparse_outer.rs": "5dcdfe2766a424156842b5fb179d4c12c76ac5b2631072381b79ae18ff37fe84",
    "crates/mspartan/src/zbits.rs": "e3f3779ef465987d54f40b510ee894c019cafa79d67c4db3f8a337767c39c091",
    "crates/mspartan/src/virtual.rs": "9ff5fb0bd9dec707015b7b8e39e492de5b03d0f39a084ee4f2bcd7937bf3ab25",
}
NAMES = ["matrix_entries", "accum_words", "accum_setbits", "zeroed_slots",
         "f256_mul_calls", "k_mul_calls", "boundary_words", "boundary_calls"]

AUDIT = r'''
pub mod work_audit {
    use std::sync::atomic::{AtomicU64, Ordering};
    use mfield::{K, tower256::F256};
    static COUNTS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
    pub fn bump(i: usize) { COUNTS[i].fetch_add(1, Ordering::Relaxed); }
    pub fn take() -> Vec<u64> {
        COUNTS.iter().map(|x| x.swap(0, Ordering::Relaxed)).collect()
    }
    pub trait CountMul: Sized { fn counted_mul(self, other: Self) -> Self; }
    impl CountMul for F256 {
        fn counted_mul(self, other: Self) -> Self { bump(4); self.mul(other) }
    }
    impl CountMul for K {
        fn counted_mul(self, other: Self) -> Self { bump(5); self.mul(other) }
    }
}
'''

PROBE = r'''
use mfield::{K, tower256::F256};
use mspartan::{WitnessBits, materialize_z_rows, sparse_outer::SparseOuter};
use std::collections::BTreeSet;
fn take() -> Vec<u64> { __TAKE__ }
fn ff(i: usize) -> F256 {
    F256 { lo: K(0x123456789abcdefu128 * (i as u128 + 1)),
           hi: K(0x9abcdef012345678u128 * (i as u128 + 3)) }
}
fn feed(out: &mut Vec<u8>, values: &[F256]) {
    for v in values { out.extend(v.lo.0.to_le_bytes()); out.extend(v.hi.0.to_le_bytes()); }
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    assert_eq!(args.len(), 4);
    let a_rom: u32 = args[0].parse().unwrap();
    let s: usize = args[1].parse().unwrap();
    let threads: usize = args[2].parse().unwrap();
    let boolean = args[3] == "boolean";
    let (dual, _, _) = mprove::protocol3::build_dual_relation(a_rom, s as u32).unwrap();
    let q = 1usize << s;
    let wv = dual.bin.base.w_vars;
    let n = s + dual.log_m();
    let rw = wv.div_ceil(128);
    // Fixed synthetic packed bits. Some words zero; others one bit per 4
    // columns. This makes physical loads and set-bit updates distinguishable.
    let packed: Vec<u128> = (0..q*rw).map(|i| {
        if i % 5 == 0 { 0 } else {
            0x11111111111111111111111111111111u128.rotate_left((i % 4) as u32)
        }
    }).collect();
    let popcounts: Vec<u32> = packed.chunks(rw)
        .map(|r| r.iter().map(|w| w.count_ones()).sum()).collect();
    let bits = WitnessBits::from_packed(packed, rw, q, wv);
    let x: Vec<K> = (0..dual.bin.base.x_vars).map(|i| K((i % 3 == 0) as u128)).collect();
    let suffix = dual.bin.base.one_x_table(&x);
    let z = materialize_z_rows(&bits, &suffix, &dual.bin.base);
    let flat: Vec<K> = z.into_iter().flatten().collect();
    let ta: Vec<_> = (0..n).map(ff).collect();
    let tb: Vec<_> = (n..2*n).map(ff).collect();
    let mut a = SparseOuter::new_lazy(&bits, suffix.clone(), &dual.bin.base, s, ta.clone()).with_threads(threads);
    let mut b = SparseOuter::new_lazy(&bits, suffix, &dual.fld.base, s, tb.clone()).with_threads(threads);
    let mut ar = SparseOuter::new(flat.clone(), &dual.bin.base, s, ta).with_threads(threads);
    let mut br = SparseOuter::new(flat, &dual.fld.base, s, tb).with_threads(threads);
    let mut nnz = 0usize;
    let mut union = 0usize;
    let mut nb_union = 0usize;
    let mut nb_entries = 0usize;
    for rel in [&dual.bin, &dual.fld] {
        let mats = [&rel.base.a, &rel.base.b, &rel.base.c];
        nnz += mats.iter().map(|m| m.entries.len()).sum::<usize>();
        let rows: BTreeSet<_> = mats.iter().flat_map(|m| m.entries.iter().map(|e| e.0)).collect();
        union += rows.len();
        if mats.iter().any(|m| m.entries.iter().any(|e| e.2.0 > 1)) { nb_union += rows.len(); }
        nb_entries += mats.iter().filter(|m| m.entries.iter().any(|e| e.2.0 > 1))
            .map(|m| m.entries.len()).sum::<usize>();
    }
    println!("{{\"kind\":\"shape\",\"a_rom\":{a_rom},\"log_q\":{s},\"threads\":{threads},\"mode\":\"{}\",\"q\":{q},\"w\":{wv},\"m\":{},\"nnz\":{nnz},\"union\":{union},\"nonbool_union\":{nb_union},\"nonbool_entries\":{nb_entries},\"popcounts\":{:?}}}",
        args[3], dual.bin.base.m(), popcounts);
    let mut data = Vec::new();
    for i in 0..n {
        take();
        let (pa, pb) = a.round_polynomial_pair(&mut b);
        let counts = take();
        let pra = ar.round_polynomial();
        let prb = br.round_polynomial();
        assert_eq!(pa, pra, "binary round {i}");
        assert_eq!(pb, prb, "field round {i}");
        feed(&mut data, &pa); feed(&mut data, &pb);
        println!("{{\"kind\":\"round\",\"round\":{i},\"counts\":{counts:?}}}");
        let ca = if boolean { if i % 2 == 0 {F256::ZERO} else {F256::ONE} } else { ff(2*n+i) };
        let cb = if i < s {ca} else {ff(3*n+i)};
        a.bind(ca); ar.bind(ca); b.bind(cb); br.bind(cb);
    }
    assert_eq!(a.finish(), ar.finish(), "binary terminals");
    assert_eq!(b.finish(), br.finish(), "field terminals");
    assert_eq!(a.eq_scalar(), ar.eq_scalar());
    assert_eq!(b.eq_scalar(), br.eq_scalar());
    feed(&mut data, &a.finish()); feed(&mut data, &b.finish());
    let za = a.take_folded_z().unwrap();
    let zb = b.take_folded_z().unwrap();
    // Flat engine's inner vector is an independent fold of the original z.
    assert_eq!(za, zb, "shared instance fold");
    assert_eq!(za, ar.take_folded_z().unwrap(), "binary folded z");
    assert_eq!(zb, br.take_folded_z().unwrap(), "field folded z");
    feed(&mut data, &za); feed(&mut data, &zb);
    let digest: String = mhash::sha256(&data).iter().map(|b| format!("{b:02x}")).collect();
    println!("{{\"kind\":\"differential\",\"rounds\":{n},\"sha256\":\"{digest}\",\"equal\":true}}");
}
'''


def sha(b):
    return hashlib.sha256(b).hexdigest()


def replace_once(body, before, after):
    if body.count(before) != 1:
        raise ValueError(f"instrumentation anchor count {body.count(before)}: {before!r}")
    return body.replace(before, after)


def region(body, begin, end, transform):
    a, b = body.index(begin), body.index(end, body.index(begin))
    return body[:a] + transform(body[a:b]) + body[b:]


def instrument(work):
    lib = work / "crates/mspartan/src/lib.rs"
    lib.write_text(lib.read_text() + AUDIT)
    p = work / "crates/mspartan/src/sparse_outer.rs"
    body = p.read_text()
    # Only these fused helpers use counted multiplication; equality-table
    # setup, row phase and the inner reduction remain outside this scope.
    body = region(body, "fn lin_row_k2(", "fn acc_pair_scaled(",
                  lambda r: r.replace(".mul(", ".counted_mul(")
                  .replace("for idx in from..to {", "for idx in from..to { crate::work_audit::bump(0);"))
    body = replace_once(body, "use crate::r1cs::R1cs;",
                        "use crate::r1cs::R1cs;\nuse crate::work_audit::CountMul;")
    body = region(body, "fn accum_blocks(", "fn fused_pair_level0(",
                  lambda r: replace_once(r, "for slot in row.iter_mut() {",
                      "for slot in row.iter_mut() { crate::work_audit::bump(3);"))
    p.write_text(body)
    p = work / "crates/mspartan/src/zbits.rs"
    body = p.read_text()
    body = region(body, "pub(crate) fn xor_row_into(", "pub(crate) fn materialize_w(",
        lambda r: replace_once(replace_once(r,
            "for wi in 0..rw {", "for wi in 0..rw { crate::work_audit::bump(1);"),
            "while word != 0 {", "while word != 0 { crate::work_audit::bump(2);"))
    body = region(body, "pub(crate) fn fold_all_w(", "pub(crate) fn folded_z(",
        lambda r: replace_once(replace_once(r,
            "let q = 1usize << self.log_q;", "crate::work_audit::bump(7); let q = 1usize << self.log_q;"),
            "for wi in wa..wb {", "for wi in wa..wb { crate::work_audit::bump(6);"))
    p.write_text(body)
    p = work / "crates/mprove/examples/witness-outer-audit.rs"
    p.write_text(PROBE.replace("__TAKE__", "mspartan::work_audit::take()"))


def verify(report):
    assert report["schema"] == "witness-work-audit-v1"
    assert report["source_pins"] == PINS
    cases = report["cases"]
    assert len(cases) == 12
    coverage = set()
    for case in cases:
        shape = case["shape"]
        s, q, w = shape["log_q"], shape["q"], shape["w"]
        assert q == 1 << s and w > 0 and shape["m"] == 2*w
        rw = (w + 127) // 128
        assert len(shape["popcounts"]) == q
        # Independently reconstruct the deterministic packed-bit input.
        assert shape["popcounts"] == [32*sum((u*rw+j) % 5 != 0 for j in range(rw)) for u in range(q)]
        assert case["baseline_sha256"] == case["differential"]["sha256"]
        assert re.fullmatch(r"[0-9a-f]{64}", case["baseline_sha256"])
        assert case["differential"]["equal"] is True
        rounds = case["rounds"]
        assert len(rounds) == s + shape["m"].bit_length() - 1
        coverage.add((shape["a_rom"], s, shape["threads"], shape["mode"]))
        for i, row in enumerate(rounds):
            assert row["round"] == i
            expected = [0]*8
            if i < s:
                pairs = q >> (i+1)
                expected[0] = pairs * shape["nnz"] * (1 if i == 0 else 2)
                expected[4] = 8*pairs
                if i == 0:
                    expected[5] = 9*shape["nonbool_union"]*pairs
                else:
                    expected[3] = 2*pairs*w
                    expected[4] += 6*shape["union"]*pairs
                    expected[5] = 4*shape["nonbool_entries"]*pairs
                    active = [u for u in range(q) if shape["mode"] == "generic" or
                              u % (1 << i) == sum((j % 2) << j for j in range(i))]
                    expected[1] = len(active)*rw
                    expected[2] = sum(shape["popcounts"][u] for u in active)
            elif i == s:
                expected[7] = 2
                expected[6] = 2*rw*(q if shape["mode"] == "generic" else 1)
            actual = row["counts"]
            assert len(actual) == 8 and all(type(v) is int and v >= 0 for v in actual)
            assert actual == expected, (shape, i, dict(zip(NAMES, actual)), dict(zip(NAMES, expected)))
    assert coverage == {(a, s, t, mode) for a, s in [(6, 3), (6, 5), (8, 7)]
                        for t in [1, 2] for mode in ["generic", "boolean"]}
    return "PASS: 12 native cases, per-round source counters and flat differential identities"


def test_verifier(report):
    degraded = []
    def case(label):
        changed = copy.deepcopy(report)
        degraded.append((label, changed))
        return changed
    case("one counter decremented")["cases"][0]["rounds"][0]["counts"][0] -= 1
    case("missing counter")["cases"][0]["rounds"][0]["counts"].pop()
    case("NaN counter")["cases"][0]["rounds"][0]["counts"][0] = float("nan")
    case("blank counter")["cases"][0]["rounds"][0]["counts"][0] = ""
    case("truncated case set")["cases"].pop()
    case("different round digest")["cases"][0]["baseline_sha256"] = "0"*64
    degraded.append(("self verdict only", {"verdict": "PASS"}))
    for label, changed in degraded:
        try:
            verify(changed)
        except (AssertionError, KeyError, TypeError):
            print(f"PASS: degraded certificate rejected: {label}")
        else:
            raise AssertionError(f"degraded certificate accepted: {label}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--source", default="HEAD")
    ap.add_argument("--verify", type=Path)
    args = ap.parse_args()
    if args.verify:
        report = json.loads(args.verify.read_text())
        print(verify(report))
        test_verifier(report)
        return
    if args.out is None:
        ap.error("--out or --verify required")
    repo = Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    work = out / "workspace"
    if work.exists():
        raise ValueError("workspace already exists; choose a new output directory to retain receipts")
    work.mkdir()
    source = subprocess.check_output(["git", "-C", str(repo), "rev-parse", args.source+"^{commit}"], text=True).strip()
    archive = subprocess.check_output(["git", "-C", str(repo), "archive", source,
        "Cargo.toml", "Cargo.lock", ".cargo", "crates", "vendor", "guests/tools/normalize"])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(work, filter="data")
    for path, expected in PINS.items():
        assert sha((work / path).read_bytes()) == expected, path
    env = os.environ.copy()
    for key in ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"]:
        env.pop(key, None)
    env.update(MAGNETAR_THREADS="2", RAYON_NUM_THREADS="2")
    commands = []

    def run(label, argv):
        start = time.monotonic()
        proc = subprocess.run([str(a) for a in argv], cwd=work, env=env,
                              capture_output=True, text=True, timeout=300)
        (out / (label+".stdout")).write_text(proc.stdout)
        (out / (label+".stderr")).write_text(proc.stderr)
        commands.append({"label": label, "argv": [str(a) for a in argv], "exit": proc.returncode,
                         "elapsed_s_diagnostic_only": time.monotonic()-start,
                         "stdout_sha256": sha(proc.stdout.encode()), "stderr_sha256": sha(proc.stderr.encode())})
        if proc.returncode:
            raise RuntimeError(f"{label} exit {proc.returncode}; inspect {out / (label+'.stderr')}")
        return proc.stdout

    probe = work / "crates/mprove/examples/witness-outer-audit.rs"
    probe.write_text(PROBE.replace("__TAKE__", "Vec::new()"))
    build = ["cargo", "build", "--release", "--offline", "--locked", "-p", "mprove", "--example", "witness-outer-audit"]
    env["CARGO_TARGET_DIR"] = str(out / "target-base")
    run("build-base", build)
    base_exe = out / "target-base/release/examples/witness-outer-audit"
    cases = []
    for a, s in [(6, 3), (6, 5), (8, 7)]:
        for threads in [1, 2]:
            for mode in ["generic", "boolean"]:
                argv = [str(a), str(s), str(threads), mode]
                label = f"a{a}-s{s}-t{threads}-{mode}"
                records = [json.loads(l) for l in run("base-"+label, [base_exe, *argv]).splitlines()]
                cases.append({"argv": argv, "label": label, "baseline_sha256": records[-1]["sha256"]})
    instrument(work)
    env["CARGO_TARGET_DIR"] = str(out / "target-audit")
    run("build-audit", build)
    audit_exe = out / "target-audit/release/examples/witness-outer-audit"
    for case in cases:
        records = [json.loads(l) for l in run("audit-"+case["label"], [audit_exe, *case["argv"]]).splitlines()]
        case.update(shape=records[0], rounds=records[1:-1], differential=records[-1])
    def read(path):
        try:
            return Path(path).read_text().strip()
        except OSError:
            return "UNKNOWN"
    report = {"schema": "witness-work-audit-v1", "kind": "evidence", "source": source,
              "source_pins": PINS, "script_sha256": sha(Path(__file__).read_bytes()),
              "synthetic_input": "one quarter density rotated word pattern; every fifth packed word zero",
              "scope": "outer engines only, no witness generation, inner argument or end-to-end proof; not a performance result",
              "hardware": {"platform": platform.platform(), "cpu_model": next((l.split(':',1)[1].strip()
                  for l in read('/proc/cpuinfo').splitlines() if l.startswith('model name')), "UNKNOWN"),
                  "affinity": sorted(os.sched_getaffinity(0)), "cpu_max": read('/sys/fs/cgroup/cpu.max'),
                  "memory_max": read('/sys/fs/cgroup/memory.max')},
              "environment": {k: env.get(k, "UNSET") for k in ["MAGNETAR_THREADS", "RAYON_NUM_THREADS", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_PROFILE_RELEASE_OPT_LEVEL"]},
              "binary_sha256": {"baseline_probe": sha(base_exe.read_bytes()), "instrumented_probe": sha(audit_exe.read_bytes())},
              "commands": commands, "counter_names": NAMES, "cases": cases}
    # Persist a partial receipt before assessment, including a failed check.
    receipt = out / "receipt.json"
    receipt.write_text(json.dumps(report, indent=2)+"\n")
    print(verify(report))
    test_verifier(report)
    print(f"receipt={receipt}")


if __name__ == "__main__":
    main()
