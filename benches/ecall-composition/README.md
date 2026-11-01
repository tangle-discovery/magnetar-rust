# ECALL source composition

This isolated crate compiles the exact RAM-owner `50831d9` modules and root's
integrated A1 `95603f8` without editing their production files. It composes the
actual VS range relation, MEM4 register/address binding, full64 A1, output tape,
scan and one common PCS. It adds no protocol or committed wrapper.

From the repository root, with Rust/Cargo on PATH and the restricted worker
objects fetched:

```sh
RUSTC_WRAPPER= MAGNETAR_THREADS=4 ECALL_COMPOSITION_OUT="$PWD/target/ecall-composition-components" cargo test --release --offline --locked --manifest-path benches/ecall-composition/Cargo.toml -- --nocapture
python3 benches/ecall-composition/seam.py
git apply --check benches/ecall-composition/integration.patch
cargo build --release --offline --locked
cargo build --release --offline --locked -p mprove --example proof_anatomy_e
cargo test --release --offline --locked -p mprove --test ecall_a1_scenarios
bash scripts/selfcheck.sh
python3 benches/ecall-a1/native.py --source-root . --bin-dir target/release --anatomy target/release/examples/proof_anatomy_e --out target/ecall-composition-native
python3 benches/ecall-composition/record.py --components target/ecall-composition-components --native target/ecall-composition-native --out target/ecall-composition-record
```

The test evaluates all203 emitted claims against their real source tables,
rejects changed low/high field limbs and omission of all175 residual claims,
rejects changing/omitting all28 VS claims, and checks missing MEM4 address proofs
and changed priors. Saved bytes include every round and terminal value. Native
controls use the complete current production C3, whose bytes are unchanged by
this isolated crate. Its 437232B proof is distinct from the component experiment;
the smaller isolated component PCS is never reported as a proof-size gain.

`integration.patch` is a root-owned proposal against33d3221, requiring the RAM
modules and their module declarations. It preserves MEM4 under RGA1 framing,
runs the address binder before A1, and keeps every returned claim in the common
PCS. It does not include RAM-owner source/VS activation or claim full security.
The current A1 exact component indices refer to the complete current layout;
any future direct-only layout must use an explicit verifier-derived remapping.
