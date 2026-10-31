---
kind: evidence
---
# Independent Jolt execution comparison

All15 unchanged delivered guest ELFs agree with the independent Jolt tracer on7 inputs each:105 exact outputs AND retired-instruction counts. The comparison was repeated with a committed rerunner; all105 cases pass again and five degraded-report controls reject. This supplies the commission's output-only second-zkVM execution evidence, with external review still pending. It generates no Jolt proof.

Primary source: [Jolt at7a052796e37311205cfc0add809bc012c44baa02](https://github.com/a16z/jolt/tree/7a052796e37311205cfc0add809bc012c44baa02/tracer), the baseline revision named in the paper. The tracer is MIT-licensed; upstream authors and provenance remain in its Cargo manifest/source. Its normal jolt-emu target compiled with Rust1.95.0. It stays outside Magnetar's offline build/dependency graph. Its field/curve dependencies belong to the independent comparison only.

The [adapter](../artifacts/root-j/jolt/magnetar_abi.rs) loads the same PT_LOAD program bytes at their actual ELF addresses and starts with the commission's registers. It handles only the four commissioned ECALLs and marshals their byte I/O. Every other instruction runs through upstream Jolt fetch/decode/execute. The [eight-line upstream patch](../artifacts/root-j/jolt/abi.patch) changes the memory base to zero, exposes a PC update after a handled ECALL and initializes Jolt's existing sparse memory backing for the full32-bit address space. No instruction operation is replaced. Harvard fetch bounds and the exact instruction limit are checked by the adapter; this comparison does not establish full ISA equivalence or proof soundness.

Inputs are zero, all-ones, ascending bytes, descending bytes and three newly sampled32-byte seeds. Their exact bytes are [retained](../artifacts/root-j/jolt/seeds.json). Native executable, guest, adapter and patch digests plus all commands and raw output references are in the [rerun receipt](../artifacts/root-j/jolt/rerun/receipt.json). The [rerunner](../scripts/reference-jolt.py) rejects missing cases, failed processes, empty outputs, mismatched outputs and mismatched retirement counts.

Build the independent adapter from the pinned source:

```sh
git clone https://github.com/a16z/jolt.git ../tools/jolt
git -C ../tools/jolt checkout 7a052796e37311205cfc0add809bc012c44baa02
git -C ../tools/jolt apply ../../repo/artifacts/root-j/jolt/abi.patch
cp artifacts/root-j/jolt/magnetar_abi.rs ../tools/jolt/tracer/examples/magnetar_abi.rs
cd ../tools/jolt
cargo +1.95.0 build --release --locked -p tracer --example magnetar_abi
```

Then, from the Magnetar workspace:

```sh
python3 scripts/reference-jolt.py --jolt ../tools/jolt/target/release/examples/magnetar_abi --out artifacts/recheck-jolt
```

Expected stdout: JOLT_REFERENCE_PASS guests=15 seeds=7 cases=105 calibration=5. The generous1048576instruction comparison budget is separate from the still-open4096instruction fit of two hash guests. QEMU evidence and the external ISA/claims review remain separately qualified.
