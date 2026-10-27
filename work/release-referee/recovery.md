---
kind: process
---
# Corrective release referee recovery

Recovered the published native evidence and pushed `de9857e6fa1f4b34bfd35abde846203656aca7f3` before experiments. The predecessor's interrupted continuation was a provisioning/driver timeout, not an assessed scientific failure. Its earlier native cycle counterexample and RAM completeness findings remain evidence, and its published logs and proofs are preserved.

Exact corrective source is `6c5daabe27353457379e5f03f3e2cee51cad00fb`, the published root integration of `6e3ea4129cf2b6c5c037c99265e30b54dd7badf6` on strict-budget `799cc9c`. The three patch files have identical bytes to `6e3ea41`. This leaf creates no release candidate and spawns or monitors nobody.

Field: zero-knowledge proof engineering. Expert moves: independently count retired instructions; calibrate jail denial before exec; distinguish precommit order from full Fiat-Shamir security. Raw sources: retained proof bytes and native receipts, full mounted commission and claim ledger, exact Rust source. Methods: offline locked Cargo build/tests, native boundary scenarios, fresh independent RV64I ELF generator, restored Landlock helper, proof/public/key/counter mutations, source dataflow audit. Outside check: honest native verification must accept with all guest ELF reads denied; every named mutation and insufficient cycle ceiling must reject. The independent submission check assesses this partial audit; only the unchanged external release gate can settle the full commission.

```text
Recover de9857e and its published native evidence. Audit the exact root integration of strict ceilings and 6e3ea41 using offline locked release build/tests and the two specified scripts. Restore the existing Landlock helper, deny reads of every generated and delivered ELF, and require honest acceptance plus proof/public/key/counter rejection. Inspect all fixed auxiliary builders and immutable PCS ownership before challenges. Publish exact native artifacts and costs, preserve required FS/F256/RAM/reference/performance gaps and c309bb08b9af, and submit an assessed partial checkpoint with overall_security=UNKNOWN.
```

Work is in progress. Rust was absent from this recovered box. Initial installation inherited an unwritable CARGO_HOME and failed; retry explicitly uses supported home-scoped Cargo/Rustup caches. Exact setup logs are retained. No baseline experiment is repeated.
