---
kind: evidence
---
# Independent EVM output comparison

The delivered EVM guest and official Geth agree on all72 tested outputs:37 successful transfers and35 exceptional halts with storage restored. Five intentionally degraded reports are rejected. This settles the execution-reference evidence for these cases, with external claims review still pending. It supplies no proof-security or instruction-budget certificate.

Geth1.17.10-stable-1df30b18 was downloaded from the [official standalone bundle](https://gethstore.blob.core.windows.net/builds/geth-alltools-linux-amd64-1.17.10-1df30b18.tar.gz). The [provenance](../artifacts/root-j/evm/provenance.json) records its source and archive digest. Geth is a GPL-3.0-or-later independent reference process; the delivered Rust workspace neither links it nor needs it to build. The guest ELF and native runner hashes are pinned in the [native receipt](../artifacts/root-j/evm/run/receipt.json).

The [rerunner](../scripts/reference-evm.py) supplies the commission's exact bytecode, BE256 calldata and storage state to Geth, then compares its output with the unchanged guest. Inputs include four byte patterns, four repeated-word boundaries and64 deterministically generated seeds. It reads VM errors explicitly because Geth's run command exits zero even on EVM errors. Unexpected errors, absent outputs, failed processes and mismatches fail the comparison.

The fixed bytecode jumps to0x1d on insufficient balance, while its JUMPDEST is at0x1e. Real Geth therefore reports invalid-jump exceptional halt on35 cases, restoring storage and producing success0. The guest maps that branch to a revert; its emitted public result is the same. This is an output-equivalence comparison for the commissioned program, not a claim that these internal failure classes are identical or that the guest is a general EVM implementation.

```sh
python3 scripts/reference-evm.py --evm ../tools/geth/evm --out artifacts/recheck-evm
```

Expected stdout: GETH_GUEST_REFERENCE_PASS cases=72 calibration=5. The external executable must match the recorded version and digest. The guest output comparison uses a generous1048576instruction budget; the separate4096budget conflict stays open. No second-zkVM comparison is claimed.
