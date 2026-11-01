---
kind: evidence
assessment: assessed-partial
---
# Shared frozen-profile artifact check

Current f1b9fcf 2^20 proof bytes remain UNKNOWN. No new scale proof was launched.

The committed prover-rate snapshot d9b1c2da27981f02695e9c9203371f27660f2082 has the exact f1b9fcf crates tree, source manifest, compiler/build/command/ELF/seed/hardware freeze and three native CLI binaries whose hashes equal anatomy-b’s binaries. Its calibration-e12 proof is byte-identical to anatomy-b’s independently generated small proof:537860 B total,287016 B Mosaic,SHA256 c814ceea8978fadc031e39bfd3579e969c49a7d37ad163f02dab96bc50176cc0. The independent byte ledger and eight malformed-accounting controls pass; native honest verification accepts and a changed proof rejects. No performance gain is inferred from equal hashes.

The committed e20 snapshot contains a valid true-bucket trace (732652 active/retired,315924 halted,1048576 padded rows), but no committed proof.bin. This is a statement about that immutable commit, not live-process status. bind_profile.py records WAITING_FOR_FROZEN_PROOF and bytes=UNKNOWN. The tool validates the source subtree, actual binary bytes, exact original command, ELF/seed hashes and trace; when a proof exists it checks the public instance, native acceptance/rejection and complete ledger. It executes no prove command. A fresh output directory is required for a new artifact commit.

Rerun: `python3 artifacts/proof-size/b/anatomy/bind_profile.py --commit d9b1c2da27981f02695e9c9203371f27660f2082 --point calibration-e12 --out artifacts/proof-size/b/anatomy/prover-rate-calibration` expects FROZEN_PROFILE_LEDGER_PASS. The corresponding `--point e20 --out artifacts/proof-size/b/anatomy/prover-rate-e20-snapshot` expects WAITING_FOR_FROZEN_PROOF. Full script and raw receipts are beside this page.

Runtime receipts confirm earlier source/trace pages and the first58 artifact pages were written (#4/#5/#7); long shared-store lock waits are observed. Compact full ledgers and assessed main page are still awaiting #9. Transient first-turn tool enumeration returned no Runtime tools and read_journal raised TypeError; tool discovery recovered the served Runtime methods on the next call. No private sidecar file was read after ls returned Permission denied. The journal’s retrieval receipt confirms this worker’s actual Runtime actor magnetar-rust-sandbox-20261101b:s2:s0.

Release status remains NOT SOLVED: the rc1 check reports Keccak did not halt within4096 cycles. The small native gates and byte ledgers do not close that requirement or the open construction/soundness claims. Target120 / established0. Root owns integration and live monitoring; this lane only consumed committed immutable artifacts.
