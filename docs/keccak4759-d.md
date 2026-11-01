The Keccak-f[1600] guest now retires 4,759 RV64I instructions for all 24 rounds
and all 200 output bytes, down from 5,135. The worker candidate is c66894b;
root independently rebuilt its Rust source with the mounted Rust 1.90.0
`riscv64imac-unknown-none-elf` target, opt-level=3, panic=abort, the guest linker
script and the existing RV64I normalizer. The rebuilt normalized ELF is byte
identical to both delivered copies. Its hash is
`1868de70e251a426d141764fc2aa46dff61d3369d659a3ea438a10af76e488cb`.

The generated straight-line program has 4,759 instruction words, 30 ECALLs,
no branches or jumps, no initialized data segment and ELF flags zero. Its
execution cost is input independent. Root's native runner also measures 4,759
retired instructions. The zero-state output agrees with the mounted XKCP
reference vector and with the proof's public output. The existing hash-output
battery passes all 34 cases; that battery includes one Keccak vector and 33
SHA-256/Merkle cases, not 34 Keccak vectors.

Root's native proof gate accepts the honest proof at the 8,192-instruction
request, rejects a modified proof, changed public output and changed requested
cycle count, and rejects the 4,096-instruction request without writing proof or
public files. These controls use the terminal-v4 production executables, whose
hashes are in the receipt. They establish these controls, not whole-system
soundness or a new independent ISA certificate. The verifier's working
directory contains only its inputs; this gate makes no OS read-denial claim.

Rerun `python3 benches/guest_proof_gate.py --program guests/keccak-f1600.elf
--out bench-results/keccak-proof-fresh` after the locked release build. The
root result is [the receipt](../bench-results/d/keccak4759-proof/receipt.json).
The guest remains **663 instructions over the required 4,096 ceiling**. The
success check and Keccak claim remain open; no ceiling or ISA rule was changed.
