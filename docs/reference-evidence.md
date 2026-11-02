---
kind: evidence
---
# External reference evidence (run 20261102a, rerun 2026-11-02)

Four independent references were rerun in this run on fresh seeds against the unchanged delivered guest ELFs and the generated programs. Every in-ABI case agrees byte for byte. This index is for the claims auditor; each section names the rerun command, the pass line it printed here, the committed receipt and what cannot be rerun offline. The retained seeds are in [seeds.json](../artifacts/verify-growth/references/seeds.json): four boundary seeds (zero, all 0xff, bytes 00 to 1f ascending, descending) plus three fresh 32-byte seeds drawn in this run (d49b1286…57f3, 134278a3…ca51, b695eaea…9f1a).

| Claim | Reference | Cases | Equal | Receipt |
|---|---|---|---|---|
| reference-rv64i | QEMU 10.2.4 system mode, GDB-served ECALL ABI, beside the check-style Python referee and the delivered interpreter | 336 (48 guests, 7 seeds) | 322, plus 14 out-of-ABI rows (2 generated programs that address memory at or above 2^32) | [rv64i/receipt.json](../artifacts/verify-growth/references/rv64i/receipt.json), [table](../artifacts/verify-growth/references/rv64i/table.md) |
| reference-second-zkvm | Jolt tracer at 7a052796 with the run-j ABI adapter, outputs and retired counts | 336 | 322, plus the same 14 out-of-ABI rows | [jolt/receipt.json](../artifacts/verify-growth/references/jolt/receipt.json) |
| reference-fips-hashes | NIST CAVP SHA-256 and XKCP Keccak-f[1600] vectors; openssl, vendored Rust sha2 and keccak, a FIPS 202 transcription | 71 | 71 | [fips/receipt.json](../artifacts/verify-growth/references/fips/receipt.json) |
| reference-evm | geth evm 1.17.10 on the commissioned bytecode and on bytecode assembled from the commission prose for the other three token workloads | 300 (4 workloads, 75 seeds) | 300 | [evm/receipt.json](../artifacts/verify-growth/references/evm/receipt.json) |

The probes stayed intact: `scripts/check-all-guests.sh` on the same tree printed `CHECK_ALL_GUESTS PASS 15/15 cycles=4096 commit=29e4ba3b1a88` ([receipt](../artifacts/verify-growth/references/check-all-guests.json)). None of the commits for this evidence touch crates/, guests/ or magnetar.json.

## reference-rv64i: QEMU

```
python3 scripts/reference-rv64i-root.py --guests all --fresh-seeds artifacts/verify-growth/references/seeds.json --out /tmp/rv64i
RV64I_REFERENCE_PASS guests=48 seeds=7 cases=336 equal=322 retired_equal=322 out_of_abi=14 frozen_agrees=273 calibration=8 qemu='QEMU emulator version 10.2.4'
```

System-mode `qemu-system-riscv64 -machine none -cpu rv64i`, the ELF loaded by QEMU's generic loader, the commission's four ECALLs served over the GDB remote protocol by the unchanged adapter [artifacts/reference-rv64i/qemu_abi.py](../artifacts/reference-rv64i/qemu_abi.py) (hardware breakpoints at the ECALL sites), plus a single-step pass that counts retired instructions. User-mode qemu-riscv64 was not used because it interprets ECALL as a Linux system call, which the commission's ABI is not. Each case also runs the delivered interpreter (target/release/rvrun), the frozen check-style referee scripts/referee/rvref.py, its corrected copy artifacts/reference-rv64i/corrected/rvref.py, and the commission-text model. The frozen referee lacks SUBW, SRAW and SRAIW and agrees on 273 of the 322 in-ABI rows (it faults with "bad op-32" or "bad op-imm-32" on sha256 and six generated programs); the corrected copy agrees on all 322, in output and in retired count. Set `--qemu` or RV64_QEMU to a system-mode QEMU; without one, [artifacts/reference-rv64i/provision.py](../artifacts/reference-rv64i/provision.py) fetches the pinned Debian package (network).

## reference-second-zkvm: Jolt

```
python3 scripts/reference-jolt.py --jolt ../tools/jolt/target/release/examples/magnetar_abi --guests all --fresh-seeds artifacts/verify-growth/references/seeds.json --out /tmp/jolt
JOLT_REFERENCE_PASS guests=48 seeds=7 cases=336 equal=322 out_of_abi=14 calibration=7
```

Build as [reference-jolt-j.md](reference-jolt-j.md) describes (clone a16z/jolt, checkout 7a052796e37311205cfc0add809bc012c44baa02, apply [abi.patch](../artifacts/root-j/jolt/abi.patch), copy [magnetar_abi.rs](../artifacts/root-j/jolt/magnetar_abi.rs), `cargo build --release --locked -p tracer --example magnetar_abi`); here rustc 1.99.1 built it in 73 s and the binary's sha256 is 799b2d205646344f5148a3ae4775acef92ea197d5e122c8ed1396037e9c0f174. Cloning and crate downloads need the network. The keccak-f1600 ELF changed after run j's Jolt and QEMU evidence (4,712-instruction rebuild), so this rerun is the first Jolt and QEMU evidence on the delivered Keccak guest.

## reference-fips-hashes

```
python3 scripts/reference-fips.py --fresh-seeds artifacts/verify-growth/references/seeds.json --out /tmp/fips/receipt.json
FIPS_GUESTS_PASS cases=71 failed=0 cavp_vectors=65 cavp_rust_sha2=65 cavp_openssl=65 xkcp_examples=2 xkcp_rust=2 xkcp_fips202=2 calibration=5
```

Fully offline: the vectors are committed under [artifacts/verify-growth/references/fips/vectors/](../artifacts/verify-growth/references/fips/vectors/) (NIST SHA256ShortMsg.rsp from shabytetestvectors.zip, sha256 929ef80b…c9b8; XKCP KeccakF-1600-IntermediateValues.txt, sha256 db094754…30d4) and the oracle [scripts/fips-oracle](../scripts/fips-oracle/) builds from vendor/ with `--offline`. With the 426 KB SHA256LongMsg.rsp also present (sha256 6fac36f3…0974, not committed) the same command validated 129 vectors; that receipt is [fips/receipt-with-longmsg.json](../artifacts/verify-growth/references/fips/receipt-with-longmsg.json). The CAVP 256-bit message and the XKCP all-zero state are driven directly through the guests; the other vectors validate the oracles, which then judge the guests on the seeds.

## reference-evm: geth

```
python3 scripts/reference-evm.py --evm ../tools/geth/geth-alltools-linux-amd64-1.17.10-1df30b18/evm --guests all --fresh-seeds artifacts/verify-growth/references/seeds.json --out /tmp/evm
GETH_GUEST_REFERENCE_PASS cases=300 equal=300 workloads=4 seeds=75 calibration=6
```

The bundle geth-alltools-linux-amd64-1.17.10-1df30b18.tar.gz was fetched here and its sha256 f991c32e5b7bb68db97a1b06d50c7c06f6aa9ae84d8f6f9b2301dc02cad2a7cf equals [artifacts/root-j/evm/provenance.json](../artifacts/root-j/evm/provenance.json); the evm binary is d8cfddad15a8c601e7b069bc5973ad073dbc2d632b8c5ab50e513ef27c53d6da. Fetching it needs the network. erc20-transfer, erc20-transfer-from and erc20-mixed-block have no commissioned bytecode; the rerunner assembles the commission's checked-transfer rules into EVM bytecode (hex in the receipt) so geth is a real-EVM oracle for them too, beside the Python model.

## The two out-of-ABI generated programs

fresh-lui-auipc and fresh-mem-bss (guests/fresh/) dereference sign-extended addresses 0xFFFFFFFFFFF00000 and 0xFFFFFFFF7FFFFF00. The commission defines data memory only below 2^32. The check-style referee faults ("store above 2^32", "load above 2^32"), QEMU traps to the reset trap vector, Jolt's adapter stops with an out-of-bounds error, and the delivered interpreter wraps the address to 32 bits. Both rerunners report these 14 rows as OUT-OF-ABI with every engine's behaviour and accept them only when the referee fault and the trap or stop are both present; they are never counted equal. The fifteen delivered guests never touch such an address.
