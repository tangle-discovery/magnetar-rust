# magnetar-rust

A zero-knowledge virtual machine lets you prove that a program ran correctly, so nobody has to run it again to trust the answer. [Magnetar](https://eprint.iacr.org/2026/2423) (Setty, IACR ePrint 2026/2423) is a new design for one, built from standard hashes so it stays secure against quantum computers, and its paper reports proving 7 to 9 million RISC-V cycles per second.

We gave the paper to teams of AI agents and asked them to build it in Rust from the text alone, with no reference code to copy.

They got a working prover. It proves and verifies real RV64 programs: Keccak, a SHA-256 Merkle path, LZ4 decoding, a radix sort, ERC-20 transfers. It is also about 3,000 times slower than the paper. This repository is that prover, and the record of how far agents carried a cryptography paper toward running code in eighteen days.

## Try it

```sh
cargo build --release --offline --locked
```

Dependencies are vendored, so the build needs no network. It leaves `magnetar-preprocess`, `magnetar-prove` and `magnetar-verify` in `target/release/`. The guest programs are prebuilt in [`guests/`](guests), and the benchmark and test harnesses are in [`scripts/`](scripts).

Start reading at [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). [`docs/SOUNDNESS.md`](docs/SOUNDNESS.md) covers the security argument and [`docs/WORKLOADS.md`](docs/WORKLOADS.md) the guest programs.

## Where it stands

Measured on 27 October 2026 by the project's own check on its own host. The paper used different hardware, so read each ratio as an order of magnitude.

| | This code | The paper |
| --- | --- | --- |
| Proving speed | 2,552 cycles/s | 7.2 to 8.7 million cycles/s |
| Proof size | 777 KB | about 613 KB |
| Verification | 38.9 ms | 11 to 13 ms |
| Peak memory | 2.5 GiB | about 6 GiB |

Proof size is within a third of the paper's, verification is about three times slower, and memory is lower. Proving speed is the gap. Where three orders of magnitude went is the open question, and the reason to read this code if you work on proof systems. [`handoff.md`](handoff.md) is the team's own account of what it tried, and [`RECORDS.md`](RECORDS.md) lists each measured record.

**Do not protect anything with this.** [`magnetar.json`](magnetar.json) declares 120 bits of security. No outside cryptographer has reviewed that claim, and the project's own later audit found places where the proof transcript takes in a commitment too late. Treat the code as a research artifact.

## How it was built

Between 16 October and 2 November 2026, 41 runs of agent teams worked on this code: 581 agent sessions over about 394 hours of run time. Agents wrote 2,763 of the repository's 3,021 commits. A person set the goal, automated checks judged each release against the paper's numbers, and operators decided when a run stopped.

`main` holds the version behind the latest formal record, from 27 October. Later work that never merged stays on its own branches: a faster prover on the run branches, and the security audit on the sandbox branches.

The teams ran on [Disco](https://disco.tangle.tools), which gives a research question to a team of agents and checks what they hand back.

## License

MIT or Apache-2.0, at your option, as declared in [`Cargo.toml`](Cargo.toml).

Built by Drew Stone with agent teams on Disco. The design is Magnetar's. Any mistake in this implementation is ours.
