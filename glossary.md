# Magnetar terms, in plain words

Each entry says what the word means on the [reader page](handoff.md). The team's own pages use the paper's terms; the [architecture](docs/ARCHITECTURE.md), the [soundness assessment](docs/SOUNDNESS-CURRENT.md) and the [plan](review/plan.md) are where they are defined precisely.

| Term | Meaning here |
|---|---|
| zkVM | Software that runs a program and produces a proof that the run was correct, so someone else can check the proof instead of rerunning the program. Magnetar is one. |
| Program; guest; test program | The program whose run is proved. The check uses fifteen fixed programs, such as Keccak and the SHA-256 Merkle path, each compiled for plain RISC-V. |
| Hash program | A test program that computes a standard digest: [Keccak](docs/keccak4712-d.md), the permutation at the core of SHA-3, and the SHA-256 Merkle path, which runs [seven SHA-256 compressions](review/plan.md). These two need the most instructions. |
| The paper | Setty's Magnetar paper (Microsoft Research, [ePrint 2026/2423](https://eprint.iacr.org/2026/2423)), which this code implements and whose reported speed and proof size are the team's bar. |
| RV64I; plain RISC-V; the limited instruction set the check allows | The base [64-bit RISC-V](docs/ARCHITECTURE.md) instruction set, with no extensions. Plain RISC-V has no rotate instruction, which is why Keccak needs so many instructions. |
| Instruction; cycle; retired | One executed instruction of the program is one cycle. Retired means the program executed it, as opposed to a padding row. |
| Row | One line of the execution record the prover works from. Rows can outnumber instructions because of padding to a power of two and expansion of some instructions. |
| Request | The instruction count the check asks the prover to prove, passed as the `--cycles` flag. The check always asks for [4,096](review/plan.md). |
| Floor rule; restored behaviour | The restored behaviour: the prover proves the whole run, however long, at the next power of two above where it halts, and records the request inside the proof. The verifier accepts only when the request matches. The previous rule refused any run longer than the request. |
| Outside check; the check; checker | The withheld script that builds the delivered code, proves and verifies every program with fresh inputs, tries to make the verifier accept tampered proofs, and prints SOLVED or a failing line. Nobody on the team sees it. |
| Hidden stage; hidden tests | The part of the outside check that uses probes the team cannot see. The public steps are the part the team can copy and run itself: build, prove, verify with the program absent, and the tampered-proof checks. |
| Claims auditor; independent auditor | A reviewer on a different model family that recomputes every computed claim and tries to break every reviewed one, on every release. |
| Referee; dispute; objection | The check's referee is an outside party that rules on the team's claim that no honest implementation can meet a line of the check. The team files that claim as a dispute, the file [CHECK-DISPUTE.md](CHECK-DISPUTE.md), and keeps working while it is open. The outside check, its independent auditor and its referee are three different parties: the script that tests the code, the reviewer who checks the team's claims about it, and the judge of objections to the script's lines. |
| Release; release candidate | A frozen version of the code that the outside check reads. |
| Record | A release that passed the check and is kept as the best so far. |
| Proof | The bytes the prover writes. About one megabyte today. |
| Verifying key; fingerprint of the program | A small fingerprint of the program, [155 bytes](docs/prover-profile-e.md) here, that the verifier uses instead of the program itself. The check caps it at [4,096 bytes](docs/ARCHITECTURE.md) so it cannot smuggle the program in. |
| Prover; verifier | The program that writes a proof; the program that checks one. The verifier never receives the guest program. |
| Tampered-proof checks | Flip a byte of the proof, change the claimed output, present the proof against another program's key, or change the request. The verifier must reject each. |
| 120-bit security; proven level; bits | The paper's promise: forging a proof would need about two to the power [120](magnetar.json.md) operations, far beyond any realistic computation. The proven level is how much of that promise the team has proved for the whole system. Zero means the whole-system proof is unfinished, not that an attack exists. |
| Per-level parameter bound | What the sampling parameters alone guarantee for one layer of the commitment scheme, [123.68 bits](review/plan.md) here. It is one ingredient of whole-system security, not the whole. |
| Queries; rate | The sampling parameters of the commitment scheme: how many spots the verifier checks, and how much the data is expanded before checking. [149 queries at rate 1/8](magnetar.json.md) here. |
| Gap; required claim | A gap is a known shortfall the team declares in gaps.json. A required claim is one of the [36 claims](review/plan.md) the check must see settled; a declared gap on one blocks SOLVED. |
| Construction repair | Rebuilding a component the way the paper describes it, instead of patching around it. |
| Commitment; commitment scheme | A commitment is a cryptographic promise about values the prover fixes before it learns the verifier's challenges. The commitment scheme (the paper's MosaicPCS over Ligerito) is the machinery that makes and checks those promises. |
| Evaluation argument | The part of the commitment scheme that checks a claimed value against a commitment. The paper wants one per proof. |
| Virtual Spartan | The paper's argument that checks the arithmetic of each step, passing intermediate values to the arguments that produce them instead of committing them. |
| Memory checks; Twist | The arguments that check registers and memory were read and written consistently. |
| Instruction lookup; Shout | The argument that checks each step fetched a real instruction of the program, and exactly one. |
| Hash; SHA-256 | A standard digest function. Magnetar derives every challenge and every commitment from SHA-256, with no trusted setup, elliptic curves or lattices. |
| Transcript; hash-based proof | The record of every message the prover sends. Challenges are computed from it with SHA-256, so no live verifier is needed. The theorem that makes this safe, with its losses counted, is one of the open gaps. |
| Core-microseconds per cycle; processor time per instruction | Processor time summed across all cores, divided by the instructions proved. The paper's whole prover spends [1.67](review/plan.md); the team's spends [thousands](docs/prover-profile-e.md). Lower is better. |
| Stage | One phase of the prover, such as Virtual Spartan or the commitment scheme. The team measures each stage's share of the cost. |
| Peak memory; KiB | The most memory the prover held at once, in kibibytes. |
| Elapsed; CPU seconds | Wall-clock time; processor time summed over threads. |
| Independent references | QEMU, the Jolt tracer and Geth, each run on the same programs and inputs to confirm the outputs. |
| Vendored | Dependencies copied into the repository so the build needs no network. |
| Lead engineer | The agent that integrates the teams' work, owns every release, and wrote the plan. The team's pages call it the root. |
| Handoff | This reader page, handoff.md. |
