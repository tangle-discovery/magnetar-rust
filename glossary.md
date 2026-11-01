# Magnetar terms

These explanations follow the [construction contract](docs/ARCHITECTURE.md), [repair ledger](gaps.json.md) and [current plan](review/plan.md).

| Term | Meaning here |
|---|---|
| zkVM | A system for proving a program's execution so another party can check the proof. |
| Guest; RV64I | The program being proved; the base 64-bit RISC-V instruction set used by this machine. |
| Execution row; trace | Execution rows used to construct a proof. Virtual instructions and padding can make this longer than the retired instruction count. |
| Virtual segment; virtual discharge | Intermediate values checked through the arguments that produce them, rather than committed separately. Implementing this faithfully remains open. |
| Commitment | A cryptographic binding to values that later proof checks must respect. |
| PCS; MosaicPCS | Polynomial commitment scheme; Magnetar's method for packing and binding proof values and checking evaluation claims. |
| Opening; evaluation argument | A proof check connecting a claimed value at a chosen point to a commitment. The integrated joint proof shares one authenticated fold and terminal proof; its extraction and composition argument remains open. See the [joint construction](docs/jointpcs-profile-d.md). |
| Field; F256 | Arithmetic with a specified finite set of values. F256 is the binary field with 2^256 elements used by the repaired paths. Arithmetic, challenge points, weights and encodings must agree. |
| Tape | The public input/output consistency path. The full F256 repair is integrated; complete reduction and extraction accounting remains open. |
| BinarySpartan; Virtual Spartan | Arguments checking execution arithmetic constraints and connecting their intermediate values. |
| BinaryTwist | Consistency arguments for registers and memory. |
| BinaryRouter | Arguments checking shifts and subword-store routing. |
| BinaryShout | The lookup argument connecting execution to the preprocessed instruction table. Its exact-one selection checks need composition review. |
| Ligerito; ring switching | The evaluation proof beneath MosaicPCS, and the reduction connecting packed values to it. Their errors belong in the security accounting. |
| Fiat–Shamir; noninteractive security; extraction | Deriving proof challenges from a hash transcript so verifier interaction is unnecessary. Extraction is the theorem’s guarantee that an accepted proof can be connected to a valid witness. The complete theorem and its losses remain open. See the [theorem audit](docs/noninteractive-security-a.md). |
| Retired instruction | An instruction the guest actually executed. Raising the allowed count can add halted padding rows without lengthening the execution. See the [budget and trace assessment](docs/SOUNDNESS-CURRENT.md). |
| Security bound; established security bits | The complete system's justified security level. Zero currently means no nontrivial complete bound has been established; the target remains 120. |
| ABI | Exact input, output and execution rules shared by guests and comparison tools. |
| RSS | Resident memory. Stage samples are observed lower bounds; a kernel lifetime peak measures a different quantity. |
| Standard digest; hash | A standard digest operation used by transcripts and commitments. |
| Handoff | The reader's decision memo. |
| Release candidate | An immutable version submitted for checking. |
| Checker | The program running the correctness checks. |

The current [parameter plan](review/plan.md) distinguishes a conditional bound for part of a proof from a bound for the complete system. A query is a sampled proximity check; rate 1/8 describes the code expansion used by those checks. A union bound adds failure bounds across levels. These calculations still depend on the surrounding protocol premises.

| Additional term | Meaning here |
|---|---|
| Native gate | A build or execution check run by the compiled Rust commands, with source and binary bindings in its receipt. |
| Consumer; discharge | The argument responsible for checking an intermediate evaluation claim. Discharge means proving that claim through that argument. |
| Exact-one selection | The instruction-lookup requirement that exactly one table entry is selected; its current composition obligations are in the [assessment](docs/SOUNDNESS-CURRENT.md). |
| Knowledge error; extraction | The error guarantee for recovering a valid witness from an accepted proof. Full-system witness recovery remains open. |
| Folded PCS oracle; protocol prefix | A reduced table used by the commitment proof; the messages and challenges sent so far. Their recovery premises are in the [compiler audit](docs/noninteractive-security-c.md). |
| Per-round; composed bound | A bound for one protocol round; a bound accounting for the complete combination of reductions. One does not establish the other. |
| Proximity query; code rate; union bound | A sampled check of closeness to a code; the ratio of data to encoded symbols; adding component failure bounds. The [plan](review/plan.md) gives the conditional calculation. |

The [current assessment](docs/SOUNDNESS-CURRENT.md) and [compiler audit](docs/noninteractive-security-c.md) govern the active-field and extraction terms above. The earlier theorem audit retains its own older source binding.

| Term | Meaning here |
|---|---|
| Terminal binding | Authenticating the final evaluation value to the committed oracle. A [source repair](docs/noninteractive-security-d.md) has local and compiled-command supporting controls; full composition remains open. |
| Root | The lead engineer coordinating shared changes and final integration. See the [plan](review/plan.md). |
| Verifying key | The compact program commitment and public parameters needed to check a proof without receiving the program. See the [architecture](docs/ARCHITECTURE.md). |
| ECALL; a1 | A guest instruction that requests an input/output or exit operation; a1 is the register specifying output length. Proving its full register read remains a [required repair](gaps.json.md). |
| Core time; CPU seconds | Processor time summed across the process's threads. Elapsed time also includes waiting and scheduling. The [measurement account](docs/prover-profile-d-repaired.md) distinguishes whole-process counters from stage samples. |
| Extraction and composition | Establishing that accepted proof claims correspond to valid underlying values, and that the separate guarantees remain valid when combined. The complete argument remains open in the [current assessment](docs/SOUNDNESS-CURRENT.md). |
| Construction claim; construction change | A requirement about how the proof checks fit together; a change to that arrangement. The [plan](review/plan.md) requires the paper’s prescribed arrangement and a complete justification for its use. |
| Valid-proof and changed-proof checks | Run the compiled verifier on an honest proof and require acceptance; change the proof or its claimed result, key or requested count and require rejection. These are development controls with the [source-bound scope](docs/prover-profile-e.md) recorded for each build. |
