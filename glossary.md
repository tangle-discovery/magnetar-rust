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
| Opening; evaluation argument | A proof check connecting a claimed value at a chosen point to a commitment. The required single evaluation argument remains open. |
| Field; F256 | Arithmetic with a specified finite set of values. F256 is the binary field with 2^256 elements used by the repaired paths. Arithmetic, challenge points, weights and encodings must agree. |
| Tape | The public input/output consistency path. Its remaining arithmetic audit is a security obligation. |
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

The current [parameter audit](docs/noninteractive-security-a.md) distinguishes a conditional bound for part of a proof from a bound for the complete system. A query is a sampled proximity check; rate 1/8 describes the code expansion used by those checks. A union bound adds failure bounds across levels. These calculations still depend on the surrounding protocol premises.
