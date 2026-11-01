# Magnetar terms

These explanations follow the [construction contract](docs/ARCHITECTURE.md), [repair ledger](gaps.json) and [current plan](review/plan.md).

| Term | Meaning here |
|---|---|
| zkVM | A system for proving a program's execution so another party can check the proof. |
| Guest; RV64I | The program being proved; the base 64-bit RISC-V instruction set used by this machine. |
| Trace | Execution rows used to construct a proof. Virtual instructions and padding can make this longer than the retired instruction count. |
| Virtual segment; virtual discharge | Intermediate values checked through the arguments that produce them, rather than committed separately. Implementing this faithfully remains open. |
| Commitment | A cryptographic binding to values that later proof checks must respect. |
| PCS; MosaicPCS | Polynomial commitment scheme; Magnetar's method for packing and binding proof values and checking evaluation claims. |
| Opening; evaluation argument | A proof check connecting a claimed value at a chosen point to a commitment. The required single evaluation argument remains open. |
| Field; F256 | Arithmetic with a specified finite set of values. F256 is the binary field with 2^256 elements used by the repaired paths. Arithmetic, challenge points, weights and encodings must agree. |
| Tape | The public input/output consistency path. Its fresh weighting points still use F128; the source-bound conditional charge falls short of the security target at the audited geometry. [Tape accounting](docs/noninteractive-security-a.md). |
| BinarySpartan; Virtual Spartan | Arguments checking execution arithmetic constraints and connecting their intermediate values. |
| BinaryTwist | Consistency arguments for registers and memory. |
| BinaryRouter | Arguments checking shifts and subword-store routing. |
| BinaryShout | The lookup argument connecting execution to the preprocessed instruction table. Its exact-one selection checks need composition review. |
| Ligerito; ring switching | The evaluation proof beneath MosaicPCS, and the reduction connecting packed values to it. Their errors belong in the security accounting. |
| Fiat–Shamir; noninteractive security | Deriving proof challenges from a hash transcript so verifier interaction is unnecessary. The complete theorem and its losses remain open. |
| Established security bits | The complete system's justified security level. Zero currently means no nontrivial complete bound has been established; the target remains 120. |
| ABI | Exact input, output and execution rules shared by guests and comparison tools. |
| RSS | Resident memory. Stage samples are observed lower bounds; a kernel lifetime peak measures a different quantity. |
| Hash | A standard digest operation used by transcripts and commitments. |
| Handoff | The reader's decision memo. |
| Release candidate | An immutable version submitted for checking. |
| Checker | The program running the correctness checks. |
| F128; conditional security bits | F128 has 2^128 elements. A conditional bound assumes named premises hold; it becomes a whole-system claim only after all reductions and security losses have been accounted for. [Current audit](docs/noninteractive-security-a.md). |
| Public instance; JSON | The program identity, input and claimed output bound by the proof; JSON is the text format used to carry that statement. [Current repair](release/rc2.md). |
| Native recovery; UNKNOWN | Recovering a measurement from its actual running session and retained files. UNKNOWN means the required result or evidence has not been obtained; admission or a missing reply supplies no measurement. [Growth recovery](work/verify-growth/recovery-a-growth.md). |
| Byte anatomy; isolated experiment | Accounting for which proof sections occupy the bytes; a separately checked candidate awaiting integration and security review. The current joint-PCS experiment remains outside production. [Release evidence](release/rc3.md). |
