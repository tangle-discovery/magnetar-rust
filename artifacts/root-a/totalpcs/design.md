# Joint authenticated-fold candidate (not a soundness certificate)

Regime: original Magnetar §5.2 disjoint subcube batching and ring switching;
canonical Ligerito committed F128 tables / F256 weights and sum-check, S149,
rate1/8. Baseline C3 uses tensor witness encoding and Lagrange ROM/RAM0.
Original paper makes ROM public; compact VK/program-free requirement requires
its authenticated evaluations instead. This compiler is an explicit extension,
not a theorem attributed to Magnetar. Full-system established bits remain 0.

The baseline has three terminal evaluation arguments (witness, ROM, RAM0).
Keep the early witness root and the two static VK roots. First run existing
per-table claim batching and ring switching WITHOUT calling terminal open.
For table i, obtain (cm_i, params_i, r_i, v_i). Its initial chop is (mu_i,nu_i).
Define V_i(b)=sum_c eq(r_i.low,c) T_i(c,b), F256-valued. Place these vectors on
disjoint canonical suffix blocks of one H over m variables, zero elsewhere.
Commit the F128 component split of H (lo,hi pairs) before ANY row query.
This is an internal folded-vector commitment, like Ligerito's recursive roots.

Authenticate top-codeword rows of each original root, sample alpha_i,lambda_i,
gamma_i after the rows, and set
  g_i(b)=lambda_i eq(r_i.high,b)+sum_j alpha_i^j L_i(q_ij,b),
  C_i=lambda_i v_i+sum_j alpha_i^j <row_ij,eq(r_i.low)>.
Put gamma_i*g_i on H's corresponding suffix block to form h. Run ONE joint
sum-check on sum_x H(x) h(x)=sum_i gamma_i C_i. There is one terminal H(r).
Verifier evaluates h(r) via suffix equality and the canonical implicit
Lagrange/tensor row evaluator (no program/table and no exponential table).
The exact canonical pair-selection identity converts H(r) to ONE claim on the
F128 split table, discharged by ONE canonical Ligerito argument. No original
root has an independent sum-check terminal or an independent Ligerito proof.

Transcript v1 (all shared mhash Transcript/dom::PCS): bind version, ordered
labels, root, complete params/basis, point length/coordinates/value; absorb
joint folded root; for every input in canonical order draw queries and absorb
authenticated row bytes; only then draw alpha,lambda,gamma per input; absorb
joint round messages before each challenge; absorb joint terminal H value;
then canonical single Ligerito transcript. Full C3 VK/input/output/header and
cm_G prefix remains before the first VS/stage challenge. Reabsorbing roots
here frames the evaluation statement and never substitutes for early binding.

Identity checks: direct canonical encoder row folds versus naive MLE;
H block restrictions equal V_i; joint scalar sum equals independent C_i;
closed h(r) equals dense h MLE; exact pair selection; prover/verifier terminal
transcripts equal; all source root/params/role/point/value substitutions reject.
Expected input list comes from verifier-owned residual claims, never proof data.

Conditional statistical accounting (not outside reviewed): each partial top
oracle carries its own unique-decoding query charge; add terminal Ligerito's
partial levels. Additional alpha isolation <=sum_i(S_i-1)/2^256; per-input
lambda isolation <=k/2^256, gamma mixing <=1/2^256, joint sum-check <=2m/2^256.
This conservative decomposition needs a formal adaptive multi-oracle extraction
review and exact full theorem; the original standalone ledger cannot be reused
unchanged. Per-table Mosaic/ring losses still add. Pair selection/suffix lifts
are exact. Merkle CR/ROM/QROM and complete FS losses remain independent open
gates. No tuning/promotion or 120-bit certification follows from passing tests.

Integration root owns c3.rs. Virtual owner must remove virtual components and
provide exactly residual committed claims. Keep VK155B and no program argument
in verification; change proof section version/codecs as needed, reject legacy
and extra/missing sections. No new program fields or input-dependent preprocess.
