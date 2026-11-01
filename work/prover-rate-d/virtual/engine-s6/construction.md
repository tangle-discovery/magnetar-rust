---
kind: evidence
---
# Packed construction and exact identities

Step1 (`3e0f34ec`) computes the Boolean outer round's matrix images on128 original binary instances in parallel u128 lanes. Its quadratic residuals are64 pair masks. Every residual coefficient is computed, including nonzero residuals on invalid assignments; public rho weights are XORed into selected pairs before full-F256 instance weighting. This changes neither the round polynomial nor any transcript frame. It is computational lane packing; the existing128-bit PCS packing and ring switching are unchanged.

The inner argument already owns w_fold(c)=sum_u eq(r_inst,u)W(u,c). Restricting this vector to an exact segment commutes with instance folding. Step1 computes each segment value from that restriction, retaining its local low-coordinate point and fixed high suffix. It removes an additional full T*columns witness scan and eq-table reconstruction. Existing padding values remain zero. The reference full scan remains in property tests.

Step2 compiles a source matrix row's consecutive coefficients beta^j into exact native-K bit windows: sum_i beta^(shift+i)*W(col+i)=K(word_bits(col,width)<<shift), for shift+width<=128. Other coefficients remain exact conditional XOR terms. Public suffix contributions are fixed across instances and computed once. No coefficient, matrix row or constraint is dropped.

Linearity gives M(sum_i eq(r,i)z_i)=sum_i eq(r,i)M(z_i). The early field path evaluates the right side using original packed-K images, then embeds/weights each image in F256. It avoids multiplying every folded witness bit by its K matrix coefficient. The source geometry selects it when 2^level times the number of dynamic non-Boolean forms is smaller than the number of scalar matrix coefficients. This is an algebraic operation bound, with the old path retained beyond the crossing; no security parameter or field backend changes. Every coordinate and terminal remains F256, including high halves. Only source-sized compiled forms and per-pair values are stored; no full F256 instance cube is introduced.

The two outer engines may share their fully instance-folded witness only after exact witness-object, public suffix and full-F256 prefix-point equality. Their different matrices and tau-dependent weights remain separate. A different source, suffix or prefix point falls back to independent evaluation. The shared boundary feeds the same inner witness evaluation, and each consumer still receives its exact point/value.

All six computing consumers and14 direct residual claims remain mandatory. Root owns production C3 activation, jointPCS, shared field/hash/transcript interfaces and msumcheck coordination. These changes touch only mspartan. Full virtual coverage, address semantics, security bits and c309bb08b9af remain open. No paper-scale or independently credited whole-prover speedup is asserted.
