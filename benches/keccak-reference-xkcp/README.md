# Independent Keccak reference

These four upstream files are unmodified XKCP source at commit
`5585d0213203c0c5b2dfdf3b34f5da9275abc3e7`; provenance.json records each
original path, pinned URL and SHA256. The three XKCP files carry CC0 notices.
brg_endian.h carries Brian Gladman's permissive redistribution notice, retained
in full in that file. These are compatible with this repository's use.

This is a host correctness oracle only. It is not linked into the guest or
the Rust prover. The benchmark builds it offline with the system C compiler,
initializes 200 zero bytes, adds the 32 seed bytes, invokes exactly 24 raw
permutation rounds and extracts all 200 bytes. It does not implement SHA3
padding or replace the guest computation with a host call.

Run from the repository root:

```sh
python3 benches/keccak_xkcp.py --diagnostic bench-results/e/keccak-seed-layout/diagnostics.json --out bench-results/e/keccak-xkcp
```

Binary redistribution notice for the included endian header:

Copyright (c) 1998-2008, Brian Gladman, Worcester, UK. All rights reserved.

The redistribution and use of this software (with or without changes)
is allowed without the payment of fees or royalties provided that:

1. source code distributions include the above copyright notice, this list
   of conditions and the following disclaimer;
2. binary distributions include the above copyright notice, this list of
   conditions and the following disclaimer in their documentation;
3. the name of the copyright holder is not used to endorse products built
   using this software without specific written permission.

This software is provided 'as is' with no explicit or implied warranties
in respect of its properties, including, but not limited to, correctness
and/or fitness for purpose.
