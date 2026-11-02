| guest | seed | guest (rvrun) | qemu | python (corrected) | verdict | retired native / qemu-step / python |
|---|---|---|---|---|---|---|
| fibonacci | zero 0000..0000 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 108 / 108 / 108 |
| fibonacci | ones ffff..ffff | guest 8 B c226..a637 | qemu 8 B c226..a637 | python 8 B c226..a637 | EQUAL | 263 / 263 / 263 |
| fibonacci | ascending 0001..1e1f | guest 8 B 37ae..3dc9 | qemu 8 B 37ae..3dc9 | python 8 B 37ae..3dc9 | EQUAL | 108 / 108 / 108 |
| fibonacci | descending 1f1e..0100 | guest 8 B 9be5..ea76 | qemu 8 B 9be5..ea76 | python 8 B 9be5..ea76 | EQUAL | 263 / 263 / 263 |
| fibonacci | fresh0 d49b..57f3 | guest 8 B 623c..200a | qemu 8 B 623c..200a | python 8 B 623c..200a | EQUAL | 208 / 208 / 208 |
| fibonacci | fresh1 1342..ca51 | guest 8 B 0568..61c9 | qemu 8 B 0568..61c9 | python 8 B 0568..61c9 | EQUAL | 203 / 203 / 203 |
| fibonacci | fresh2 b695..9f1a | guest 8 B d042..034f | qemu 8 B d042..034f | python 8 B d042..034f | EQUAL | 218 / 218 / 218 |
| hot-cell-increment | zero 0000..0000 | guest 8 B 5eb6..1a0d | qemu 8 B 5eb6..1a0d | python 8 B 5eb6..1a0d | EQUAL | 27 / 27 / 27 |
| hot-cell-increment | ones ffff..ffff | guest 8 B 6e39..d741 | qemu 8 B 6e39..d741 | python 8 B 6e39..d741 | EQUAL | 27 / 27 / 27 |
| hot-cell-increment | ascending 0001..1e1f | guest 8 B 2e79..22c8 | qemu 8 B 2e79..22c8 | python 8 B 2e79..22c8 | EQUAL | 27 / 27 / 27 |
| hot-cell-increment | descending 1f1e..0100 | guest 8 B fecc..5fdb | qemu 8 B fecc..5fdb | python 8 B fecc..5fdb | EQUAL | 27 / 27 / 27 |
| hot-cell-increment | fresh0 d49b..57f3 | guest 8 B 9e78..779d | qemu 8 B 9e78..779d | python 8 B 9e78..779d | EQUAL | 27 / 27 / 27 |
| hot-cell-increment | fresh1 1342..ca51 | guest 8 B b0ff..7023 | qemu 8 B b0ff..7023 | python 8 B b0ff..7023 | EQUAL | 27 / 27 / 27 |
| hot-cell-increment | fresh2 b695..9f1a | guest 8 B a645..f294 | qemu 8 B a645..f294 | python 8 B a645..f294 | EQUAL | 27 / 27 / 27 |
| stream-copy | zero 0000..0000 | guest 32 B 6668..2925 | qemu 32 B 6668..2925 | python 32 B 6668..2925 | EQUAL | 49 / 49 / 49 |
| stream-copy | ones ffff..ffff | guest 32 B af96..4051 | qemu 32 B af96..4051 | python 32 B af96..4051 | EQUAL | 49 / 49 / 49 |
| stream-copy | ascending 0001..1e1f | guest 32 B 630d..10dd | qemu 32 B 630d..10dd | python 32 B 630d..10dd | EQUAL | 49 / 49 / 49 |
| stream-copy | descending 1f1e..0100 | guest 32 B 69c5..96c4 | qemu 32 B 69c5..96c4 | python 32 B 69c5..96c4 | EQUAL | 49 / 49 / 49 |
| stream-copy | fresh0 d49b..57f3 | guest 32 B 077f..4565 | qemu 32 B 077f..4565 | python 32 B 077f..4565 | EQUAL | 49 / 49 / 49 |
| stream-copy | fresh1 1342..ca51 | guest 32 B 03c5..285f | qemu 32 B 03c5..285f | python 32 B 03c5..285f | EQUAL | 49 / 49 / 49 |
| stream-copy | fresh2 b695..9f1a | guest 32 B 53cf..78bc | qemu 32 B 53cf..78bc | python 32 B 53cf..78bc | EQUAL | 49 / 49 / 49 |
| pointer-chase | zero 0000..0000 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 139 / 139 / 139 |
| pointer-chase | ones ffff..ffff | guest 8 B 35be..f28b | qemu 8 B 35be..f28b | python 8 B 35be..f28b | EQUAL | 325 / 325 / 325 |
| pointer-chase | ascending 0001..1e1f | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 241 / 241 / 241 |
| pointer-chase | descending 1f1e..0100 | guest 8 B 35be..f28b | qemu 8 B 35be..f28b | python 8 B 35be..f28b | EQUAL | 139 / 139 / 139 |
| pointer-chase | fresh0 d49b..57f3 | guest 8 B d86e..09a4 | qemu 8 B d86e..09a4 | python 8 B d86e..09a4 | EQUAL | 157 / 157 / 157 |
| pointer-chase | fresh1 1342..ca51 | guest 8 B d86e..09a4 | qemu 8 B d86e..09a4 | python 8 B d86e..09a4 | EQUAL | 235 / 235 / 235 |
| pointer-chase | fresh2 b695..9f1a | guest 8 B d86e..09a4 | qemu 8 B d86e..09a4 | python 8 B d86e..09a4 | EQUAL | 259 / 259 / 259 |
| binary-search | zero 0000..0000 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 57 / 57 / 57 |
| binary-search | ones ffff..ffff | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 57 / 57 / 57 |
| binary-search | ascending 0001..1e1f | guest 8 B 35be..f28b | qemu 8 B 35be..f28b | python 8 B 35be..f28b | EQUAL | 57 / 57 / 57 |
| binary-search | descending 1f1e..0100 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 65 / 65 / 65 |
| binary-search | fresh0 d49b..57f3 | guest 8 B 35be..f28b | qemu 8 B 35be..f28b | python 8 B 35be..f28b | EQUAL | 57 / 57 / 57 |
| binary-search | fresh1 1342..ca51 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 64 / 64 / 64 |
| binary-search | fresh2 b695..9f1a | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 60 / 60 / 60 |
| radix-sort-u64 | zero 0000..0000 | guest 32 B 6668..2925 | qemu 32 B 6668..2925 | python 32 B 6668..2925 | EQUAL | 67 / 67 / 67 |
| radix-sort-u64 | ones ffff..ffff | guest 32 B af96..4051 | qemu 32 B af96..4051 | python 32 B af96..4051 | EQUAL | 67 / 67 / 67 |
| radix-sort-u64 | ascending 0001..1e1f | guest 32 B 630d..10dd | qemu 32 B 630d..10dd | python 32 B 630d..10dd | EQUAL | 67 / 67 / 67 |
| radix-sort-u64 | descending 1f1e..0100 | guest 32 B 8295..0c83 | qemu 32 B 8295..0c83 | python 32 B 8295..0c83 | EQUAL | 67 / 67 / 67 |
| radix-sort-u64 | fresh0 d49b..57f3 | guest 32 B 077f..4565 | qemu 32 B 077f..4565 | python 32 B 077f..4565 | EQUAL | 67 / 67 / 67 |
| radix-sort-u64 | fresh1 1342..ca51 | guest 32 B ab62..2b40 | qemu 32 B ab62..2b40 | python 32 B ab62..2b40 | EQUAL | 67 / 67 / 67 |
| radix-sort-u64 | fresh2 b695..9f1a | guest 32 B 3a07..e0ff | qemu 32 B 3a07..e0ff | python 32 B 3a07..e0ff | EQUAL | 67 / 67 / 67 |
| lz4-decode | zero 0000..0000 | guest 32 B 6668..2925 | qemu 32 B 6668..2925 | python 32 B 6668..2925 | EQUAL | 414 / 414 / 414 |
| lz4-decode | ones ffff..ffff | guest 32 B af96..4051 | qemu 32 B af96..4051 | python 32 B af96..4051 | EQUAL | 414 / 414 / 414 |
| lz4-decode | ascending 0001..1e1f | guest 32 B fcbe..8ecd | qemu 32 B fcbe..8ecd | python 32 B fcbe..8ecd | EQUAL | 414 / 414 / 414 |
| lz4-decode | descending 1f1e..0100 | guest 32 B 4083..2676 | qemu 32 B 4083..2676 | python 32 B 4083..2676 | EQUAL | 414 / 414 / 414 |
| lz4-decode | fresh0 d49b..57f3 | guest 32 B 0d7c..270d | qemu 32 B 0d7c..270d | python 32 B 0d7c..270d | EQUAL | 414 / 414 / 414 |
| lz4-decode | fresh1 1342..ca51 | guest 32 B 15ab..b17b | qemu 32 B 15ab..b17b | python 32 B 15ab..b17b | EQUAL | 414 / 414 / 414 |
| lz4-decode | fresh2 b695..9f1a | guest 32 B f1dc..0cc2 | qemu 32 B f1dc..0cc2 | python 32 B f1dc..0cc2 | EQUAL | 414 / 414 / 414 |
| varint-decode | zero 0000..0000 | guest 32 B 6668..2925 | qemu 32 B 6668..2925 | python 32 B 6668..2925 | EQUAL | 134 / 134 / 134 |
| varint-decode | ones ffff..ffff | guest 32 B e12d..81a3 | qemu 32 B e12d..81a3 | python 32 B e12d..81a3 | EQUAL | 638 / 638 / 638 |
| varint-decode | ascending 0001..1e1f | guest 32 B 4a41..5fe8 | qemu 32 B 4a41..5fe8 | python 32 B 4a41..5fe8 | EQUAL | 638 / 638 / 638 |
| varint-decode | descending 1f1e..0100 | guest 32 B 2610..c783 | qemu 32 B 2610..c783 | python 32 B 2610..c783 | EQUAL | 620 / 620 / 620 |
| varint-decode | fresh0 d49b..57f3 | guest 32 B 754b..5827 | qemu 32 B 754b..5827 | python 32 B 754b..5827 | EQUAL | 638 / 638 / 638 |
| varint-decode | fresh1 1342..ca51 | guest 32 B a751..3613 | qemu 32 B a751..3613 | python 32 B a751..3613 | EQUAL | 638 / 638 / 638 |
| varint-decode | fresh2 b695..9f1a | guest 32 B 84f1..61aa | qemu 32 B 84f1..61aa | python 32 B 84f1..61aa | EQUAL | 638 / 638 / 638 |
| sha256 | zero 0000..0000 | guest 32 B 2b32..151e | qemu 32 B 2b32..151e | python 32 B 2b32..151e | EQUAL | 3,807 / 3,807 / 3,807 |
| sha256 | ones ffff..ffff | guest 32 B 71ca..3eb8 | qemu 32 B 71ca..3eb8 | python 32 B 71ca..3eb8 | EQUAL | 3,807 / 3,807 / 3,807 |
| sha256 | ascending 0001..1e1f | guest 32 B 2f28..834e | qemu 32 B 2f28..834e | python 32 B 2f28..834e | EQUAL | 3,807 / 3,807 / 3,807 |
| sha256 | descending 1f1e..0100 | guest 32 B 7cea..3f4d | qemu 32 B 7cea..3f4d | python 32 B 7cea..3f4d | EQUAL | 3,807 / 3,807 / 3,807 |
| sha256 | fresh0 d49b..57f3 | guest 32 B 5b60..937c | qemu 32 B 5b60..937c | python 32 B 5b60..937c | EQUAL | 3,807 / 3,807 / 3,807 |
| sha256 | fresh1 1342..ca51 | guest 32 B 2915..813c | qemu 32 B 2915..813c | python 32 B 2915..813c | EQUAL | 3,807 / 3,807 / 3,807 |
| sha256 | fresh2 b695..9f1a | guest 32 B 7906..ab53 | qemu 32 B 7906..ab53 | python 32 B 7906..ab53 | EQUAL | 3,807 / 3,807 / 3,807 |
| keccak-f1600 | zero 0000..0000 | guest 200 B ed5e..0a4f | qemu 200 B ed5e..0a4f | python 200 B ed5e..0a4f | EQUAL | 4,712 / 4,712 / 4,712 |
| keccak-f1600 | ones ffff..ffff | guest 200 B 964d..4231 | qemu 200 B 964d..4231 | python 200 B 964d..4231 | EQUAL | 4,712 / 4,712 / 4,712 |
| keccak-f1600 | ascending 0001..1e1f | guest 200 B fb44..8600 | qemu 200 B fb44..8600 | python 200 B fb44..8600 | EQUAL | 4,712 / 4,712 / 4,712 |
| keccak-f1600 | descending 1f1e..0100 | guest 200 B 0f46..85d2 | qemu 200 B 0f46..85d2 | python 200 B 0f46..85d2 | EQUAL | 4,712 / 4,712 / 4,712 |
| keccak-f1600 | fresh0 d49b..57f3 | guest 200 B 3f9d..8f14 | qemu 200 B 3f9d..8f14 | python 200 B 3f9d..8f14 | EQUAL | 4,712 / 4,712 / 4,712 |
| keccak-f1600 | fresh1 1342..ca51 | guest 200 B 2244..424b | qemu 200 B 2244..424b | python 200 B 2244..424b | EQUAL | 4,712 / 4,712 / 4,712 |
| keccak-f1600 | fresh2 b695..9f1a | guest 200 B 69d0..39d0 | qemu 200 B 69d0..39d0 | python 200 B 69d0..39d0 | EQUAL | 4,712 / 4,712 / 4,712 |
| sha256-merkle-path | zero 0000..0000 | guest 32 B 24c0..b235 | qemu 32 B 24c0..b235 | python 32 B 24c0..b235 | EQUAL | 32,651 / 32,651 / 32,651 |
| sha256-merkle-path | ones ffff..ffff | guest 32 B bc10..f6a8 | qemu 32 B bc10..f6a8 | python 32 B bc10..f6a8 | EQUAL | 32,653 / 32,653 / 32,653 |
| sha256-merkle-path | ascending 0001..1e1f | guest 32 B 3746..bdc9 | qemu 32 B 3746..bdc9 | python 32 B 3746..bdc9 | EQUAL | 32,651 / 32,651 / 32,651 |
| sha256-merkle-path | descending 1f1e..0100 | guest 32 B d471..8e57 | qemu 32 B d471..8e57 | python 32 B d471..8e57 | EQUAL | 32,653 / 32,653 / 32,653 |
| sha256-merkle-path | fresh0 d49b..57f3 | guest 32 B 3429..4a9a | qemu 32 B 3429..4a9a | python 32 B 3429..4a9a | EQUAL | 32,651 / 32,651 / 32,651 |
| sha256-merkle-path | fresh1 1342..ca51 | guest 32 B 76cf..3a35 | qemu 32 B 76cf..3a35 | python 32 B 76cf..3a35 | EQUAL | 32,653 / 32,653 / 32,653 |
| sha256-merkle-path | fresh2 b695..9f1a | guest 32 B 17f1..9403 | qemu 32 B 17f1..9403 | python 32 B 17f1..9403 | EQUAL | 32,651 / 32,651 / 32,651 |
| erc20-transfer | zero 0000..0000 | guest 72 B 43da..5e75 | qemu 72 B 43da..5e75 | python 72 B 43da..5e75 | EQUAL | 105 / 105 / 105 |
| erc20-transfer | ones ffff..ffff | guest 72 B 0b29..39e0 | qemu 72 B 0b29..39e0 | python 72 B 0b29..39e0 | EQUAL | 71 / 71 / 71 |
| erc20-transfer | ascending 0001..1e1f | guest 72 B 7da0..0609 | qemu 72 B 7da0..0609 | python 72 B 7da0..0609 | EQUAL | 103 / 103 / 103 |
| erc20-transfer | descending 1f1e..0100 | guest 72 B 6ec1..3c6a | qemu 72 B 6ec1..3c6a | python 72 B 6ec1..3c6a | EQUAL | 68 / 68 / 68 |
| erc20-transfer | fresh0 d49b..57f3 | guest 72 B bce5..5781 | qemu 72 B bce5..5781 | python 72 B bce5..5781 | EQUAL | 103 / 103 / 103 |
| erc20-transfer | fresh1 1342..ca51 | guest 72 B 13cc..233d | qemu 72 B 13cc..233d | python 72 B 13cc..233d | EQUAL | 68 / 68 / 68 |
| erc20-transfer | fresh2 b695..9f1a | guest 72 B fa03..fb9c | qemu 72 B fa03..fb9c | python 72 B fa03..fb9c | EQUAL | 68 / 68 / 68 |
| erc20-transfer-from | zero 0000..0000 | guest 104 B fb62..efa4 | qemu 104 B fb62..efa4 | python 104 B fb62..efa4 | EQUAL | 144 / 144 / 144 |
| erc20-transfer-from | ones ffff..ffff | guest 104 B 183b..4ae7 | qemu 104 B 183b..4ae7 | python 104 B 183b..4ae7 | EQUAL | 97 / 97 / 97 |
| erc20-transfer-from | ascending 0001..1e1f | guest 104 B 1e04..ac54 | qemu 104 B 1e04..ac54 | python 104 B 1e04..ac54 | EQUAL | 137 / 137 / 137 |
| erc20-transfer-from | descending 1f1e..0100 | guest 104 B 0278..3fb6 | qemu 104 B 0278..3fb6 | python 104 B 0278..3fb6 | EQUAL | 93 / 93 / 93 |
| erc20-transfer-from | fresh0 d49b..57f3 | guest 104 B c551..180d | qemu 104 B c551..180d | python 104 B c551..180d | EQUAL | 137 / 137 / 137 |
| erc20-transfer-from | fresh1 1342..ca51 | guest 104 B 9fa8..ad5a | qemu 104 B 9fa8..ad5a | python 104 B 9fa8..ad5a | EQUAL | 93 / 93 / 93 |
| erc20-transfer-from | fresh2 b695..9f1a | guest 104 B c0d9..3892 | qemu 104 B c0d9..3892 | python 104 B c0d9..3892 | EQUAL | 93 / 93 / 93 |
| erc20-mixed-block | zero 0000..0000 | guest 136 B 5f29..71ff | qemu 136 B 5f29..71ff | python 136 B 5f29..71ff | EQUAL | 584 / 584 / 584 |
| erc20-mixed-block | ones ffff..ffff | guest 136 B 89bb..cd90 | qemu 136 B 89bb..cd90 | python 136 B 89bb..cd90 | EQUAL | 416 / 416 / 416 |
| erc20-mixed-block | ascending 0001..1e1f | guest 136 B 4b24..6a76 | qemu 136 B 4b24..6a76 | python 136 B 4b24..6a76 | EQUAL | 560 / 560 / 560 |
| erc20-mixed-block | descending 1f1e..0100 | guest 136 B 8fea..573b | qemu 136 B 8fea..573b | python 136 B 8fea..573b | EQUAL | 560 / 560 / 560 |
| erc20-mixed-block | fresh0 d49b..57f3 | guest 136 B 8d10..59ed | qemu 136 B 8d10..59ed | python 136 B 8d10..59ed | EQUAL | 560 / 560 / 560 |
| erc20-mixed-block | fresh1 1342..ca51 | guest 136 B c6b5..7a8f | qemu 136 B c6b5..7a8f | python 136 B c6b5..7a8f | EQUAL | 560 / 560 / 560 |
| erc20-mixed-block | fresh2 b695..9f1a | guest 136 B 1083..470c | qemu 136 B 1083..470c | python 136 B 1083..470c | EQUAL | 560 / 560 / 560 |
| evm-erc20-transfer | zero 0000..0000 | guest 72 B 43da..5e75 | qemu 72 B 43da..5e75 | python 72 B 43da..5e75 | EQUAL | 2,500 / 2,500 / 2,500 |
| evm-erc20-transfer | ones ffff..ffff | guest 72 B 4c74..dbd8 | qemu 72 B 4c74..dbd8 | python 72 B 4c74..dbd8 | EQUAL | 2,500 / 2,500 / 2,500 |
| evm-erc20-transfer | ascending 0001..1e1f | guest 72 B 7da0..0609 | qemu 72 B 7da0..0609 | python 72 B 7da0..0609 | EQUAL | 2,490 / 2,490 / 2,490 |
| evm-erc20-transfer | descending 1f1e..0100 | guest 72 B 6ec1..3c6a | qemu 72 B 6ec1..3c6a | python 72 B 6ec1..3c6a | EQUAL | 1,000 / 1,000 / 1,000 |
| evm-erc20-transfer | fresh0 d49b..57f3 | guest 72 B bce5..5781 | qemu 72 B bce5..5781 | python 72 B bce5..5781 | EQUAL | 2,490 / 2,490 / 2,490 |
| evm-erc20-transfer | fresh1 1342..ca51 | guest 72 B 13cc..233d | qemu 72 B 13cc..233d | python 72 B 13cc..233d | EQUAL | 1,000 / 1,000 / 1,000 |
| evm-erc20-transfer | fresh2 b695..9f1a | guest 72 B fa03..fb9c | qemu 72 B fa03..fb9c | python 72 B fa03..fb9c | EQUAL | 1,000 / 1,000 / 1,000 |
| fresh-alu-all | zero 0000..0000 | guest 480 B 2ee4..337e | qemu 480 B 2ee4..337e | python 480 B 2ee4..337e | EQUAL | 321 / 321 / 321 |
| fresh-alu-all | ones ffff..ffff | guest 480 B 9d28..1f26 | qemu 480 B 9d28..1f26 | python 480 B 9d28..1f26 | EQUAL | 321 / 321 / 321 |
| fresh-alu-all | ascending 0001..1e1f | guest 480 B 5a05..2111 | qemu 480 B 5a05..2111 | python 480 B 5a05..2111 | EQUAL | 321 / 321 / 321 |
| fresh-alu-all | descending 1f1e..0100 | guest 480 B 97be..120e | qemu 480 B 97be..120e | python 480 B 97be..120e | EQUAL | 321 / 321 / 321 |
| fresh-alu-all | fresh0 d49b..57f3 | guest 480 B 1096..3001 | qemu 480 B 1096..3001 | python 480 B 1096..3001 | EQUAL | 321 / 321 / 321 |
| fresh-alu-all | fresh1 1342..ca51 | guest 480 B c046..b10d | qemu 480 B c046..b10d | python 480 B c046..b10d | EQUAL | 321 / 321 / 321 |
| fresh-alu-all | fresh2 b695..9f1a | guest 480 B 247d..3d43 | qemu 480 B 247d..3d43 | python 480 B 247d..3d43 | EQUAL | 321 / 321 / 321 |
| fresh-ar3 | zero 0000..0000 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 6 / 6 / 6 |
| fresh-ar3 | ones ffff..ffff | guest 0 B | qemu 0 B | python 0 B | EQUAL | 6 / 6 / 6 |
| fresh-ar3 | ascending 0001..1e1f | guest 0 B | qemu 0 B | python 0 B | EQUAL | 6 / 6 / 6 |
| fresh-ar3 | descending 1f1e..0100 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 6 / 6 / 6 |
| fresh-ar3 | fresh0 d49b..57f3 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 6 / 6 / 6 |
| fresh-ar3 | fresh1 1342..ca51 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 6 / 6 / 6 |
| fresh-ar3 | fresh2 b695..9f1a | guest 0 B | qemu 0 B | python 0 B | EQUAL | 6 / 6 / 6 |
| fresh-ar4 | zero 0000..0000 | guest 8 B 9555..6fcc | qemu 8 B 9555..6fcc | python 8 B 9555..6fcc | EQUAL | 10 / 10 / 10 |
| fresh-ar4 | ones ffff..ffff | guest 8 B 7976..8a71 | qemu 8 B 7976..8a71 | python 8 B 7976..8a71 | EQUAL | 10 / 10 / 10 |
| fresh-ar4 | ascending 0001..1e1f | guest 8 B 6a78..2897 | qemu 8 B 6a78..2897 | python 8 B 6a78..2897 | EQUAL | 10 / 10 / 10 |
| fresh-ar4 | descending 1f1e..0100 | guest 8 B 27fe..51c0 | qemu 8 B 27fe..51c0 | python 8 B 27fe..51c0 | EQUAL | 10 / 10 / 10 |
| fresh-ar4 | fresh0 d49b..57f3 | guest 8 B 1b57..dc0d | qemu 8 B 1b57..dc0d | python 8 B 1b57..dc0d | EQUAL | 10 / 10 / 10 |
| fresh-ar4 | fresh1 1342..ca51 | guest 8 B eab1..b399 | qemu 8 B eab1..b399 | python 8 B eab1..b399 | EQUAL | 10 / 10 / 10 |
| fresh-ar4 | fresh2 b695..9f1a | guest 8 B abdb..6b40 | qemu 8 B abdb..6b40 | python 8 B abdb..6b40 | EQUAL | 10 / 10 / 10 |
| fresh-ar5 | zero 0000..0000 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 26 / 26 / 26 |
| fresh-ar5 | ones ffff..ffff | guest 8 B fa38..8d60 | qemu 8 B fa38..8d60 | python 8 B fa38..8d60 | EQUAL | 26 / 26 / 26 |
| fresh-ar5 | ascending 0001..1e1f | guest 8 B 23c2..3571 | qemu 8 B 23c2..3571 | python 8 B 23c2..3571 | EQUAL | 26 / 26 / 26 |
| fresh-ar5 | descending 1f1e..0100 | guest 8 B 0527..75ed | qemu 8 B 0527..75ed | python 8 B 0527..75ed | EQUAL | 26 / 26 / 26 |
| fresh-ar5 | fresh0 d49b..57f3 | guest 8 B 0f34..ee93 | qemu 8 B 0f34..ee93 | python 8 B 0f34..ee93 | EQUAL | 26 / 26 / 26 |
| fresh-ar5 | fresh1 1342..ca51 | guest 8 B 67ad..84d5 | qemu 8 B 67ad..84d5 | python 8 B 67ad..84d5 | EQUAL | 26 / 26 / 26 |
| fresh-ar5 | fresh2 b695..9f1a | guest 8 B b53e..67fa | qemu 8 B b53e..67fa | python 8 B b53e..67fa | EQUAL | 26 / 26 / 26 |
| fresh-ar6 | zero 0000..0000 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 42 / 42 / 42 |
| fresh-ar6 | ones ffff..ffff | guest 8 B dfd2..f735 | qemu 8 B dfd2..f735 | python 8 B dfd2..f735 | EQUAL | 42 / 42 / 42 |
| fresh-ar6 | ascending 0001..1e1f | guest 8 B 1d94..5b94 | qemu 8 B 1d94..5b94 | python 8 B 1d94..5b94 | EQUAL | 42 / 42 / 42 |
| fresh-ar6 | descending 1f1e..0100 | guest 8 B 3aad..5baa | qemu 8 B 3aad..5baa | python 8 B 3aad..5baa | EQUAL | 42 / 42 / 42 |
| fresh-ar6 | fresh0 d49b..57f3 | guest 8 B 42ff..ed4f | qemu 8 B 42ff..ed4f | python 8 B 42ff..ed4f | EQUAL | 42 / 42 / 42 |
| fresh-ar6 | fresh1 1342..ca51 | guest 8 B 091a..0931 | qemu 8 B 091a..0931 | python 8 B 091a..0931 | EQUAL | 42 / 42 / 42 |
| fresh-ar6 | fresh2 b695..9f1a | guest 8 B 542b..49fb | qemu 8 B 542b..49fb | python 8 B 542b..49fb | EQUAL | 42 / 42 / 42 |
| fresh-bigcode-dead | zero 0000..0000 | guest 16 B deb9..3c92 | qemu 16 B deb9..3c92 | python 16 B deb9..3c92 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode-dead | ones ffff..ffff | guest 16 B deb9..3c92 | qemu 16 B deb9..3c92 | python 16 B deb9..3c92 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode-dead | ascending 0001..1e1f | guest 16 B 24a8..c524 | qemu 16 B 24a8..c524 | python 16 B 24a8..c524 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode-dead | descending 1f1e..0100 | guest 16 B 24a8..c524 | qemu 16 B 24a8..c524 | python 16 B 24a8..c524 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode-dead | fresh0 d49b..57f3 | guest 16 B 0f1d..3c0e | qemu 16 B 0f1d..3c0e | python 16 B 0f1d..3c0e | EQUAL | 54 / 54 / 54 |
| fresh-bigcode-dead | fresh1 1342..ca51 | guest 16 B 96df..3ab4 | qemu 16 B 96df..3ab4 | python 16 B 96df..3ab4 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode-dead | fresh2 b695..9f1a | guest 16 B 95c6..f8b8 | qemu 16 B 95c6..f8b8 | python 16 B 95c6..f8b8 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode-run | zero 0000..0000 | guest 8 B 8bf3..8abb | qemu 8 B 8bf3..8abb | python 8 B 8bf3..8abb | EQUAL | 8,458 / 8,458 / 8,458 |
| fresh-bigcode-run | ones ffff..ffff | guest 8 B 8bf3..8abb | qemu 8 B 8bf3..8abb | python 8 B 8bf3..8abb | EQUAL | 8,458 / 8,458 / 8,458 |
| fresh-bigcode-run | ascending 0001..1e1f | guest 8 B 8bf3..8abb | qemu 8 B 8bf3..8abb | python 8 B 8bf3..8abb | EQUAL | 8,458 / 8,458 / 8,458 |
| fresh-bigcode-run | descending 1f1e..0100 | guest 8 B 8bf3..8abb | qemu 8 B 8bf3..8abb | python 8 B 8bf3..8abb | EQUAL | 8,458 / 8,458 / 8,458 |
| fresh-bigcode-run | fresh0 d49b..57f3 | guest 8 B 8bf3..8abb | qemu 8 B 8bf3..8abb | python 8 B 8bf3..8abb | EQUAL | 8,458 / 8,458 / 8,458 |
| fresh-bigcode-run | fresh1 1342..ca51 | guest 8 B 8bf3..8abb | qemu 8 B 8bf3..8abb | python 8 B 8bf3..8abb | EQUAL | 8,458 / 8,458 / 8,458 |
| fresh-bigcode-run | fresh2 b695..9f1a | guest 8 B 8bf3..8abb | qemu 8 B 8bf3..8abb | python 8 B 8bf3..8abb | EQUAL | 8,458 / 8,458 / 8,458 |
| fresh-bigcode15-dead | zero 0000..0000 | guest 16 B 14c6..4e1b | qemu 16 B 14c6..4e1b | python 16 B 14c6..4e1b | EQUAL | 54 / 54 / 54 |
| fresh-bigcode15-dead | ones ffff..ffff | guest 16 B 14c6..4e1b | qemu 16 B 14c6..4e1b | python 16 B 14c6..4e1b | EQUAL | 54 / 54 / 54 |
| fresh-bigcode15-dead | ascending 0001..1e1f | guest 16 B d141..412e | qemu 16 B d141..412e | python 16 B d141..412e | EQUAL | 54 / 54 / 54 |
| fresh-bigcode15-dead | descending 1f1e..0100 | guest 16 B d141..412e | qemu 16 B d141..412e | python 16 B d141..412e | EQUAL | 54 / 54 / 54 |
| fresh-bigcode15-dead | fresh0 d49b..57f3 | guest 16 B c97b..9a54 | qemu 16 B c97b..9a54 | python 16 B c97b..9a54 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode15-dead | fresh1 1342..ca51 | guest 16 B fab8..5875 | qemu 16 B fab8..5875 | python 16 B fab8..5875 | EQUAL | 54 / 54 / 54 |
| fresh-bigcode15-dead | fresh2 b695..9f1a | guest 16 B dd87..392a | qemu 16 B dd87..392a | python 16 B dd87..392a | EQUAL | 54 / 54 / 54 |
| fresh-branch-cmp | zero 0000..0000 | guest 8 B bf5b..99cb | qemu 8 B bf5b..99cb | python 8 B bf5b..99cb | EQUAL | 188 / 188 / 188 |
| fresh-branch-cmp | ones ffff..ffff | guest 8 B 7b34..8b20 | qemu 8 B 7b34..8b20 | python 8 B 7b34..8b20 | EQUAL | 440 / 440 / 440 |
| fresh-branch-cmp | ascending 0001..1e1f | guest 8 B 9f8d..aab9 | qemu 8 B 9f8d..aab9 | python 8 B 9f8d..aab9 | EQUAL | 420 / 420 / 420 |
| fresh-branch-cmp | descending 1f1e..0100 | guest 8 B 98f1..8d2f | qemu 8 B 98f1..8d2f | python 8 B 98f1..8d2f | EQUAL | 428 / 428 / 428 |
| fresh-branch-cmp | fresh0 d49b..57f3 | guest 8 B 5d11..b21b | qemu 8 B 5d11..b21b | python 8 B 5d11..b21b | EQUAL | 432 / 432 / 432 |
| fresh-branch-cmp | fresh1 1342..ca51 | guest 8 B fb2c..10eb | qemu 8 B fb2c..10eb | python 8 B fb2c..10eb | EQUAL | 440 / 440 / 440 |
| fresh-branch-cmp | fresh2 b695..9f1a | guest 8 B 27f5..8068 | qemu 8 B 27f5..8068 | python 8 B 27f5..8068 | EQUAL | 440 / 440 / 440 |
| fresh-dataseg-init | zero 0000..0000 | guest 8 B a5f5..0ef9 | qemu 8 B a5f5..0ef9 | python 8 B a5f5..0ef9 | EQUAL | 172 / 172 / 172 |
| fresh-dataseg-init | ones ffff..ffff | guest 8 B e312..2ea9 | qemu 8 B e312..2ea9 | python 8 B e312..2ea9 | EQUAL | 172 / 172 / 172 |
| fresh-dataseg-init | ascending 0001..1e1f | guest 8 B 8e7e..0793 | qemu 8 B 8e7e..0793 | python 8 B 8e7e..0793 | EQUAL | 172 / 172 / 172 |
| fresh-dataseg-init | descending 1f1e..0100 | guest 8 B f763..ee6f | qemu 8 B f763..ee6f | python 8 B f763..ee6f | EQUAL | 172 / 172 / 172 |
| fresh-dataseg-init | fresh0 d49b..57f3 | guest 8 B 661d..f5aa | qemu 8 B 661d..f5aa | python 8 B 661d..f5aa | EQUAL | 172 / 172 / 172 |
| fresh-dataseg-init | fresh1 1342..ca51 | guest 8 B 5057..55c1 | qemu 8 B 5057..55c1 | python 8 B 5057..55c1 | EQUAL | 172 / 172 / 172 |
| fresh-dataseg-init | fresh2 b695..9f1a | guest 8 B 0918..5b37 | qemu 8 B 0918..5b37 | python 8 B 0918..5b37 | EQUAL | 172 / 172 / 172 |
| fresh-dataseg-multi | zero 0000..0000 | guest 8 B ab2b..3abd | qemu 8 B ab2b..3abd | python 8 B ab2b..3abd | EQUAL | 48 / 48 / 48 |
| fresh-dataseg-multi | ones ffff..ffff | guest 8 B f257..ed6d | qemu 8 B f257..ed6d | python 8 B f257..ed6d | EQUAL | 48 / 48 / 48 |
| fresh-dataseg-multi | ascending 0001..1e1f | guest 8 B 3b7d..b865 | qemu 8 B 3b7d..b865 | python 8 B 3b7d..b865 | EQUAL | 48 / 48 / 48 |
| fresh-dataseg-multi | descending 1f1e..0100 | guest 8 B 2fc5..7eb8 | qemu 8 B 2fc5..7eb8 | python 8 B 2fc5..7eb8 | EQUAL | 48 / 48 / 48 |
| fresh-dataseg-multi | fresh0 d49b..57f3 | guest 8 B 6a90..a465 | qemu 8 B 6a90..a465 | python 8 B 6a90..a465 | EQUAL | 48 / 48 / 48 |
| fresh-dataseg-multi | fresh1 1342..ca51 | guest 8 B 1214..2bfd | qemu 8 B 1214..2bfd | python 8 B 1214..2bfd | EQUAL | 48 / 48 / 48 |
| fresh-dataseg-multi | fresh2 b695..9f1a | guest 8 B 6520..27b6 | qemu 8 B 6520..27b6 | python 8 B 6520..27b6 | EQUAL | 48 / 48 / 48 |
| fresh-ecall-read | zero 0000..0000 | guest 96 B 2ea9..52d4 | qemu 96 B 2ea9..52d4 | python 96 B 2ea9..52d4 | EQUAL | 103 / 103 / 103 |
| fresh-ecall-read | ones ffff..ffff | guest 96 B e845..c9eb | qemu 96 B e845..c9eb | python 96 B e845..c9eb | EQUAL | 103 / 103 / 103 |
| fresh-ecall-read | ascending 0001..1e1f | guest 96 B f1ff..dfdf | qemu 96 B f1ff..dfdf | python 96 B f1ff..dfdf | EQUAL | 103 / 103 / 103 |
| fresh-ecall-read | descending 1f1e..0100 | guest 96 B e46d..fa0e | qemu 96 B e46d..fa0e | python 96 B e46d..fa0e | EQUAL | 103 / 103 / 103 |
| fresh-ecall-read | fresh0 d49b..57f3 | guest 96 B 754c..2320 | qemu 96 B 754c..2320 | python 96 B 754c..2320 | EQUAL | 103 / 103 / 103 |
| fresh-ecall-read | fresh1 1342..ca51 | guest 96 B 902f..b1d5 | qemu 96 B 902f..b1d5 | python 96 B 902f..b1d5 | EQUAL | 103 / 103 / 103 |
| fresh-ecall-read | fresh2 b695..9f1a | guest 96 B 8b8c..5a9f | qemu 96 B 8b8c..5a9f | python 96 B 8b8c..5a9f | EQUAL | 103 / 103 / 103 |
| fresh-ecall-write | zero 0000..0000 | guest 152 B 3213..e7fd | qemu 152 B 3213..e7fd | python 152 B 3213..e7fd | EQUAL | 154 / 154 / 154 |
| fresh-ecall-write | ones ffff..ffff | guest 152 B 139f..35ee | qemu 152 B 139f..35ee | python 152 B 139f..35ee | EQUAL | 154 / 154 / 154 |
| fresh-ecall-write | ascending 0001..1e1f | guest 152 B 3ffb..5253 | qemu 152 B 3ffb..5253 | python 152 B 3ffb..5253 | EQUAL | 154 / 154 / 154 |
| fresh-ecall-write | descending 1f1e..0100 | guest 152 B b6a9..56d6 | qemu 152 B b6a9..56d6 | python 152 B b6a9..56d6 | EQUAL | 154 / 154 / 154 |
| fresh-ecall-write | fresh0 d49b..57f3 | guest 152 B 4330..4dcd | qemu 152 B 4330..4dcd | python 152 B 4330..4dcd | EQUAL | 154 / 154 / 154 |
| fresh-ecall-write | fresh1 1342..ca51 | guest 152 B 3e25..b535 | qemu 152 B 3e25..b535 | python 152 B 3e25..b535 | EQUAL | 154 / 154 / 154 |
| fresh-ecall-write | fresh2 b695..9f1a | guest 152 B 9b45..b163 | qemu 152 B 9b45..b163 | python 152 B 9b45..b163 | EQUAL | 154 / 154 / 154 |
| fresh-entry-mid | zero 0000..0000 | guest 8 B 563e..6b84 | qemu 8 B 563e..6b84 | python 8 B 563e..6b84 | EQUAL | 32 / 32 / 32 |
| fresh-entry-mid | ones ffff..ffff | guest 8 B dcbe..1d3a | qemu 8 B dcbe..1d3a | python 8 B dcbe..1d3a | EQUAL | 32 / 32 / 32 |
| fresh-entry-mid | ascending 0001..1e1f | guest 8 B 0f10..74d5 | qemu 8 B 0f10..74d5 | python 8 B 0f10..74d5 | EQUAL | 32 / 32 / 32 |
| fresh-entry-mid | descending 1f1e..0100 | guest 8 B 0fda..8497 | qemu 8 B 0fda..8497 | python 8 B 0fda..8497 | EQUAL | 32 / 32 / 32 |
| fresh-entry-mid | fresh0 d49b..57f3 | guest 8 B ee4b..305e | qemu 8 B ee4b..305e | python 8 B ee4b..305e | EQUAL | 32 / 32 / 32 |
| fresh-entry-mid | fresh1 1342..ca51 | guest 8 B 0578..73f4 | qemu 8 B 0578..73f4 | python 8 B 0578..73f4 | EQUAL | 32 / 32 / 32 |
| fresh-entry-mid | fresh2 b695..9f1a | guest 8 B 4bd6..13e9 | qemu 8 B 4bd6..13e9 | python 8 B 4bd6..13e9 | EQUAL | 32 / 32 / 32 |
| fresh-halt-4095 | zero 0000..0000 | guest 8 B 1da0..1017 | qemu 8 B 1da0..1017 | python 8 B 1da0..1017 | EQUAL | 4,095 / 4,095 / 4,095 |
| fresh-halt-4095 | ones ffff..ffff | guest 8 B 1da0..1017 | qemu 8 B 1da0..1017 | python 8 B 1da0..1017 | EQUAL | 4,095 / 4,095 / 4,095 |
| fresh-halt-4095 | ascending 0001..1e1f | guest 8 B d693..b791 | qemu 8 B d693..b791 | python 8 B d693..b791 | EQUAL | 4,095 / 4,095 / 4,095 |
| fresh-halt-4095 | descending 1f1e..0100 | guest 8 B d693..b791 | qemu 8 B d693..b791 | python 8 B d693..b791 | EQUAL | 4,095 / 4,095 / 4,095 |
| fresh-halt-4095 | fresh0 d49b..57f3 | guest 8 B 0a3a..2ca1 | qemu 8 B 0a3a..2ca1 | python 8 B 0a3a..2ca1 | EQUAL | 4,095 / 4,095 / 4,095 |
| fresh-halt-4095 | fresh1 1342..ca51 | guest 8 B 14b3..3166 | qemu 8 B 14b3..3166 | python 8 B 14b3..3166 | EQUAL | 4,095 / 4,095 / 4,095 |
| fresh-halt-4095 | fresh2 b695..9f1a | guest 8 B 18e4..e744 | qemu 8 B 18e4..e744 | python 8 B 18e4..e744 | EQUAL | 4,095 / 4,095 / 4,095 |
| fresh-halt-4096 | zero 0000..0000 | guest 8 B 1da0..1017 | qemu 8 B 1da0..1017 | python 8 B 1da0..1017 | EQUAL | 4,096 / 4,096 / 4,096 |
| fresh-halt-4096 | ones ffff..ffff | guest 8 B 1da0..1017 | qemu 8 B 1da0..1017 | python 8 B 1da0..1017 | EQUAL | 4,096 / 4,096 / 4,096 |
| fresh-halt-4096 | ascending 0001..1e1f | guest 8 B d693..b791 | qemu 8 B d693..b791 | python 8 B d693..b791 | EQUAL | 4,096 / 4,096 / 4,096 |
| fresh-halt-4096 | descending 1f1e..0100 | guest 8 B d693..b791 | qemu 8 B d693..b791 | python 8 B d693..b791 | EQUAL | 4,096 / 4,096 / 4,096 |
| fresh-halt-4096 | fresh0 d49b..57f3 | guest 8 B 0a3a..2ca1 | qemu 8 B 0a3a..2ca1 | python 8 B 0a3a..2ca1 | EQUAL | 4,096 / 4,096 / 4,096 |
| fresh-halt-4096 | fresh1 1342..ca51 | guest 8 B 14b3..3166 | qemu 8 B 14b3..3166 | python 8 B 14b3..3166 | EQUAL | 4,096 / 4,096 / 4,096 |
| fresh-halt-4096 | fresh2 b695..9f1a | guest 8 B 18e4..e744 | qemu 8 B 18e4..e744 | python 8 B 18e4..e744 | EQUAL | 4,096 / 4,096 / 4,096 |
| fresh-halt-8200 | zero 0000..0000 | guest 8 B c8fa..4ac4 | qemu 8 B c8fa..4ac4 | python 8 B c8fa..4ac4 | EQUAL | 8,200 / 8,200 / 8,200 |
| fresh-halt-8200 | ones ffff..ffff | guest 8 B c8fa..4ac4 | qemu 8 B c8fa..4ac4 | python 8 B c8fa..4ac4 | EQUAL | 8,200 / 8,200 / 8,200 |
| fresh-halt-8200 | ascending 0001..1e1f | guest 8 B 1a66..7149 | qemu 8 B 1a66..7149 | python 8 B 1a66..7149 | EQUAL | 8,200 / 8,200 / 8,200 |
| fresh-halt-8200 | descending 1f1e..0100 | guest 8 B 1a66..7149 | qemu 8 B 1a66..7149 | python 8 B 1a66..7149 | EQUAL | 8,200 / 8,200 / 8,200 |
| fresh-halt-8200 | fresh0 d49b..57f3 | guest 8 B 0000..de35 | qemu 8 B 0000..de35 | python 8 B 0000..de35 | EQUAL | 8,200 / 8,200 / 8,200 |
| fresh-halt-8200 | fresh1 1342..ca51 | guest 8 B dc98..9d4a | qemu 8 B dc98..9d4a | python 8 B dc98..9d4a | EQUAL | 8,200 / 8,200 / 8,200 |
| fresh-halt-8200 | fresh2 b695..9f1a | guest 8 B 2292..b398 | qemu 8 B 2292..b398 | python 8 B 2292..b398 | EQUAL | 8,200 / 8,200 / 8,200 |
| fresh-halt-tiny | zero 0000..0000 | guest 8 B 9db2..36d7 | qemu 8 B 9db2..36d7 | python 8 B 9db2..36d7 | EQUAL | 17 / 17 / 17 |
| fresh-halt-tiny | ones ffff..ffff | guest 8 B a48d..b86a | qemu 8 B a48d..b86a | python 8 B a48d..b86a | EQUAL | 17 / 17 / 17 |
| fresh-halt-tiny | ascending 0001..1e1f | guest 8 B 0d47..c879 | qemu 8 B 0d47..c879 | python 8 B 0d47..c879 | EQUAL | 17 / 17 / 17 |
| fresh-halt-tiny | descending 1f1e..0100 | guest 8 B 4d5b..e80c | qemu 8 B 4d5b..e80c | python 8 B 4d5b..e80c | EQUAL | 17 / 17 / 17 |
| fresh-halt-tiny | fresh0 d49b..57f3 | guest 8 B e6eb..d0a4 | qemu 8 B e6eb..d0a4 | python 8 B e6eb..d0a4 | EQUAL | 17 / 17 / 17 |
| fresh-halt-tiny | fresh1 1342..ca51 | guest 8 B 6f3d..4214 | qemu 8 B 6f3d..4214 | python 8 B 6f3d..4214 | EQUAL | 17 / 17 / 17 |
| fresh-halt-tiny | fresh2 b695..9f1a | guest 8 B 15cd..97cf | qemu 8 B 15cd..97cf | python 8 B 15cd..97cf | EQUAL | 17 / 17 / 17 |
| fresh-jump-chain | zero 0000..0000 | guest 8 B 5fd1..e448 | qemu 8 B 5fd1..e448 | python 8 B 5fd1..e448 | EQUAL | 41 / 41 / 41 |
| fresh-jump-chain | ones ffff..ffff | guest 8 B 5fd1..e448 | qemu 8 B 5fd1..e448 | python 8 B 5fd1..e448 | EQUAL | 41 / 41 / 41 |
| fresh-jump-chain | ascending 0001..1e1f | guest 8 B bcdf..35a3 | qemu 8 B bcdf..35a3 | python 8 B bcdf..35a3 | EQUAL | 41 / 41 / 41 |
| fresh-jump-chain | descending 1f1e..0100 | guest 8 B bcdf..35a3 | qemu 8 B bcdf..35a3 | python 8 B bcdf..35a3 | EQUAL | 41 / 41 / 41 |
| fresh-jump-chain | fresh0 d49b..57f3 | guest 8 B 4a3f..d4e1 | qemu 8 B 4a3f..d4e1 | python 8 B 4a3f..d4e1 | EQUAL | 41 / 41 / 41 |
| fresh-jump-chain | fresh1 1342..ca51 | guest 8 B fb23..468a | qemu 8 B fb23..468a | python 8 B fb23..468a | EQUAL | 41 / 41 / 41 |
| fresh-jump-chain | fresh2 b695..9f1a | guest 8 B d497..1878 | qemu 8 B d497..1878 | python 8 B d497..1878 | EQUAL | 41 / 41 / 41 |
| fresh-loadkinds | zero 0000..0000 | guest 232 B 294d..d82f | qemu 232 B 294d..d82f | python 232 B 294d..d82f | EQUAL | 186 / 186 / 186 |
| fresh-loadkinds | ones ffff..ffff | guest 232 B c22b..6ff3 | qemu 232 B c22b..6ff3 | python 232 B c22b..6ff3 | EQUAL | 186 / 186 / 186 |
| fresh-loadkinds | ascending 0001..1e1f | guest 232 B 10bc..3e43 | qemu 232 B 10bc..3e43 | python 232 B 10bc..3e43 | EQUAL | 186 / 186 / 186 |
| fresh-loadkinds | descending 1f1e..0100 | guest 232 B 8a9f..4fd3 | qemu 232 B 8a9f..4fd3 | python 232 B 8a9f..4fd3 | EQUAL | 186 / 186 / 186 |
| fresh-loadkinds | fresh0 d49b..57f3 | guest 232 B 8729..6503 | qemu 232 B 8729..6503 | python 232 B 8729..6503 | EQUAL | 186 / 186 / 186 |
| fresh-loadkinds | fresh1 1342..ca51 | guest 232 B fec0..d238 | qemu 232 B fec0..d238 | python 232 B fec0..d238 | EQUAL | 186 / 186 / 186 |
| fresh-loadkinds | fresh2 b695..9f1a | guest 232 B 7700..d8da | qemu 232 B 7700..d8da | python 232 B 7700..d8da | EQUAL | 186 / 186 / 186 |
| fresh-lui-auipc | zero 0000..0000 | guest 8 B af55..3dfc (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 18 retired (trap) | python fault: Fault: store above 2^32 | OUT-OF-ABI | 39 / 18 (to the trap) / - |
| fresh-lui-auipc | ones ffff..ffff | guest 8 B 7b60..eb2c (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 18 retired (trap) | python fault: Fault: store above 2^32 | OUT-OF-ABI | 39 / 18 (to the trap) / - |
| fresh-lui-auipc | ascending 0001..1e1f | guest 8 B 21d9..9248 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 18 retired (trap) | python fault: Fault: store above 2^32 | OUT-OF-ABI | 39 / 18 (to the trap) / - |
| fresh-lui-auipc | descending 1f1e..0100 | guest 8 B 18da..7328 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 18 retired (trap) | python fault: Fault: store above 2^32 | OUT-OF-ABI | 39 / 18 (to the trap) / - |
| fresh-lui-auipc | fresh0 d49b..57f3 | guest 8 B b1e6..0a90 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 18 retired (trap) | python fault: Fault: store above 2^32 | OUT-OF-ABI | 39 / 18 (to the trap) / - |
| fresh-lui-auipc | fresh1 1342..ca51 | guest 8 B d4c6..62a3 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 18 retired (trap) | python fault: Fault: store above 2^32 | OUT-OF-ABI | 39 / 18 (to the trap) / - |
| fresh-lui-auipc | fresh2 b695..9f1a | guest 8 B a84c..6d57 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 18 retired (trap) | python fault: Fault: store above 2^32 | OUT-OF-ABI | 39 / 18 (to the trap) / - |
| fresh-mem-bss | zero 0000..0000 | guest 8 B af55..3dfc (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 34 retired (trap) | python fault: Fault: load above 2^32 | OUT-OF-ABI | 42 / 34 (to the trap) / - |
| fresh-mem-bss | ones ffff..ffff | guest 8 B 0df2..b0f6 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 34 retired (trap) | python fault: Fault: load above 2^32 | OUT-OF-ABI | 42 / 34 (to the trap) / - |
| fresh-mem-bss | ascending 0001..1e1f | guest 8 B 86c3..2e41 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 34 retired (trap) | python fault: Fault: load above 2^32 | OUT-OF-ABI | 42 / 34 (to the trap) / - |
| fresh-mem-bss | descending 1f1e..0100 | guest 8 B 3134..22a0 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 34 retired (trap) | python fault: Fault: load above 2^32 | OUT-OF-ABI | 42 / 34 (to the trap) / - |
| fresh-mem-bss | fresh0 d49b..57f3 | guest 8 B ad00..a2ed (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 34 retired (trap) | python fault: Fault: load above 2^32 | OUT-OF-ABI | 42 / 34 (to the trap) / - |
| fresh-mem-bss | fresh1 1342..ca51 | guest 8 B 525a..9114 (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 34 retired (trap) | python fault: Fault: load above 2^32 | OUT-OF-ABI | 42 / 34 (to the trap) / - |
| fresh-mem-bss | fresh2 b695..9f1a | guest 8 B 7bf2..556a (address wrapped to 32 bits) | qemu trap: pc 0x0 left instruction memory after 34 retired (trap) | python fault: Fault: load above 2^32 | OUT-OF-ABI | 42 / 34 (to the trap) / - |
| fresh-rc-dataseg | zero 0000..0000 | guest 16 B 5993..96a1 | qemu 16 B 5993..96a1 | python 16 B 5993..96a1 | EQUAL | 412 / 412 / 412 |
| fresh-rc-dataseg | ones ffff..ffff | guest 16 B c1ce..38d4 | qemu 16 B c1ce..38d4 | python 16 B c1ce..38d4 | EQUAL | 412 / 412 / 412 |
| fresh-rc-dataseg | ascending 0001..1e1f | guest 16 B 0ff0..a087 | qemu 16 B 0ff0..a087 | python 16 B 0ff0..a087 | EQUAL | 412 / 412 / 412 |
| fresh-rc-dataseg | descending 1f1e..0100 | guest 16 B e98f..c462 | qemu 16 B e98f..c462 | python 16 B e98f..c462 | EQUAL | 412 / 412 / 412 |
| fresh-rc-dataseg | fresh0 d49b..57f3 | guest 16 B b518..4a05 | qemu 16 B b518..4a05 | python 16 B b518..4a05 | EQUAL | 412 / 412 / 412 |
| fresh-rc-dataseg | fresh1 1342..ca51 | guest 16 B 2722..f746 | qemu 16 B 2722..f746 | python 16 B 2722..f746 | EQUAL | 412 / 412 / 412 |
| fresh-rc-dataseg | fresh2 b695..9f1a | guest 16 B 3eeb..fd63 | qemu 16 B 3eeb..fd63 | python 16 B 3eeb..fd63 | EQUAL | 412 / 412 / 412 |
| fresh-rc-input | zero 0000..0000 | guest 32 B 4835..947e | qemu 32 B 4835..947e | python 32 B 4835..947e | EQUAL | 1,363 / 1,363 / 1,363 |
| fresh-rc-input | ones ffff..ffff | guest 32 B 4835..947e | qemu 32 B 4835..947e | python 32 B 4835..947e | EQUAL | 1,363 / 1,363 / 1,363 |
| fresh-rc-input | ascending 0001..1e1f | guest 32 B 4096..6542 | qemu 32 B 4096..6542 | python 32 B 4096..6542 | EQUAL | 1,363 / 1,363 / 1,363 |
| fresh-rc-input | descending 1f1e..0100 | guest 32 B b41c..34d0 | qemu 32 B b41c..34d0 | python 32 B b41c..34d0 | EQUAL | 1,363 / 1,363 / 1,363 |
| fresh-rc-input | fresh0 d49b..57f3 | guest 32 B 14a2..c7f3 | qemu 32 B 14a2..c7f3 | python 32 B 14a2..c7f3 | EQUAL | 1,363 / 1,363 / 1,363 |
| fresh-rc-input | fresh1 1342..ca51 | guest 32 B f142..6fb5 | qemu 32 B f142..6fb5 | python 32 B f142..6fb5 | EQUAL | 1,363 / 1,363 / 1,363 |
| fresh-rc-input | fresh2 b695..9f1a | guest 32 B 1d44..3376 | qemu 32 B 1d44..3376 | python 32 B 1d44..3376 | EQUAL | 1,363 / 1,363 / 1,363 |
| fresh-rc-loopmem | zero 0000..0000 | guest 32 B 4ec4..f754 | qemu 32 B 4ec4..f754 | python 32 B 4ec4..f754 | EQUAL | 14,913 / 14,913 / 14,913 |
| fresh-rc-loopmem | ones ffff..ffff | guest 32 B 4ec4..f754 | qemu 32 B 4ec4..f754 | python 32 B 4ec4..f754 | EQUAL | 14,913 / 14,913 / 14,913 |
| fresh-rc-loopmem | ascending 0001..1e1f | guest 32 B 8254..0464 | qemu 32 B 8254..0464 | python 32 B 8254..0464 | EQUAL | 14,913 / 14,913 / 14,913 |
| fresh-rc-loopmem | descending 1f1e..0100 | guest 32 B 0cd0..7f4f | qemu 32 B 0cd0..7f4f | python 32 B 0cd0..7f4f | EQUAL | 14,913 / 14,913 / 14,913 |
| fresh-rc-loopmem | fresh0 d49b..57f3 | guest 32 B afed..9390 | qemu 32 B afed..9390 | python 32 B afed..9390 | EQUAL | 14,913 / 14,913 / 14,913 |
| fresh-rc-loopmem | fresh1 1342..ca51 | guest 32 B 3f61..edba | qemu 32 B 3f61..edba | python 32 B 3f61..edba | EQUAL | 14,913 / 14,913 / 14,913 |
| fresh-rc-loopmem | fresh2 b695..9f1a | guest 32 B 25ca..a7e5 | qemu 32 B 25ca..a7e5 | python 32 B 25ca..a7e5 | EQUAL | 14,913 / 14,913 / 14,913 |
| fresh-rc-mixed | zero 0000..0000 | guest 136 B 168c..d96d | qemu 136 B 168c..d96d | python 136 B 168c..d96d | EQUAL | 7,161 / 7,161 / 7,161 |
| fresh-rc-mixed | ones ffff..ffff | guest 136 B cb2c..3330 | qemu 136 B cb2c..3330 | python 136 B cb2c..3330 | EQUAL | 7,139 / 7,139 / 7,139 |
| fresh-rc-mixed | ascending 0001..1e1f | guest 136 B 5ab8..bc2d | qemu 136 B 5ab8..bc2d | python 136 B 5ab8..bc2d | EQUAL | 7,071 / 7,071 / 7,071 |
| fresh-rc-mixed | descending 1f1e..0100 | guest 136 B 5fd6..e3c0 | qemu 136 B 5fd6..e3c0 | python 136 B 5fd6..e3c0 | EQUAL | 7,042 / 7,042 / 7,042 |
| fresh-rc-mixed | fresh0 d49b..57f3 | guest 136 B 7e4b..735b | qemu 136 B 7e4b..735b | python 136 B 7e4b..735b | EQUAL | 7,074 / 7,074 / 7,074 |
| fresh-rc-mixed | fresh1 1342..ca51 | guest 136 B f93c..aa4a | qemu 136 B f93c..aa4a | python 136 B f93c..aa4a | EQUAL | 7,036 / 7,036 / 7,036 |
| fresh-rc-mixed | fresh2 b695..9f1a | guest 136 B 7795..59a2 | qemu 136 B 7795..59a2 | python 136 B 7795..59a2 | EQUAL | 7,056 / 7,056 / 7,056 |
| fresh-shift-imm | zero 0000..0000 | guest 200 B 6d9c..a33a | qemu 200 B 6d9c..a33a | python 200 B 6d9c..a33a | EQUAL | 146 / 146 / 146 |
| fresh-shift-imm | ones ffff..ffff | guest 200 B 15de..703e | qemu 200 B 15de..703e | python 200 B 15de..703e | EQUAL | 146 / 146 / 146 |
| fresh-shift-imm | ascending 0001..1e1f | guest 200 B 5033..a931 | qemu 200 B 5033..a931 | python 200 B 5033..a931 | EQUAL | 146 / 146 / 146 |
| fresh-shift-imm | descending 1f1e..0100 | guest 200 B 100e..65d8 | qemu 200 B 100e..65d8 | python 200 B 100e..65d8 | EQUAL | 146 / 146 / 146 |
| fresh-shift-imm | fresh0 d49b..57f3 | guest 200 B d0ef..da1a | qemu 200 B d0ef..da1a | python 200 B d0ef..da1a | EQUAL | 146 / 146 / 146 |
| fresh-shift-imm | fresh1 1342..ca51 | guest 200 B 65fb..1ed7 | qemu 200 B 65fb..1ed7 | python 200 B 65fb..1ed7 | EQUAL | 146 / 146 / 146 |
| fresh-shift-imm | fresh2 b695..9f1a | guest 200 B 0f16..240e | qemu 200 B 0f16..240e | python 200 B 0f16..240e | EQUAL | 146 / 146 / 146 |
| fresh-shift-reg | zero 0000..0000 | guest 528 B 8889..674a | qemu 528 B 8889..674a | python 528 B 8889..674a | EQUAL | 469 / 469 / 469 |
| fresh-shift-reg | ones ffff..ffff | guest 528 B 0cc4..1c07 | qemu 528 B 0cc4..1c07 | python 528 B 0cc4..1c07 | EQUAL | 469 / 469 / 469 |
| fresh-shift-reg | ascending 0001..1e1f | guest 528 B b617..a35a | qemu 528 B b617..a35a | python 528 B b617..a35a | EQUAL | 469 / 469 / 469 |
| fresh-shift-reg | descending 1f1e..0100 | guest 528 B 25c3..2e95 | qemu 528 B 25c3..2e95 | python 528 B 25c3..2e95 | EQUAL | 469 / 469 / 469 |
| fresh-shift-reg | fresh0 d49b..57f3 | guest 528 B e5cc..06ce | qemu 528 B e5cc..06ce | python 528 B e5cc..06ce | EQUAL | 469 / 469 / 469 |
| fresh-shift-reg | fresh1 1342..ca51 | guest 528 B 7a4b..a995 | qemu 528 B 7a4b..a995 | python 528 B 7a4b..a995 | EQUAL | 469 / 469 / 469 |
| fresh-shift-reg | fresh2 b695..9f1a | guest 528 B caf5..36cb | qemu 528 B caf5..36cb | python 528 B caf5..36cb | EQUAL | 469 / 469 / 469 |
| fresh-store-roundtrip | zero 0000..0000 | guest 40 B 5845..d848 | qemu 40 B 5845..d848 | python 40 B 5845..d848 | EQUAL | 58 / 58 / 58 |
| fresh-store-roundtrip | ones ffff..ffff | guest 40 B cf9f..46b8 | qemu 40 B cf9f..46b8 | python 40 B cf9f..46b8 | EQUAL | 58 / 58 / 58 |
| fresh-store-roundtrip | ascending 0001..1e1f | guest 40 B a9b0..57e8 | qemu 40 B a9b0..57e8 | python 40 B a9b0..57e8 | EQUAL | 58 / 58 / 58 |
| fresh-store-roundtrip | descending 1f1e..0100 | guest 40 B da35..34af | qemu 40 B da35..34af | python 40 B da35..34af | EQUAL | 58 / 58 / 58 |
| fresh-store-roundtrip | fresh0 d49b..57f3 | guest 40 B 10b2..67ad | qemu 40 B 10b2..67ad | python 40 B 10b2..67ad | EQUAL | 58 / 58 / 58 |
| fresh-store-roundtrip | fresh1 1342..ca51 | guest 40 B b85a..4039 | qemu 40 B b85a..4039 | python 40 B b85a..4039 | EQUAL | 58 / 58 / 58 |
| fresh-store-roundtrip | fresh2 b695..9f1a | guest 40 B 9b8b..8996 | qemu 40 B 9b8b..8996 | python 40 B 9b8b..8996 | EQUAL | 58 / 58 / 58 |
| fresh-tiny3-exit | zero 0000..0000 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 4 / 4 / 4 |
| fresh-tiny3-exit | ones ffff..ffff | guest 0 B | qemu 0 B | python 0 B | EQUAL | 4 / 4 / 4 |
| fresh-tiny3-exit | ascending 0001..1e1f | guest 0 B | qemu 0 B | python 0 B | EQUAL | 4 / 4 / 4 |
| fresh-tiny3-exit | descending 1f1e..0100 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 4 / 4 / 4 |
| fresh-tiny3-exit | fresh0 d49b..57f3 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 4 / 4 / 4 |
| fresh-tiny3-exit | fresh1 1342..ca51 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 4 / 4 / 4 |
| fresh-tiny3-exit | fresh2 b695..9f1a | guest 0 B | qemu 0 B | python 0 B | EQUAL | 4 / 4 / 4 |
| fresh-tiny4-shift | zero 0000..0000 | guest 8 B af55..3dfc | qemu 8 B af55..3dfc | python 8 B af55..3dfc | EQUAL | 13 / 13 / 13 |
| fresh-tiny4-shift | ones ffff..ffff | guest 8 B ae03..dba8 | qemu 8 B ae03..dba8 | python 8 B ae03..dba8 | EQUAL | 13 / 13 / 13 |
| fresh-tiny4-shift | ascending 0001..1e1f | guest 8 B f0c0..eeec | qemu 8 B f0c0..eeec | python 8 B f0c0..eeec | EQUAL | 13 / 13 / 13 |
| fresh-tiny4-shift | descending 1f1e..0100 | guest 8 B a81c..2a6e | qemu 8 B a81c..2a6e | python 8 B a81c..2a6e | EQUAL | 13 / 13 / 13 |
| fresh-tiny4-shift | fresh0 d49b..57f3 | guest 8 B d627..be96 | qemu 8 B d627..be96 | python 8 B d627..be96 | EQUAL | 13 / 13 / 13 |
| fresh-tiny4-shift | fresh1 1342..ca51 | guest 8 B 8185..c9f6 | qemu 8 B 8185..c9f6 | python 8 B 8185..c9f6 | EQUAL | 13 / 13 / 13 |
| fresh-tiny4-shift | fresh2 b695..9f1a | guest 8 B 2973..7852 | qemu 8 B 2973..7852 | python 8 B 2973..7852 | EQUAL | 13 / 13 / 13 |
| fresh-tiny5-seedcmp | zero 0000..0000 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 21 / 21 / 21 |
| fresh-tiny5-seedcmp | ones ffff..ffff | guest 0 B | qemu 0 B | python 0 B | EQUAL | 21 / 21 / 21 |
| fresh-tiny5-seedcmp | ascending 0001..1e1f | guest 0 B | qemu 0 B | python 0 B | EQUAL | 21 / 21 / 21 |
| fresh-tiny5-seedcmp | descending 1f1e..0100 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 21 / 21 / 21 |
| fresh-tiny5-seedcmp | fresh0 d49b..57f3 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 21 / 21 / 21 |
| fresh-tiny5-seedcmp | fresh1 1342..ca51 | guest 0 B | qemu 0 B | python 0 B | EQUAL | 21 / 21 / 21 |
| fresh-tiny5-seedcmp | fresh2 b695..9f1a | guest 0 B | qemu 0 B | python 0 B | EQUAL | 21 / 21 / 21 |
| fresh-xseg-gaps | zero 0000..0000 | guest 8 B cfbe..b414 | qemu 8 B cfbe..b414 | python 8 B cfbe..b414 | EQUAL | 32 / 32 / 32 |
| fresh-xseg-gaps | ones ffff..ffff | guest 8 B 7b34..8b20 | qemu 8 B 7b34..8b20 | python 8 B 7b34..8b20 | EQUAL | 32 / 32 / 32 |
| fresh-xseg-gaps | ascending 0001..1e1f | guest 8 B 2a89..51bc | qemu 8 B 2a89..51bc | python 8 B 2a89..51bc | EQUAL | 32 / 32 / 32 |
| fresh-xseg-gaps | descending 1f1e..0100 | guest 8 B abc8..78f3 | qemu 8 B abc8..78f3 | python 8 B abc8..78f3 | EQUAL | 32 / 32 / 32 |
| fresh-xseg-gaps | fresh0 d49b..57f3 | guest 8 B 6231..85ef | qemu 8 B 6231..85ef | python 8 B 6231..85ef | EQUAL | 32 / 32 / 32 |
| fresh-xseg-gaps | fresh1 1342..ca51 | guest 8 B 9ec7..50da | qemu 8 B 9ec7..50da | python 8 B 9ec7..50da | EQUAL | 32 / 32 / 32 |
| fresh-xseg-gaps | fresh2 b695..9f1a | guest 8 B 1b48..4b8a | qemu 8 B 1b48..4b8a | python 8 B 1b48..4b8a | EQUAL | 32 / 32 / 32 |
