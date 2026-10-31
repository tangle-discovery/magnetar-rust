Stage partition

| component | bytes_before | bytes_after | source | security_effect |
|---|---:|---:|---|---|
| Mosaic | 595112 | 566152 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| RouterShift | 7936 | 7936 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| RouterStore | 8524 | 8524 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Shout | 20232 | 17128 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan | 43820 | 43820 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam | 118204 | 118204 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs | 96560 | 96560 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistState | 2344 | 2344 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistTape | 51800 | 40300 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| VS | 12216 | 11788 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| framing | 56 | 56 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| total | 956804 | 912812 | cb761f3639a0 / c24f7a070f53 | no code/parameter change |

Codec family partition

| component | bytes_before | bytes_after | source | security_effect |
|---|---:|---:|---|---|
| Mosaic/G/batch.r_G | 1088 | 1056 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/batch.round_count | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/batch.round_messages | 3264 | 3168 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/batch.v_G | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/commitment | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/framing | 12 | 12 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/final_w | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/level[0].paths | 114432 | 109664 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/level[0].rows | 152576 | 152576 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/level[1].paths | 100128 | 85824 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/level[1].rows | 38144 | 152576 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/level[2].paths | 85824 | 0 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/level[2].rows | 38144 | 0 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/roots | 64 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ligerito/round_messages | 2016 | 1920 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ringswitch/final_value | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ringswitch/round_messages | 2496 | 2400 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/G/ringswitch/s | 8192 | 8192 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/batch.r_G | 416 | 416 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/batch.round_count | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/batch.round_messages | 1248 | 1248 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/batch.v_G | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/framing | 8 | 8 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/ligerito/final_w | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/ligerito/level[0].paths | 768 | 768 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/ligerito/level[0].rows | 8192 | 8192 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/ringswitch/final_value | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/ringswitch/round_messages | 480 | 480 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/RAM0/ringswitch/s | 8192 | 8192 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/batch.r_G | 448 | 448 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/batch.round_count | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/batch.round_messages | 1344 | 1344 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/batch.v_G | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/framing | 8 | 8 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/ligerito/final_w | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/ligerito/level[0].paths | 2048 | 2048 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/ligerito/level[0].rows | 16384 | 16384 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/ligerito/round_messages | 96 | 96 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/ringswitch/final_value | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/ringswitch/round_messages | 576 | 576 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Mosaic/ROM/ringswitch/s | 8192 | 8192 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| RouterShift/rs1v_hlo_hhi | 1056 | 1056 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| RouterShift/sc | 6848 | 6848 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| RouterShift/y | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| RouterStore/low_bits | 160 | 160 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| RouterStore/sc | 8364 | 8364 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Shout/sumcheck | 20228 | 17124 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| Shout/sumchecks | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/bitbind | 5860 | 5860 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/fresh | 2920 | 2920 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/i1 | 7068 | 7068 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/i2 | 3500 | 3500 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/i3 | 3532 | 3532 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/incw | 6160 | 6160 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/nonempty | 5588 | 5588 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/onehot | 8220 | 8220 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/prior | 68 | 68 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/q | 192 | 192 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/r_j | 644 | 644 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TapeScan/ram0_iota | 68 | 68 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/bitbind | 18756 | 18756 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/fresh | 2920 | 2920 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/i1 | 20092 | 20092 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/i2 | 10012 | 10012 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/i3 | 10044 | 10044 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/incw | 6160 | 6160 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/nonempty | 21540 | 21540 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/onehot | 27708 | 27708 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/prior | 68 | 68 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/q | 192 | 192 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/r_j | 644 | 644 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRam/ram0_iota | 68 | 68 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/bitbind | 13756 | 13756 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/fresh | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/i1 | 15184 | 15184 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/i2 | 10052 | 10052 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/i3 | 5060 | 5060 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/incw | 8212 | 8212 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/nonempty | 17944 | 17944 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/onehot | 25408 | 25408 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/prior | 100 | 100 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/q | 192 | 192 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/r_j | 644 | 644 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistRegs/ram0_iota | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistState/bits | 1060 | 1060 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistState/rounds | 1284 | 1284 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistTape/d4 | 16 | 16 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistTape/sumcheck | 51780 | 40280 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| TwistTape/sumchecks | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| VS/inner | 1404 | 1304 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| VS/outer | 9176 | 8912 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| VS/segments | 1604 | 1540 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| VS/v_w | 32 | 32 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| framing | 56 | 56 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| total | 956804 | 912812 | cb761f3639a0 / c24f7a070f53 | no code/parameter change |

Wire type partition

| component | bytes_before | bytes_after | source | security_effect |
|---|---:|---:|---|---|
| field128 | 253456 | 329744 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| field256 | 390752 | 375584 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| hash256 | 303296 | 198368 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| magic | 4 | 4 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| u32 | 9296 | 9112 | cb761f3639a0 / c24f7a070f53 | none; audit only |
| total | 956804 | 912812 | cb761f3639a0 / c24f7a070f53 | no code/parameter change |

