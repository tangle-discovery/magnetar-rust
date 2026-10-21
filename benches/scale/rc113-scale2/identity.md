# rc113 (e3aea77) byte-identity — reproduced 2026-10-21T16:08Z

CHANGELOG baselines, SCALE_SEED_HEX cdbacda6…, threads 6, nice 10:

| fixture | guest | cycles | proof sha256 (first 16) | baseline |
|---|---|---|---|---|
| fib4096 | fibonacci | 4096 | 1e4c30df83fb713e | 1e4c30df (wave-1) MATCH |
| scale-e12 | fibonacci-scale.e12 | 4096 | effb327cd6916020 | effb327c (wave-2) MATCH |
| scale-e17 | fibonacci-scale.e17 | 131072 | 769bfde2fb6a863e | 769bfde2 (wave-2 + forced-stream e17) MATCH |
| scale-e18 | fibonacci-scale.e18 | 262144 | 58b57e8c25e42aa6 | 58b57e8c (wave-2, = rc105/rc109 ladder) MATCH |

All verify ok. byteid.sh (committed harness, fixed seed 9d7f3c1e…): 51/51 rows in
byteid.rc113.sha (fibonacci proof 87a5fc91d7da3f6f, fibonacci-scale e12 67047f72e653ba50).
Build: cargo build --release --offline --locked (green, rc=0).
