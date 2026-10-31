stage | elapsed_s | cpu_s | rss_kib | work_units | threads | paper_model
--- | --- | --- | --- | --- | --- | ---
vs:z_tables | 0.004420 | 0.00 | 681516 | public suffix once; W bit-packed q*4096 bits | 1 observed max | §4.2 witness layout, not a second trace
vs:outer | 201.934262 | 1029.21 | 750684 | q=1048576 m=8192; nnz total=18999; 20 shared instance + 13 row rounds per relation | 9 observed max | §4.2 linear in q; §5.3 lockstep dual outer
vs:minner_prep | 0.003988 | 0.01 | 686680 | six matrix folds; base m=8192 | 8 observed max | §5.3 one shared inner sum-check
vs:vw | 0.006452 | 0.02 | 686448 | shared witness evaluation; W=4096 columns | 8 observed max | §5.3 shared inner
vs:segs | 1.272705 | 2.95 | 718960 | fixed public segment layout, local subcube claims | 8 observed max | §5.3 exact segment split
