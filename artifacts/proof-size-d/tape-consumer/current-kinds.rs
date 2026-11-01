#[derive(Clone)] enum FacKind { Public, Base(u32,Vec<usize>) }
struct TapeStage { lt: usize, lq: usize }
fn pref(n: usize)->Vec<usize>{(0..n).collect()}
pub const AUX_OFF: u32 = 101;
pub const AUX_OFFS: u32 = 102;
pub const AUX_LF: u32 = 103;
pub const AUX_PB8: u32 = 105;
pub const AUX_Q8: u32 = 106;
pub const AUX_LH: u32 = 108; // (u, l:4) one-hot of tape_len(u)
pub const AUX_OHF: u32 = 109; // (u, m:a_rom) one-hot of pc(u)
pub const AUX_LF5: u32 = 110;
pub const AUX_CL: u32 = 111;
pub const AUX_CJ: u32 = 112;
pub const AUX_OFFW: u32 = 113;
pub const AUX_OFFSW: u32 = 114;
pub const AUX_EQM: u32 = 120;
fn tape_sc_kinds(st: &TapeStage, tape_alloc: usize, tape_code: u32) -> Vec<Vec<Vec<FacKind>>> {
    fn e() -> FacKind {
        FacKind::Public
    }
    let ui: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
    let ui2: Vec<usize> = (0..st.lt).chain(st.lt + 5..st.lt + 10).collect();
    let s1t_cube = st.lt + 5 + tape_alloc;
    let ipos = st.lt + 3;
    let s4c_off: Vec<usize> = (0..st.lt).chain(ipos..ipos + 5).collect();
    let s4c_cj: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(ipos..ipos + 5)
        .collect();
    let s4c_cj2: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(ipos + 5..ipos + 10)
        .collect();
    // shared position vectors for S2n/S3n — [EQM driver 2026-10-22] q
    // binds FIRST: S2n cube (q: lq, j: 3, u: lt, l: 4); S3n cube
    // (q: lq, b: 3, j: 3, u: lt, l: 4). Must mirror prove_tape.
    let s2n_cube = st.lt + 7 + st.lq;
    let s3n_cube = s2n_cube + 3;
    let s2_jq = st.lq;
    let s2_ju = st.lq + 3;
    let s2_jl = st.lq + 3 + st.lt;
    let lh_ul: Vec<usize> = (s2_ju..s2_ju + st.lt).chain(s2_jl..s2n_cube).collect();
    // S3n u/l lanes shift past the b lane
    let lh_ul3: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
        .chain(st.lq + 6 + st.lt..s3n_cube)
        .collect();
    let lt4_jl3: Vec<usize> = (st.lq + 3..st.lq + 6)
        .chain(st.lq + 6 + st.lt..s3n_cube)
        .collect();
    let lt4_jl: Vec<usize> = (s2_jq..s2_jq + 3).chain(s2_jl..s2n_cube).collect();
    let q8_pos: Vec<usize> = (0..st.lq).chain(st.lq..st.lq + 3).collect();
    let pb8_pos: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
        .chain(st.lq..st.lq + 3)
        .chain(st.lq + 3..st.lq + 6)
        .collect();
    // S4b positions
    let s4b_cube = st.lt + 9;
    let kvars: Vec<usize> = (st.lt + 4..s4b_cube).collect();
    let s4b_off: Vec<usize> = (0..st.lt).chain(kvars.iter().copied()).collect();
    let s4b_cj: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(kvars.iter().copied())
        .collect();
    let s4b_eqm: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain([st.lt + 3])
        .collect();
    let s4b_jb: Vec<usize> = (st.lt..st.lt + 3).chain(kvars.iter().copied()).collect();
    let mut s4b: Vec<Vec<FacKind>> = Vec::new();
    for k0 in 0..st.lq {
        s4b.push(vec![
            e(),
            e(),
            FacKind::Base(AUX_EQM + k0 as u32, s4b_eqm.clone()),
        ]);
        s4b.push(vec![e(), e(), e()]);
        s4b.push(vec![e(), e(), e()]);
    }
    s4b.push(vec![e(), e(), FacKind::Base(AUX_OFF, s4b_off.clone())]);
    s4b.push(vec![e(), e(), e()]);
    s4b.push(vec![e(), e(), FacKind::Base(AUX_CJ, s4b_cj.clone())]);
    let mut s2n_p1: Vec<FacKind> = vec![e(), FacKind::Base(AUX_LH, lh_ul.clone()), e()];
    let mut s3n_p1: Vec<FacKind> = vec![
        e(),
        e(),
        e(),
        FacKind::Base(AUX_LH, lh_ul3.clone()),
        e(),
        FacKind::Base(AUX_Q8, q8_pos),
    ];
    // [SOUNDNESS CORRECTION 2026-10-22, ledger 1e3b89f] P2 carries the
    // same eq(τ_q,q)·Π_k EQM_k q-router as P1 (was δ_0(q) — dishonest sum).
    let mut s3n_p2: Vec<FacKind> = vec![
        e(),
        e(),
        e(),
        FacKind::Base(AUX_LH, lh_ul3),
        e(),
        FacKind::Base(AUX_PB8, pb8_pos),
    ];
    for k in 0..st.lq {
        // S2n EQM_k pos (u, j, q_k)
        let pos2: Vec<usize> = (s2_ju..s2_ju + st.lt)
            .chain(s2_jq..s2_jq + 3)
            .chain([k])
            .collect();
        s2n_p1.push(FacKind::Base(AUX_EQM + k as u32, pos2));
        // S3n EQM_k pos (u, j, q_k) — u/j lanes shift past the b lane
        let pos3: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
            .chain(st.lq + 3..st.lq + 6)
            .chain([k])
            .collect();
        s3n_p1.push(FacKind::Base(AUX_EQM + k as u32, pos3.clone()));
        s3n_p2.push(FacKind::Base(AUX_EQM + k as u32, pos3));
    }
    vec![
        // S1v: value identity (u, i:5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_OFF, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_OFFS, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_CL, ui.clone())],
        ],
        // S1c: carry chain (u, i:5, i':5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_CL, ui2.clone())],
            vec![e(), e(), FacKind::Base(AUX_CL, ui.clone())],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_LF5, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_LF5, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
        ],
        // S1t: LF5 <-> trace tape segment (u, i:5, c:alloc)
        vec![
            vec![
                e(),
                e(),
                FacKind::Base(tape_code, (st.lt + 5..s1t_cube).chain(0..st.lt).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
        ],
        // S2n: coverage (u, j:3, l:4, q:lq)
        vec![s2n_p1, vec![e(), e(), e()]],
        // S3n: routed byte (u, j:3, l:4, q:lq, b:3)
        vec![s3n_p1, s3n_p2],
        // S4b: EQM pin (u, j:3, qt:1, k:5)
        s4b,
        // S4c: carry chain of OFF + j (u, j:3, i:5, i':5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_CJ, s4c_cj2)],
            vec![e(), e(), FacKind::Base(AUX_CJ, s4c_cj.clone())],
            vec![e(), e(), FacKind::Base(AUX_OFF, s4c_off.clone()), e()],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, s4c_off.clone()),
                FacKind::Base(AUX_CJ, s4c_cj.clone()),
            ],
            vec![e(), e(), e(), FacKind::Base(AUX_CJ, s4c_cj.clone())],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, s4c_off),
                FacKind::Base(AUX_CJ, s4c_cj),
            ],
        ],
        // S6' (u, l:4, i:5) — LH<->LF5 all-Base
        vec![
            vec![
                e(),
                e(),
                FacKind::Base(AUX_LH, pref(st.lt + 4)),
                FacKind::Base(AUX_LH, pref(st.lt + 4)),
            ],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4))],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4))],
            vec![e(), e(), e(), e()],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4)), e()],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_LF5, (0..st.lt).chain(st.lt + 4..st.lt + 9).collect()),
            ],
        ],
        // S7 (u, i:6) — 64-bit wrapper ties
        vec![
            vec![e(), e(), FacKind::Base(AUX_OFFW, pref(st.lt + 6))],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_OFF, (0..st.lt).chain(st.lt..st.lt + 5).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_OFFW, pref(st.lt + 6))],
            vec![e(), e(), FacKind::Base(AUX_OFFSW, pref(st.lt + 6))],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_OFFS, (0..st.lt).chain(st.lt..st.lt + 5).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_OFFSW, pref(st.lt + 6))],
        ],
    ]
}
fn main(){let st=TapeStage{lt:20,lq:3};
for (i,products) in tape_sc_kinds(&st,7,15).iter().enumerate(){
 for (p,fs) in products.iter().enumerate(){for (f,k) in fs.iter().enumerate(){
 match k{FacKind::Public=>println!("{} {} {} public",i,p,f),
 FacKind::Base(code,pos)=>println!("{} {} {} base {} {:?}",i,p,f,code,pos)}
}}}}
