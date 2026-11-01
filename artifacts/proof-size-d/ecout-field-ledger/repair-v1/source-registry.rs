// Exact source extraction; values of random rho do not affect degree support.
fn ph_expand(i: usize, a: usize, n: usize) -> TableFactor {
    TableFactor {
        id: i,
        vars: (0..a + n).collect(),
        vals: Vec::new(),
    }
}

fn ph_j(id: usize, a: usize, n: usize) -> TableFactor {
    TableFactor {
        id,
        vars: (a..a + n).collect(),
        vals: Vec::new(),
    }
}

pub(crate) fn i2_inst_v(a: usize, d: usize, n: usize, r_j: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    fs.push(Factor::Table(ph_expand(d, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

pub(crate) fn i3_inst_v(a: usize, d: usize, n: usize, r_j: &[K], claim: K) -> SumcheckInstance {
    let mut p1 = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    let mut p2 = p1.clone();
    for i in 0..d {
        p1.push(Factor::Table(ph_expand(i, a, n)));
        p2.push(Factor::Table(ph_expand(i, a, n)));
    }
    p1.push(Factor::Table(ph_expand(d, a, n)));
    p2.push(Factor::Table(ph_j(d + 1, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: p1 }, Product { factors: p2 }],
    }
}

pub(crate) fn i1_inst_v(a: usize, d: usize, n: usize, r_k: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    fs.push(Factor::Table(ph_j(d, a, n)));
    fs.push(Factor::Table(ph_j(d + 1, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

fn bitbind_inst_v(a: usize, d: usize, n: usize, rho_cycle: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: rho_cycle.to_vec(),
        first_var: a,
    }];
    fs.push(Factor::Table(TableFactor {
        id: d,
        vars: (0..a).collect(),
        vals: Vec::new(),
    }));
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

fn round_degree(inst: &SumcheckInstance, v: usize) -> usize {
    let mut d = 0;
    for p in &inst.products {
        let mut deg = 0;
        for f in &p.factors {
            match f {
                Factor::Table(t) => deg += t.vars.contains(&v) as usize,
                Factor::Eq { tau, first_var } => {
                    deg += (*first_var..first_var + tau.len()).contains(&v) as usize
                }
                Factor::Const(_) => {}
            }
        }
        d = d.max(deg);
    }
    d
}

fn onehot_spec(n: usize, proof: &OnehotSc) -> SumcheckInstance {
    let rho=vec![K::ZERO;n];
    let ph0 = TableFactor {
        id: 0,
        vars: (0..n).collect(),
        vals: Vec::new(),
    };
    let ph1 = TableFactor {
        id: 1,
        vars: (0..n).collect(),
        vals: Vec::new(),
    };
    let inst = SumcheckInstance {
        num_vars: n,
        claim: K::ZERO,
        products: vec![
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: rho.clone(),
                        first_var: 0,
                    },
                    Factor::Table(ph0.clone()),
                    Factor::Table(ph0.clone()),
                    Factor::Table(ph0),
                ],
            },
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: rho,
                        first_var: 0,
                    },
                    Factor::Const(proof.big_c),
                    Factor::Table(ph1),
                ],
            },
        ],
    };
    inst
}

fn nonempty_spec(w: usize, n: usize) -> SumcheckInstance {
    let rho=vec![K::ZERO;n];
    let inst = SumcheckInstance {
        num_vars: w + n,
        claim: K::ONE,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: rho,
                    first_var: w,
                },
                Factor::Table(TableFactor {
                    id: 0,
                    vars: (0..w + n).collect(),
                    vals: Vec::new(),
                }),
            ],
        }],
    };
    inst
}
