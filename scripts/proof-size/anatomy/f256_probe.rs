//! Read inputs, emit data; Python owns the independent oracle and verdict.
use std::io::{self, BufRead};
use mmem::dep::{field as f, mle, sumcheck as sc, ChallengeSource};
use mmem::{claims, onehot, router, twist};
use mfield::{K as Base, tower256::F256};

fn hex(x: F256) -> String { format!("{:032x}{:032x}", x.hi.0, x.lo.0) }
fn field(s: &str) -> F256 {
    let s = format!("{:0>64}", s);
    F256 { lo: Base(u128::from_str_radix(&s[32..],16).unwrap()),
           hi: Base(u128::from_str_radix(&s[..32],16).unwrap()) }
}
fn emit(xs: &[F256]) { println!("{}", xs.iter().map(|x|hex(*x)).collect::<Vec<_>>().join(" ")); }
struct Stream { xs: Vec<F256>, pos: usize, low: bool }
impl ChallengeSource for Stream {
    fn challenge_field(&mut self) -> F256 {
        let mut v=self.xs[self.pos % self.xs.len()]; self.pos+=1;
        if self.low { v.hi=Base::ZERO; } v
    }
}
fn stream(xs: &[F256], low: bool) -> Stream { Stream {xs:xs.to_vec(),pos:0,low} }
fn main() {
    for line in io::stdin().lock().lines() {
        let line=line.unwrap(); let t:Vec<_>=line.split_whitespace().collect();
        if t.is_empty() { continue; }
        let xs:Vec<_>=t[1..].iter().map(|s|field(s)).collect();
        match t[0] {
            "mul" => emit(&[f::mul(xs[0],xs[1])]),
            "square" => emit(&[f::square(xs[0])]),
            "inv" => emit(&[f::inv(xs[0])]),
            "frob" => emit(&[f::frobenius(xs[0])]),
            "pow7" => emit(&[f::pow(xs[0],7)]),
            "mle" => { let n=xs.len().ilog2() as usize; let l=1<<n;
                emit(&[mle::eval_mle(&xs[..l],&xs[l..])]); }
            "eq" | "lt" => { let n=xs.len()/2;
                emit(&[if t[0]=="eq" {mle::eq(&xs[..n],&xs[n..])}
                       else {mle::lt_mle(&xs[..n],&xs[n..])}]); }
            "claim" => { let n=xs.len()-1;
                let c=claims::to_virtual_claim(claims::PolyIdShape::OhComponent{aux:7},&xs[..n],xs[n]);
                let mut data=c.point; data.push(c.value); emit(&data); }
            "transcript" | "lowtranscript" => {
                let mut tr=mhash::Transcript::new("anatomy/independent-f256/v1");
                for x in xs { if t[0]=="transcript" { tr.absorb_field256(0x414e4154,x); }
                    else { tr.absorb_field(0x414e4154,x.lo); } }
                emit(&[tr.challenge_field256(0x46533235)]);
            }
            "word" => { emit(&[twist::compress_word(&xs[..64], xs[64].lo.0 as u64)]); }
            "m0" => { emit(&[twist::m0_regs(&xs[..6],&xs[6..70])]); }
            "store" => { emit(&[router::eval_rst_composed(&xs[..64],&xs[64..71],&xs[71..73],&[xs[73],xs[74],xs[75]])]); }
            "delta" => {
                let p=onehot::sample_delta_star_params(xs.len(),&mut stream(&xs,false));
                let mut result=p.r_prime; result.extend(p.c); result.push(p.big_c); emit(&result);
            }
            "sumcheck" => {
                // Inputs: three full tables, tau and challenges, each n=3.
                let a=xs[..8].to_vec(); let b=xs[8..16].to_vec(); let c=xs[16..24].to_vec();
                let tau=xs[24..27].to_vec(); let ch=&xs[27..];
                let eq=mle::eq_table(&tau); let mut claim=F256::ZERO;
                for i in 0..8 {claim=f::add(claim,f::mul(eq[i],f::add(f::mul(a[i],b[i]),c[i])));}
                let inst=sc::SumcheckInstance {num_vars:3,claim, products:vec![
                    sc::Product{factors:vec![sc::Factor::Eq{tau:tau.clone(),first_var:0},sc::Factor::Table(sc::TableFactor::span(0,0,3,a)),sc::Factor::Table(sc::TableFactor::span(1,0,3,b))]},
                    sc::Product{factors:vec![sc::Factor::Eq{tau,first_var:0},sc::Factor::Table(sc::TableFactor::span(2,0,3,c))]}]};
                let (p,rho)=sc::prove(&inst,&mut stream(ch,false));
                let ok=sc::verify(&inst,&p,&mut stream(ch,false)).is_ok();
                let low=sc::verify(&inst,&p,&mut stream(ch,true)).is_ok();
                let high=F256{lo:Base::ZERO,hi:Base::ONE};
                let mut rejected=0; let mut tried=0;
                for i in 0..p.rounds.len() {for j in 0..p.rounds[i].0.len() {
                    let mut q=p.clone(); q.rounds[i].0[j]=f::add(q.rounds[i].0[j],high);
                    tried+=1; rejected+=sc::verify(&inst,&q,&mut stream(ch,false)).is_err() as usize;
                }}
                for i in 0..p.claims.len() { let mut q=p.clone();q.claims[i].value=f::add(q.claims[i].value,high);
                    tried+=1;rejected+=sc::verify(&inst,&q,&mut stream(ch,false)).is_err() as usize; }
                println!("SC {} {} {} {}",ok as u8,low as u8,tried,rejected);
                emit(&[claim]); emit(&rho);
                for r in &p.rounds {emit(&r.0);}
                for c in &p.claims {println!("C {} {}",c.id,hex(c.value));}
            }
            _ => panic!("unknown operation"),
        }
    }
}
