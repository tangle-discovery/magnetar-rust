//! Local transcript diagnostic. Structural verification is not acceptance:
//! the inconsistent repeated OHF terminals are refused by common discharge.
use mfield::{K,tower256::F256};
use mhash::{dom,transcript::Transcript};
use mprove::memstages as sh;

fn main(){
    let st=sh::ShoutStage::new(1,2,2);
    let support=[6u64,7];let rom=[1,1,1,0,0,0,0,1];
    let mut tp=Transcript::new("shout-d-terminal-message-audit");
    let (good,_,_)=sh::prove_shout(&st,&[0,0,1,1],&[1;4],&support,&rom,5,1,6,1,&mut tp).unwrap();
    let mut changed=good.clone();
    // Keep the closing product unchanged but make two repeated A(r,u)
    // occurrences inconsistent. Their PCS obligations must reject later.
    let scale=F256{lo:K(2),hi:K(3)};
    changed.scs[0].finals[1]=changed.scs[0].finals[1]*scale;
    changed.scs[0].finals[2]=changed.scs[0].finals[2]*scale.inv();
    assert_ne!(sh::shout_stage_to_bytes(&good),sh::shout_stage_to_bytes(&changed));
    let mut tg=Transcript::new("shout-d-terminal-message-audit");
    let (cg,rg)=sh::verify_shout(&st,1,1,6,5,3,&good,&mut tg).unwrap();
    let mut tb=Transcript::new("shout-d-terminal-message-audit");
    let (cb,rb)=sh::verify_shout(&st,1,1,6,5,3,&changed,&mut tb).unwrap();
    assert_eq!(rg,rb);assert_ne!(cg,cb);
    assert_eq!(tg.challenge_field256(dom::SHOUT),tb.challenge_field256(dom::SHOUT));
    let eval=|p:&[F256]|->F256{
        support.iter().fold(F256::ZERO,|s,i|s+p.iter().enumerate().fold(F256::ONE,|v,(j,r)|{
            v*if i>>j&1==1{*r}else{F256::ONE+*r}
        }))
    };
    assert!(cg.iter().filter(|(c,_,_)|*c==sh::AUX_OHF).all(|(_,p,v)|eval(p)==*v));
    assert!(cb.iter().filter(|(c,_,_)|*c==sh::AUX_OHF).any(|(_,p,v)|eval(p)!=*v));
    println!("SHOUT_FINALS_DEFERRED_BINDING_CONFIRMED unchanged_next_draw=true terminal_oracle_rejects=true");
    println!("SCOPE structural replay only; no complete proof acceptance or NI security conclusion");
}
