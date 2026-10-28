```rust
//! Recheck saved external Jolt proofs without invoking a guest executor.
use std::{env,fs};
use common::jolt_device::JoltDevice;
use jolt_akita::{AkitaField as Fr,AkitaScheme as DoryScheme};
use jolt_prover::akita::preprocessing::AkitaVc;
use jolt_prover::akita::preprocessing::AkitaTranscript as LegacyBlake2bTranscript;
use jolt_verifier::{JoltProof,JoltVerifierPreprocessing};
fn main(){
    let a:Vec<_>=env::args().collect();assert_eq!(a.len(),4,"VERIFIER_BIN PUBLIC_JSON PROOF_BIN");
    let b=fs::read(&a[1]).unwrap();
    let (vk,used):(JoltVerifierPreprocessing<DoryScheme,AkitaVc>,usize)=bincode::serde::decode_from_slice(&b,bincode::config::standard()).expect("decode verifier preprocessing");assert_eq!(used,b.len());
    let public:JoltDevice=serde_json::from_slice(&fs::read(&a[2]).unwrap()).expect("decode public I/O");
    let b=fs::read(&a[3]).unwrap();
    let (proof,used):(JoltProof<DoryScheme,AkitaVc>,usize)=bincode::serde::decode_from_slice(&b,bincode::config::standard()).expect("decode proof");assert_eq!(used,b.len());
    jolt_verifier::verify::<Fr,DoryScheme,AkitaVc,LegacyBlake2bTranscript>(&vk,&public,&proof,None).expect("saved Jolt proof verifies");
    let mut wrong=public.clone();assert!(!wrong.outputs.is_empty());wrong.outputs[0]^=1;
    assert!(jolt_verifier::verify::<Fr,DoryScheme,AkitaVc,LegacyBlake2bTranscript>(&vk,&wrong,&proof,None).is_err(),"changed output accepted");
    let mut wrong=public;assert!(!wrong.inputs.is_empty());wrong.inputs[0]^=1;
    assert!(jolt_verifier::verify::<Fr,DoryScheme,AkitaVc,LegacyBlake2bTranscript>(&vk,&wrong,&proof,None).is_err(),"changed input accepted");
    println!("JOLT_REVERIFY_OK changed_input_rejected changed_output_rejected");
}
```
