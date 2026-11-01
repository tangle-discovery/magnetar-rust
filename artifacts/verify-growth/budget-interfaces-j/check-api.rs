//! Standalone public API audit; no alternate primitive or verifier implementation.
#![allow(dead_code)]
pub use mprove::wire;
#[path = "legacy-audit.rs"]
mod legacy_audit;
use std::{fs, path::Path};

fn row<T>(id: &str, engine: &str, api: &str, n: u64, encoded: u32,
          padded: usize, stage: &str, result: Result<T, String>, expected: Option<&str>) {
    let msg = result.as_ref().err().cloned().unwrap_or_default();
    match expected {
        None => assert!(result.is_ok(), "{id}: {msg}"),
        Some(s) => assert!(result.is_err() && msg.contains(s), "{id}: expected {s:?}, got {msg:?}"),
    }
    let (retired,active,unpadded) = match stage { "typed-budget" => (0,0,0), "execution-ceiling" => (6,6,6), _ => (7,7,8) };
    println!("CASE\t{id}\t{engine}\t{api}\t{n}\t{encoded}\t{retired}\t{active}\t{unpadded}\t{padded}\t{}\t{stage}\t{}",
        if result.is_ok() { 0 } else { 1 }, msg.replace(['\t','\n'], " "));
}

fn main() {
    let dest_arg = std::env::args().nth(1).expect("output directory");
    let dest = Path::new(&dest_arg);
    let elf = fs::read(dest.join("output7.elf")).unwrap();
    let prog = mvm::elf::load(&elf).unwrap();
    let input: [u8;32] = std::array::from_fn(|i| i as u8);
    let output = 42u64.to_le_bytes();
    let exp = mvm::virt::expand(&prog).unwrap();
    let vk = mprove::preprocess::preprocess(&prog).unwrap().vk;
    fs::write(dest.join("c3.vk"), vk.to_bytes()).unwrap();
    // Independent architectural counting and raw unpadded micro observation.
    for n in [6,7,9] {
        let end = mvm::interp::run(&prog, input, n).unwrap();
        assert_eq!(end.cycles(), n.min(7));
        assert_eq!(matches!(end, mvm::interp::RunEnd::Halted {..}), n >= 7);
    }
    let mut observed = Vec::new();
    let end = mvm::micro::run_micro_with_retired_budget_from(&prog,&exp,input,1<<24,7,exp.entry_micro_pc,
        &mut |r| observed.push(r.clone())).unwrap();
    assert!(matches!(end,mvm::micro::MicroEnd::Halted {retired:7,..}));
    assert_eq!(observed.len(),8);
    assert_eq!(observed.iter().filter(|r| !r.halted).count(),7);
    assert!(observed.last().unwrap().halted);
    let mut prefix=Vec::new();
    let end=mvm::micro::run_micro_with_retired_budget_from(&prog,&exp,input,1<<24,6,exp.entry_micro_pc,
        &mut |r| prefix.push(r.clone())).unwrap();
    assert!(matches!(end,mvm::micro::MicroEnd::NotHalted {retired:6,cycles:6,..}));
    assert_eq!(prefix.len(),6);
    for n in [6,7,9] {
        let expected = if n < 7 {Some("did not halt within requested --cycles 6")} else {None};
        for (api,res) in [
            ("run_guest",mprove::protocol3::run_guest(&prog,&exp,input,n).map(|_|())),
            ("run_guest_with_end",mprove::protocol3::run_guest_with_end(&prog,&exp,input,n).map(|_|())),
            ("run_guest_from_pc",mprove::protocol3::run_guest_from_pc(&prog,&exp,input,n,exp.entry_micro_pc).map(|_|()))] {
            row(&format!("execution-{api}-{n}"),"C3",api,n,0,if n<7 {0} else {8},if n<7 {"execution-ceiling"} else {"accept"},res,expected);
        }
    }
    let records=mprove::protocol3::run_guest(&prog,&exp,input,7).unwrap();
    assert_eq!(records.len(),8);
    row("records-under","C3","prove_c3_with_records",6,6,8,"preproof-budget",
        mprove::c3::prove_c3_with_records(&prog,&exp,records.clone(),output.to_vec(),&input,exp.entry_micro_pc,6),Some("guest retired 7"));
    let injected=mprove::c3::prove_c3_with_records(&prog,&exp,records,output.to_vec(),&input,exp.entry_micro_pc,9).unwrap();
    row("records-proof","C3","verify_c3_for_cycles",9,9,8,"accept",
        mprove::c3::verify_c3_for_cycles(&vk,&input,&output,&mprove::c3::c3_to_bytes(&injected),9),None);
    for n in [7u32,9,u32::MAX] {
        let p=mprove::c3::prove_c3(&prog,&input,n as u64).unwrap();
        row(&format!("c3-prove-{n}"),"C3","prove_c3",n as u64,n,8,"accept",Ok::<(),String>(()),None);
        assert_eq!((p.requested_cycles,p.retired,p.log2_t),(n,7,3));
        assert_eq!(p.output,output);
        let bytes=mprove::c3::c3_to_bytes(&p);
        fs::write(dest.join(format!("c3-{n}.proof")),&bytes).unwrap();
        let public=wire::PublicJson {program_hex:mprove::audit::hex(&vk.program_sha256),input_hex:mprove::audit::hex(&input),output_hex:mprove::audit::hex(&output)};
        fs::write(dest.join("c3.json"),public.to_json()).unwrap();
        row(&format!("c3-honest-{n}"),"C3","verify_c3_for_cycles",n as u64,n,8,"accept",mprove::c3::verify_c3_for_cycles(&vk,&input,&output,&bytes,n as u64),None);
        row(&format!("c3-encoded-{n}"),"C3","verify_c3",0,n,8,"accept-encoded-only",mprove::c3::verify_c3(&vk,&input,&output,&bytes),None);
        let other=if n==9 {8} else {9};
        row(&format!("c3-wrong-external-{n}"),"C3","verify_c3_for_cycles",other,n,8,"request-equality",mprove::c3::verify_c3_for_cycles(&vk,&input,&output,&bytes,other),Some("verifier requested"));
        if n==9 {
            let mut changed=bytes.clone(); changed[20..24].copy_from_slice(&10u32.to_le_bytes());
            fs::write(dest.join("c3-changed.proof"),&changed).unwrap();
            assert!(mprove::c3::c3_from_bytes(&changed).is_ok());
            row("c3-coordinated","C3","verify_c3_for_cycles",10,10,8,"crypto-VS",mprove::c3::verify_c3_for_cycles(&vk,&input,&output,&changed,10),Some("vs verify: RoundSumMismatch"));
            row("c3-encoded-mutation","C3","verify_c3",0,10,8,"crypto-VS",mprove::c3::verify_c3(&vk,&input,&output,&changed),Some("vs verify: RoundSumMismatch"));
        }
    }
    for n in [0,6,1u64<<32,u64::MAX] {
        let msg=if n==0 {"positive integer"} else if n==6 {"did not halt within requested --cycles 6"} else {"u32 range"};
        row(&format!("c3-prove-boundary-{n}"),"C3","prove_c3",n,0,0,if n==6 {"execution-ceiling"} else {"typed-budget"},mprove::c3::prove_c3(&prog,&input,n),Some(msg));
        if n!=6 {row(&format!("c3-verify-boundary-{n}"),"C3","verify_c3_for_cycles",n,9,8,"typed-budget",mprove::c3::verify_c3_for_cycles(&vk,&input,&output,&fs::read(dest.join("c3-9.proof")).unwrap(),n),Some(msg));}
    }
    for n in [7u32,9,u32::MAX] {
        let p=mprove::audit::prove(&elf,&input,n).unwrap();
        row(&format!("audit-prove-{n}"),"Audit","audit::prove",n as u64,n,8,"accept",Ok::<(),String>(()),None);
        assert_eq!(mprove::engine::Scheme::for_vk(&p.vk),mprove::engine::Scheme::Audit);
        fs::write(dest.join("audit.vk"),p.vk.to_bytes()).unwrap();
        fs::write(dest.join(format!("audit-{n}.proof")),&p.proof).unwrap();
        fs::write(dest.join("audit.json"),p.public.to_json()).unwrap();
        row(&format!("audit-honest-{n}"),"Audit","audit::verify",n as u64,n,8,"accept",mprove::audit::verify(&p.vk.to_bytes(),n,&p.proof,&p.public),None);
        let other=if n==9 {8} else {9};
        row(&format!("audit-wrong-external-{n}"),"Audit","audit::verify",other as u64,n,8,"request-equality",mprove::audit::verify(&p.vk.to_bytes(),other,&p.proof,&p.public),Some("verifier requested"));
        if n==9 {
            let mut changed=p.proof.clone();changed[20..24].copy_from_slice(&10u32.to_le_bytes());
            fs::write(dest.join("audit-changed.proof"),&changed).unwrap();
            row("audit-coordinated","Audit","audit::verify",10,10,8,"crypto-FS-index",mprove::audit::verify(&p.vk.to_bytes(),10,&changed,&p.public),Some("audit openings not in transcript order"));
        }
    }
    for n in [0,6] {row(&format!("audit-prove-{n}"),"Audit","audit::prove",n as u64,n,0,if n==0 {"typed-budget"} else {"execution-ceiling"},mprove::audit::prove(&elf,&input,n),Some(if n==0 {"positive integer"} else {"did not halt within requested --cycles 6"}));}
    let public=wire::PublicJson::from_json(&fs::read_to_string(dest.join("audit.json")).unwrap()).unwrap();
    row("audit-verify-zero","Audit","audit::verify",0,9,8,"typed-budget",mprove::audit::verify(&fs::read(dest.join("audit.vk")).unwrap(),0,&fs::read(dest.join("audit-9.proof")).unwrap(),&public),Some("positive integer"));
    // Authentic old-format Audit proof, generated and verified by frozen pre-repair source.
    let old=legacy_audit::prove(&elf,&input,8).unwrap();
    assert!(legacy_audit::verify(&old.vk.to_bytes(),8,&old.proof,&old.public).is_ok());
    fs::write(dest.join("legacy-audit.proof"),&old.proof).unwrap();
    assert!(wire::ProofReader::new(&old.proof).is_ok());
    row("audit-legacy","Audit","audit::verify",8,0,8,"legacy-request-field",mprove::audit::verify(&old.vk.to_bytes(),8,&old.proof,&old.public),Some("verifier requested"));
    let old_c3=fs::read(dest.join("legacy-c3.proof")).unwrap();
    let (reader,_,_)=wire::ProofReader::new(&old_c3).unwrap(); drop(reader);
    row("c3-legacy-decode","C3","c3_from_bytes",0,0,0,"legacy-section",mprove::c3::c3_from_bytes(&old_c3),Some("requested cycles section must contain exactly four bytes"));
    let old_vk=wire::Vk::from_bytes(&fs::read(dest.join("legacy-c3.vk")).unwrap()).unwrap();
    let old_public=wire::PublicJson::from_json(&fs::read_to_string(dest.join("legacy-c3.json")).unwrap()).unwrap();
    let old_input=mprove::audit::decode_hex64(&old_public.input_hex).unwrap();
    let old_output=mprove::audit::decode_hex(&old_public.output_hex).unwrap();
    row("c3-legacy-budgeted","C3","verify_c3_for_cycles",8192,0,0,"legacy-section",mprove::c3::verify_c3_for_cycles(&old_vk,&old_input,&old_output,&old_c3,8192),Some("requested cycles section must contain exactly four bytes"));
    row("c3-legacy-encoded","C3","verify_c3",0,0,0,"legacy-section",mprove::c3::verify_c3(&old_vk,&old_input,&old_output,&old_c3),Some("requested cycles section must contain exactly four bytes"));
    println!("PUBLIC_API_MATRIX_PASS");
}
