```rust
//! Host adapter based on upstream jolt-prover/tests/e2e_matrix.rs.
//! The upstream tracer, prover and verifier execute/check every RV64 operation.
use std::{env,fs,sync::Arc,time::Instant};
use common::{constants::RAM_START_ADDRESS,jolt_device::MemoryConfig};
use jolt_program::{build_jolt_program,execution::{ExecutionBackend,TraceInputs},preprocess::JoltProgramPreprocessing};
use jolt_akita::{AkitaChunkProfile,AkitaField as Fr,AkitaScheduleArtifacts,AkitaScheme as DoryScheme};
use jolt_prover::akita::preprocessing::AkitaVc;
use jolt_prover::{akita as dory,JoltBackend,JoltSharedPreprocessing,ProverConfig};
use jolt_prover::akita::preprocessing::AkitaTranscript as LegacyBlake2bTranscript;
use jolt_witness::{JoltVmWitnessConfig,JoltVmWitnessInputs,TraceBackend};
use tracer::execution_backend::TracerBackend;
fn main(){
    let args:Vec<_>=env::args().collect();assert_eq!(args.len(),5,"ELF SEED_HEX OUTPUT_PREFIX execute|prove");
    let start=Instant::now();let elf=fs::read(&args[1]).unwrap();
    let seed:Vec<u8>=(0..32).map(|i|u8::from_str_radix(&args[2][i*2..i*2+2],16).unwrap()).collect();
    let program=Arc::new(build_jolt_program(&elf).expect("Jolt decode/expand envelope"));
    let high_ram=env::var_os("JOLT_FULL_RAM").is_some();
    let base_end=program.program_end+128+4096;
    let heap=if high_ram {(1u64<<32)-base_end}else{4096};
    let memory_config=MemoryConfig{max_input_size:32,max_output_size:256,max_trusted_advice_size:0,max_untrusted_advice_size:0,stack_size:4096,heap_size:heap,program_size:Some(program.program_end-RAM_START_ADDRESS)};
    let t=Instant::now();
    let mut trace=TracerBackend::new().trace(&program,TraceInputs::new(seed.clone(),vec![],vec![],memory_config)).expect("Jolt trace");
    // Tracer Memory exports DRAM-relative offsets. Normalize that wire format
    // to absolute addresses before the upstream witness adapter's heuristic
    // (offset >= DRAM base would otherwise be misclassified as absolute).
    if let Some(memory)=trace.final_memory.as_mut(){
        for (address,_) in &mut memory.bytes{*address=address.checked_add(RAM_START_ADDRESS).expect("final RAM address");}
    }
    let trace_seconds=t.elapsed().as_secs_f64();
    assert!(!trace.device.panic,"Jolt ABI bridge panic");
    let output=trace.device.outputs.iter().map(|b|format!("{b:02x}")).collect::<String>();
    let real_rows=trace.dimensions.trace_length;
    eprintln!("JOLT_TRACE rows={real_rows} output={output}");
    let mut receipt=serde_json::json!({"elf":args[1],"seed_hex":args[2],"output_hex":output,"trace_rows":real_rows,"trace_seconds":trace_seconds,"proved":false,"verified":false,"engine_commit":"8800b6ed9aff48f365efa15729f53261d6514f82","protocol":"Akita fp128 non-ZK","ram_start_address":RAM_START_ADDRESS,"full_ram":high_ram});
    if args[4]=="prove"{
        let t=Instant::now();
        let padded=(real_rows+1).next_power_of_two().max(4096).max(env::var("JOLT_MAX_PADDED").ok().map(|x|x.parse().unwrap()).unwrap_or(0));
        let full=JoltProgramPreprocessing::new(program.expanded_bytecode.clone(),program.memory_init.clone(),trace.device.memory_layout.clone(),program.entry_address,padded,program.profile).expect("Jolt program preprocess");
        let initial_config=ProverConfig::derive_from_dimensions::<Fr>(trace.dimensions,&full.memory_layout,full.ram.min_bytecode_address,full.ram.bytecode_words.len(),full.max_padded_trace_length).expect("Jolt config");
        let config=if env::var_os("JOLT_PAD_TRACE_TO_RAM").is_some(){ProverConfig::from_padded_dimensions::<Fr>(initial_config.trace_length.max(initial_config.ram_K),initial_config.ram_K,full.max_padded_trace_length).expect("padded Jolt config")}else{initial_config};
        let preprocessing=jolt_prover::akita::preprocessing::preprocess_full_with_advice(&AkitaScheduleArtifacts::shared_from_default_directory(AkitaChunkProfile::new(8,2)),full,&config,false,false).expect("Akita setup");
        let prep_seconds=t.elapsed().as_secs_f64();
        let program_prep=preprocessing.program_arc().expect("program preprocessing");
        let public_io=trace.device.clone();
        let witness=TraceBackend::new(JoltVmWitnessConfig::new(config.trace_length.ilog2() as usize,config.ram_K,config.one_hot_config),JoltVmWitnessInputs::new(&program,&program_prep,trace));
        let t=Instant::now();
        let proof=dory::prove::<Fr,DoryScheme,AkitaVc,LegacyBlake2bTranscript>((if env::var_os("JOLT_REFERENCE_KERNELS").is_some(){JoltBackend::reference()}else{JoltBackend::optimized()}).with_witness(&witness),&preprocessing,&config,None,&public_io).expect("actual Jolt Akita proof");
        let prove_seconds=t.elapsed().as_secs_f64();
        let bytes=bincode::serde::encode_to_vec(&proof,bincode::config::standard()).expect("serialize proof");
        fs::write(format!("{}.proof.bin",args[3]),&bytes).unwrap();
        let verifier_bytes=bincode::serde::encode_to_vec(&preprocessing.verifier,bincode::config::standard()).expect("serialize verifier preprocessing");
        fs::write(format!("{}.verifier.bin",args[3]),&verifier_bytes).unwrap();
        fs::write(format!("{}.public.json",args[3]),serde_json::to_vec_pretty(&public_io).unwrap()).unwrap();
        let (decoded,used)=bincode::serde::decode_from_slice(&bytes,bincode::config::standard()).expect("parse actual proof bytes");assert_eq!(used,bytes.len());
        let t=Instant::now();
        jolt_verifier::verify::<Fr,DoryScheme,AkitaVc,LegacyBlake2bTranscript>(&preprocessing.verifier,&public_io,&decoded,None).expect("Jolt public verifier");
        let verify_seconds=t.elapsed().as_secs_f64();
        let mut wrong=public_io.clone();assert!(!wrong.outputs.is_empty());wrong.outputs[0]^=1;
        let wrong_output_rejected=jolt_verifier::verify::<Fr,DoryScheme,AkitaVc,LegacyBlake2bTranscript>(&preprocessing.verifier,&wrong,&decoded,None).is_err();assert!(wrong_output_rejected);
        let mut wrong=public_io.clone();wrong.inputs[0]^=1;
        let wrong_input_rejected=jolt_verifier::verify::<Fr,DoryScheme,AkitaVc,LegacyBlake2bTranscript>(&preprocessing.verifier,&wrong,&decoded,None).is_err();assert!(wrong_input_rejected);
        receipt["proved"]=true.into();receipt["verified"]=true.into();receipt["proof_bytes"]=bytes.len().into();receipt["preprocess_seconds"]=prep_seconds.into();receipt["prove_seconds"]=prove_seconds.into();receipt["verify_seconds"]=verify_seconds.into();receipt["padded_trace_rows"]=config.trace_length.into();receipt["ram_words"]=config.ram_K.into();receipt["wrong_output_rejected"]=wrong_output_rejected.into();receipt["wrong_input_rejected"]=wrong_input_rejected.into();
        eprintln!("JOLT_PROVED_VERIFIED bytes={} prove_seconds={prove_seconds} verify_seconds={verify_seconds}",bytes.len());
    }else{assert_eq!(args[4],"execute");}
    receipt["total_seconds"]=start.elapsed().as_secs_f64().into();
    fs::write(format!("{}.receipt.json",args[3]),serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
    println!("{}",serde_json::to_string(&receipt).unwrap());
}
```
