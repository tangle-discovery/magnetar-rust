#!/usr/bin/env python3
"""Generate the human diagnostic report from measured artifacts."""
from pathlib import Path
import hashlib,json
P=Path(__file__).resolve().parent; A=P/'artifacts'
load=lambda p:json.loads((A/p).read_text())
s=load('stage-summary.json'); f=s['lifetime_wait4']; v=load('verify/final.json')
g=load('trace-geometry-v2.json'); w=load('proof-work.json'); r=load('representation.json')
p=load('provenance.json'); done=load('completed.json'); paper=load('paper-costs.json')
works={
 'launch_preprocess_guest_exec':f"{g['nonhalt_rows']:,} executed rows; preprocessing included",
 'build_vs':f"{g['packed_witness_bytes']/2**20:.0f}MiB witness;18,999 matrix entries",
 'prepare_pcs':f"{w['stages']['pcs']['G_packed_bytes']/2**30:.0f}GiB packedG;{w['stages']['pcs']['mosaic_components']} components",
 'prove_vs':f"2x{w['stages']['prove_vs']['outer_rounds_per_relation'][0]} outer +{w['stages']['prove_vs']['inner_rounds']} inner rounds",
 'assemble':'Claim assembly; exact operation count unavailable',
 'serialize':'PCS/opening wire encoding; final C3 encoding follows',
 'encode_then_selfverify_parse':'Remaining C3 encoding + internal verifier parse',
 'tail_output_io_exit':'Output writes/exit; exact stage counters unavailable'}
for name,c in w['stages'].items():
 if name in ['twist_regs','twist_ram','scan','tape','shout']:
  works[name]=f"{c['sumchecks']} sumchecks;{c['sumcheck_rounds']} rounds"
 elif name in ['shift','store']:works[name]=f"{c['sumcheck_rounds']} sumcheck rounds"
 elif name=='state':works[name]=f"{c['state_rounds']} state +{c['continuity_rounds']} continuity rounds"
 elif name in ['rom_open','ram0_open','pcs']:
  works[name]=f"{c['batch_rounds']} batch +{c['ringswitch_rounds']} ringswitch +{c['ligerito_rounds']} PCS rounds"
for name in [x['stage'] for x in s['stages'] if x['stage'].startswith('v_')]:
 base=name[2:]; works[name]=works.get(base, 'Decode/check matching proof objects; exact operation count unavailable')
def fmt(x,n=3):return 'unknown' if x is None else f'{x:.{n}f}'
lines=['---','kind: evidence','---','# Exact current-release2^20 stage profile','',
 'Source:948144a; profile2^20:complete; proof-verification:accepted.','',
 '**Unsafe-baseline diagnostic; security_bits=0.** No protocol or build-setting changes and no speed tuning. Required whole-system soundness gaps remain open. This worker owns this report and its artifacts; parent owns canonical work/prover-rate/stage-profile.md.','',
 f"Exact native prover CLI: **{f['elapsed_s']:.6f}s wall, {f['cpu_s']:.6f}s CPU, {f['rss_kib_lifetime_peak']:,}KiB lifetime peak RSS** ({f['rss_kib_lifetime_peak']/2**20:.3f}GiB). Proof **{w['proof_bytes']:,}B**, key **{done['files']['vk.bin']['bytes']}B**. Separate key-only native verifier accepted: **{1000*v['elapsed_s']:.3f}ms wall, {1000*v['cpu_s']:.3f}ms CPU**. Output matches146525-step wrapping Fibonacci: `{done['expected_output_hex']}`.",'',
 f"TraceT={g['trace_rows']:,}; **{g['nonhalt_rows']:,} actual nonhalt rows / retired instructions**, first halted index{g['first_halted_index']:,}, halted tail{g['halted_tail_rows']:,}. Fill{100*g['nonhalt_rows']/g['trace_rows']:.4f}%. This execution exceeds2^19 and requires the2^20 bucket; it is not1,048,576 retired instructions. Total-CLI rates: padded{g['trace_rows']/f['elapsed_s']:.3f}rows/s; retired{g['retired_instructions']/f['elapsed_s']:.3f}instructions/s; application{146525/f['elapsed_s']:.3f}steps/s. These are total CLI scope, not paper proof-generation scope.",'',
 '## Stage observations','',
 'Wall uses external stderr marker arrivals. CPU uses process-wide tick deltas at those arrivals; RSS uses maximum current-RSS samples within each interval. The final tail lacks an exact /proc endpoint. Work counts are decoded protocol objects or source geometry, not executed arithmetic/hardware counters. RSS includes retained state from earlier stages.','',
 '|Stage ending at marker|Wall s|CPU s sampled|CPU/wall sampled|RSS KiB sampled peak|Threads max sampled|Work units|',
 '|---|---:|---:|---:|---:|---:|---|']
for x in s['stages']:
 lines.append('|'+ '|'.join([x['stage'],fmt(x['wall_s_external']),fmt(x['cpu_s_sampled_delta']),fmt(x['cpu_per_wall_sampled']),str(x['rss_kib_sampled_peak'] or 'unknown'),str(x['threads_sampled_peak'] or 'unknown'),works.get(x['stage'],'Exact operation count unavailable')])+'|')
dominant=sum(x['wall_s_external'] for x in s['stages'] if x['stage'] in ['prove_vs','tape'])
bracket=sum(x['wall_s_external'] for x in s['stages'] if x['stage'] in ['prepare_pcs','prove_vs','twist_regs','twist_ram','tape','scan','state','shift','store','shout','assemble','pcs','rom_open','ram0_open','serialize'])
lines += ['',f"VS plus tape consume{dominant:.3f}s ({100*dominant/f['elapsed_s']:.2f}% of CLI wall). The external post-trace bracket from build_vs to serialize is{bracket:.3f}s. It excludes final C3 section/outer encoding after serialize and cannot be called an exact match to the paper's proof-generation boundary."]
lines += ['',f"Lifetime CPU/wall={s['lifetime_cpu_per_wall']:.4f}; maximum extant threads{s['sampled_peak_threads']}. Extant threads are not active cores. {s['sample_count']:,} /proc samples, nominal20ms; actual median gap{s['sample_interval_s']['median']*1000:.3f}ms, maximum gap{s['sample_interval_s']['max']*1000:.3f}ms. CPU tick rate100Hz. Continuous stage-only RSS peaks and exact per-stage CPU boundaries are unknown. `wait4` provides lifetime OS-accounted CPU and peak RSS, separately from samples.",
 '', 'Top-level intervals partition CLI wall. C3 and mspartan have separate timing statics; their printed deltas overlap and must not be indiscriminately summed. Substage intervals and all raw observations are in [stage-summary](artifacts/stage-summary.json.md). MAGNETAR_TIMING=1 and MAGNETAR_RSS=1 enable existing diagnostic printing/reads. Single run, no warm-up/median claim; observer and sampler overhead are not subtracted.','',
 '## Paper costs and representation','',
 f"Mounted Magnetar2026/2423 Table3 Fibonacci7.54Mcycles/s at2^20 implies{paper['rows'][0]['derived_proof_generation_s']['20']:.6f}s proof generation;8.73M at2^22 implies{paper['rows'][0]['derived_proof_generation_s']['22']:.6f}s. Table2 at2^22 gives1,454,419Fibonacci steps/s proving and1,326,305end-to-end, with maxima across workloads of599KiB proof,13ms verifier and6GiB RSS. Paper machine:12M4Max performance cores/128GiB;median3after1warm-up;120bit configuration. These scopes differ from this source's CLI/self-verification,69.87%trace fill and0established bits. **No cross-machine speedup is claimed.** Full15-workload arithmetic is in [paper-costs](artifacts/paper-costs.json.md).",
 '', 'Tables2/3 do not supply per-stage CPU, RSS, time or achieved parallelism. [Per-stage construction models](paper-stage-models.json.md) retain the available asymptotic costs: SIMD O(q*nnz+q*m), fixed-width memory/router linearT work, one packed mosaic commitment/batching/ring-switch/evaluation. The public PDF was inaccessible through the web tool; wording/version binds the mounted text SHA, with PDF bytes/rendered pages unverified.','',
 f"Tape for8output bytes:13auxiliary components hold{r['tape']['aux_logical_bits']:,}logical bits in**{r['tape']['aux_packed_bytes']:,}B (80MiB+16B)**. FourT-length K tables plus an8T carry table hold**192MiB**; packedW tape is16MiB. C3 clones another80MiB+16B auxiliary payload into PCS preparation. BitTab rounds to128bit words: Q8 has64logical bits but16storage bytes, correcting the initial8byte undercount retained in the legacy geometry output. Counts exclude Vec/Arc/allocator overhead and compact scratch. Logical S2/S3 cubes2^30/2^33 do not mean dense enumeration; [actual emission support](artifacts/tape-support.json.md) and [representation counts](artifacts/representation.json.md) separate the two. No representation change is proposed here.",
 '',f"Virtual Spartan base relations have4,288/30union rows and18,999total sparse entries. Source-loop model gives{r['virtual_spartan']['instance_pair_union_visits_model']:,}instance-pair/union-row visits and19later original-witness scans ({r['virtual_spartan']['later_instance_original_witness_row_visits_model']:,}row visits). These are modeled loop cardinalities, not exact operation counters; source branches and other scans remain outside this model.",
 '', '## Identity and checks','',
 f"Source948144a2d4f84455742c330318a9c770932569dc; source tree{p['source_tree']['stdout'].strip()}. Source/protocol/vendor/guest/build diff is empty. Host{p['hostname']}:Intel i7-8700@3.20GHz; cpu.max800000/100000(8CPU quota), cpuset/affinity0–11, lscpu reports online0–7/offline8–11;16GiB memory cap. No exclusive-core reservation is established. Exact raw hardware/quota receipt is retained rather than normalizing these views.",
 '', 'Rust1.90.0(1159e78c4), opt-level3, thinLTO, codegen-units4, panic abort; no RUSTFLAGS/thread tuning. Initial missing cargo and missing sccache failures are preserved; local toolchain was installed and absent RUSTC_WRAPPER unset. Offline locked build passed. Native selfcheck14/14passed,0failed,0skipped;17byte flips/wrong output/cross-key rejected. Current-prefix adaptive65-edit polynomial rejects at RoundSumMismatch, invalid0*0=1rejects, fresh honest control accepts. These are correctness controls, not a120bit certificate.','',
 '|Artifact|SHA-256|','|---|---|']
for name in ['target/release/magnetar-preprocess','target/release/magnetar-prove','target/release/magnetar-verify','guests/scale/bin/fibonacci-scale.e20.elf','work/prover-rate/profile/artifacts/input.bin','Cargo.lock']:
 lines.append(f"|{name}|{p['files'][name]['sha256']}|")
lines += [f"|proof.bin|{done['files']['proof.bin']['sha256']}|",'',
 'Exact argv, working directory, timestamps and environment: [commands](artifacts/commands.json.md), [provenance](artifacts/provenance.json.md), per-process meta.json in the transport capsule. [Completed file hashes](artifacts/completed.json.md), [decoded proof work](artifacts/proof-work.json.md), [native controls](artifacts/current-binding/receipt.json.md), and the [raw capsule manifest](artifacts/capsule-manifest.json.md) preserve source-to-output binding.','',
 '## Inherited evidence and limits','',
 'Inherited handoff reports9a945f6 on i9-9900K/8CPU quota/16GiB:625.462636s wall,2705.859327CPU-s,6215484KiB peak RSS,912812B proof,155B key. Its full original profile page/raw receipt is unavailable in visible Knowledge/mounts. The pending repaired9882a679/i7 run is also **UNAVAILABLE**: only its pending declaration, binarye2470b85…, inputcdbacda… and ELFa69fac2d… were recoverable. Neither is silently treated as this948144a run.','',
 'Historical rc3 Cargo source is opt-level3. The1.216→4.482s verify series belongs to2026-10-20, not a bound22a rc3 run; its quadrupling ratio3.685855 gives true-doubling1.919858. Native binary/precise host binding is missing. About1000x remains a historical diagnosis without an exactrc3 source/input/hardware receipt. Referee disputec309bb08b9af remains open.','',
 '## Rerun','', 'From the repository root, with Rust1.90.0 available:','', '```sh', 'cargo build --release --offline --locked', 'GUEST_ELF="$PWD/guests/fibonacci.elf" bash scripts/selfcheck.sh', 'bash work/prover-rate/profile/run-profile.sh', 'python3 work/prover-rate/profile/summarize.py', 'python3 work/prover-rate/profile/representation.py', 'python3 work/prover-rate/profile/paper-costs.py', 'python3 work/prover-rate/profile/check-packet.py --canaries', '```','',
 'Runner output directories must be fresh; preserve the existing packet and choose a fresh copy for reruns. Diagnostic Rust compilation commands are in commands.json/diagnostics.sh. Packet check must print `PACKET_CANARIES_REJECTED=8/8` and `EXACT_E20_PACKET_CONSISTENT`; it recomputes consistency from raw data and refuses failed/native-short-trace/NaN/missing-stage/stale-source canaries. Native verifier acceptance is a separate executed gate. Root independently integrates/rechecks; no release or promotion is performed by this worker.','']
(P/'current-stage-profile.md').write_text('\n'.join(lines))
print('CURRENT_STAGE_REPORT_WRITTEN')
