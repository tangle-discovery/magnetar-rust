#!/usr/bin/env python3
"""Private benchmark seam; all protocol routines remain the shared public ones.

Extract private claim-assembly glue verbatim, and mechanically replace each
decoder in the exact production verifier body by a borrow. Round-trip the
replacements to prove that no cryptographic check or transcript call changed.
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HELPERS = ['fn mem_bool(', 'fn output_log_l2(', 'fn f_claim(', 'fn col_claim(',
           'struct Assembled {', 'fn assemble_claims(', 'fn continuity_claims_to_pcs(',
           'fn state_section_from_bytes(', 'pub(crate) fn tmark(']


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def item(source, marker):
    start = source.index(marker)
    pos = source.index('{', start)
    depth = 0
    while pos < len(source):
        if source.startswith('//', pos):
            pos = source.index('\n', pos)
        elif source.startswith('/*', pos):
            pos = source.index('*/', pos + 2) + 2
            continue
        elif source[pos] == '"':
            pos += 1
            while source[pos] != '"':
                pos += 2 if source[pos] == '\\' else 1
        elif source[pos] == '{':
            depth += 1
        elif source[pos] == '}':
            depth -= 1
            if depth == 0:
                return source[start:pos + 1]
        pos += 1
    raise ValueError('unclosed source item ' + marker)


def audit(source, adapter, receipt):
    assert sha(source) == receipt['source_sha256']
    assert sha(adapter) == receipt['generated_adapter_sha256']
    reconstructed = item(adapter, 'pub fn verify_decoded(').replace('mprove::', 'crate::')
    for before, after in reversed(receipt['replacements']):
        assert reconstructed.count(after) == 1, after
        reconstructed = reconstructed.replace(after, before)
    original = item(source, 'fn verify_c3_inner(')
    assert reconstructed == original
    assert sha(reconstructed) == receipt['original_verifier_sha256'] == receipt['roundtrip_verifier_sha256']
    for marker in HELPERS:
        assert item(adapter, marker).replace('mprove::', 'crate::') == item(source, marker)
    return True


def main():
    source = (ROOT / 'crates/mprove/src/c3.rs').read_text()
    original = item(source, 'fn verify_c3_inner(')
    replacements = [
        ('fn verify_c3_inner(', 'pub fn verify_decoded('),
        ('    bytes: &[u8],', '    decoded: &DecodedProof,'),
        ('    let mut p = c3_from_bytes(bytes)?;', '    let p = &decoded.envelope;'),
        ('    p.log_l2 = output_log_l2(output)?;',
         '    let log_l2_public = output_log_l2(output)?;\n    if p.log_l2 != log_l2_public { return Err("decoded output geometry differs".into()); }'),
        ('    let vs_proof = vs_proof_from_bytes(&p.vs_section)?;', '    let vs_proof = &decoded.vs;'),
        ('    let regs_proof = memwire::twist_stage_from_bytes(&p.regs_section)?;', '    let regs_proof = &decoded.regs;'),
        ('    let ram_proof = memwire::twist_stage_from_bytes(&p.ram_section)?;', '    let ram_proof = &decoded.ram;'),
        ('    let tape_proof = tape_stage_from_bytes(&p.tape_section)?;', '    let tape_proof = &decoded.tape;'),
        ('    let scan_proof = memwire::twist_stage_from_bytes(&p.scan_section)?;', '    let scan_proof = &decoded.scan;'),
        ('    let (state_proof, continuity) = state_section_from_bytes(&p.state_section, log_t)?;',
         '    let (state_proof, continuity) = (&decoded.state, &decoded.continuity);'),
        ('    let shift_proof = shift_stage_from_bytes(&p.shift_section)?;', '    let shift_proof = &decoded.shift;'),
        ('    let store_proof = store_stage_from_bytes(&p.store_section)?;', '    let store_proof = &decoded.store;'),
        ('    let shout_proof = shout_stage_from_bytes(&p.shout_section)?;', '    let shout_proof = &decoded.shout;'),
        ('    let total = crate::pcs::total::from_bytes(&p.mosaic_section, a_rom, log_t,\n        &extra, rom_params_log, ram0_params_log)?;',
         '    let total = &decoded.total;'),
    ]
    generated = original
    for before, after in replacements:
        assert generated.count(before) == 1, before
        generated = generated.replace(before, after)
    restored = generated
    for before, after in reversed(replacements):
        assert restored.count(after) == 1, after
        restored = restored.replace(after, before)
    assert restored == original
    # The sole added check prevents a parsed object being used with another
    # output geometry. Everything else is identical after restoring decoders.
    assert 'from_bytes(' not in generated and 'clone()' not in generated.split('let p = &decoded.envelope;')[0]
    helpers = '\n\n'.join(item(source, marker) for marker in HELPERS)
    prelude = '''// Generated benchmark-private adapter. Do not edit shared protocol files.
use mprove::c3::{C3Proof, C3_TRANSCRIPT, bind_c3_statement, stage_extra_lens, c3_from_bytes};
use mprove::memstages::{verify_tape, ShoutStage, TapeStageProof, ShoutStageProof, tape_stage_from_bytes, shout_stage_from_bytes};
use mprove::memwire256::{self as memwire, col_weights, StageClaim, TwistStageParams, TwistStageProof};
use mprove::memwire_stages256::{state_stage_from_bytes, state_stage_verify, shift_stage_from_bytes, shift_stage_verify, store_stage_from_bytes, store_stage_verify, StateStageProof, ShiftStageProof, StoreStageProof};
use mprove::protocol3::{verify_vs, vs_proof_from_bytes};
use mprove::wire::{Vk, SectionReader};
use mfield::tower256::F256;
use mhash::{dom, Transcript};
type MemField = F256;
const MEM_ZERO: F256 = F256::ZERO;
'''
    prelude += f'pub const SOURCE_SHA256: &str = "{sha(source)}";\n'
    prelude += f'pub const ORIGINAL_VERIFIER_SHA256: &str = "{sha(original)}";\n'
    declarations = '''
pub struct DecodedProof {
    envelope: C3Proof,
    vs: mspartan::VirtualProof,
    regs: TwistStageProof, ram: TwistStageProof, tape: TapeStageProof, scan: TwistStageProof,
    state: StateStageProof, continuity: mprove::state_continuity::StateContinuityProof,
    shift: ShiftStageProof, store: StoreStageProof, shout: ShoutStageProof,
    total: mprove::pcs::total::TotalPcsProof,
}
pub fn decode(vk: &Vk, output: &[u8], bytes: &[u8]) -> Result<DecodedProof, String> {
    vk.check_c3()?;
    let mut p = c3_from_bytes(bytes)?;
    p.log_l2 = output_log_l2(output)?;
    if p.log2_t > 24 { return Err("trace length out of supported range".into()); }
    let vs = vs_proof_from_bytes(&p.vs_section)?;
    let regs = memwire::twist_stage_from_bytes(&p.regs_section)?;
    let ram = memwire::twist_stage_from_bytes(&p.ram_section)?;
    let tape = tape_stage_from_bytes(&p.tape_section)?;
    let scan = memwire::twist_stage_from_bytes(&p.scan_section)?;
    let (state, continuity) = state_section_from_bytes(&p.state_section, p.log2_t)?;
    let shift = shift_stage_from_bytes(&p.shift_section)?;
    let store = store_stage_from_bytes(&p.store_section)?;
    let shout = shout_stage_from_bytes(&p.shout_section)?;
    let extra = stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom);
    let width = mvm::rom::RomRow::width_bits(vk.log_rows_rom);
    let rom_log = ((1usize << vk.log_rows_rom) * width.next_power_of_two()).max(1 << 13).trailing_zeros();
    let total = mprove::pcs::total::from_bytes(&p.mosaic_section, vk.log_rows_rom, p.log2_t, &extra, rom_log - 7, vk.log_words_ram - 1)?;
    Ok(DecodedProof { envelope: p, vs, regs, ram, tape, scan, state, continuity, shift, store, shout, total })
}
'''
    text = prelude + helpers.replace('crate::', 'mprove::') + declarations + generated.replace('crate::', 'mprove::') + '\n'
    (HERE / 'src/decoded_adapter.rs').write_text(text)
    receipt = {'source_file': 'crates/mprove/src/c3.rs', 'source_sha256': sha(source),
        'original_verifier_sha256': sha(original), 'roundtrip_verifier_sha256': sha(restored),
        'roundtrip_equal': restored == original, 'replacements': replacements,
        'generated_adapter_sha256': sha(text), 'primitive_edits': 0,
        'scope': 'benchmark-private decoded assembly; all cryptographic/codec/transcript routines use existing shared public APIs; private glue extracted verbatim; one output-geometry consistency guard added'}
    audit(source, text, receipt)
    (HERE / 'decoded-generation.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('DECODED_ADAPTER_SOURCE_ROUNDTRIP_PASS replacements=' + str(len(replacements)))


if __name__ == '__main__':
    main()
