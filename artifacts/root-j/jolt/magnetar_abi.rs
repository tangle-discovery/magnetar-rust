//! ABI adapter for the independent Jolt tracer; no instruction implementations.
use tracer::emulator::{default_terminal::DefaultTerminal, Emulator};

fn u16le(b: &[u8], at: usize) -> u16 { u16::from_le_bytes(b[at..at+2].try_into().unwrap()) }
fn u32le(b: &[u8], at: usize) -> u32 { u32::from_le_bytes(b[at..at+4].try_into().unwrap()) }
fn u64le(b: &[u8], at: usize) -> u64 { u64::from_le_bytes(b[at..at+8].try_into().unwrap()) }

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 4, "usage: magnetar_abi guest.elf seedhex maxinstructions");
    let elf = std::fs::read(&args[1]).unwrap();
    assert_eq!(&elf[..7], b"\x7fELF\x02\x01\x01");
    assert_eq!(u16le(&elf, 18), 243);
    let seed: Vec<u8> = (0..args[2].len()).step_by(2)
        .map(|i| u8::from_str_radix(&args[2][i..i+2], 16).unwrap()).collect();
    assert_eq!(seed.len(), 32);
    let limit: u64 = args[3].parse().unwrap();
    let mut emu = Emulator::new(Box::new(DefaultTerminal::default()));
    emu.get_mut_cpu().mmu.memory.memory.reference_init_sparse(1u64 << 32);
    let phoff = u64le(&elf, 32) as usize;
    let phsize = u16le(&elf, 54) as usize;
    assert_eq!(phsize, 56);
    let mut executable = Vec::new();
    for i in 0..u16le(&elf, 56) as usize {
        let p = phoff + i * phsize;
        if u32le(&elf, p) != 1 { continue; }
        let flags = u32le(&elf, p+4);
        let offset = u64le(&elf, p+8) as usize;
        let addr = u64le(&elf, p+16);
        let filesz = u64le(&elf, p+32) as usize;
        let memsz = u64le(&elf, p+40);
        assert!(filesz as u64 <= memsz && addr + memsz <= 1u64 << 32);
        for (j, byte) in elf[offset..offset+filesz].iter().enumerate() {
            emu.get_mut_cpu().mmu.store_raw(addr+j as u64, *byte);
        }
        if flags & 1 != 0 { executable.push((addr, addr+memsz)); }
    }
    let first = executable.iter().map(|x| x.0).min().unwrap();
    let end = executable.iter().map(|x| x.1).max().unwrap();
    emu.get_mut_cpu().mmu.init_decode_cache(first, end);
    emu.get_mut_cpu().reference_set_pc(u64le(&elf, 24));
    emu.get_mut_cpu().x[2] = 0xfffff000;
    let mut output = Vec::new();
    let mut halted = false;
    let mut retired = 0;
    for _ in 0..limit {
        let cpu = emu.get_mut_cpu();
        let pc = cpu.read_pc();
        assert_eq!(pc % 4, 0, "misaligned fetch");
        assert!(executable.iter().any(|&(a,b)| a <= pc && pc+4 <= b), "fetch outside code");
        let word = cpu.mmu.load_word_raw(pc);
        retired += 1;
        if word == 0x00000073 {
            match cpu.x[17] as u64 {
                1 => cpu.x[10] = 32,
                2 => {
                    let off = cpu.x[10] as u64;
                    let mut bytes = [0u8; 8];
                    if off < 32 {
                        for j in 0..8 { if off+j < 32 { bytes[j as usize] = seed[(off+j) as usize]; } }
                    }
                    cpu.x[10] = u64::from_le_bytes(bytes) as i64;
                },
                3 => {
                    let n = cpu.x[11] as u64;
                    assert!((1..=8).contains(&n));
                    output.extend_from_slice(&(cpu.x[10] as u64).to_le_bytes()[..n as usize]);
                    assert!(output.len() <= 1<<20);
                },
                93 => { assert_eq!(cpu.x[10], 0); halted = true; break; },
                n => panic!("unknown ABI ECALL {n}"),
            }
            cpu.reference_set_pc(pc+4);
        } else {
            // Jolt owns fetch/decode/execute and every instruction operation.
            emu.tick(None);
        }
    }
    assert!(halted, "guest did not halt within exact instruction limit");
    for b in output { print!("{b:02x}"); }
    println!();
    eprintln!("JOLT_REFERENCE_RETIRED={retired}");
}
