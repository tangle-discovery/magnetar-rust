// Withdrawn private preparer prototype. Historical b3da2d0c only; not compiled.
/// Fixed, challenge-free bit preparation for the three wired Twist stages.
/// This consumes only integer addresses/increments, with the same table
/// coordinates and codes as the memory prover's deterministic auxiliaries.
fn prepare_twist_aux(
    trace: &mmem::twist::TwistTrace,
    params: &TwistStageParams,
) -> Result<Vec<(u32, msumcheck::BitTab)>, String> {
    let known_shape = match params.inc_code {
        memwire::AUX_INC_REGS => {
            params.regs
                && params.a == memwire::REGS_A
                && params.d == memwire::REGS_D
                && params.p == 2
        }
        memwire::AUX_INC_RAM => {
            !params.regs
                && params.a == memwire::RAM_A
                && params.d == memwire::RAM_D
                && params.p == 1
        }
        memwire::AUX_INC_SCAN => !params.regs && params.a == 1 && params.d == 1 && params.p == 1,
        _ => false,
    };
    if !known_shape || params.n > 24 || trace.n != params.n || trace.a != params.a {
        return Err("unsupported deterministic Twist auxiliary geometry".into());
    }
    let t = 1usize << params.n;
    let address_limit = 1usize << params.a;
    if trace.read_addrs.len() != params.p
        || trace.write_addrs.len() != t
        || trace.incs.len() != t
        || trace.read_addrs.iter().any(|seq| seq.len() != t)
    {
        return Err("Twist auxiliary trace dimensions differ".into());
    }
    if trace
        .read_addrs
        .iter()
        .chain(std::iter::once(&trace.write_addrs))
        .any(|seq| seq.iter().any(|&address| address >= address_limit))
    {
        return Err("Twist auxiliary address exceeds the fixed domain".into());
    }
    let chunk_width = params.a / params.d;
    let mask = (1usize << chunk_width) - 1;
    let base = if params.regs {
        memwire::AUX_OH_RS1
    } else {
        memwire::AUX_OH_RAMR
    };
    let mut aux = Vec::with_capacity((params.p + 1) * params.d + 1);
    for (sequence, addresses) in trace
        .read_addrs
        .iter()
        .chain(std::iter::once(&trace.write_addrs))
        .enumerate()
    {
        for chunk in 0..params.d {
            let mut bits = msumcheck::BitTab::zeroed(1usize << (chunk_width + params.n));
            for (row, &address) in addresses.iter().enumerate() {
                bits.set_bit((row << chunk_width) | ((address >> (chunk * chunk_width)) & mask));
            }
            aux.push((base + (sequence * params.d + chunk) as u32, bits));
        }
    }
    let mut increments = msumcheck::BitTab::zeroed(64usize << params.n);
    for (row, &word) in trace.incs.iter().enumerate() {
        for bit in 0..64 {
            if (word >> bit) & 1 == 1 {
                increments.set_bit((row << 6) | bit);
            }
        }
    }
    aux.push((params.inc_code, increments));
    Ok(aux)
}

