// Evidence helper only: exercise the CLI's historical Audit verification arm.
fn main() {
    let a: Vec<_> = std::env::args().collect();
    let program = std::fs::read(&a[1]).unwrap();
    let seed = mprove::audit::pad_input(&std::fs::read(&a[2]).unwrap());
    let out = mprove::audit::prove(&program, &seed, 4096).unwrap();
    let d = std::path::Path::new(&a[3]);
    std::fs::write(d.join("vk.bin"), out.vk.to_bytes()).unwrap();
    std::fs::write(d.join("proof.bin"), &out.proof).unwrap();
    std::fs::write(d.join("public.json"), out.public.to_json()).unwrap();
}
