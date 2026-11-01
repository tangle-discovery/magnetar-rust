// Read-only isolation witness: report the kernel result for each supplied path.
fn main() {
    for path in std::env::args().skip(1) {
        match std::fs::read(&path) {
            Ok(data) => { println!("read_ok bytes={} path={}",data.len(),path);std::process::exit(1); }
            Err(e) => println!("read_error_kind={:?} errno={:?} path={}",e.kind(),e.raw_os_error(),path),
        }
    }
}
