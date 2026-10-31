//! Instrumentation: inherited engine schedules, used to calibrate the wire census.
fn main() {
    println!("{{");
    for n in 6..=36 {
        let p = mpcs::params::params_for_log_len(n);
        print!("\"{n}\":[");
        for (i, (mu, nu)) in p.dims.iter().enumerate() {
            if i > 0 { print!(","); }
            print!("[{mu},{nu}]");
        }
        println!("]{}", if n == 36 { "" } else { "," });
    }
    println!("}}");
}
