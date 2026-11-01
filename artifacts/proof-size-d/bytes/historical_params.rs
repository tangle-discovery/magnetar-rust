fn main() {
    for n in 6..=36 {
        let p=mpcs::params::params_for_log_len(n);
        let dims=p.dims.iter().map(|(m,v)|format!("[{m},{v}]")).collect::<Vec<_>>().join(",");
        println!("{{\"n\":{n},\"queries\":{},\"log_inv_rate\":{},\"dims\":[{dims}]}}",p.queries,p.log_inv_rate);
    }
}
