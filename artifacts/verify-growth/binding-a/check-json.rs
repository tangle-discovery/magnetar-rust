//! Native parser bridge for independent Python JSON grammar comparisons.
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        match mprove::wire::PublicJson::from_json(&line) {
            Ok(public) => println!("{}", public.to_json()),
            Err(_) => println!("REJECT"),
        }
    }
}
