fn main() {
    let l = marith::layout::Layout::new(12, 30, 10);
    for s in &l.segs {
        println!("{:10} width {:4} alloc {:4} base {:6}", s.id.name(), s.width, s.alloc, s.base);
    }
    println!("total {}", l.total_cols());
}
