use std::hint::black_box as b;
fn main() {
    assert_eq!(marith::kfield::mul(b(0), b(7)), 0);
    assert_eq!(marith::kfield::mul(b(1), b(7)), 7);
    assert_eq!(marith::kfield::mul(b(3), b(5)), 15);
    mfield::field_counter::snapshot("arith_controls");
    mfield::field_counter::snapshot("cli_exit");
}
