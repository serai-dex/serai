prime_field::odd_prime_field!(
  TestField,
  // 2**448 - 2**224 - 1
  concat!(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ),
  "07",
  false,
);

#[test]
fn is_3_mod_4() {
  use prime_field::ff::PrimeFieldBits as _;
  assert_eq!(TestField::char_le_bits().into_iter().take(2).collect::<Vec<_>>(), [true, true]);
}
