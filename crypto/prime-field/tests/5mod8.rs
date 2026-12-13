prime_field::odd_prime_field!(
  TestField,
  // 2**255 - 19
  "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
  "02",
  false,
);

#[test]
fn is_5_mod_8() {
  use prime_field::ff::PrimeFieldBits as _;
  assert_eq!(
    TestField::char_le_bits().into_iter().take(3).collect::<Vec<_>>(),
    [true, false, true]
  );
}
