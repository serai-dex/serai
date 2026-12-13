prime_field::odd_prime_field!(
  TestField,
  // The prime P-224 is defined over
  "0xffffffffffffffffffffffffffffffff000000000000000000000001",
  "16",
  true,
);

#[test]
fn is_1_mod_8() {
  use prime_field::ff::PrimeFieldBits as _;
  assert_eq!(
    TestField::char_le_bits().into_iter().take(3).collect::<Vec<_>>(),
    [true, false, false],
  );
}
