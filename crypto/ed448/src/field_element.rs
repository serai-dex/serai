prime_field::odd_prime_field!(
  FieldElement,
  // 2**448 - 2**224 - 1
  concat!(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ),
  "07",
  false,
);

pub(crate) const fn const_fe_from_hex(hex: &'static str) -> FieldElement {
  use crypto_bigint::U448;

  let bytes = U448::from_le_hex(hex).to_le_bytes();
  let mut dest = [0; 56];
  let mut i = 0;
  while i < U448::BYTES {
    dest[i] = bytes.as_slice()[i];
    i += 1;
  }
  FieldElement_const_from_repr(&dest).unwrap()
}

impl FieldElement {
  pub(crate) const NEG_ONE: Self = const_fe_from_hex(concat!(
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ));

  pub(crate) const A: Self = const_fe_from_hex(concat!(
    "a6620200000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000",
  ));

  pub(crate) const NEG_A: Self = const_fe_from_hex(concat!(
    "599dfdffffffffffffffffffffffffffffffffffffffffffffffffff",
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ));

  pub(crate) const D: Self = const_fe_from_hex(concat!(
    "5667ffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ));

  pub(crate) const FOUR_D: Self = const_fe_from_hex(concat!(
    "5b9dfdffffffffffffffffffffffffffffffffffffffffffffffffff",
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ));

  pub(crate) const ONE_MINUS_D: Self = const_fe_from_hex(concat!(
    "aa980000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000",
  ));

  pub(crate) const SQRT_MINUS_D: Self = const_fe_from_hex(concat!(
    "362757450fef429652ce20aaf67b3360d2de6efdf4669a83ba148c96",
    "80d7a2644bd5b8a5b8a7f1a1a06aa22f728df63b68f724ebfb62d922",
  ));

  pub(crate) const INV_SQRT_MINUS_D: Self = const_fe_from_hex(concat!(
    "2c6878b85ebbaf53f3949ef17924bbef15ba1fc2e27e70be1a52a628",
    "f156bad6a7275b3a0c95905a07c8ca0b5ae32b9057c022e25206f46e",
  ));

  pub(crate) const MINUS_THREE_DIV_FOUR: [u64; 7] = [
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_bfff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
  ];
}

#[test]
fn constants() {
  use prime_field::ff::Field as _;

  assert_eq!(FieldElement::NEG_ONE, -FieldElement::ONE);
  assert_eq!(FieldElement::A, FieldElement::from(156_326u64));
  assert_eq!(FieldElement::NEG_A, -FieldElement::A);
  assert_eq!(FieldElement::D, -FieldElement::from(39_081u64));
  assert_eq!(FieldElement::FOUR_D, FieldElement::D.double().double());
  assert_eq!(FieldElement::ONE_MINUS_D, FieldElement::ONE - FieldElement::D);
  assert_eq!(FieldElement::SQRT_MINUS_D, (-FieldElement::D).sqrt().unwrap());
  assert_eq!(FieldElement::INV_SQRT_MINUS_D, FieldElement::SQRT_MINUS_D.invert().unwrap());

  {
    let mut minus_three_div_four = FieldElement::ZERO;
    for segment in FieldElement::MINUS_THREE_DIV_FOUR.into_iter().rev() {
      for _ in 0 .. 64 {
        minus_three_div_four = minus_three_div_four.double();
      }
      minus_three_div_four += FieldElement::from(segment);
    }
    let minus_three = minus_three_div_four.double().double();
    assert_eq!(minus_three, -FieldElement::from(3u64));
  }
}
