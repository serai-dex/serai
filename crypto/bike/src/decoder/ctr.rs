use hybrid_array::ArraySize;
use crypto_bigint::Limb;

use crate::RingElement;

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "popcnt"))]
#[target_feature(enable = "popcnt")]
fn popcnt_x86(x: Limb) -> u8 {
  #[cfg(target_arch = "x86")]
  use core::arch::x86::_popcnt32 as _popcnt;
  #[cfg(target_arch = "x86_64")]
  use core::arch::x86_64::_popcnt64 as _popcnt;

  let count = _popcnt(x.0.cast_signed());
  // The amount of populated bits in a `u32`/`u64` is at most `32`/`64`
  #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
  let count = count as u8;
  count
}

#[allow(dead_code)]
fn popcnt_portable(mut x: Limb) -> u8 {
  let mut count = Limb::ZERO;
  for _ in 0 .. Limb::BITS {
    let bit = x & Limb::ONE;
    count += bit;
    x >>= 1;
  }

  #[expect(clippy::as_conversions)]
  const {
    assert!(Limb::BITS <= (u8::MAX as u32));
  }
  #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
  let count = count.0 as u8;
  count
}

#[expect(clippy::inline_always)]
#[inline(always)]
pub(crate) fn popcnt(x: Limb) -> u8 {
  // SAFETY: These target features were configured
  #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "popcnt"))]
  let count = unsafe { popcnt_x86(x) };

  #[rustfmt::skip]
  #[cfg(not(any(
    all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "popcnt"),
  )))]
  let count = popcnt_portable(x);

  count
}

/// The `ctr` function defined in section 2.3 of the BIKE specification.
///
/// This computes the bits set in both the syndrome _and_ the `j`'th column of the matrix `H`.
/// This function takes as input the _transposition_ of `H` such that the `j`th column is the `j`th
/// row.
/*
  We _could_ compute the `j`'th column as the transposition of the `r - j`'th rotation if
  `j != 0`, or as the transposition of the `0`'th rotation if `j == 0`. This transposition is
  explicitly defined in A.1.2 of the BIKE specification.
*/
pub(super) fn ctr<R_LIMBS: ArraySize>(
  H_transpose_j: &RingElement<R_LIMBS>,
  s: &RingElement<R_LIMBS>,
) -> u16 {
  let mut count = Limb::ZERO;
  for (a, b) in H_transpose_j.as_limbs().iter().copied().zip(s.as_limbs()) {
    count += Limb::from(popcnt(a & b));
  }
  // The bit vector has `r` bits, where `r` is a `u16`,
  // and therefore the amount of set bits is a `u16`
  #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
  let count = count.0 as u16;
  count
}

#[test]
fn test() {
  use hybrid_array::typenum::U1;
  use crypto_bigint::ctutils::{Choice, CtEq as _};

  const R: u16 = 4;

  /*
    [
      1 1 0 0
      0 1 1 0
      0 0 1 1
      1 0 0 1
    ]
  */
  let mut H_transpose = {
    let mut a = RingElement::<U1>::ZERO;
    a.xor_i(0, Choice::TRUE);
    a.xor_i(1, Choice::TRUE);
    a
  };
  let start_H_transpose = H_transpose.clone();

  // 1 1 0 0
  let mut d = RingElement::<U1>::ZERO;
  d.xor_i(0, Choice::TRUE);
  d.xor_i(1, Choice::TRUE);

  assert_eq!(ctr(&H_transpose, &d), 2);
  H_transpose.rot1_in_place(R);
  assert_eq!(ctr(&H_transpose, &d), 1);
  H_transpose.rot1_in_place(R);
  assert_eq!(ctr(&H_transpose, &d), 0);
  H_transpose.rot1_in_place(R);
  assert_eq!(ctr(&H_transpose, &d), 1);
  H_transpose.rot1_in_place(R);
  assert!(bool::from(H_transpose.ct_eq(&start_H_transpose)));
}
