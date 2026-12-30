use core::ops::Mul;

use hybrid_array::{
  typenum::{U16, U32, U},
  ArraySize,
};

use crypto_bigint::{ctutils::Choice, Limb};

// This is explicitly fixed across all parameter sets.
pub(super) type RHO_BYTES = U32;

/// The parameters for the `threshold` function defined in Section 2.3 of the BIKE specification.
pub trait ThresholdParameters {
  /// The variable $a$ (the scalar) in the $f_t(x)$ affine function.
  ///
  /// This is the _numerator_ of its fractional representation, the absolute value
  /// `F_T_A_NUM / F_T_DENOM`.
  ///
  /// This MUST be have at most 108 bits.
  const F_T_A_NUM: u128;
  /// The variable $b$ (the constant) in the $f_t(x)$ affine function.
  ///
  /// This is the _numerator_ of its fractional representation, the absolute value
  /// `F_T_B_NUM / F_T_DENOM`.
  ///
  /// This MUST be have at most 124 bits.
  const F_T_B_NUM: u128;
  /// The denominator for the fractional representations of the $a, b$ variables from $f_t(x)$.
  ///
  /// This MUST be non-zero.
  ///
  /// This MUST be have at most 109 bits.
  const F_T_DENOM: u128;
  /// The decoder's parameter $\delta$.
  const DELTA: u8;
}

/// An implementation of the decoder's threshold function.
pub trait Threshold<P: ?Sized + Parameters> {
  /// Compute the threshold.
  fn new(S_0: u16, S: u16, i: u8) -> Self;
  /// Check if the threshold is less than or equal to the value.
  fn lte(&self, x: u16) -> Choice;
}

/// The parameters for the BIKE key exchange.
///
/// # Safety
///
/// All declared bounds MUST be satisfied.
pub unsafe trait Parameters {
  /// The parameter `r`.
  ///
  /// This MUST be an odd prime where `2` is primitive modulo `r`.
  const R: u16;
  /// The amount of limbs required to represent `r` bits.
  ///
  /// This MAY not be minimal (i.e. not be the smallest value possible which satisfies the
  /// requirements). It MUST be at least `r.div_ceil(Limb::BITS)`.
  type R_LIMBS: ArraySize;

  /// The parameter `w`, divided by `2`.
  ///
  /// This is equal to the decoder's parameter `d`.
  const W_DIV_2: u16;

  /// The parameter `t`.
  const T: u16;

  /// The number of iterations the decoder runs for (the decoder's parameter "NbIter").
  const DECODER_ITERATIONS: u8;

  /// The threshold function the decoder should use.
  type Threshold: Threshold<Self>;
}

/// The BIKE parameters submitted to NIST's fourth round for security corresponding to AES-128.
pub struct Bike128;
unsafe impl Parameters for Bike128 {
  const R: u16 = 12_323;
  /*
    `R.div_ceil(Limb::BITS)` padded to a multiple of `16` so `R_LIMBS: ArraySize`.

    `<U<{ x / 16 }> as Mul<U16>>::Output` is done so the `U<{ x / 16 }>` is of sufficiently low
    norm. If it was simply `U<{ x }>`, we would not have `U<{ x }>: ToUint` for all our parameter
    sets (as required to obtain the `Ux` type from `U<{ x }>`).
  */
  #[expect(clippy::as_conversions)]
  type R_LIMBS =
    <U<{ (Self::R as usize).div_ceil(Limb::BITS as usize).div_ceil(16) }> as Mul<U16>>::Output;

  const W_DIV_2: u16 = 71;

  const T: u16 = 134;

  const DECODER_ITERATIONS: u8 = 7;
  type Threshold = crate::decoder::Threshold;
}
#[expect(clippy::zero_prefixed_literal, clippy::inconsistent_digit_grouping)]
impl ThresholdParameters for Bike128 {
  const F_T_A_NUM: u128 = 00_0062_5486_8353_0749_83;
  const F_T_B_NUM: u128 = 11_1014_3233_7243_9560_00;
  // `1`, with 18 decimal places following
  const F_T_DENOM: u128 = 01_0000_0000_0000_0000_00;
  const DELTA: u8 = 3;
}

/// The BIKE parameters submitted to NIST's fourth round for security corresponding to AES-192.
pub struct Bike192;
unsafe impl Parameters for Bike192 {
  const R: u16 = 24_659;
  #[expect(clippy::as_conversions)]
  type R_LIMBS =
    <U<{ (Self::R as usize).div_ceil(Limb::BITS as usize).div_ceil(16) }> as Mul<U16>>::Output;

  const W_DIV_2: u16 = 103;

  const T: u16 = 199;

  const DECODER_ITERATIONS: u8 = 7;
  type Threshold = crate::decoder::Threshold;
}
#[expect(clippy::zero_prefixed_literal, clippy::inconsistent_digit_grouping)]
impl ThresholdParameters for Bike192 {
  const F_T_A_NUM: u128 = 00_0045_3388_2596_0072_88;
  const F_T_B_NUM: u128 = 13_2826_6960_4666_4310_00;
  // `1`, with 18 decimal places following
  const F_T_DENOM: u128 = 01_0000_0000_0000_0000_00;
  const DELTA: u8 = 5;
}

/// The BIKE parameters submitted to NIST's fourth round for security corresponding to AES-256.
pub struct Bike256;
unsafe impl Parameters for Bike256 {
  const R: u16 = 40_973;
  #[expect(clippy::as_conversions)]
  type R_LIMBS =
    <U<{ (Self::R as usize).div_ceil(Limb::BITS as usize).div_ceil(16) }> as Mul<U16>>::Output;

  const W_DIV_2: u16 = 137;

  const T: u16 = 264;

  const DECODER_ITERATIONS: u8 = 7;
  type Threshold = crate::decoder::Threshold;
}
#[expect(clippy::zero_prefixed_literal, clippy::inconsistent_digit_grouping)]
impl ThresholdParameters for Bike256 {
  const F_T_A_NUM: u128 = 00_0036_0837_3865_9016_262;
  const F_T_B_NUM: u128 = 15_4308_6668_6308_1780_000;
  // `1`, with 19 decimal places following
  const F_T_DENOM: u128 = 01_0000_0000_0000_0000_000;
  const DELTA: u8 = 6;
}

#[test]
fn f_t_bounds() {
  fn check<P: ThresholdParameters>() {
    assert_eq!(P::F_T_A_NUM >> 108, 0);
    assert_eq!(P::F_T_B_NUM >> 124, 0);
    assert_eq!(P::F_T_DENOM >> 109, 0);
  }
  check::<Bike128>();
  check::<Bike192>();
  check::<Bike256>();
}

/// The SLEEK-LT parameters for security corresponding to AES-128 and 128-bit correctness.
pub struct SleekLt128;
unsafe impl Parameters for SleekLt128 {
  const R: u16 = 14_341;
  #[expect(clippy::as_conversions)]
  type R_LIMBS =
    <U<{ (Self::R as usize).div_ceil(Limb::BITS as usize).div_ceil(16) }> as Mul<U16>>::Output;

  const W_DIV_2: u16 = 71;

  const T: u16 = 136;

  const DECODER_ITERATIONS: u8 = 3;
  type Threshold = crate::decoder::SleekThreshold<42, 37, 36>;
}

/// The SLEEK-LT parameters for security corresponding to AES-192 and 192-bit correctness.
pub struct SleekLt192;
unsafe impl Parameters for SleekLt192 {
  const R: u16 = 27_827;
  #[expect(clippy::as_conversions)]
  type R_LIMBS =
    <U<{ (Self::R as usize).div_ceil(Limb::BITS as usize).div_ceil(16) }> as Mul<U16>>::Output;

  const W_DIV_2: u16 = 105;

  const T: u16 = 201;

  const DECODER_ITERATIONS: u8 = 3;
  type Threshold = crate::decoder::SleekThreshold<61, 54, 53>;
}

/// The SLEEK-LT parameters for security corresponding to AES-256 and 256-bit correctness.
pub struct SleekLt256;
unsafe impl Parameters for SleekLt256 {
  const R: u16 = 44_531;
  #[expect(clippy::as_conversions)]
  type R_LIMBS =
    <U<{ (Self::R as usize).div_ceil(Limb::BITS as usize).div_ceil(16) }> as Mul<U16>>::Output;

  const W_DIV_2: u16 = 137;

  const T: u16 = 265;

  const DECODER_ITERATIONS: u8 = 3;
  type Threshold = crate::decoder::SleekThreshold<78, 70, 70>;
}
