use crypto_bigint::{
  ctutils::{Choice, CtLt as _, CtGt as _, CtSelect as _},
  Limb, U128,
};

use super::Parameters;

/// A threshold to perform comparisons against.
///
/// Internally, this represents the threshold as a 128-bit unsigned numerator
/// and denominator, allowing exact calculations in constant-time of non-integer thresholds.
pub(super) struct Threshold {
  num: U128,
  denom: U128,
}

impl Threshold {
  /// Create a new threshold from the larger of two fractions.
  fn max(a: (U128, U128), b: (U128, U128)) -> Self {
    let a_gte_b = {
      // Scale these to have the same denominator
      let a_norm = a.0.concatenating_mul(&b.1);
      let b_norm = b.0.concatenating_mul(&a.1);
      !a_norm.ct_lt(&b_norm)
    };

    // Select the larger of the two
    let (num, denom) = (<_>::ct_select(&b.0, &a.0, a_gte_b), <_>::ct_select(&b.1, &a.1, a_gte_b));

    Threshold { num, denom }
  }

  /// The threshold function defined in section 2.6 of the BIKE specification.
  pub(super) fn new<P: Parameters>(S: u16, i: u8, S_0: u16) -> Self {
    let f_t = |x| (U128::from(P::F_T_A_NUM) * U128::from(x)) + U128::from(P::F_T_B_NUM);

    let T_1 = |x| (f_t(x), U128::from(P::F_T_DENOM));
    let T_2 = |x| {
      let two_f_t_x = f_t(x).shl_vartime(1);
      let d_plus_one_div_2 = (Limb::from(P::W_DIV_2) + Limb::ONE).unbounded_shr_vartime(1);
      let d_plus_one_div_2 = U128::from(d_plus_one_div_2) * U128::from(P::F_T_DENOM);
      let num = two_f_t_x + d_plus_one_div_2;
      let denom = U128::from(P::F_T_DENOM) * U128::from(3u8);
      (num, denom)
    };
    let T_3 = |x| {
      let d_plus_one_div_2_times_2 = Limb::from(P::W_DIV_2) + Limb::ONE;
      let d_plus_one_div_2_times_2 =
        U128::from(d_plus_one_div_2_times_2) * U128::from(P::F_T_DENOM);
      let num = f_t(x) + d_plus_one_div_2_times_2;
      let denom = U128::from(P::F_T_DENOM) * U128::from(3u8);
      (num, denom)
    };
    let T_i_ge_4 =
      || (U128::from((Limb::from(P::W_DIV_2) + Limb::ONE).unbounded_shr_vartime(1)), U128::ONE);

    let a = (f_t(Limb::from(S)), U128::from(P::F_T_DENOM));

    let b = match i {
      0 => unreachable!("threshold(i = 0) is invalid"),
      1 => T_1(Limb::from(S_0)),
      2 => T_2(Limb::from(S_0)),
      3 => T_3(Limb::from(S_0)),
      _ => T_i_ge_4(),
    };
    let b = (b.0 + (U128::from(Limb::from(P::DELTA)) * b.1), b.1);

    Threshold::max(a, b)
  }

  /// Check if the threshold is less than or equal to this value.
  pub(super) fn lte(&self, x: u16) -> Choice {
    let x_norm = U128::from(Limb::from(x)) * self.denom;
    !self.num.ct_gt(&x_norm)
  }
}
