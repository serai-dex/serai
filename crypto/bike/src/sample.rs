use hybrid_array::{ArraySize, Array};
use crypto_bigint::{
  ctutils::{Choice, CtEq as _, CtGt as _, CtSelect as _},
  Word, Limb, Uint,
};
use shake::digest::XofReader;

/// The "randint-uniform" function defined in section 2.4 of the BIKE specification.
///
/// This continues to sample elements until a sampled element is uniform and executes in variable
/// time accordingly.
fn randint_uniform(rng: &mut impl XofReader, n: u32) -> u32 {
  loop {
    let x = {
      let mut x = [0u8; 4];
      rng.read(&mut x);
      Limb::from(u32::from_le_bytes(x))
    };
    let y = x % Limb::from(n);
    /*
      `if (x - y) <= (2^32 - n)`
      `if !((x - y) > (2^32 - n))`
      `if !((x - y) > ((2^32 - 1) - (n - 1)))`

      `n != 0` allows us to perform `n - 1`, where the `n != 0` bound is from it being used as a
      modulus.
    */
    if bool::from(!(x - y).ct_gt(&Limb::from(u32::MAX - (n - 1)))) {
      #[expect(clippy::as_conversions)] // `y % n`, `n <= u32::MAX`
      #[allow(clippy::cast_possible_truncation)]
      let y = y.0 as u32;
      return y;
    }
  }
}

/// The "randint-fixed-time" function defined in section 2.4 of the BIKE specification.
///
/// This runs in constant time but does not guarantee a uniform distribution for the result.
fn randint_fixed_time(rng: &mut impl XofReader, n: u32) -> u32 {
  let n = Limb::from(n);
  let x = {
    let mut x = [0u8; 4];
    rng.read(&mut x);
    Limb::from(u32::from_le_bytes(x))
  };
  let (lo, hi) = n.carrying_mul_add(x, Limb::ZERO, Limb::ZERO);
  let dividend = Uint::from_words([lo.0, hi.0]);
  let result = dividend.shr_vartime(32);
  #[expect(clippy::as_conversions)] // `x * y >> 32 = 32 + 32 - 32 = 32`
  #[allow(clippy::cast_possible_truncation)]
  let result = result.to_limbs()[0].0 as u32;
  result
}

pub(super) enum SampleReason {
  Key,
  Error,
}

/// The "FY-CWW" function defined in section 2.4 of the BIKE specification.
pub(super) fn constant_weight_words<LIMBS: ArraySize>(
  rng: &mut impl XofReader,
  #[expect(clippy::needless_pass_by_value)] kind: SampleReason,
  weight: u32,
  length: u32,
) -> Array<Limb, LIMBS> {
  let mut result = Array::<_, LIMBS>::from_fn(|_| Limb::ZERO);

  for i_from_0 in 0 .. weight {
    let i = (weight - 1) - i_from_0;
    let n = length - i;
    let pos = i +
      match kind {
        SampleReason::Key => randint_uniform(rng, n),
        SampleReason::Error => randint_fixed_time(rng, n),
      };

    // Set the bit at the selected position while determining if it was already set
    // (if it is already present in the list)
    let already_set = {
      let limb_index = pos >> Limb::LOG2_BITS;
      let bit_index = pos & const { (1 << Limb::LOG2_BITS) - 1 };
      let bit = Limb::ONE.unbounded_shl(bit_index);

      let mut already_set = Choice::FALSE;
      let mut i = 0u32;
      #[expect(clippy::explicit_counter_loop)]
      for limb in &mut result {
        let this_limb = i.ct_eq(&limb_index);

        let bit_not_set_in_limb = ((*limb) & bit).ct_eq(&Limb::ZERO);
        let bit_set_in_limb = !bit_not_set_in_limb;
        already_set |= this_limb & bit_set_in_limb;

        *limb |= <_>::ct_select(&Limb::ZERO, &bit, this_limb);

        i += 1;
      }
      already_set
    };

    // If the bit was already set, set bit `i`
    let limb = i / Limb::BITS;
    let bit = i % Limb::BITS;
    result[usize::try_from(limb).unwrap()] |= Limb(Word::from(already_set.to_u8()) << bit);
  }

  result
}

#[test]
fn test() {
  use core::ops::Mul;

  use getrandom::SysRng;
  use rand_core::{Rng as _, UnwrapErr};
  let mut rng = UnwrapErr(SysRng);

  use hybrid_array::typenum::U2;

  use shake::{Update as _, ExtendableOutput as _, Shake256};

  use crate::{Parameters, P192};

  let mut seed = [0; 32];
  rng.fill_bytes(&mut seed);
  let mut rng = Shake256::default().chain(seed).finalize_xof();

  for (reason, weight, length) in [
    (
      SampleReason::Key,
      u32::from(<P192 as Parameters>::W_DIV_2),
      u32::from(<P192 as Parameters>::R),
    ),
    (
      SampleReason::Error,
      u32::from(<P192 as Parameters>::T),
      2 * u32::from(<P192 as Parameters>::R),
    ),
  ] {
    let mut result = constant_weight_words::<<<P192 as Parameters>::R_LIMBS as Mul<U2>>::Output>(
      &mut rng, reason, weight, length,
    );

    let mut weight = weight;
    for i in 0 .. length {
      let limb = i / Limb::BITS;
      let limb = &mut result[usize::try_from(limb).unwrap()];

      weight = weight.wrapping_sub(u32::from(limb.lsb_to_choice().to_u8()));
      *limb >>= 1;
    }
    assert!(bool::from(weight.ct_eq(&0)));
    for limb in result {
      assert!(bool::from(limb.is_zero()));
    }
  }
}
