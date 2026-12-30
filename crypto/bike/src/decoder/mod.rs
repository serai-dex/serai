use crypto_bigint::zeroize::Zeroize as _;

use super::{RingElement, Parameters};

mod ctr;
pub(crate) use ctr::popcnt;
use ctr::ctr;

mod threshold;
pub(super) use threshold::{Threshold, SleekThreshold};

use crate::parameters::Threshold as _;

/// The "BFIter" function specified in section 2.3 of the BIKE specification.
///
/// This requires the ability to mutate `H_transpose` but will return with the value the same as it
/// was at start of the function.
fn bf_iter<P: Parameters>(
  H_transpose: &mut (RingElement<P::R_LIMBS>, RingElement<P::R_LIMBS>),
  e: &mut (RingElement<P::R_LIMBS>, RingElement<P::R_LIMBS>),
  s: &RingElement<P::R_LIMBS>,
  threshold: &P::Threshold,
) {
  for j in 0 .. (2 * u32::from(P::R)) {
    let (j, H_transpose, e) = if let Some(j) = j.checked_sub(u32::from(P::R)) {
      (j, &mut H_transpose.1, &mut e.1)
    } else {
      (j, &mut H_transpose.0, &mut e.0)
    };
    // `((0 .. P::R) * 2) - P::R < P::R <= u16::MAX`
    #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
    let j = j as u16;
    let count = ctr(&*H_transpose, s);
    H_transpose.rot1_in_place(P::R);
    e.xor_i(j, threshold.lte(count));
  }
}

/// The "BIKE-Flip" function specified in section 2.3 of the BIKE specification.
///
/// This does not check if it was successful at decoding, instead deferring such checks to
/// decapsulation function.
///
/// This takes as input the polynomials corresponding to $H^\top$, the transposition of the parity
/// check matrix $H$. The parity check matrix $H$ is defined as $[h_0^\top h_1^\top]$ per section
/// A.1.3 of the BIKE specification. This causes `H_transpose to be defined simply as `h_0, h_1`.
pub(super) fn decode<P: Parameters>(
  mut H_transpose: (RingElement<P::R_LIMBS>, RingElement<P::R_LIMBS>),
  s: &RingElement<P::R_LIMBS>,
) -> (RingElement<P::R_LIMBS>, RingElement<P::R_LIMBS>) {
  let s_weight = s.hamming_weight();

  let mut e = (RingElement::<P::R_LIMBS>::ZERO, RingElement::<P::R_LIMBS>::ZERO);
  let mut s_plus_e_H_transpose = s.clone();
  let mut i = 1;
  while {
    let threshold = P::Threshold::new(s_weight, s_plus_e_H_transpose.hamming_weight(), i);
    bf_iter::<P>(&mut H_transpose, &mut e, &s_plus_e_H_transpose, &threshold);

    i += 1;
    i <= P::DECODER_ITERATIONS
  } {
    s_plus_e_H_transpose =
      e.0.clone().mul(&H_transpose.0, P::R) + &e.1.clone().mul(&H_transpose.1, P::R) + s;
  }

  H_transpose.zeroize();

  e
}
