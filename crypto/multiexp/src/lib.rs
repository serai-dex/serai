#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use zeroize::Zeroize;
#[cfg(feature = "alloc")]
use subtle::ConstantTimeEq as _;
use subtle::ConditionallySelectable;

use ff::PrimeFieldBits;
use group::Group;

#[cfg(feature = "alloc")]
mod straus;
#[cfg(feature = "alloc")]
mod pippenger;
#[cfg(feature = "alloc")]
mod precomputation;

#[cfg(feature = "batch")]
mod batch;

#[cfg(all(test, feature = "alloc"))]
mod tests;

#[cfg(feature = "alloc")]
mod underlying {
  use super::*;

  use core::hint::black_box;
  use alloc::{vec, vec::Vec};

  pub(crate) use straus::*;

  pub(crate) use pippenger::*;

  #[cfg(feature = "batch")]
  pub use batch::BatchVerifier;

  pub use precomputation::PrecomputedTables;

  fn u8_from_bool(bit_ref: &mut bool) -> u8 {
    let bit_ref = black_box(bit_ref);

    let mut bit = black_box(*bit_ref);
    #[expect(clippy::cast_lossless, clippy::as_conversions)]
    let res = black_box(bit as u8);
    bit.zeroize();
    debug_assert!(bool::from((res | 1).ct_eq(&1)));

    bit_ref.zeroize();
    res
  }

  // The digits `prep_bits` produces for a given field and window size
  pub(crate) fn digits<F: PrimeFieldBits>(window: u8) -> usize {
    let bits = usize::try_from(F::NUM_BITS).unwrap();
    // The final carry needs one more bit than the scalar has
    (bits + 1).div_ceil(usize::from(window))
  }

  // Convert scalars to `window`-sized signed digits, as needed to index a table
  // This algorithm works for `window <= 15`
  pub(crate) fn prep_bits<F: PrimeFieldBits, T>(pairs: &[(F, T)], window: u8) -> Vec<Vec<u16>> {
    let w_usize = usize::from(window);
    let digits = digits::<F>(window);
    let half = 1 << (window - 1);

    let mut groupings = vec![];
    for pair in pairs {
      let p = groupings.len();
      let mut bits = pair.0.to_le_bits();
      groupings.push(vec![0; digits]);

      // Bits at or above `NUM_BITS` are zero
      let mut bits = bits.iter_mut();
      for digit in &mut groupings[p] {
        for (i, mut bit) in bits.by_ref().take(w_usize).enumerate() {
          let mut bit = u16::from(u8_from_bool(&mut bit));
          *digit |= bit << i;
          bit.zeroize();
        }
      }

      let mut carry = 0;
      for digit in &mut groupings[p] {
        // If `value > half`, use `value - 2^window` and carry 1 into the next digit
        let mut value = *digit + carry;
        carry = (value + (half - 1)) >> window;
        value = value.wrapping_sub(carry << window);
        let mut negative = value >> 15;
        value = (value ^ negative.wrapping_neg()) + negative;
        *digit = (value << 1) | negative;
        value.zeroize();
        negative.zeroize();
      }
      debug_assert!(bool::from(carry.ct_eq(&0)));
    }

    groupings
  }

  // `prep_bits` for multiexponentiations in variable time
  // This MUST NOT be used for constant-time multiexponentiations
  pub(crate) fn prep_bits_vartime<F: PrimeFieldBits, T>(
    pairs: &[(F, T)],
    window: u8,
  ) -> Vec<Vec<u16>> {
    let w_usize = usize::from(window);
    let digits = digits::<F>(window);
    let half = 1 << (window - 1);
    let mask = (1 << window) - 1;

    let mut words = vec![0u64; ((digits * w_usize) / 64) + 2];
    pairs
      .iter()
      .map(|(scalar, _)| {
        for (word, bits) in words.iter_mut().zip(scalar.to_le_bits().chunks(64)) {
          *word = bitvec::field::BitField::load_le(bits);
        }
        let mut carry = 0;
        let grouping = (0 .. digits)
          .map(|d| {
            let (word, shift) = ((d * w_usize) / 64, (d * w_usize) % 64);
            let bits = (u128::from(words[word]) | (u128::from(words[word + 1]) << 64)) >> shift;
            let mut value = carry + u16::try_from(bits & mask).unwrap();
            carry = (value + (half - 1)) >> window;
            value = value.wrapping_sub(carry << window);
            let negative = value >> 15;
            (((value ^ negative.wrapping_neg()) + negative) << 1) | negative
          })
          .collect();
        debug_assert_eq!(carry, 0);
        grouping
      })
      .collect()
  }

  // The magnitude of a digit from `prep_bits`, and `1` if it's negative
  pub(crate) fn split_digit(digit: u16) -> (usize, u16) {
    (usize::from(digit >> 1), digit & 1)
  }

  #[derive(Clone, Copy, PartialEq, Eq, Debug)]
  pub(crate) enum Algorithm {
    Null,
    Single,
    Straus(u8),
    Pippenger(u8),
  }

  // Select the algorithm and window with the fewest group operations in the worst case
  fn algorithm<F: PrimeFieldBits>(len: usize) -> Algorithm {
    if len == 0 {
      Algorithm::Null
    } else if len == 1 {
      Algorithm::Single
    } else {
      let len = u64::try_from(len).unwrap();
      (1 ..= 14)
        .flat_map(|window| {
          let (tables, straus) = straus_operations::<F>(len, window);
          [
            (tables + straus, Algorithm::Straus(window)),
            (pippenger_operations::<F>(len, window), Algorithm::Pippenger(window)),
          ]
        })
        .min_by_key(|(operations, _)| *operations)
        .unwrap()
        .1
    }
  }

  /// Performs a multiexponentiation.
  pub fn multiexp<
    G: Zeroize + ConditionallySelectable + Group<Scalar: Zeroize + PrimeFieldBits>,
  >(
    pairs: &[(G::Scalar, G)],
  ) -> G {
    match pairs.len() {
      0 => G::identity(),
      1 => pairs[0].1 * pairs[0].0,
      // Constant-time Pippenger reads and writes every bucket for each pair, so Straus is faster
      // Window 4 benchmarked fastest, or tied, for `k256`, `dalek-ff-group`, and `helioselene`
      _ => straus(pairs, 4),
    }
  }

  /// Performs a multiexponentiation in variable time, automatically selecting the optimal algorithm
  /// based on the amount of pairs.
  pub fn multiexp_vartime<G: Group<Scalar: PrimeFieldBits>>(pairs: &[(G::Scalar, G)]) -> G {
    match algorithm::<G::Scalar>(pairs.len()) {
      Algorithm::Null => G::identity(),
      Algorithm::Single => pairs[0].1 * pairs[0].0,
      // These functions panic if called without any pairs
      Algorithm::Straus(window) => straus_vartime(pairs, window),
      Algorithm::Pippenger(window) => pippenger_vartime(pairs, window),
    }
  }
}

#[cfg(not(feature = "alloc"))]
mod underlying {
  use super::*;

  /// Performs a multiexponentiation.
  pub fn multiexp<
    G: Zeroize + ConditionallySelectable + Group<Scalar: Zeroize + PrimeFieldBits>,
  >(
    pairs: &[(G::Scalar, G)],
  ) -> G {
    pairs.iter().map(|(scalar, point)| *point * scalar).sum()
  }

  /// Performs a multiexponentiation in variable time.
  pub fn multiexp_vartime<G: Group<Scalar: PrimeFieldBits>>(pairs: &[(G::Scalar, G)]) -> G {
    pairs.iter().map(|(scalar, point)| *point * scalar).sum()
  }
}

pub use underlying::*;
