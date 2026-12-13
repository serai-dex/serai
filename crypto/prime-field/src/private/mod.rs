pub use crypto_bigint;
pub use paste;
#[cfg(feature = "std")]
pub use ff_group_tests;

use crypto_bigint::{Word, Limb, Uint};

mod hex;
pub use hex::{trim_hex_prefix, be_hex_to_uint};

pub const fn const_equals<const LIMBS: usize>(a: Uint<LIMBS>, b: Uint<LIMBS>) -> bool {
  a.bitxor(&b).is_zero().to_bool()
}

#[test]
fn test_const_equals() {
  assert!(const_equals(Uint::<1>::ONE, Uint::<1>::ONE));
  assert!(!const_equals(Uint::<1>::ZERO, Uint::<1>::ONE));
}

/// Convert little-endian [`u64`] words to a [`Uint`].
const fn le_u64_words_to_uint<const LIMBS: usize, const WORDS: usize>(
  words: [u64; WORDS],
) -> Uint<LIMBS> {
  let mut result = Uint::<LIMBS>::ZERO;

  let mut i = 0;
  #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
  while i < WORDS {
    let word = Uint::<LIMBS>::from_u64(words[i]);

    const {
      // Check `WORDS` fits within a `u32`
      assert!(((WORDS as u32) as usize) == WORDS);
    }
    let shift = (i as u32).checked_mul(u64::BITS).unwrap();

    // Shift this word into the correct position and OR it into the result
    let shifted_word = word.unbounded_shl_vartime(shift);
    // Assert this didn't exceed the capacity of this `Uint`
    assert!(const_equals(shifted_word.unbounded_shr_vartime(shift), word));

    result = result.bitor(&shifted_word);

    i += 1;
  }

  result
}

#[test]
fn test_le_u64_words_to_uint() {
  use crypto_bigint::U128;
  assert_eq!(le_u64_words_to_uint::<{ U128::LIMBS }, _>([]), U128::ZERO);
  assert_eq!(le_u64_words_to_uint::<{ U128::LIMBS }, _>([0]), U128::ZERO);
  assert_eq!(le_u64_words_to_uint::<{ U128::LIMBS }, _>([0, 0]), U128::ZERO);

  assert_eq!(le_u64_words_to_uint::<{ U128::LIMBS }, _>([1]), U128::ONE);
  assert_eq!(le_u64_words_to_uint::<{ U128::LIMBS }, _>([1, 0]), U128::ONE);

  assert_eq!(
    le_u64_words_to_uint::<{ U128::LIMBS }, _>([1, 2]),
    (U128::from(2u64) << 64) + U128::ONE
  );
}

/// Convert a [`Uint`] to little-endian [`u64`] words.
///
/// This normalizes the representation internally used by [`Uint`], [`Word`], to [`u64`]. Its
/// intended use is for the [`ff::helpers::sqrt_tonelli_shanks`] method which accepts
/// `t = (modulus - 1) >> F::S; (t - 1) // 2` by its representation within `&[u64]`.
///
/// This MUST only be called within `const` contexts. It MAY `assert` (failing to compile within a
/// `const` context) upon invalid arguments _or_ if the function would be incorrect for the target
/// platform.
pub const fn uint_to_le_u64_words<const LIMBS: usize, const WORDS: usize>(
  value: Uint<LIMBS>,
) -> [u64; WORDS] {
  let mut result = [0u64; WORDS];

  let mut i = 0;
  #[expect(clippy::as_conversions)]
  while i < Uint::<LIMBS>::LIMBS {
    let mut limb = {
      let Limb(limb) = value.as_limbs()[i];
      let limb: Word = limb;
      const {
        assert!(Word::BITS <= u64::BITS);
      }
      limb as u64
    };

    #[expect(clippy::cast_possible_truncation)]
    const {
      let limb_bits: u32 = Limb::BITS;
      assert!(((Limb::BITS as usize) as u32) == limb_bits);
      let uint_bits = LIMBS.checked_mul(limb_bits as usize).unwrap();
      let words_bits = (u64::BITS as usize).checked_mul(WORDS).unwrap();
      assert!(words_bits >= uint_bits);
    }
    // `bit_shift_of_limb <= ((LIMBS - 1) * Limb::BITS) < (LIMBS * Limb::BITS) <= usize::MAX`
    let mut bit_shift_of_limb = i * (Limb::BITS as usize);
    let mut overlapping_word = bit_shift_of_limb / (u64::BITS as usize);
    let mut remaining_bits = Limb::BITS;

    while remaining_bits != 0 {
      bit_shift_of_limb %= u64::BITS as usize;
      result[overlapping_word] |= limb << bit_shift_of_limb;

      let u64_bits: u32 = u64::BITS;
      let bits_handled = (u64_bits as usize) - bit_shift_of_limb;
      // `u64::BITS: u32`, and `bits_handled <= u64::BITS`
      #[expect(clippy::cast_possible_truncation)]
      let bits_handled_u32 = bits_handled as u32;
      limb = match limb.checked_shr(bits_handled_u32) {
        Some(limb) => limb,
        None => 0,
      };
      bit_shift_of_limb += bits_handled;
      overlapping_word += 1;
      remaining_bits = remaining_bits.saturating_sub(bits_handled_u32);
    }

    i += 1;
  }

  // Ensure the correctness of this algorithm by reconstructing the original `Uint`
  assert!(const_equals(le_u64_words_to_uint::<LIMBS, WORDS>(result), value));

  result
}

#[test]
fn test_uint_to_le_u64_words() {
  use crypto_bigint::U128;
  assert_eq!(uint_to_le_u64_words::<{ U128::LIMBS }, 2>(U128::ZERO), [0, 0]);
  assert_eq!(uint_to_le_u64_words::<{ U128::LIMBS }, 3>(U128::ZERO), [0, 0, 0]);

  assert_eq!(uint_to_le_u64_words::<{ U128::LIMBS }, 2>(U128::ONE), [1, 0]);
  assert_eq!(uint_to_le_u64_words::<{ U128::LIMBS }, 3>(U128::ONE), [1, 0, 0]);

  assert_eq!(
    uint_to_le_u64_words::<{ U128::LIMBS }, 2>((U128::from(2u64) << 64) + U128::ONE),
    [1, 2]
  );
}
