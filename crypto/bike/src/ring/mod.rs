use core::ops::Add;

use hybrid_array::{ArraySize, Array};
use crypto_bigint::{
  zeroize::Zeroize,
  ctutils::{Choice, CtEq},
  Limb, UintRef,
};
use sha3::digest::Update;

mod clmul;
use clmul::clmul_limb_pairs;

use super::popcnt;

#[derive(Clone)]
#[repr(C)]
#[repr(align(16))]
pub(super) struct RingElement<LIMBS: ArraySize>(Array<Limb, LIMBS>);

#[repr(C)]
#[repr(align(16))]
struct LimbPair([Limb; 2]);

const _: () = const {
  assert!(core::mem::size_of::<[Limb; 2]>() <= 16);
};

impl<LIMBS: ArraySize> Zeroize for RingElement<LIMBS> {
  fn zeroize(&mut self) {
    let Self(limbs) = self;
    limbs.zeroize();
  }
}

impl<LIMBS: ArraySize> CtEq for RingElement<LIMBS> {
  fn ct_eq(&self, other: &Self) -> Choice {
    let mut result = Choice::TRUE;
    for (a, b) in self.0.iter().zip(&other.0) {
      result &= a.ct_eq(b);
    }
    result
  }
}

impl<LIMBS: ArraySize> RingElement<LIMBS> {
  pub(super) const ZERO: Self = RingElement({
    let mut zero = Array::uninit();
    {
      let zero = zero.as_mut_slice();
      let mut i = 0;
      while i < zero.len() {
        zero[i].write(Limb::ZERO);
        i += 1;
      }
    }
    // SAFETY: Every element was just written to
    unsafe { zero.assume_init() }
  });
}

impl<'a, LIMBS: ArraySize> Add<&'a Self> for RingElement<LIMBS> {
  type Output = Self;
  #[expect(clippy::suspicious_arithmetic_impl)]
  fn add(mut self, other: &'a Self) -> Self {
    for (a, b) in self.0.iter_mut().zip(&other.0) {
      *a ^= b;
    }
    self
  }
}

impl<LIMBS: ArraySize> RingElement<LIMBS> {
  pub(super) fn mul(self, other: &Self, r: u16) -> Self {
    let r_limbs = u32::from(r).div_ceil(Limb::BITS);
    #[expect(clippy::as_conversions)] // `(u16 / u32) <= u16::MAX`, `usize::from(u16::MAX)`
    let r_limbs = r_limbs as usize;

    let mut wide = (RingElement::ZERO, RingElement::ZERO);

    let (a_pairs, a_tail) = self.0.as_chunks::<2>();
    let a_tail = if a_tail.is_empty() { None } else { Some(LimbPair([a_tail[0], Limb::ZERO])) };
    let a = a_pairs.iter().chain(a_tail.iter().map(|LimbPair(tail)| tail));

    let (b_pairs, b_tail) = other.0.as_chunks::<2>();
    let b_tail = if b_tail.is_empty() { None } else { Some(LimbPair([b_tail[0], Limb::ZERO])) };

    for (i, a_pair) in a.enumerate().map(|(i, pair)| (2 * i, pair)) {
      let b = b_pairs.iter().chain(b_tail.iter().map(|LimbPair(tail)| tail));
      for (j, b_pair) in b.enumerate().map(|(i, pair)| (2 * i, pair)) {
        /*
          SAFETY:
          - `Array` is `repr(transparent)` for `[T; N]`
          - `RingElement` has the necessary alignment for the initial values to be aligned
          - The alignment is is their size, so all successive chunks have the necessary alignment
          - `LimbPair` ensures the necessary alignment of `tail`
        */
        let product = unsafe { clmul_limb_pairs(a_pair, b_pair) };
        for (k, limb) in product.into_iter().enumerate() {
          let dst = i + j + k;
          let dst = if let Some(dst) = dst.checked_sub(r_limbs) {
            let Some(dst) = wide.1.0.get_mut(dst) else {
              debug_assert!(bool::from(limb.is_zero()));
              break;
            };
            dst
          } else {
            &mut wide.0.0[dst]
          };
          *dst ^= limb;
        }
      }
    }

    if (u32::from(r) % Limb::BITS) == 0 {
      return wide.0 + &wide.1;
    }

    let in_limb = u32::from(r) % Limb::BITS;
    let offset = Limb::BITS - in_limb;
    let mut carry = wide.0.0[r_limbs - 1] >> in_limb;
    for (i, limb) in wide.1.0.clone().into_iter().enumerate() {
      wide.0.0[i] ^= (limb << offset) | carry;
      carry = limb >> in_limb;
    }
    debug_assert!(bool::from(carry.ct_eq(&Limb::ZERO)));

    wide.0.0[r_limbs - 1] &= Limb::from((1u64 << in_limb) - 1);
    wide.0
  }
}

impl<LIMBS: ArraySize> RingElement<LIMBS> {
  fn square(self, r: u16) -> Self {
    self.clone().mul(&self, r)
  }

  // https://eprint.iacr.org/2020/298 Observation 1
  pub(super) fn k_square(self, r: u16, two_k: u16) -> Self {
    let mut two_k_mod_r = 1u32;
    for _ in 0 .. two_k {
      two_k_mod_r *= 2;
      if two_k_mod_r > u32::from(r) {
        two_k_mod_r -= u32::from(r);
      }
    }

    let mut result = Self::ZERO;
    result.0[0] = self.0[0] & Limb::ONE;
    for bit_index in 1 .. r {
      let src = {
        let src = bit_index;
        let src_limb = u32::from(src) / Limb::BITS;
        #[expect(clippy::as_conversions)] // `(u16 / u32) <= u16::MAX`, `usize::from(u16::MAX)`
        let src_limb = src_limb as usize;
        let src_bit_index = u32::from(src) % Limb::BITS;
        (self.0[src_limb] >> src_bit_index) & Limb::ONE
      };

      let dst = (u32::from(bit_index) * two_k_mod_r) % u32::from(r);
      // `(u32 % u16) <= u16::MAX`, `usize::from(u16::MAX)`
      #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
      let dst = dst as u16;
      let dst_limb = u32::from(dst) / Limb::BITS;
      #[expect(clippy::as_conversions)] // `(u16 / u32) <= u16::MAX`, `usize::from(u16::MAX)`
      let dst_limb = dst_limb as usize;
      let dst_bit_index = u32::from(dst) % Limb::BITS;
      result.0[dst_limb] |= src << dst_bit_index;
    }

    result
  }

  // https://eprint.iacr.org/2020/298 Algorithm 2
  pub(super) fn invert(self, r: u16) -> Self {
    let mut f = self.clone();
    let mut result = self;

    let mut bits_descending = (r - 2) >> 1;
    let mut bits_ascending = 0u16;

    for i in 1 ..= (r - 2).ilog2() {
      let two_k = 1 << (i - 1);
      let g = f.clone().k_square(r, two_k);

      f = f.mul(&g, r);

      let bit_set = bits_descending & 1;
      bits_descending >>= 1;
      bits_ascending |= (r - 2) & (1 << (i - 1));

      if bit_set == 1 {
        let g = f.clone().k_square(r, bits_ascending);
        result = result.mul(&g, r);
      }
    }
    result.square(r)
  }

  /// Rotate the coefficients once to the right.
  pub(super) fn rot1_in_place(&mut self, r: u16) {
    let r_limbs = u32::from(r).div_ceil(Limb::BITS);
    #[expect(clippy::as_conversions)] // `(u16 / u32) <= u16::MAX`, `usize::from(u16::MAX)`
    let r_limbs = r_limbs as usize;

    let mut rotated_out_bit = UintRef::new_mut(&mut self.0[.. r_limbs]).shl1_assign();

    let in_limb = u32::from(r) % Limb::BITS;
    if in_limb != 0 {
      rotated_out_bit = self.0[r_limbs - 1] >> in_limb;
      self.0[r_limbs - 1] &= Limb::from((1u64 << in_limb) - 1);
    }

    self.0[0] |= rotated_out_bit;
  }

  pub(super) fn xor_i(&mut self, j: u16, bit: Choice) {
    let limb = u32::from(j) / Limb::BITS;
    #[expect(clippy::as_conversions)] // `(u16 / u32) <= u16::MAX`, `usize::from(u16::MAX)`
    let limb = limb as usize;
    let bit_index = u32::from(j) % Limb::BITS;
    self.0[limb] ^= Limb::from(bit.to_u8()) << bit_index;
  }

  pub(super) fn hamming_weight(&self) -> u16 {
    let mut result = Limb::ZERO;
    for limb in self.0.iter().copied() {
      result += Limb::from(popcnt(limb));
    }
    // Our polynomials are modulo $x^r - 1$ and therefore have $r$ coefficients, where $r$ is a
    // `u16`, and therefore the sum of the binary coefficients is a `u16`
    #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
    let result = result.0 as u16;
    result
  }

  /// Instantiate a ring element from its limbs.
  ///
  /// The limbs MUST be valid for the intended `r`. It MUST NOT have bits after the `r`'th bit set.
  pub(super) fn from_limbs(limbs: Array<Limb, LIMBS>) -> Self {
    Self(limbs)
  }

  pub(super) fn into_limbs(self) -> Array<Limb, LIMBS> {
    let Self(limbs) = self;
    limbs
  }

  pub(super) fn as_limbs(&self) -> &Array<Limb, LIMBS> {
    &self.0
  }

  pub(super) fn hash(&self, r: u16, digest: &mut impl Update) {
    let mut bytes = usize::from(r.div_ceil(8));
    for limb in &self.0 {
      let chunk = limb.to_le_bytes();
      let len = chunk.len().min(bytes);
      digest.update(&chunk[.. len]);
      bytes -= len;
      if bytes == 0 {
        return;
      }
    }
  }
}

#[test]
fn mul() {
  use hybrid_array::typenum::U;

  const R: u16 = 7;
  #[expect(clippy::as_conversions)]
  const R_LIMBS: usize = (R as usize).div_ceil(Limb::BITS as usize);

  let a = RingElement::<U<{ R_LIMBS }>>::from_limbs(Array([Limb::from(0b100_010u64)]));
  let b = RingElement::<U<{ R_LIMBS }>>::from_limbs(Array([Limb::from(0b000_011u64)]));
  let c = a.mul(&b, R);
  assert_eq!(c.0[0], Limb::from(0b110_0110u64));

  let a = RingElement::<U<{ R_LIMBS }>>::from_limbs(Array([Limb::from(0b111_1111u64)]));
  let b = RingElement::<U<{ R_LIMBS }>>::from_limbs(Array([Limb::from(0b111_1111u64)]));
  let c = a.mul(&b, R);
  assert_eq!(c.0[0], Limb::from(0b111_1111u64));
}

#[test]
fn invert() {
  use getrandom::SysRng;
  use rand_core::{Rng as _, UnwrapErr};
  let mut rng = UnwrapErr(SysRng);

  use hybrid_array::typenum::U;

  const R: u16 = 12_323;
  #[expect(clippy::as_conversions)]
  const R_LIMBS: usize = 1 + (R as usize).div_ceil(Limb::BITS as usize);

  for _ in 0 .. 128 {
    let element = loop {
      let mut limbs = [Limb::ZERO; R_LIMBS];
      for b in 1 .. usize::from(R) {
        #[expect(clippy::as_conversions)]
        let i = b / (Limb::BITS as usize);
        limbs[i] <<= 1;
        limbs[i].0 |= u64::from(rng.next_u32() & 1);
      }
      let candidate = RingElement::<U<{ R_LIMBS }>>::from_limbs(Array(limbs));
      // If this is invertible, continue with it as our test case
      if (candidate.hamming_weight() % 2) == 1 {
        break candidate;
      }
    };

    let one = element.clone().invert(R).mul(&element, R);
    assert_eq!(one.0[0], Limb::ONE);
    for limb in &one.0[1 ..] {
      assert_eq!(*limb, Limb::ZERO);
    }
  }
}
