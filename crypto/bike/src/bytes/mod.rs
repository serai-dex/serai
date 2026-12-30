use rand_core::CryptoRng;
use hybrid_array::{typenum::Unsigned, Array};
use crypto_bigint::{
  ctutils::{Choice, CtOption, CtEq as _},
  Limb,
};

use crate::{RHO_BYTES, Parameters, RingElement, EncapsulationKey, Encapsulation};

mod ring_element;
pub use ring_element::RingElementBytes;
mod encapsulation;
pub use encapsulation::EncapsulationBytes;

/// Convert a ring element's bytes to a ring element.
///
/// This returns if the encoding was _canonical_ and the resulting ring element. A canonical ring
/// element is one who encoding has no bits after the `r`'th bit set and the expected parity.
///
/// Encodings which have bits after the `r`th bit set will have them cleared, and the `r`th bit
/// will be set as necessary to satisfy the parity.
fn into_ring_element<P: Parameters, const INDISTINGUISHABLE: bool>(
  ring_element_bytes: RingElementBytes<P, INDISTINGUISHABLE>,
  expected_parity: Choice,
) -> (Choice, RingElement<P::R_LIMBS>) {
  let r_limbs = u32::from(P::R).div_ceil(Limb::BITS);
  #[expect(clippy::as_conversions)] // `(u16 / u32) <= u16::MAX`, `usize::from(u16::MAX)`
  let r_limbs = r_limbs as usize;

  let in_limb = u32::from(P::R) % Limb::BITS;

  let mut limbs = ring_element_bytes.into_limbs();

  let mut canonical = Choice::TRUE;
  if in_limb != 0 {
    let mask = (Limb::ONE << in_limb) - Limb::ONE;
    let canonical_limb = limbs[r_limbs - 1] & mask;
    canonical &= limbs[r_limbs - 1].ct_eq(&canonical_limb);
    limbs[r_limbs - 1] = canonical_limb;
  }
  for limb in &mut limbs[r_limbs ..] {
    canonical &= limb.is_zero();
    *limb = Limb::ZERO;
  }

  let mut ring_element = RingElement::from_limbs(limbs);
  let parity = Choice::from_u16_lsb(ring_element.hamming_weight());
  let has_expected_parity = parity.ct_eq(&expected_parity);
  canonical &= has_expected_parity;
  ring_element.xor_i(P::R - 1, !has_expected_parity);

  (canonical, ring_element)
}

impl<P: Parameters> EncapsulationKey<P> {
  /// Encode an encapsulation key to bytes.
  pub fn to_bytes(self) -> RingElementBytes<P, false> {
    let Self(ring_element) = self;
    RingElementBytes::from_limbs(ring_element.into_limbs())
  }

  /// Decode an encapsulation key from bytes.
  pub fn from_bytes(bytes: RingElementBytes<P, false>) -> CtOption<Self> {
    let (canonical, key) = into_ring_element(bytes, Choice::TRUE);
    CtOption::new(Self(key), canonical)
  }

  /// Encode an encapsulation key to bytes indistinguishable from random.
  ///
  /// This methodology was not specified in the BIKE specification. The methodology is as
  /// documented at the crate's root.
  ///
  /// If an adversary obtains multiple encodings, they can distinguish if they encode the same
  /// encapsulation key, distinguishing them from random bytes. This MUST only be used with
  /// ephemeral (single-use) encapsulation keys.
  pub fn to_uniform_bytes(self, mut rng: impl CryptoRng) -> RingElementBytes<P, true> {
    let Self(ring_element) = self;
    let mut result = RingElementBytes::from_limbs(ring_element.into_limbs());

    // Fetch the number of bits of the _truncated_ polynomial set in the last byte
    let in_last_byte = (P::R - 1) % 8;
    if in_last_byte != 0 {
      let result: &mut [u8] = result.as_mut();
      let len = result.len();

      // Set the bits in the last byte (past those in use) to random
      #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
      let rand = rng.next_u32() as u8;
      result[len - 1] ^= rand << in_last_byte;
    }

    result
  }

  /// Decode an encapsulation key from bytes indistinguishable from random.
  ///
  /// This methodology was not specified in the BIKE specification. The methodology is as
  /// documented at the crate's root.
  pub fn from_uniform_bytes(bytes: RingElementBytes<P, true>) -> Self {
    let (_canonical, key) = into_ring_element(bytes, Choice::TRUE);
    Self(key)
  }
}

impl<P: Parameters> Encapsulation<P> {
  /// Encode an encapsulation to bytes.
  pub fn to_bytes(self) -> EncapsulationBytes<P, false> {
    let mut result = EncapsulationBytes::default();

    {
      let result: &mut [u8] = result.as_mut();

      let Self { c_0, c_1 } = self;
      let c_0 = RingElementBytes::<P, false>::from_limbs(c_0.into_limbs());
      let c_0: &[u8] = c_0.as_ref();
      result[.. c_0.len()].copy_from_slice(c_0);
      result[c_0.len() .. (c_0.len() + c_1.len())].copy_from_slice(&c_1);
    }

    result
  }

  fn from_bytes_inner<const INDISTINGUISHABLE: bool>(
    bytes: &EncapsulationBytes<P, INDISTINGUISHABLE>,
  ) -> (Choice, Self) {
    let bytes = bytes.as_ref();
    let mut ring_element_bytes = RingElementBytes::<P, INDISTINGUISHABLE>::default();
    let mut c_1 = Array::<u8, RHO_BYTES>::default();
    {
      let ring_element_bytes: &mut [u8] = ring_element_bytes.as_mut();
      ring_element_bytes.copy_from_slice(&bytes[.. ring_element_bytes.len()]);
      c_1.copy_from_slice(
        &bytes
          [ring_element_bytes.len() .. (ring_element_bytes.len() + <RHO_BYTES as Unsigned>::USIZE)],
      );
    }
    let (canonical, c_0) = into_ring_element(ring_element_bytes, Choice::from_u16_lsb(P::T));
    (canonical, Self { c_0, c_1 })
  }

  /// Decode an encapsulation from bytes.
  ///
  /// This returns `None` if the key is invalid.
  pub fn from_bytes(bytes: &EncapsulationBytes<P, false>) -> CtOption<Self> {
    let (canonical, encapsulation) = Self::from_bytes_inner(bytes);
    CtOption::new(encapsulation, canonical)
  }

  /// Encode an encapsulation to bytes indistinguishable from random.
  ///
  /// This methodology was not specified in the BIKE specification. The methodology is as
  /// documented at the crate's root.
  ///
  /// If an adversary obtains multiple encodings, they can distinguish if they encode the same
  /// encapsulation, distinguishing them from random bytes. This MUST only be used with ephemeral
  /// (single-use) encapsulations.
  pub fn to_uniform_bytes(self, mut rng: impl CryptoRng) -> EncapsulationBytes<P, true> {
    let mut result = EncapsulationBytes::default();

    {
      let result: &mut [u8] = result.as_mut();

      let Self { c_0, c_1 } = self;
      let c_0 = RingElementBytes::<P, true>::from_limbs(c_0.into_limbs());
      let c_0: &[u8] = c_0.as_ref();
      result[.. c_0.len()].copy_from_slice(c_0);

      // Fetch the number of bits of the _truncated_ polynomial set in the last byte
      let in_last_byte = (P::R - 1) % 8;
      if in_last_byte != 0 {
        // Set the bits in the last byte (past those in use) to random
        #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
        let rand = rng.next_u32() as u8;
        result[c_0.len() - 1] ^= rand << in_last_byte;
      }

      result[c_0.len() .. (c_0.len() + c_1.len())].copy_from_slice(&c_1);
    }

    result
  }

  /// Decode an encapsulation from bytes indistinguishable from random.
  ///
  /// This methodology was not specified in the BIKE specification. The methodology is as
  /// documented at the crate's root.
  pub fn from_uniform_bytes(bytes: &EncapsulationBytes<P, true>) -> Self {
    let (_canonical, encapsulation) = Self::from_bytes_inner(bytes);
    encapsulation
  }
}
