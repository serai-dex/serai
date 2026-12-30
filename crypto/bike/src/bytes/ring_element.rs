use hybrid_array::Array;
use crypto_bigint::Limb;

use crate::Parameters;

/// An encoding of a ring element (such as an encapsulation key).
pub struct RingElementBytes<P: Parameters, const INDISTINGUISHABLE: bool> {
  limbs: Array<Limb, P::R_LIMBS>,
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> RingElementBytes<P, INDISTINGUISHABLE> {
  pub(super) const fn len() -> usize {
    let bits: u16 = {
      // With an indistinguishable encoding, we truncate the last bit
      #[expect(clippy::as_conversions)]
      let indistinguishable = INDISTINGUISHABLE as u16;
      P::R - indistinguishable
    };

    let bytes = bits.div_ceil(8);
    #[expect(clippy::as_conversions)]
    let bytes = bytes as usize;
    bytes
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> Default
  for RingElementBytes<P, INDISTINGUISHABLE>
{
  fn default() -> Self {
    Self { limbs: Array::from_fn(|_| Limb::ZERO) }
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> AsMut<[u8]>
  for RingElementBytes<P, INDISTINGUISHABLE>
{
  fn as_mut(&mut self) -> &mut [u8] {
    let limbs = self.limbs.as_mut_slice();
    /*
      SAFETY:
      - The alignment of `u8` is `1`.
      - The size of this is a function of `P::R`.
      - `P::R_LIMBS` is bound to being sufficient to store `P::R` bits.
      - `Parameters` is `unsafe` to implement.
      - Any bit pattern is valid for either `[u8]` or `[Limb]`.

      This trick was learned from [`crypto_bigint::EncodedUint`].
    */
    unsafe { core::slice::from_raw_parts_mut(limbs.as_mut_ptr().cast::<u8>(), Self::len()) }
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> AsRef<[u8]>
  for RingElementBytes<P, INDISTINGUISHABLE>
{
  fn as_ref(&self) -> &[u8] {
    let limbs = self.limbs.as_slice();
    // SAFETY: See `RingElementBytes as AsMut<[u8]>`
    unsafe { core::slice::from_raw_parts(limbs.as_ptr().cast::<u8>(), Self::len()) }
  }
}

impl<P: Parameters, const INDISTINGUISHABLE: bool> RingElementBytes<P, INDISTINGUISHABLE> {
  pub(super) fn from_limbs(limbs: Array<Limb, P::R_LIMBS>) -> Self {
    Self { limbs }
  }
  pub(super) fn into_limbs(self) -> Array<Limb, P::R_LIMBS> {
    self.limbs
  }
}
