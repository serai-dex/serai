use core::{mem, slice};

use hybrid_array::{typenum::Unsigned, Array};
use crypto_bigint::Limb;

use crate::{Parameters, RHO_BYTES};

/// The internal representation for the encoding of an encapsulation.
///
/// This is approximate to the same methodology as used by [`crypto_bigint::EncodedUint`], as
/// already used within this crate for [`super::RingElementBytes`]. This takes it a step farther
/// by not just reinterpreting `limbs` but _the entire `struct`_ as our underlying byte
/// representation. This is so we can append an additional segment of `RHO_BYTES`.
///
/// We do not access these fields, which are considered to have completely undefined semantics.
///
/// This offers a completely safe API. It isn't exposed publicly due to specifying a non-Rust
/// representation. It's wrapped by a shim with `repr(Rust)` (implicitly) to prevent any
/// inadvertent API contracts from being made.
#[repr(C, packed(1))]
struct EncapsulationBytesC<P: Parameters, const INDISTINGUISHABLE: bool> {
  _limbs: Array<Limb, P::R_LIMBS>,
  _bytes: Array<u8, RHO_BYTES>,
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> EncapsulationBytesC<P, INDISTINGUISHABLE> {
  const fn len() -> usize {
    super::RingElementBytes::<P, INDISTINGUISHABLE>::len() + <RHO_BYTES as Unsigned>::USIZE
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> Default
  for EncapsulationBytesC<P, INDISTINGUISHABLE>
{
  fn default() -> Self {
    /*
      Assert that this object was created without padding.

      [`mem::MaybeUninit::zeroed`] explicitly notes how padding bytes are not preserved across
      function calls, so the presence of padding bytes within our value would lead to undefined
      behavior.

      The C representation applied SHOULD cause consecutive fields to occupy consecutive bytes
      barring requirements due to alignment, yet for our two fields, the second field has an
      alignment of `1`. This SHOULD leave no padding between fields.

      The struct as a whole MAY have padding to ensure its size is a multiple of its alignment. We
      set its alignment to `1` to ensure this isn't a concern.

      https://www.gnu.org/software/c-intro-and-ref/manual/html_node/Structure-Layout.html
    */
    const {
      let limbs = <P::R_LIMBS as Unsigned>::USIZE;
      let limb_size = mem::size_of::<Limb>();
      let rho_size = <RHO_BYTES as Unsigned>::USIZE;
      let size = (limbs * limb_size) + rho_size;
      assert!(mem::size_of::<Self>() == size);
      assert!(mem::align_of::<Self>() == 1);
    }

    // SAFETY: `0` bytes are valid for the fields within this
    unsafe { mem::MaybeUninit::zeroed().assume_init() }
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> AsMut<[u8]>
  for EncapsulationBytesC<P, INDISTINGUISHABLE>
{
  fn as_mut(&mut self) -> &mut [u8] {
    /*
      SAFETY:
      - The alignment of `u8` is `1`.
      - The length of this slice is a function of `P::R`.
      - `P::R_LIMBS` is bound to being sufficient to store `P::R` bits.
      - `Parameters` is `unsafe` to implement.
      - The size of this `struct` is sufficient for this length accordingly.
      - Any bit pattern is valid for either `[u8]` or `[Limb]`.
    */
    const {
      assert!(mem::size_of::<Self>() >= Self::len());
    }
    unsafe {
      let ptr: *mut Self = self;
      slice::from_raw_parts_mut(ptr.cast::<u8>(), Self::len())
    }
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> AsRef<[u8]>
  for EncapsulationBytesC<P, INDISTINGUISHABLE>
{
  fn as_ref(&self) -> &[u8] {
    // SAFETY: See `EncapsulationBytesC as AsMut<[u8]>`
    const {
      assert!(mem::size_of::<Self>() >= Self::len());
    }
    unsafe {
      let ptr: *const Self = self;
      slice::from_raw_parts(ptr.cast::<u8>(), Self::len())
    }
  }
}

/// An encoding of an encapsulation.
pub struct EncapsulationBytes<P: Parameters, const INDISTINGUISHABLE: bool>(
  EncapsulationBytesC<P, INDISTINGUISHABLE>,
);
impl<P: Parameters, const INDISTINGUISHABLE: bool> Default
  for EncapsulationBytes<P, INDISTINGUISHABLE>
{
  fn default() -> Self {
    Self(EncapsulationBytesC::default())
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> AsMut<[u8]>
  for EncapsulationBytes<P, INDISTINGUISHABLE>
{
  fn as_mut(&mut self) -> &mut [u8] {
    self.0.as_mut()
  }
}
impl<P: Parameters, const INDISTINGUISHABLE: bool> AsRef<[u8]>
  for EncapsulationBytes<P, INDISTINGUISHABLE>
{
  fn as_ref(&self) -> &[u8] {
    self.0.as_ref()
  }
}
