use core::marker::PhantomData;

use hybrid_array::{typenum::Unsigned, ArraySize, Array};
use crypto_bigint::zeroize::Zeroize as _;

use sha3::{
  digest::{Output, Update as _, FixedOutput as _},
  Sha3_384,
};

use crate::RingElement;

pub(super) struct L<RHO_BYTES: Unsigned>(Output<Sha3_384>, PhantomData<RHO_BYTES>);
impl<RHO_BYTES: Unsigned> AsRef<[u8]> for L<RHO_BYTES> {
  fn as_ref(&self) -> &[u8] {
    &self.0[.. <RHO_BYTES as Unsigned>::USIZE]
  }
}
impl<RHO_BYTES: Unsigned> Drop for L<RHO_BYTES> {
  fn drop(&mut self) {
    let Self(hash, PhantomData) = self;
    let hash: &mut [u8] = hash.as_mut();
    hash.zeroize();
  }
}
impl<RHO_BYTES: Unsigned> L<RHO_BYTES> {
  pub(super) fn hash<R_LIMBS: ArraySize>(
    r: u16,
    e_0: &RingElement<R_LIMBS>,
    e_1: &RingElement<R_LIMBS>,
  ) -> Self {
    let mut hash = Sha3_384::default();
    e_0.hash(r, &mut hash);
    e_1.hash(r, &mut hash);
    let mut result = Self(Array::default(), PhantomData);
    hash.finalize_into(&mut result.0);
    result
  }
}

pub(super) struct K<RHO_BYTES: Unsigned>(PhantomData<RHO_BYTES>);
impl<RHO_BYTES: ArraySize> K<RHO_BYTES> {
  pub(super) fn hash<R_LIMBS: ArraySize>(
    r: u16,
    m: &mut Array<u8, RHO_BYTES>,
    c_0: &RingElement<R_LIMBS>,
    c_1: &Array<u8, RHO_BYTES>,
  ) {
    let mut hash = Sha3_384::default();
    hash.update(m);
    c_0.hash(r, &mut hash);
    hash.update(c_1);

    let mut hash = hash.finalize_fixed();
    m.copy_from_slice(&hash[.. <RHO_BYTES as Unsigned>::USIZE]);
    hash.zeroize();
  }
}
