use core::marker::PhantomData;

use zeroize::ZeroizeOnDrop;

use shake::{
  digest::{
    array::ArraySize, Update, Output, OutputSizeUser, FixedOutput, ExtendableOutput as _,
    XofReader as _, HashMarker,
  },
  Shake256,
};

/// Shake256, but with a fixed output size.
#[derive(Clone, Default)]
pub struct Shake256Fixed<U: ArraySize>(Shake256, PhantomData<U>);
impl<U: ArraySize> OutputSizeUser for Shake256Fixed<U> {
  type OutputSize = U;
  fn output_size() -> usize {
    U::USIZE
  }
}
impl<U: ArraySize> Update for Shake256Fixed<U> {
  fn update(&mut self, data: &[u8]) {
    self.0.update(data);
  }
  fn chain(mut self, data: impl AsRef<[u8]>) -> Self {
    Update::update(&mut self, data.as_ref());
    self
  }
}
impl<U: ArraySize> FixedOutput for Shake256Fixed<U> {
  fn finalize_fixed(self) -> Output<Self> {
    let mut res = Default::default();
    FixedOutput::finalize_into(self, &mut res);
    res
  }
  fn finalize_into(self, out: &mut Output<Self>) {
    let mut reader = self.0.finalize_xof();
    reader.read(out);
  }
}
impl<U: ArraySize> HashMarker for Shake256Fixed<U> {}

impl<U: ArraySize> ZeroizeOnDrop for Shake256Fixed<U> where Shake256: ZeroizeOnDrop {}
