use crypto_bigint::Limb;

/// Compute the product of two polynomials in $\mathbb{R}_2^{2 * b}/(x^(4 * b))$.
///
/// $b$ refers to `Limb::BITS`.
///
/// SAFETY: `a`, `b` MUST be 128-bit aligned.
#[cfg(all(target_arch = "x86_64", target_feature = "pclmulqdq"))]
#[target_feature(enable = "pclmulqdq")]
unsafe fn clmul_limb_x86_64<'limbs>(a: &'limbs [Limb; 2], b: &'limbs [Limb; 2]) -> [Limb; 4] {
  use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128};

  /*
    SAFETY for transmuting `&'limbs [Limb; 2]` to `&'limbs __m128i` (and vice versa):
    - `a`, `b` have the correct alignnment for this type (the size of a `__m128i`).
    - `__m128i` has the same size and bit layout as a `[u64; 2]`.
    - `Limb` is `repr(transparent)` to `u64`.
  */
  const {
    assert!(core::mem::align_of::<__m128i>() == 16);
    assert!(core::mem::size_of::<__m128i>() == core::mem::size_of::<[u64; 2]>());
    assert!(core::mem::align_of::<Limb>() == core::mem::align_of::<u64>());
    assert!(core::mem::size_of::<Limb>() == core::mem::size_of::<u64>());
  }
  let (a, b) = unsafe {
    (
      core::mem::transmute::<&'limbs [Limb; 2], &'limbs __m128i>(a),
      core::mem::transmute::<&'limbs [Limb; 2], &'limbs __m128i>(b),
    )
  };
  let a = *a;
  let b = *b;

  let lo = _mm_clmulepi64_si128(a, b, 0b0000_0000);
  let mid1 = _mm_clmulepi64_si128(a, b, 0b0000_0001);
  let mid2 = _mm_clmulepi64_si128(a, b, 0b0001_0000);
  let hi = _mm_clmulepi64_si128(a, b, 0b0001_0001);

  let (lo, mid1, mid2, hi) = unsafe {
    (
      core::mem::transmute::<__m128i, [Limb; 2]>(lo),
      core::mem::transmute::<__m128i, [Limb; 2]>(mid1),
      core::mem::transmute::<__m128i, [Limb; 2]>(mid2),
      core::mem::transmute::<__m128i, [Limb; 2]>(hi),
    )
  };

  [lo[0], lo[1] ^ mid1[0] ^ mid2[0], mid1[1] ^ mid2[1] ^ hi[0], hi[1]]
}

#[allow(dead_code)]
fn clmul_limb_portable(mut a: Limb, b: Limb) -> [Limb; 2] {
  use crypto_bigint::ctutils::CtSelect as _;

  let mut result = [Limb::ZERO, Limb::ZERO];
  for bit_index in 0 .. Limb::BITS {
    let bit = a.lsb_to_choice();
    a >>= 1;

    result[0] ^= <_>::ct_select(&Limb::ZERO, &(b << bit_index), bit);
    if bit_index != 0 {
      result[1] ^= <_>::ct_select(&Limb::ZERO, &(b >> (Limb::BITS - bit_index)), bit);
    }
  }

  result
}

/// Compute the product of two polynomials in $\mathbb{R}_2^{2 * b}/(x^(4 * b))$.
///
/// $b$ refers to `Limb::BITS`.
///
/// SAFETY: `a`, `b` MUST be aligned to the size of `[Limb; 2]`.
#[expect(clippy::inline_always)]
#[inline(always)]
pub(super) unsafe fn clmul_limb_pairs(a: &[Limb; 2], b: &[Limb; 2]) -> [Limb; 4] {
  // SAFETY: These target features were configured and `a`, `b` have the necessary alignment
  #[cfg(all(target_arch = "x86_64", target_feature = "pclmulqdq"))]
  let product = unsafe { clmul_limb_x86_64(a, b) };

  #[rustfmt::skip]
  #[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "pclmulqdq"),
  )))]
  let product = {
    let lo = clmul_limb_portable(a[0], b[0]);
    let hi = clmul_limb_portable(a[1], b[1]);
    // Karatsuba
    let mid = clmul_limb_portable(a[0] ^ a[1], b[0] ^ b[1]);
    let mid = [lo[0] ^ mid[0] ^ hi[0], lo[1] ^ mid[1] ^ hi[1]];
    [lo[0], lo[1] ^ mid[0], mid[1] ^ hi[0], hi[1]]
  };

  product
}
