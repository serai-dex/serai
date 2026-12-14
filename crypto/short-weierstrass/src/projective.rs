use core::{
  hint::black_box,
  borrow::Borrow,
  ops::{Add, AddAssign, Sub, SubAssign, Mul, MulAssign, Neg, DerefMut as _},
  iter::Sum,
};

use subtle::{Choice, CtOption, ConstantTimeEq, ConditionallySelectable, ConditionallyNegatable};
use zeroize::{Zeroize as _, DefaultIsZeroes};

use rand_core::RngCore;

use group::{
  ff::{Field as _, PrimeField as _, PrimeFieldBits},
  Group, GroupEncoding,
  prime::PrimeGroup,
};

use crate::{ShortWeierstrass, Affine};

/// A point represented with projective coordinates.
#[derive(Debug)]
pub struct Projective<C: ShortWeierstrass> {
  pub(crate) x: C::FieldElement,
  pub(crate) y: C::FieldElement,
  pub(crate) z: C::FieldElement,
}
impl<C: ShortWeierstrass> Clone for Projective<C> {
  fn clone(&self) -> Self {
    *self
  }
}
impl<C: ShortWeierstrass> Copy for Projective<C> {}

impl<C: ShortWeierstrass> From<Affine<C>> for Projective<C> {
  fn from(affine: Affine<C>) -> Self {
    Self { x: affine.x, y: affine.y, z: C::FieldElement::ONE }
  }
}

impl<C: ShortWeierstrass> Default for Projective<C> {
  fn default() -> Self {
    Self::IDENTITY
  }
}
impl<C: ShortWeierstrass> DefaultIsZeroes for Projective<C> {}

impl<C: ShortWeierstrass> ConstantTimeEq for Projective<C> {
  fn ct_eq(&self, other: &Self) -> Choice {
    let c1 = (self.x * other.z).ct_eq(&(other.x * self.z));
    let c2 = (self.y * other.z).ct_eq(&(other.y * self.z));
    c1 & c2
  }
}
impl<C: ShortWeierstrass> PartialEq for Projective<C> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}
impl<C: ShortWeierstrass> Eq for Projective<C> {}

impl<C: ShortWeierstrass> ConditionallySelectable for Projective<C> {
  #[expect(clippy::many_single_char_names)]
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    let Self { x, y, z } = a;
    let x = C::FieldElement::conditional_select(x, &b.x, choice);
    let y = C::FieldElement::conditional_select(y, &b.y, choice);
    let z = C::FieldElement::conditional_select(z, &b.z, choice);
    Projective { x, y, z }
  }
}

impl<C: ShortWeierstrass> Neg for Projective<C> {
  type Output = Self;
  fn neg(mut self) -> Self::Output {
    self.y = -self.y;
    self
  }
}

impl<C: ShortWeierstrass> ConditionallyNegatable for Projective<C> {
  fn conditional_negate(&mut self, negate: Choice) {
    self.y = <_>::conditional_select(&self.y, &-self.y, negate);
  }
}

impl<C: ShortWeierstrass> Projective<C> {
  /// Mixed addition of two points.
  ///
  /// The points each must not be the identity point and must have distinct `x` coordinates.
  ///
  /// This returns a `Choice` of if both points were not the identity _and_ shared an `x`
  /// coordinate, and a `CtOption` of the result of the mixed addition. The result may have an
  /// off-curve value if invalid.
  fn mixed_addition(self, other: Self) -> (Choice, CtOption<Self>) {
    // https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective.html#addition-add-1998-cmo-2
    let result = {
      let Self { x: X1, y: Y1, z: Z1 } = self;
      let Self { x: X2, y: Y2, z: Z2 } = other;

      let Y1Z2 = Y1 * Z2;
      let X1Z2 = X1 * Z2;
      let Z1Z2 = Z1 * Z2;
      let u = (Y2 * Z1) - Y1Z2;
      let uu = u.square();
      let v = (X2 * Z1) - X1Z2;
      let vv = v.square();
      let vvv = v * vv;
      let R = vv * X1Z2;
      let A = (uu * Z1Z2) - vvv - R.double();
      let X3 = v * A;
      let Y3 = (u * (R - A)) - (vvv * Y1Z2);
      let Z3 = vvv * Z1Z2;

      Self { x: X3, y: Y3, z: Z3 }
    };

    let same_x_coordinate = (self.x * other.z).ct_eq(&(other.x * self.z));
    let either_is_identity = self.z.is_zero() | other.z.is_zero();
    (
      same_x_coordinate & (!either_is_identity),
      CtOption::new(result, !(same_x_coordinate | either_is_identity)),
    )
  }

  fn complete_addition_if_composite_order(self, other: Self) -> Self {
    let result = {
      let (not_mixed_but_addition, mixed_addition) = self.mixed_addition(other);

      let same_y_coordinate = (self.y * other.z).ct_eq(&(other.y * self.z));
      let double = self
        .double_if_not_identity()
        .and_then(|double| CtOption::new(double, not_mixed_but_addition & same_y_coordinate));
      let additive_inverses =
        CtOption::new(Self::IDENTITY, not_mixed_but_addition & (!same_y_coordinate));

      mixed_addition.or_else(|| double).or_else(|| additive_inverses)
    };

    result.unwrap_or(<_>::conditional_select(&self, &other, self.z.is_zero()))
  }

  // https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective.html#addition-add-2015-rcb
  fn complete_addition_if_prime_order(self, other: Self) -> Self {
    let b3 = C::B + C::B + C::B;

    let X1 = self.x;
    let Y1 = self.y;
    let Z1 = self.z;
    let X2 = other.x;
    let Y2 = other.y;
    let Z2 = other.z;

    let t0 = X1 * X2;
    let t1 = Y1 * Y2;
    let t2 = Z1 * Z2;
    let t3 = X1 + Y1;
    let t4 = X2 + Y2;
    let t3 = t3 * t4;
    let t4 = t0 + t1;
    let t3 = t3 - t4;
    let t4 = X1 + Z1;
    let t5 = X2 + Z2;
    let t4 = t4 * t5;
    let t5 = t0 + t2;
    let t4 = t4 - t5;
    let t5 = Y1 + Z1;
    let X3 = Y2 + Z2;
    let t5 = t5 * X3;
    let X3 = t1 + t2;
    let t5 = t5 - X3;
    let Z3 = C::A * t4;
    let X3 = b3 * t2;
    let Z3 = X3 + Z3;
    let X3 = t1 - Z3;
    let Z3 = t1 + Z3;
    let Y3 = X3 * Z3;
    let t1 = t0 + t0;
    let t1 = t1 + t0;
    let t2 = C::A * t2;
    let t4 = b3 * t4;
    let t1 = t1 + t2;
    let t2 = t0 - t2;
    let t2 = C::A * t2;
    let t4 = t4 + t2;
    let t0 = t1 * t4;
    let Y3 = Y3 + t0;
    let t0 = t5 * t4;
    let X3 = t3 * X3;
    let X3 = X3 - t0;
    let t0 = t3 * t1;
    let Z3 = t5 * Z3;
    let Z3 = Z3 + t0;

    Projective { x: X3, y: Y3, z: Z3 }
  }
}

impl<C: ShortWeierstrass> Add for Projective<C> {
  type Output = Self;
  fn add(self, other: Self) -> Self {
    if C::PRIME_ORDER {
      self.complete_addition_if_prime_order(other)
    } else {
      self.complete_addition_if_composite_order(other)
    }
  }
}
impl<C: ShortWeierstrass> Add<&Self> for Projective<C> {
  type Output = Self;
  fn add(self, p2: &Self) -> Self {
    self + *p2
  }
}
impl<C: ShortWeierstrass> AddAssign for Projective<C> {
  fn add_assign(&mut self, p2: Self) {
    *self = *self + p2;
  }
}
impl<C: ShortWeierstrass> AddAssign<&Self> for Projective<C> {
  fn add_assign(&mut self, p2: &Self) {
    *self = *self + p2;
  }
}

impl<C: ShortWeierstrass> Sub for Projective<C> {
  type Output = Self;
  fn sub(self, p2: Self) -> Self {
    self + -p2
  }
}
impl<C: ShortWeierstrass> Sub<&Self> for Projective<C> {
  type Output = Self;
  fn sub(self, p2: &Self) -> Self {
    self - *p2
  }
}
impl<C: ShortWeierstrass> SubAssign for Projective<C> {
  fn sub_assign(&mut self, p2: Self) {
    *self = *self - p2;
  }
}
impl<C: ShortWeierstrass> SubAssign<&Self> for Projective<C> {
  fn sub_assign(&mut self, p2: &Self) {
    *self = *self - p2;
  }
}

impl<C: ShortWeierstrass> Projective<C> {
  /// The additive identity (the point at infinity).
  ///
  /// This is internally represented with the projective coordinates `(0 : 1 : 0)`, as specified by
  /// "Complete addition formulas for prime order elliptic curves" by Joost Renes, Craig Costello,
  /// and Lejla Batina. When the 'RCB' formulae are not in use, the only guarantee made about the
  /// representation of its identity is its use of `z = 0`.
  pub const IDENTITY: Self =
    Projective { x: C::FieldElement::ZERO, y: C::FieldElement::ONE, z: C::FieldElement::ZERO };
  /// A generator of this elliptic curve's largest odd-prime-order subgroup.
  pub const GENERATOR: Self =
    Projective { x: C::GENERATOR.x, y: C::GENERATOR.y, z: C::FieldElement::ONE };

  // https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective.html#doubling-dbl-1998-cmo-2
  fn double_if_not_identity(&self) -> CtOption<Self> {
    let Self { x: X1, y: Y1, z: Z1 } = *self;

    let w = (C::A * Z1.square()) + {
      let X1X1 = X1.square();
      X1X1.double() + X1X1
    };
    let s = Y1 * Z1;
    let ss = s.square();
    let sss = s * ss;
    let R = Y1 * s;
    let B = X1 * R;
    let B4 = B.double().double();
    let h = w.square() - B4.double();
    let X3 = (h * s).double();
    let Y3 = w * (B4 - h) - R.square().double().double().double();
    let Z3 = sss.double().double().double();

    CtOption::new(Self { x: X3, y: Y3, z: Z3 }, !self.z.is_zero())
  }
}

impl<C: ShortWeierstrass> Sum for Projective<C> {
  fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
    let mut res = Self::IDENTITY;
    for item in iter {
      res += item;
    }
    res
  }
}

impl<'a, C: ShortWeierstrass> Sum<&'a Self> for Projective<C> {
  fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
    let mut res = Self::IDENTITY;
    for item in iter {
      res += item;
    }
    res
  }
}

impl<C: ShortWeierstrass<Scalar: PrimeFieldBits>, S: Borrow<C::Scalar>> Mul<S> for Projective<C> {
  type Output = Self;
  fn mul(self, scalar: S) -> Self {
    const TABLE_POW: u8 = 4;
    #[expect(clippy::as_conversions)]
    const TABLE_LEN: usize = 2usize.pow(TABLE_POW as u32);

    let mut table = [Self::IDENTITY; TABLE_LEN];
    table[1] = self;
    for i in 2 .. TABLE_LEN {
      table[i] = if (i % 2) == 0 { table[i / 2].double() } else { table[i - 1] + self };
    }

    let add_term = |bits: &usize, result: &mut _| {
      let mut term = table[0];
      for (j, candidate) in table[1 ..].iter().enumerate() {
        let j = j + 1;
        term = Self::conditional_select(&term, candidate, bits.ct_eq(&j));
      }
      match result {
        Some(result) => *result += term,
        None => *result = Some(term),
      }
    };

    let mut le_bits = scalar.borrow().to_le_bits();
    let be_bits = {
      let le_bits = le_bits.iter_mut();
      #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
      let used_bits = const {
        let bits_usize = C::Scalar::NUM_BITS as usize;
        assert!(C::Scalar::NUM_BITS == (bits_usize as u32));
        bits_usize
      };
      let unused_bits = le_bits.len() - used_bits;
      le_bits.rev().skip(unused_bits)
    };

    let mut result: Option<Self> = None;
    let mut bits = 0;
    let mut bit = 0;
    let mut accumulated = 0usize;
    for mut bit_ref in be_bits {
      if let Some(result) = &mut result {
        *result = result.double();
      }

      #[expect(clippy::inline_always)]
      #[inline(always)]
      fn usize_from_bool(bit_ref: &mut bool) -> usize {
        let bit_ref = black_box(bit_ref);
        let result = usize::from(*bit_ref);
        bit_ref.zeroize();
        result
      }
      bits <<= 1;
      bit = usize_from_bool(bit_ref.deref_mut());
      bits |= bit;
      accumulated += 1;

      if (accumulated % usize::from(TABLE_POW)) == 0 {
        add_term(&bits, &mut result);
        bits = 0;
      }
    }
    if (accumulated % usize::from(TABLE_POW)) != 0 {
      add_term(&bits, &mut result);
    }
    bits.zeroize();
    bit.zeroize();

    result.unwrap_or(Self::IDENTITY)
  }
}
impl<C: ShortWeierstrass<Scalar: PrimeFieldBits>, S: Borrow<C::Scalar>> MulAssign<S>
  for Projective<C>
{
  fn mul_assign(&mut self, scalar: S) {
    *self = *self * scalar.borrow();
  }
}
impl<C: ShortWeierstrass<Scalar: PrimeFieldBits>> Group for Projective<C> {
  type Scalar = C::Scalar;
  fn random(rng: impl RngCore) -> Self {
    Self::from(Affine::<C>::random(rng))
  }
  fn identity() -> Self {
    Self::IDENTITY
  }
  fn generator() -> Self {
    C::GENERATOR.into()
  }
  fn is_identity(&self) -> Choice {
    self.z.ct_eq(&C::FieldElement::ZERO)
  }
  fn double(&self) -> Self {
    self.double_if_not_identity().unwrap_or(Self::IDENTITY)
  }
}

impl<C: ShortWeierstrass> GroupEncoding for Projective<C> {
  type Repr = C::Repr;

  fn from_bytes(bytes: &C::Repr) -> CtOption<Self> {
    let identity = CtOption::new(Projective::IDENTITY, bytes.as_ref().ct_eq(C::IDENTITY.as_ref()));

    let result = identity.or_else(|| {
      let (x, odd_y) = C::decode_compressed(bytes);
      C::FieldElement::from_repr(x).and_then(|x| Affine::decompress(x, odd_y).map(Projective::from))
    });

    // Constrain points to the largest odd-prime-order subgroup
    result.and_then(|result| CtOption::new(result, !C::has_torsion_element(result)))
  }
  fn from_bytes_unchecked(bytes: &C::Repr) -> CtOption<Self> {
    Self::from_bytes(bytes)
  }

  fn to_bytes(&self) -> C::Repr {
    let affine_on_curve = Affine::try_from(self);
    let identity = affine_on_curve.is_none();

    let compressed_if_not_identity = {
      let affine_on_curve = affine_on_curve.unwrap_or(C::GENERATOR);
      let (x, y) = affine_on_curve.coordinates();
      C::encode_compressed(x, y.is_odd())
    };

    let mut res = C::Repr::default();
    {
      let res = res.as_mut();
      for (dst, (if_not_identity, if_identity)) in
        res.iter_mut().zip(compressed_if_not_identity.as_ref().iter().zip(C::IDENTITY.as_ref()))
      {
        *dst = <_>::conditional_select(if_not_identity, if_identity, identity);
      }
    }
    res
  }
}

/// We implement `PrimeGroup` due to constraining to the largest odd-prime-order subgroup
impl<C: ShortWeierstrass<Scalar: PrimeFieldBits>> PrimeGroup for Projective<C> {}

#[cfg(feature = "alloc")]
mod alloc {
  use ff::PrimeFieldBits;
  use crate::{ShortWeierstrass, Affine, Projective};

  impl<C: ShortWeierstrass<Scalar: PrimeFieldBits>> ec_divisors::DivisorCurve for Projective<C> {
    type FieldElement = C::FieldElement;

    fn a() -> C::FieldElement {
      C::A
    }
    fn b() -> C::FieldElement {
      C::B
    }

    fn to_xy(point: Self) -> Option<(C::FieldElement, C::FieldElement)> {
      Option::<Affine<C>>::from(Affine::try_from(&point)).map(Affine::<_>::coordinates)
    }
  }
}
