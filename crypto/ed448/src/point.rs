use core::{
  hint::black_box,
  borrow::Borrow as _,
  ops::{DerefMut as _, Add, Neg, Sub},
  iter::Sum,
};

use prime_field::{
  subtle::{Choice, ConstantTimeEq as _, ConditionallySelectable},
  zeroize::{Zeroize as _, DefaultIsZeroes},
  ff::{Field as _, PrimeFieldBits},
};

use crate::FieldElement;

/// A point on a twisted Edwards curve.
///
/// This is represented in Extended Twisted Edwards coordinates, as defined in
/// "Twisted Edwards Curves Revisited" by Huseyin Hisil, Kenneth Koon-Ho Wong, Gary Carter, and
/// Ed Dawson.
///
/// They correspond to the point `X = x / z, Y = y / z`, where `t = x * y / z`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Point {
  x: FieldElement,
  y: FieldElement,
  z: FieldElement,
  t: FieldElement,
}

impl Default for Point {
  fn default() -> Self {
    Point::IDENTITY
  }
}
impl DefaultIsZeroes for Point {}

impl ConditionallySelectable for Point {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    let Self { x, y, z, t } = a;
    Point {
      x: FieldElement::conditional_select(x, &b.x, choice),
      y: FieldElement::conditional_select(y, &b.y, choice),
      z: FieldElement::conditional_select(z, &b.z, choice),
      t: FieldElement::conditional_select(t, &b.t, choice),
    }
  }
}

impl Add for Point {
  type Output = Point;
  // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
  #[expect(non_snake_case)]
  fn add(self, other: Self) -> Self {
    let Self { x: X1, y: Y1, z: Z1, t: T1 } = self;
    let Self { x: X2, y: Y2, z: Z2, t: T2 } = other;

    let A = X1 * X2;
    let B = Y1 * Y2;
    let C = T1 * FieldElement::D * T2;
    let D = Z1 * Z2;
    let E = (X1 + Y1) * (X2 + Y2) - A - B;
    let F = D - C;
    let G = D + C;
    // `H = B-a*A`, except `a = 1` for Ed448
    let H = B - A;
    let X3 = E * F;
    let Y3 = G * H;
    let T3 = E * H;
    let Z3 = F * G;

    Self { x: X3, y: Y3, z: Z3, t: T3 }
  }
}

impl Neg for Point {
  type Output = Point;
  fn neg(self) -> Self {
    Point { x: -self.x, y: self.y, z: self.z, t: -self.t }
  }
}

impl Sub for Point {
  type Output = Point;
  #[expect(clippy::suspicious_arithmetic_impl)]
  fn sub(self, other: Self) -> Self {
    self + other.neg()
  }
}

impl Point {
  /// Instance a point with the specified `x, y, t` coordinates.
  ///
  /// # Safety
  ///
  /// The `x, y` coordinates MUST belong to a point on the curve, or represent the additive
  /// identity. `t` MUST equal `x * y`.
  pub(crate) const unsafe fn from_xyt(x: FieldElement, y: FieldElement, t: FieldElement) -> Self {
    Self { x, y, z: FieldElement::ONE, t }
  }

  pub(crate) fn xyzt(&self) -> (&FieldElement, &FieldElement, &FieldElement, &FieldElement) {
    let Self { x, y, z, t } = self;
    (x, y, z, t)
  }

  /// The additive identity.
  // SAFETY: This is the correct representation of the additive identity
  pub(crate) const IDENTITY: Self =
    unsafe { Self::from_xyt(FieldElement::ZERO, FieldElement::ONE, FieldElement::ZERO) };

  // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
  #[expect(non_snake_case)]
  pub(crate) fn double(self) -> Self {
    let Self { x: X1, y: Y1, z: Z1, t: _ } = self;

    let A = X1.square();
    let B = Y1.square();
    let C = Z1.square().double();
    // `D = a*A`, except `a = 1` for Ed448
    let D = A;
    let E = (X1 + Y1).square() - A - B;
    let G = D + B;
    let F = G - C;
    let H = D - B;
    let X3 = E * F;
    let Y3 = G * H;
    let T3 = E * H;
    let Z3 = F * G;

    Self { x: X3, y: Y3, z: Z3, t: T3 }
  }

  pub(crate) fn mul<S: PrimeFieldBits>(self, scalar: S) -> Self {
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
        Some(result) => {
          *result = *result + term;
        }
        None => {
          *result = Some(term);
        }
      }
      term.zeroize();
    };

    let mut result: Option<Self> = None;
    let mut bits = 0;
    let mut bit = 0;
    let mut accumulated = 0usize;
    for mut bit_ref in scalar.borrow().to_le_bits().iter_mut().rev() {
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
    bits.zeroize();
    bit.zeroize();

    result.unwrap_or(Self::IDENTITY)
  }
}

impl Sum<Point> for Point {
  fn sum<I: Iterator<Item = Point>>(iter: I) -> Point {
    let mut result = None;
    for item in iter {
      match &mut result {
        Some(result) => *result = *result + item,
        None => result = Some(item),
      }
    }
    result.unwrap_or(Point::IDENTITY)
  }
}
