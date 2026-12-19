use core::{
  ops::{Add, AddAssign, Neg, Sub, SubAssign, Mul, MulAssign},
  iter::Sum,
};

use prime_field::{
  subtle::{Choice, CtOption, ConstantTimeEq, ConditionallySelectable},
  zeroize::Zeroize,
  rand_core::RngCore,
};

use ciphersuite::group::{
  ff::{Field as _, PrimeField},
  Group, GroupEncoding,
  prime::PrimeGroup,
};

use crate::{FieldElement, point::Point as UPoint};

prime_field::odd_prime_field!(
  Scalar,
  concat!(
    "00",
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
  ),
  "02",
  false,
);

impl ciphersuite::group::ff::FromUniformBytes<114> for Scalar {
  fn from_uniform_bytes(bytes: &[u8; 114]) -> Self {
    Scalar_from_uniform_slice(bytes)
  }
}

const G_X: FieldElement = crate::const_fe_from_hex(concat!(
  "5ec00cc72ba826268e93008be1803b431165b62af71aae1264a4d3a3",
  "24e36dea67170f477065149eda36bf22a6151d22ed0ded6bc670194f",
));
const G_Y: FieldElement = crate::const_fe_from_hex(concat!(
  "14fa30f25b790898adc8d74e2c13bdfdc4397ce61cffd33ad7c2a005",
  "1e9c78874098a36c7373ea4b62c7c9563720768824bcb66e71463f69",
));
const G_T: FieldElement = crate::const_fe_from_hex(concat!(
  "f395af824e6206eb1d2d66857da08ff7a17db2b590de79f1586d35e2",
  "6716d760d251843f186a05c5c9918d502d9dc3ce6c1c22ee8ab55ec7",
));

/// A point on the Ed448 elliptic curve.
#[derive(Clone, Copy, Debug, Zeroize)]
pub struct Point(UPoint);

impl ConstantTimeEq for Point {
  fn ct_eq(&self, other: &Self) -> Choice {
    let (x1, y1, z1, _t) = self.0.xyzt();
    let x1 = *x1;
    let y1 = *y1;
    let (x2, y2, z2, _t) = other.0.xyzt();
    let x2 = *x2;
    let y2 = *y2;
    (x1 * z2).ct_eq(&(x2 * z1)) & (y1 * z2).ct_eq(&(y2 * z1))
  }
}
impl PartialEq for Point {
  fn eq(&self, other: &Point) -> bool {
    self.ct_eq(other).into()
  }
}
impl Eq for Point {}

impl ConditionallySelectable for Point {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self(UPoint::conditional_select(&a.0, &b.0, choice))
  }
}

impl Add for Point {
  type Output = Point;
  fn add(self, other: Self) -> Self {
    Self(self.0 + other.0)
  }
}
impl AddAssign for Point {
  fn add_assign(&mut self, other: Point) {
    *self = *self + other;
  }
}
impl Add<&Point> for Point {
  type Output = Point;
  fn add(self, other: &Point) -> Point {
    self + *other
  }
}
impl AddAssign<&Point> for Point {
  fn add_assign(&mut self, other: &Point) {
    *self += *other;
  }
}

impl Neg for Point {
  type Output = Point;
  fn neg(self) -> Self {
    Self(-self.0)
  }
}

impl Sub for Point {
  type Output = Point;
  fn sub(self, other: Self) -> Self {
    Self(self.0 - other.0)
  }
}
impl SubAssign for Point {
  fn sub_assign(&mut self, other: Point) {
    *self = *self - other;
  }
}
impl Sub<&Point> for Point {
  type Output = Point;
  fn sub(self, other: &Point) -> Point {
    self - *other
  }
}
impl SubAssign<&Point> for Point {
  fn sub_assign(&mut self, other: &Point) {
    *self -= *other;
  }
}

impl Mul<Scalar> for Point {
  type Output = Point;
  fn mul(self, scalar: Scalar) -> Point {
    Self(self.0.mul(scalar))
  }
}
impl MulAssign<Scalar> for Point {
  fn mul_assign(&mut self, other: Scalar) {
    *self = *self * other;
  }
}
impl Mul<&Scalar> for Point {
  type Output = Point;
  fn mul(self, other: &Scalar) -> Point {
    self * *other
  }
}
impl MulAssign<&Scalar> for Point {
  fn mul_assign(&mut self, other: &Scalar) {
    *self *= *other;
  }
}

impl Sum<Point> for Point {
  fn sum<I: Iterator<Item = Point>>(iter: I) -> Point {
    Point(iter.map(|point| point.0).sum::<UPoint>())
  }
}
impl<'a> Sum<&'a Point> for Point {
  fn sum<I: Iterator<Item = &'a Point>>(iter: I) -> Point {
    Point::sum(iter.copied())
  }
}

impl Point {
  const IDENTITY: Self = Self(UPoint::IDENTITY);

  // SAFETY: `G_X, G_Y` represent an on-curve  point and `G_T` is their product.
  // We have a test asserting this.
  const GENERATOR: Point = Self(unsafe { UPoint::from_xyt(G_X, G_Y, G_T) });
}

impl Group for Point {
  type Scalar = Scalar;
  /// This runs in time variable to the amount of random samples which occur before finding a valid
  /// point.
  fn random(mut rng: impl RngCore) -> Self {
    loop {
      let field_element = FieldElement::random(&mut rng).to_repr();

      let mut repr = <Point as GroupEncoding>::Repr::default();
      repr.as_mut()[.. 56].copy_from_slice(field_element.as_ref());
      repr.as_mut()[56] = u8::try_from(rng.next_u32() % 2).unwrap() << 7;

      let Some(point) = Option::<Self>::from(Self::from_bytes(&repr)) else { continue };
      if !bool::from(point.is_identity()) {
        return point;
      }
    }
  }
  fn identity() -> Self {
    Self::IDENTITY
  }
  fn generator() -> Self {
    Point::GENERATOR
  }
  fn is_identity(&self) -> Choice {
    let (x, y, z, _t) = self.0.xyzt();
    x.is_zero() & y.ct_eq(z)
  }
  fn double(&self) -> Self {
    Self(self.0.double())
  }
}

/// Recover one of the two candidates for the corresponding `x` coordinate.
///
/// This is specified by <https://www.rfc-editor.org/rfc/rfc8032.html#section-5.2.3>.
fn recover_x(y: FieldElement) -> CtOption<FieldElement> {
  let y2 = y.square();
  let u = y2 - FieldElement::ONE;
  let v = (FieldElement::D * y2) - FieldElement::ONE;

  let u2 = u.square();
  let u3 = u2 * u;
  let u5 = u3 * u2;

  let v2 = v.square();
  let v3 = v2 * v;

  let x = u3 * v * (u5 * v3).pow(FieldElement::MINUS_THREE_DIV_FOUR);
  CtOption::new(x, (v * x.square()).ct_eq(&u))
}

fn is_torsion_free(point: UPoint) -> Choice {
  let possibly_identity = point.mul(-Scalar::ONE) + point;
  let (x, y, z, _t) = possibly_identity.xyzt();
  x.is_zero() & y.ct_eq(z)
}

impl GroupEncoding for Point {
  type Repr = <Scalar as PrimeField>::Repr;

  fn from_bytes(repr: &Self::Repr) -> CtOption<Self> {
    let sign_byte = repr.as_ref()[56];
    let sign = Choice::from(sign_byte >> 7);
    let canonical_sign = (sign.unwrap_u8() << 7).ct_eq(&sign_byte);

    let mut y = <FieldElement as PrimeField>::Repr::default();
    y.as_mut().copy_from_slice(&repr.as_ref()[.. 56]);
    FieldElement::from_repr(y).and_then(|y| {
      let x = recover_x(y);
      let x_is_valid = x.is_some();
      x.and_then(|mut x| {
        x = <_>::conditional_select(&x, &-x, !x.is_odd().ct_eq(&sign));
        /*
          SAFETY:

          If decoding the `y` coordinate failed, `CtOption::and_then` passed
          `y = Default::default() = 0`. `(1, 0)` is an on-curve point, therefore valid for
          `UPoint::from_xyt`, as we assert in a test.

          If recovery of the `x` coordinate failed, `CtOption::and_then` passed
          `x = Default::default() = 0`. In that case, we set `y = 1`, causing this to represent the
          additive identity, which is an acceptable value for `UPoint::from_xyt`.
        */
        let y = <_>::conditional_select(&y, &FieldElement::ONE, !x_is_valid);
        let t = x * y;
        let point = unsafe { UPoint::from_xyt(x, y, t) };

        let negative_zero = x.is_zero() & sign;
        let is_torsion_free = is_torsion_free(point);
        CtOption::new(point, canonical_sign & (!negative_zero) & is_torsion_free).map(Self)
      })
    })
  }
  fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
    Point::from_bytes(bytes)
  }

  fn to_bytes(&self) -> Self::Repr {
    let (x, y, z, _t) = self.0.xyzt();
    let z = z.invert().unwrap();
    let x = (*x) * z;
    let y = (*y) * z;

    let mut result = Self::Repr::default();
    result.as_mut()[.. 56].copy_from_slice(y.to_repr().as_ref());
    result.as_mut()[56] = x.is_odd().unwrap_u8() << 7;
    result
  }
}

impl PrimeGroup for Point {}

impl ciphersuite::Id for Point {
  const ID: &[u8] = b"ed448";
}
impl ciphersuite::WithPreferredHash for Point {
  type H = crate::Shake256Fixed<shake::digest::typenum::U114>;
}
impl ciphersuite::GroupCanonicalEncoding for Point {
  fn from_canonical_bytes(bytes: &<Self::G as GroupEncoding>::Repr) -> CtOption<Self::G> {
    Self::G::from_bytes(bytes)
  }
}

#[cfg(test)]
fn is_identity_test(point: UPoint) -> Choice {
  let (x, y, z, _t) = point.xyzt();
  let x = *x;
  let y = *y;
  let z = z.invert().unwrap();
  (x * z).is_zero() & (y * z).ct_eq(&FieldElement::ONE)
}

#[test]
fn generator() {
  assert_eq!(
    G_X.square() + G_Y.square(),
    FieldElement::ONE + (FieldElement::D * G_X.square() * G_Y.square())
  );
  assert_eq!(G_X * G_Y, G_T);

  let (x, y, z, t) = Point::GENERATOR.0.xyzt();
  assert_eq!(*x, G_X);
  assert_eq!(*y, G_Y);
  assert_eq!(*z, FieldElement::ONE);
  assert_eq!(*t, G_T);
}

#[test]
fn order_2() {
  let x = FieldElement::ZERO;
  let y = crate::const_fe_from_hex(concat!(
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  ));
  let point = unsafe { UPoint::from_xyt(x, y, x * y) };
  assert!(bool::from(!is_identity_test(point)));
  assert!(bool::from(!is_identity_test(-point)));
  assert!(bool::from(is_identity_test(point + point)));
  assert!(bool::from(!is_torsion_free(point)));

  let mut repr = <Point as GroupEncoding>::Repr::default();
  repr.as_mut()[.. 56].copy_from_slice(y.to_repr().as_ref());
  assert!(Option::<Point>::from(Point::from_bytes(&repr)).is_none());
}

#[test]
fn y_0_is_on_curve() {
  assert!(Option::<FieldElement>::from(recover_x(FieldElement::ZERO)).is_some());
}

#[test]
fn originally_proposed_generator() {
  // This is the originally proposed generator for Ed448, replaced due to having torsion
  let y = crate::const_fe_from_hex(concat!(
    "12796c1532041525945f322e414d434467cfd5c57c9a9af2473b2775",
    "8c921c4828b277ca5f2891fc4f3d79afdf29a64c72fb28b59c16fa51"
  ));
  let x = recover_x(y).unwrap();
  let x = <_>::conditional_select(&-x, &x, x.is_odd());
  let point = unsafe { UPoint::from_xyt(x, y, x * y) };
  assert!(bool::from(!is_identity_test(point)));
  assert!(bool::from(!is_torsion_free(point)));

  let mut repr = <Point as GroupEncoding>::Repr::default();
  repr.as_mut()[.. 56].copy_from_slice(y.to_repr().as_ref());
  assert!(Option::<Point>::from(Point::from_bytes(&repr)).is_none());
  repr.as_mut()[56] = 1u8 << 7;
  assert!(Option::<Point>::from(Point::from_bytes(&repr)).is_none());
}

#[test]
fn test_group() {
  ff_group_tests::group::test_prime_group_bits::<_, Point>(&mut rand_core::OsRng);
}

// Checks random won't infinitely loop
#[test]
fn random() {
  Point::random(&mut rand_core::OsRng);
}
