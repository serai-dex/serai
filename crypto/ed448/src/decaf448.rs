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
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
  ),
  "02",
  false,
);

impl ciphersuite::group::ff::FromUniformBytes<112> for Scalar {
  fn from_uniform_bytes(bytes: &[u8; 112]) -> Self {
    Scalar_from_uniform_slice(bytes)
  }
}

const G_X: FieldElement = crate::const_fe_from_hex(concat!(
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "55555555555555555555555555555555555555555555555555555555",
));
const G_Y: FieldElement = crate::const_fe_from_hex(concat!(
  "12796c1532041525945f322e414d434467cfd5c57c9a9af2473b2775",
  "8c921c4828b277ca5f2891fc4f3d79afdf29a64c72fb28b59c16fa51",
));
const G_T: FieldElement = crate::const_fe_from_hex(concat!(
  "02e4ee280a209e7a0efb4fee74643a5e1d2cd29b227492d2a55044ba",
  "3a2ca77bd9e8355c2d4da71d469daa123a98709dceba743364846d69",
));

/// A point on the Decaf448 elliptic curve.
///
/// This implements Decaf448 as specified by
/// [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496.html).
#[derive(Clone, Copy, Debug, Zeroize)]
pub struct Point(UPoint);

impl ConstantTimeEq for Point {
  // https://www.rfc-editor.org/rfc/rfc9496.html#name-equals-2
  fn ct_eq(&self, other: &Self) -> Choice {
    let (x1, y1, _z, _t) = self.0.xyzt();
    let x1 = *x1;
    let y1 = *y1;
    let (x2, y2, _z, _t) = other.0.xyzt();
    let x2 = *x2;
    let y2 = *y2;
    (x1 * y2).ct_eq(&(y1 * x2))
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
      let repr = FieldElement::random(&mut rng).to_repr();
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
    self.ct_eq(&Self::IDENTITY)
  }
  fn double(&self) -> Self {
    Self(self.0.double())
  }
}

fn ct_abs(f: FieldElement) -> FieldElement {
  <_>::conditional_select(&f, &-f, f.is_odd())
}
fn sqrt_ratio_m1_u1(v: FieldElement) -> CtOption<FieldElement> {
  let r = v.pow(FieldElement::MINUS_THREE_DIV_FOUR);
  let was_square = (v * r.square()).ct_eq(&FieldElement::ONE);
  CtOption::new(ct_abs(r), was_square)
}

impl GroupEncoding for Point {
  type Repr = <FieldElement as PrimeField>::Repr;

  fn from_bytes(repr: &Self::Repr) -> CtOption<Self> {
    FieldElement::from_repr(*repr).and_then(|s| {
      CtOption::new(s, !s.is_odd()).and_then(|s| {
        let ss = s.square();
        let u1 = FieldElement::ONE + ss;
        let u1s = u1.square();
        let u2 = u1s - (FieldElement::FOUR_D * ss);

        sqrt_ratio_m1_u1(u2 * u1s).map(|inv_sqrt| {
          let u3 = ct_abs(s.double() * inv_sqrt * u1 * FieldElement::SQRT_MINUS_D);

          let x = u3 * inv_sqrt * u2 * FieldElement::INV_SQRT_MINUS_D;
          let y = (FieldElement::ONE - ss) * inv_sqrt * u1;
          let t = x * y;

          /*
            SAFETY: If decoding succeeds, this is an on-curve point within the defined
            odd-prime-order subgroup.

            If the choice of `s` is invalid, `CtOption::and_then` will have set
            `s = Default::default() = 0`. This will cause the following behavior to be identical to
            if we were decoding the point represented by `0`, which is the additive identity, and
            safe for [`UPoint::from_xyt`].

            If the inverse square root failed to be calculated, `CtOption::map` will have set
            `inv_sqrt = Default::default() = 0`. This will cause `(x, y, t) = (0, 0, 0)`. We
            correct this by setting `y = 1` (and therefore setting this point to the additive
            identity, as represented by `(0, 1, 0)`).
          */
          let y = <_>::conditional_select(&y, &FieldElement::ONE, inv_sqrt.is_zero());
          Self(unsafe { UPoint::from_xyt(x, y, t) })
        })
      })
    })
  }
  fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
    Point::from_bytes(bytes)
  }

  fn to_bytes(&self) -> Self::Repr {
    let (x, _y, z, t) = self.0.xyzt();
    let x = *x;
    let z = *z;

    let u1 = (x + t) * (x - t);
    let inv_sqrt =
      sqrt_ratio_m1_u1(u1 * (FieldElement::ONE_MINUS_D) * x.square()).unwrap_or(FieldElement::ZERO);
    let ratio = ct_abs(inv_sqrt * u1 * FieldElement::SQRT_MINUS_D);
    let u2 = (FieldElement::INV_SQRT_MINUS_D * ratio * z) - t;
    let s = ct_abs(FieldElement::ONE_MINUS_D * inv_sqrt * x * u2);

    s.to_repr()
  }
}

impl PrimeGroup for Point {}

impl ciphersuite::Id for Point {
  const ID: &[u8] = b"decaf448";
}
impl ciphersuite::WithPreferredHash for Point {
  type H = crate::Shake256Fixed<shake::digest::typenum::U112>;
}
impl ciphersuite::GroupCanonicalEncoding for Point {
  fn from_canonical_bytes(bytes: &<Self::G as GroupEncoding>::Repr) -> CtOption<Self::G> {
    Self::G::from_bytes(bytes)
  }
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
fn generator_multiples() {
  let mut generator = Point::identity();
  // https://www.rfc-editor.org/rfc/rfc9496.html#name-multiples-of-the-generator-2
  for vector in [
    concat!(
      "00000000000000000000000000000000000000000000000000000000",
      "00000000000000000000000000000000000000000000000000000000"
    ),
    concat!(
      "66666666666666666666666666666666666666666666666666666666",
      "33333333333333333333333333333333333333333333333333333333"
    ),
    concat!(
      "c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514a",
      "c816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75"
    ),
    concat!(
      "a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7",
      "f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc"
    ),
    concat!(
      "b46f1836aa287c0a5a5653f0ec5ef9e903f436e21c1570c29ad9e5f5",
      "96da97eeaf17150ae30bcb3174d04bc2d712c8c7789d7cb4fda138f4"
    ),
    concat!(
      "1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a",
      "20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e"
    ),
    concat!(
      "86ff0182d40f7f9edb7862515821bd67bfd6165a3c44de95d7df79b8",
      "779ccf6460e3c68b70c16aaa280f2d7b3f22d745b97a89906cfc476c"
    ),
    concat!(
      "502bcb6842eb06f0e49032bae87c554c031d6d4d2d7694efbf9c468d",
      "48220c50f8ca28843364d70cee92d6fe246e61448f9db9808b3b2408"
    ),
    concat!(
      "0c9810f1e2ebd389caa789374d78007974ef4d17227316f40e578b33",
      "6827da3f6b482a4794eb6a3975b971b5e1388f52e91ea2f1bcb0f912"
    ),
    concat!(
      "20d41d85a18d5657a29640321563bbd04c2ffbd0a37a7ba43a4f7d26",
      "3ce26faf4e1f74f9f4b590c69229ae571fe37fa639b5b8eb48bd9a55"
    ),
    concat!(
      "e6b4b8f408c7010d0601e7eda0c309a1a42720d6d06b5759fdc4e1ef",
      "e22d076d6c44d42f508d67be462914d28b8edce32e7094305164af17"
    ),
    concat!(
      "be88bbb86c59c13d8e9d09ab98105f69c2d1dd134dbcd3b0863658f5",
      "3159db64c0e139d180f3c89b8296d0ae324419c06fa87fc7daaf34c1"
    ),
    concat!(
      "a456f9369769e8f08902124a0314c7a06537a06e32411f4f93415950",
      "a17badfa7442b6217434a3a05ef45be5f10bd7b2ef8ea00c431edec5"
    ),
    concat!(
      "186e452c4466aa4383b4c00210d52e7922dbf9771e8b47e229a9b7b7",
      "3c8d10fd7ef0b6e41530f91f24a3ed9ab71fa38b98b2fe4746d51d68"
    ),
    concat!(
      "4ae7fdcae9453f195a8ead5cbe1a7b9699673b52c40ab27927464887",
      "be53237f7f3a21b938d40d0ec9e15b1d5130b13ffed81373a53e2b43"
    ),
    concat!(
      "841981c3bfeec3f60cfeca75d9d8dc17f46cf0106f2422b59aec580a",
      "58f342272e3a5e575a055ddb051390c54c24c6ecb1e0aceb075f6056"
    ),
  ] {
    assert_eq!(hex::encode(generator.to_bytes().as_ref()), vector);
    generator += Point::generator();
  }
}

#[test]
fn invalid_encodings() {
  // https://www.rfc-editor.org/rfc/rfc9496.html#name-invalid-encodings-2
  for vector in [
    concat!(
      "8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099e",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ),
    concat!(
      "86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ),
    concat!(
      "866d54bd4c4ff41a55d4eefdbeca73cbd653c7bd3135b383708ec0bd",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ),
    concat!(
      "4a380ccdab9c86364a89e77a464d64f9157538cfdfa686adc0d5ece4",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ),
    concat!(
      "f22d9d4c945dd44d11e0b1d3d3d358d959b4844d83b08c44e659d79f",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ),
    concat!(
      "8cdffc681aa99e9c818c8ef4c3808b58e86acdef1ab68c8477af185b",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ),
    concat!(
      "0e1c12ac7b5920effbd044e897c57634e2d05b5c27f8fa3df8a086a1",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ),
    concat!(
      "15141bd2121837ef71a0016bd11be757507221c26542244f23806f3f",
      "d3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795"
    ),
    concat!(
      "455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6",
      "cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93"
    ),
    concat!(
      "810b1d8e8bf3a9c023294bbfd3d905a97531709bdc0f42390feedd70",
      "10f77e98686d400c9c86ed250ceecd9de0a18888ffecda0f4ea1c60d"
    ),
    concat!(
      "d3af9cc41be0e5de83c0c6273bedcb9351970110044a9a41c7b9b226",
      "7cdb9d7bf4dc9c2fdb8bed32878184604f1d9944305a8df4274ce301"
    ),
    concat!(
      "9312bcab09009e4330ff89c4bc1e9e000d863efc3c863d3b6c507a40",
      "fd2cdefde1bf0892b4b5ed9780b91ed1398fb4a7344c605aa5efda74"
    ),
    concat!(
      "53d11bce9e62a29d63ed82ae93761bdd76e38c21e2822d6ebee5eb1c",
      "5b8a03eaf9df749e2490eda9d8ac27d1f71150de93668074d18d1c3a"
    ),
    concat!(
      "697c1aed3cd8858515d4be8ac158b229fe184d79cb2b06e49210a6f3",
      "a7cd537bcd9bd390d96c4ab6a4406da5d93640726285370cfa95df80"
    ),
    concat!(
      "58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686f",
      "d0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0"
    ),
    concat!(
      "8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e4",
      "40dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1"
    ),
    concat!(
      "982c0ec7f43d9f97c0a74b36db0abd9ca6bfb98123a90782787242c8",
      "a523cdc76df14a910d54471127e7662a1059201f902940cd39d57af5"
    ),
    concat!(
      "baa9ab82d07ca282b968a911a6c3728d74bf2fe258901925787f03ee",
      "4be7e3cb6684fd1bcfe5071a9a974ad249a4aaa8ca81264216c68574"
    ),
    concat!(
      "2ed9ffe2ded67a372b181ac524996402c42970629db03f5e8636cbaf",
      "6074b523d154a7a8c4472c4c353ab88cd6fec7da7780834cc5bd5242"
    ),
    concat!(
      "f063769e4241e76d815800e4933a3a144327a30ec40758ad3723a788",
      "388399f7b3f5d45b6351eb8eddefda7d5bff4ee920d338a8b89d8b63"
    ),
    concat!(
      "5a0104f1f55d152ceb68bc138182499891d90ee8f09b40038ccc1e07",
      "cb621fd462f781d045732a4f0bda73f0b2acf94355424ff0388d4b9c"
    ),
  ] {
    let bytes = hex::decode(vector).unwrap();
    let mut repr = <Point as GroupEncoding>::Repr::default();
    repr.as_mut().copy_from_slice(&bytes);
    assert!(Option::<Point>::from(Point::from_bytes(&repr)).is_none());
  }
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
