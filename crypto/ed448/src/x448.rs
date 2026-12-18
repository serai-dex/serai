//! The `x448` key exchange.
//!
//! This implements `x448` as specified by [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html),
//! except as otherwise noted.

use prime_field::{
  subtle::{Choice, ConditionallySelectable as _},
  zeroize::{Zeroize as _, ZeroizeOnDrop},
  rand_core::{RngCore, CryptoRng},
  ff::{Field as _, PrimeField},
};

type Scalar = <crate::Decaf448 as ciphersuite::group::Group>::Scalar;
use crate::field_element::{FieldElement, FieldElement_from_uniform_slice};

/// An `x448` public key.
#[derive(Clone, Copy)]
pub struct PublicKey(<FieldElement as PrimeField>::Repr);

impl PublicKey {
  /// Decode a public key from its byte representation.
  pub fn from_bytes(bytes: <FieldElement as PrimeField>::Repr) -> Self {
    Self(bytes)
  }

  /// Encode a public key to its byte representation.
  pub fn to_bytes(&self) -> <FieldElement as PrimeField>::Repr {
    self.0
  }
}

/// An `x448` private key.
#[derive(Clone)]
pub struct PrivateKey(<Scalar as PrimeField>::Repr);

impl Drop for PrivateKey {
  fn drop(&mut self) {
    let Self(repr) = self;
    repr.as_mut().zeroize();
  }
}
impl ZeroizeOnDrop for PrivateKey {}

impl PrivateKey {
  /// Decode a private key from its byte representation.
  ///
  /// The resulting private key is still stored by its byte representation. The specified scalar
  /// decoding algorithm is not applied at this time.
  pub fn from_bytes(bytes: <Scalar as PrimeField>::Repr) -> Self {
    Self(bytes)
  }

  /// Generate a random private key.
  pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
    let mut bytes = <Scalar as PrimeField>::Repr::default();
    rng.fill_bytes(bytes.as_mut());
    Self::from_bytes(bytes)
  }

  /// Encode a private key to its byte representation.
  pub fn to_bytes(&self) -> <Scalar as PrimeField>::Repr {
    self.0
  }

  /// Obtain the public key for this private key.
  pub fn public_key(&self) -> PublicKey {
    let generator = PublicKey({
      let mut generator = <FieldElement as PrimeField>::Repr::default();
      generator.as_mut()[0] = 5;
      generator
    });
    PublicKey(generator * self)
  }
}

impl<'a> core::ops::Mul<&'a PrivateKey> for PublicKey {
  type Output = <FieldElement as PrimeField>::Repr;
  #[allow(non_snake_case)]
  fn mul(self, private_key: &'a PrivateKey) -> Self::Output {
    let u = FieldElement_from_uniform_slice(self.0.as_ref());
    let PrivateKey(k) = private_key;
    let k = k.as_ref();

    let x_1 = u;
    let mut x_2 = FieldElement::ONE;
    let mut z_2 = FieldElement::ZERO;
    let mut x_3 = u;
    let mut z_3 = FieldElement::ONE;
    let mut swap;

    /*
      This is the specified loop, yet unrolled for the known bits from scalar decoding.
      - Bit 447 is set
      - Bit 1 is not set
      - Bit 0 is not set

      This unrolling also effects our implementation of the scalar decoding algorithm, as it wasn't
      decoded within `PrivateKey::from_bytes`, to ensure
      `PrivateKey::to_bytes(PrivateKey::from_bytes(bytes)) == bytes`.
    */
    #[expect(clippy::inline_always)]
    #[inline(always)]
    fn body(
      x_1: FieldElement,
      x_2: &mut FieldElement,
      x_3: &mut FieldElement,
      z_2: &mut FieldElement,
      z_3: &mut FieldElement,
    ) {
      let A = (*x_2) + (*z_2);
      let AA = A.square();
      let B = (*x_2) - (*z_2);
      let BB = B.square();
      let E = AA - BB;
      let C = (*x_3) + (*z_3);
      let D = (*x_3) - (*z_3);
      let DA = D * A;
      let CB = C * B;
      *x_3 = (DA + CB).square();
      *z_3 = x_1 * (DA - CB).square();
      *x_2 = AA * BB;
      // `a24 = -FieldElement::D`
      *z_2 = E * (AA - (FieldElement::D * E));
    }
    {
      core::mem::swap(&mut x_2, &mut x_3);
      core::mem::swap(&mut z_2, &mut z_3);
      swap = Choice::from(1u8);

      body(x_1, &mut x_2, &mut x_3, &mut z_2, &mut z_3);
    }
    for t in (2 .. 447).rev() {
      let k_t = (k[t / 8] >> (t % 8)) & 1;
      swap ^= Choice::from(k_t);
      <_>::conditional_swap(&mut x_2, &mut x_3, swap);
      <_>::conditional_swap(&mut z_2, &mut z_3, swap);
      swap = Choice::from(k_t);

      body(x_1, &mut x_2, &mut x_3, &mut z_2, &mut z_3);
    }
    // Because the last two bits are known to not be set, the loop body massively simplifies
    <_>::conditional_swap(&mut x_2, &mut x_3, swap);
    <_>::conditional_swap(&mut z_2, &mut z_3, swap);
    for _ in 0 .. 2 {
      let A = x_2 + z_2;
      let AA = A.square();
      let B = x_2 - z_2;
      let BB = B.square();
      let E = AA - BB;
      x_2 = AA * BB;
      // `a24 = -FieldElement::D`
      z_2 = E * (AA - (FieldElement::D * E));
    }

    // `swap` is known to be `0` due to the last two bits being cleared
    /*
    <_>::conditional_swap(&mut x_2, &mut x_3, swap);
    <_>::conditional_swap(&mut z_2, &mut z_3, swap);
    */

    // Per Fermat's little Theorem, `z_2.pow(p - 2)` is the multiplicative inverse of `z_2 mod p`
    let z_pow_neg_2 = z_2.invert().unwrap_or(FieldElement::ZERO);
    (x_2 * z_pow_neg_2).to_repr()
  }
}

#[test]
fn vector1() {
  for (private_key_hex, public_key_hex, shared_secret) in [
    (
      concat!(
        "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121",
        "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"
      ),
      concat!(
        "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9",
        "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"
      ),
      concat!(
        "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f",
        "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"
      ),
    ),
    (
      concat!(
        "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5",
        "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f"
      ),
      concat!(
        "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b",
        "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db"
      ),
      concat!(
        "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7",
        "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d"
      ),
    ),
  ] {
    let mut private_key = <Scalar as PrimeField>::Repr::default();
    private_key.as_mut().copy_from_slice(&hex::decode(private_key_hex).unwrap());
    let private_key = PrivateKey::from_bytes(private_key);

    let mut public_key = <FieldElement as PrimeField>::Repr::default();
    public_key.as_mut().copy_from_slice(&hex::decode(public_key_hex).unwrap());
    let public_key = PublicKey::from_bytes(public_key);

    assert_eq!(hex::encode(public_key * &private_key), shared_secret);
  }
}

#[test]
fn vector2() {
  let vector = hex::decode(concat!(
    "05000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000"
  ))
  .unwrap();

  let mut private_key = <Scalar as PrimeField>::Repr::default();
  private_key.as_mut().copy_from_slice(&vector);
  let private_key = PrivateKey::from_bytes(private_key);

  let mut public_key = <FieldElement as PrimeField>::Repr::default();
  public_key.as_mut().copy_from_slice(&vector);
  let public_key = PublicKey::from_bytes(public_key);

  for (rounds, vector) in [
    (
      1,
      concat!(
        "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a",
        "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"
      ),
    ),
    (
      1_000,
      concat!(
        "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4",
        "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
      ),
    ),
    (
      1_000_000,
      concat!(
        "077f453681caca3693198420bbe515cae0002472519b3e67661a7e89",
        "cab94695c8f4bcd66e61b9b9c946da8d524de3d69bd9d9d66b997e37"
      ),
    ),
  ] {
    let mut private_key = private_key.clone();
    let mut public_key = public_key;
    let mut result = <FieldElement as PrimeField>::Repr::default();
    for _ in 0 .. rounds {
      result = public_key * &private_key;

      public_key = {
        let mut public_key = <FieldElement as PrimeField>::Repr::default();
        public_key.as_mut().copy_from_slice(private_key.to_bytes().as_ref());
        PublicKey::from_bytes(public_key)
      };

      private_key = {
        let mut private_key = <Scalar as PrimeField>::Repr::default();
        private_key.as_mut().copy_from_slice(result.as_ref());
        PrivateKey::from_bytes(private_key)
      };
    }
    assert_eq!(hex::encode(result), vector);
  }
}

#[test]
fn ecdh_vector() {
  let mut alice_private_key = <Scalar as PrimeField>::Repr::default();
  alice_private_key.as_mut().copy_from_slice(
    &hex::decode(concat!(
      "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d",
      "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"
    ))
    .unwrap(),
  );
  let alice_private_key = PrivateKey::from_bytes(alice_private_key);

  let alice_public_key = alice_private_key.public_key();
  assert_eq!(
    hex::encode(alice_public_key.to_bytes()),
    concat!(
      "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c",
      "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
    )
  );

  let mut bob_private_key = <Scalar as PrimeField>::Repr::default();
  bob_private_key.as_mut().copy_from_slice(
    &hex::decode(concat!(
      "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d",
      "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
    ))
    .unwrap(),
  );
  let bob_private_key = PrivateKey::from_bytes(bob_private_key);

  let bob_public_key = bob_private_key.public_key();
  assert_eq!(
    hex::encode(bob_public_key.to_bytes()),
    concat!(
      "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430",
      "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
    )
  );

  let shared_secret = concat!(
    "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b",
    "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
  );

  assert_eq!(hex::encode(bob_public_key * &alice_private_key), shared_secret);
  assert_eq!(hex::encode(alice_public_key * &bob_private_key), shared_secret);
}
