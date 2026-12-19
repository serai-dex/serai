//! The `x448` key exchange.
//!
//! This implements `x448` as specified by [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html),
//! except as otherwise noted.

use prime_field::{
  subtle::{Choice, ConstantTimeEq as _, ConditionallySelectable as _},
  zeroize::{Zeroize as _, ZeroizeOnDrop},
  rand_core::{RngCore, CryptoRng},
  ff::{Field as _, PrimeField},
};

type Scalar = <crate::Decaf448 as ciphersuite::group::Group>::Scalar;
use crate::field_element::{FieldElement, FieldElement_from_uniform_slice};

use crate::elligator2;
use crate::montgomery;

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

impl PublicKey {
  /// Decode a public key from bytes indistinguishable from random.
  ///
  /// This method of decoding public keys was not specified by RFC 7748.
  ///
  /// This applies the Elligator 2 map, as described in
  /// [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html), to each field element to obtain two
  /// points on the curve. The resulting x448 public key is:
  /// - The `u`-coordinate of the summed points, if they had distinct `u` coordinates
  /// - The shared `u`-coordinate of their doublings, if they had the same `u, v` coordinates and
  ///   doubling wasn't exceptional
  /// - The encoding of zero otherwise
  pub fn from_uniform_bytes(bytes: [<FieldElement as PrimeField>::Repr; 2]) -> Self {
    let sum = montgomery::add(elligator2::map(bytes[0]), elligator2::map(bytes[1]));
    Self(sum.unwrap_or(FieldElement::ZERO).to_repr())
  }

  /// Calculate a `(u, v)` coordinate pair describing a point whose odd-prime-order subgroup term
  /// has a `u` coordinate equivalent to this public key.
  ///
  /// This returns `None` in variable time if the public key is not on the curve or if it's noticed
  /// to have small order. [`PrivateKey::public_key`] will never return such keys.
  fn u_v_with_small_order(
    &self,
    rng: &mut (impl RngCore + CryptoRng),
  ) -> Option<(FieldElement, FieldElement)> {
    // Recover `v`
    let (mut u, mut v) = {
      let u = FieldElement_from_uniform_slice(self.0.as_ref());
      let u2 = u.square();
      let v2 = (u2 * u) + (FieldElement::A * u2) + u;
      let v = Option::<FieldElement>::from(v2.sqrt())?;
      // Choose randomly between the two options
      #[expect(clippy::as_conversions)]
      let v = <_>::conditional_select(&v, &-v, Choice::from((rng.next_u32() & 1) as u8));
      (u, v)
    };

    /*
      Add a small-order point so the public key isn't distinguishable as being within the
      odd-prime-order subgroup, and is instead uniform to the entire curve.

      The resulting point may only be uniform to the entire curve under a computational assumption,
      assuming an honest key generation algorithm. The MSB of the scalar bit is always set, while
      the two LSBs are never set. The discrete logarithm of it to the basepoint may be biased from
      a uniformly-sampled element of the scalar field accordingly.

      The statistical deviation is not defined here, nor is a tight reduction to the discrete-log
      problem. Instead, it's solely acknowledged this may technically rely on a computational
      assumption of distinguishing x448 scalars from uniform elements of the scalar field.
    */
    {
      let small_order_i = rng.next_u32() & 0b11;
      let mut i = 0u8;
      /*
        If `i == 3`, we 'add' the identity point.

        If we always added a point outside the odd-prime-order subgroup, then it'd be
        distinguishable on that premise.
      */
      while usize::from(i) < montgomery::SMALL_ORDER.len() {
        let small_order = montgomery::SMALL_ORDER[usize::from(i)];
        let montgomery::Uv { u: u_apo, v: v_apo } =
          Option::<_>::from(montgomery::incomplete_add((u, v), small_order))?;
        let assign = u32::from(i).ct_eq(&small_order_i);
        u = <_>::conditional_select(&u, &u_apo, assign);
        v = <_>::conditional_select(&v, &v_apo, assign);
        i += 1;
      }
    };

    Some((u, v))
  }

  /// Encode a public key to bytes indistinguishable from random.
  ///
  /// This method of encoding public keys was not specified by RFC 7748.
  ///
  /// If an adversary obtains multiple encodings, they can distinguish if they encode the same
  /// public key, distinguishing them from random bytes. This MUST only be used with ephemeral
  /// (single-use) public keys.
  ///
  /// The public key decoded from these bytes MAY have a small-order term not originally present
  /// and MAY not be equivalent to the original public key accordingly. However, the resulting
  /// public key is interchangeable in the sense it produces equivalent shared secrets.
  ///
  /// This returns `None` in variable time if the public key is not on the curve or if it's noticed
  /// to have small order. [`PrivateKey::public_key`] will never return such keys.
  ///
  /// This returns `Some(_)` otherwise.
  pub fn to_uniform_bytes(
    &self,
    rng: &mut (impl RngCore + CryptoRng),
  ) -> Option<[<FieldElement as PrimeField>::Repr; 2]> {
    let (u3, v3) = self.u_v_with_small_order(rng)?;

    // Choose the sign of the square root for the chosen `r2`
    #[expect(clippy::as_conversions)]
    let r2_odd = Choice::from((rng.next_u32() & 1) as u8);

    Some(loop {
      // Sample a random `r1`
      let mut r1 = <FieldElement as PrimeField>::Repr::default();
      rng.fill_bytes(r1.as_mut());
      // a - b = c
      // a - c = b
      let r2 = montgomery::incomplete_add(elligator2::map(r1), (u3, -v3))
        .and_then(|uv| elligator2::inverse_map(uv.u, !uv.v.is_odd(), r2_odd));
      let Some(r2) = Option::<FieldElement>::from(r2) else { continue };
      break [r1, r2.to_repr()];
    })
  }

  /// Decode a public key from bytes indistinguishable from random.
  ///
  /// This method of decoding public keys was not specified by RFC 7748.
  ///
  /// This applies the Elligator 2 map, as described in
  /// [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html), to the field element to obtain a
  /// point on the curve. The resulting x448 public key is the encoding of its `u` coordinate.
  pub fn from_uniform_bytes_compact(bytes: <FieldElement as PrimeField>::Repr) -> Self {
    Self(elligator2::map(bytes).0.to_repr())
  }

  /// Encode a subset of public keys to bytes indistinguishable from random.
  ///
  /// This method of encoding public keys was not specified by RFC 7748.
  ///
  /// If an adversary obtains multiple encodings, they can distinguish if they encode the same
  /// public key, distinguishing them from random bytes. This MUST only be used with ephemeral
  /// (single-use) public keys.
  ///
  /// If a public key's compact encoding is queried, and `None` is returned, the public key MUST be
  /// discarded. The caller MUST NOT re-query for a compact encoding, nor move to alternate
  /// encodings.
  ///
  /// The public key decoded from these bytes MAY have a small-order term not originally present
  /// and MAY not be equivalent to the original public key accordingly. However, the resulting
  /// public key is interchangeable in the sense it produces equivalent shared secrets.
  ///
  /// This returns `None` in variable time if:
  /// - the public key is not on the curve
  /// - the public key is noticed to have small order
  /// - there is no Elligator 2 mapping to (a randomly-selected public key interchangeable with)
  ///   this public key
  ///
  /// [`PrivateKey::public_key`] MAY yield public keys without Elligator 2 mappings, as not all
  /// x448 public keys (even if honestly sampled) have such a mapping. If honestly-sampled keys
  /// MUST have an encoding available, please use [`PublicKey::to_uniform_bytes`].
  ///
  /// This returns `Some(_)` otherwise.
  pub fn to_uniform_bytes_compact(
    &self,
    rng: &mut (impl RngCore + CryptoRng),
  ) -> Option<<FieldElement as PrimeField>::Repr> {
    let (u, v) = self.u_v_with_small_order(rng)?;

    // Choose the sign of the square root for the chosen `r`
    #[expect(clippy::as_conversions)]
    let r_odd = Choice::from((rng.next_u32() & 1) as u8);

    Option::<FieldElement>::from(elligator2::inverse_map(u, v.is_odd(), r_odd)).map(|r| r.to_repr())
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
  extern crate alloc;
  extern crate std;

  let start = concat!(
    "05000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000"
  );

  /*
    This is the second vector, but expanded from
    `[(1, k_1), (1_000, k_{1_000}), (1_000_000, k_{1_000_000})]` to
    `[(round, u_{round}, k_round), ...]`. This allows performing each segment in parallel, instead
    of as a single sequential operation.
  */
  let expanded_vectors = [
    (
      1,
      concat!(
        "05000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000000000000000000000000000"
      ),
      concat!(
        "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a",
        "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"
      ),
    ),
    (
      1_000,
      concat!(
        "11f1326fb3e434b8f7f5abc6882697b39188cbc91a990c2c7a9ec41a",
        "de3def4f2d1e3d4afa53f6ea7538768fbe0077080fe1b6a4242b2984"
      ),
      concat!(
        "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4",
        "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
      ),
    ),
    (
      125_000,
      concat!(
        "fec5d6bb277a5694f22489bbcf96215282ef18dda51e63a76fea39c5",
        "a4acb65a56196afd80633606864a4423dae96e880393a0e8a2b400e9"
      ),
      concat!(
        "1831dfd2ad13efecb913c582f4bd9dcbb8e7e613fd4e824c69e767f8",
        "a68de0aedad87c9538ca3b00bdfe3fc2f6845373e2df844214a694e3"
      ),
    ),
    (
      250_000,
      concat!(
        "9d9da6a3f61ea0c5f71718d1ed740a50868161ce6291f64bbdb1e5ac",
        "cdd93f27a0d43ad83b6f01f7c62c874c603c49240cb1f1e9b15fb9a8"
      ),
      concat!(
        "33616e7506819313f263f339e5113a04e4932f006b866e0ff4e4d858",
        "97434f69b918bfde694f4ce0e1a6c46b6cfae7cebaf00d7326857983"
      ),
    ),
    (
      375_000,
      concat!(
        "7a7125878b7aee40cd538af54c93c1431aa3f3394777d717e2887291",
        "2dc43e395307f1d32050d2e12d14ce4f81a45a220cbef3668756dfa5"
      ),
      concat!(
        "56b2c4b0b3e71e4ec010c01393272661f05ccc25682b62ebb1618203",
        "2150ced58020a33fa8f12d3e9249ca64e06f4851dc724883c192ad87"
      ),
    ),
    (
      500_000,
      concat!(
        "d66687d53d623ff7a8b0ac538cddde740c1a68ea2cfbb7b56327d7b3",
        "c7740902c4a9b8d1b7eef158230a613006406529030f7e75682a024b"
      ),
      concat!(
        "6716809869a3939a2017cd86073a70ffcb79d9fc9ae7ddaaff05f1e3",
        "3a2a568ccff5a8c1210044b6e5e855b0b6bf155c20d9217f5972908f"
      ),
    ),
    (
      625_000,
      concat!(
        "c40a56bdce702e10427e4e406bd3a555efaada449019be046181efd2",
        "f3daf9ab973e6c30b510e4e75cab07cba190b9b11181f285fa66548a"
      ),
      concat!(
        "e8292bf290cb393c40d64a2666ec5d3e6b6213ef56e651f29c3e8f20",
        "1054689fdbf47137f080c8bf8e1a56a2fdd63b129dc088408d21c33d"
      ),
    ),
    (
      750_000,
      concat!(
        "6aa97027495866e9f99887788c7431920ac7ecb29929beef117ef6c4",
        "61a24fbfd6ddada9653513fc814645804f0c947b7c2d52dd3afa454a"
      ),
      concat!(
        "ee5b6516efbd3c15e1c794616680e5bd5530f73d2db9dff260e5ab82",
        "f760fda4d7435c3c007a5ce29f3508979f909fde1598beab97d5ee4e"
      ),
    ),
    (
      875_000,
      concat!(
        "f0f0a8460accc0ff2b4595cb19fc019656ca5b728254fe3d86d2a9ad",
        "7b42e7c4ee8941d8f0182955c48c360bcd755204a57bdd2fd221423b"
      ),
      concat!(
        "575c8c9bb945ac874797d79ca8229e3a554212b493c4631de38c4ffc",
        "8240240acf646ba9da4dd966e04f57e8ad7457efd502453a0815fbb9"
      ),
    ),
    (
      1_000_000,
      concat!(
        "2587a975fd303f32e750307485abe285467ca36ab22c682e952e65ec",
        "7582752f97eab484574021a8f2eb3bb7ff98cd12db7184f9e035b178"
      ),
      concat!(
        "077f453681caca3693198420bbe515cae0002472519b3e67661a7e89",
        "cab94695c8f4bcd66e61b9b9c946da8d524de3d69bd9d9d66b997e37"
      ),
    ),
  ];

  let mut threads = alloc::vec![];
  for i in 0 .. expanded_vectors.len() {
    threads.push(std::thread::spawn(move || {
      let start = (0, start, start);
      let start =
        if let Some(prior) = i.checked_sub(1) { &expanded_vectors[prior] } else { &start };
      let (start_round, start_public_key, start_private_key) = start;
      let start_round = *start_round;

      let (end_round, end_public_key, end_private_key) = &expanded_vectors[i];
      let end_round = *end_round;

      let mut private_key = <Scalar as PrimeField>::Repr::default();
      private_key.as_mut().copy_from_slice(&hex::decode(start_private_key).unwrap());
      let mut private_key = PrivateKey::from_bytes(private_key);

      let mut public_key = <FieldElement as PrimeField>::Repr::default();
      public_key.as_mut().copy_from_slice(&hex::decode(start_public_key).unwrap());
      let mut public_key = PublicKey::from_bytes(public_key);

      assert!(end_round > start_round);
      for _ in start_round .. end_round {
        let result = public_key * &private_key;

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
      assert_eq!(hex::encode(public_key.0), *end_public_key);
      assert_eq!(hex::encode(private_key.0), *end_private_key);
    }));
  }
  for thread in threads {
    thread.join().unwrap();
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

#[cfg(test)]
fn clear_cofactor(u: <FieldElement as PrimeField>::Repr) -> FieldElement {
  let u = FieldElement::from_repr(u).unwrap();
  montgomery::double(montgomery::double(u).unwrap()).unwrap()
}

#[test]
fn u_v_with_small_order() {
  use rand_core::OsRng;

  for _ in 0 .. 256 {
    let public_key = PrivateKey::random(&mut OsRng).public_key();
    for _ in 0 .. 4 {
      let with_small_order = public_key.u_v_with_small_order(&mut OsRng).unwrap();
      assert_eq!(clear_cofactor(public_key.0), clear_cofactor(with_small_order.0.to_repr()));
    }
  }
}

#[test]
fn uniform_bytes() {
  use rand_core::OsRng;

  assert_eq!(
    PublicKey::from_uniform_bytes([
      <FieldElement as PrimeField>::Repr::default(),
      <FieldElement as PrimeField>::Repr::default()
    ])
    .0
    .as_ref(),
    <FieldElement as PrimeField>::Repr::default().as_ref()
  );

  for _ in 0 .. 256 {
    let mut r1 = <FieldElement as PrimeField>::Repr::default();
    OsRng.fill_bytes(r1.as_mut());
    assert_eq!(
      PublicKey::from_uniform_bytes([r1, r1]).0.as_ref(),
      montgomery::double(elligator2::map(r1).0).unwrap().to_repr().as_ref()
    );

    let mut r2 = <FieldElement as PrimeField>::Repr::default();
    OsRng.fill_bytes(r2.as_mut());
    assert_eq!(
      PublicKey::from_uniform_bytes([r1, r2]).0.as_ref(),
      montgomery::incomplete_add(elligator2::map(r1), elligator2::map(r2))
        .unwrap()
        .u
        .to_repr()
        .as_ref()
    );
  }

  for _ in 0 .. 256 {
    let u = loop {
      let u = FieldElement::random(&mut OsRng);
      let Some(_) = Option::<FieldElement>::from(elligator2::inverse_map(
        u,
        Choice::from(0u8),
        Choice::from(0u8),
      )) else {
        continue;
      };
      break u;
    };
    #[expect(clippy::as_conversions)]
    let r1_v_odd = Choice::from((OsRng.next_u32() & 1) as u8);
    #[expect(clippy::as_conversions)]
    let r1 =
      elligator2::inverse_map(u, r1_v_odd, Choice::from((OsRng.next_u32() & 1) as u8)).unwrap();
    #[expect(clippy::as_conversions)]
    let r2 =
      elligator2::inverse_map(u, !r1_v_odd, Choice::from((OsRng.next_u32() & 1) as u8)).unwrap();
    assert_eq!(
      PublicKey::from_uniform_bytes([r1.to_repr(), r2.to_repr()]).0.as_ref(),
      <FieldElement as PrimeField>::Repr::default().as_ref()
    );
  }

  for _ in 0 .. 256 {
    let public_key = PrivateKey::random(&mut OsRng).public_key();
    let decoded1 = PublicKey::from_uniform_bytes(public_key.to_uniform_bytes(&mut OsRng).unwrap());
    let decoded2 = PublicKey::from_uniform_bytes(public_key.to_uniform_bytes(&mut OsRng).unwrap());

    assert_eq!(clear_cofactor(public_key.0), clear_cofactor(decoded1.0));
    assert_eq!(clear_cofactor(public_key.0), clear_cofactor(decoded2.0));

    for private_key in [
      PrivateKey::from_bytes(<Scalar as PrimeField>::Repr::default()),
      PrivateKey::random(&mut OsRng),
    ] {
      assert_eq!((decoded1 * &private_key).as_ref(), (public_key * &private_key).as_ref());
      assert_eq!((decoded2 * &private_key).as_ref(), (public_key * &private_key).as_ref());
    }
  }
}

#[test]
fn uniform_bytes_compact() {
  use rand_core::OsRng;

  assert_eq!(
    PublicKey::from_uniform_bytes_compact(<FieldElement as PrimeField>::Repr::default()).0.as_ref(),
    <FieldElement as PrimeField>::Repr::default().as_ref()
  );

  for _ in 0 .. 256 {
    let mut r1 = <FieldElement as PrimeField>::Repr::default();
    OsRng.fill_bytes(r1.as_mut());
    assert_eq!(
      PublicKey::from_uniform_bytes_compact(r1).0.as_ref(),
      elligator2::map(r1).0.to_repr().as_ref()
    );
  }

  for _ in 0 .. 256 {
    let (public_key, decoded) = loop {
      let public_key = PrivateKey::random(&mut OsRng).public_key();
      let Some(compact) = public_key.to_uniform_bytes_compact(&mut OsRng) else { continue };
      break (public_key, PublicKey::from_uniform_bytes_compact(compact));
    };
    assert_eq!(clear_cofactor(public_key.0), clear_cofactor(decoded.0));

    for private_key in [
      PrivateKey::from_bytes(<Scalar as PrimeField>::Repr::default()),
      PrivateKey::random(&mut OsRng),
    ] {
      assert_eq!((decoded * &private_key).as_ref(), (public_key * &private_key).as_ref());
    }
  }

  for _ in 0 .. 256 {
    let (public_key, decoded1, decoded2) = loop {
      let public_key = PrivateKey::random(&mut OsRng).public_key();
      let Some(compact1) = public_key.to_uniform_bytes_compact(&mut OsRng) else { continue };
      let Some(compact2) = public_key.to_uniform_bytes_compact(&mut OsRng) else { continue };
      if compact1.as_ref() == compact2.as_ref() {
        continue;
      }
      break (
        public_key,
        PublicKey::from_uniform_bytes_compact(compact1),
        PublicKey::from_uniform_bytes_compact(compact2),
      );
    };

    assert_eq!(clear_cofactor(public_key.0), clear_cofactor(decoded1.0));
    assert_eq!(clear_cofactor(public_key.0), clear_cofactor(decoded2.0));

    for private_key in [
      PrivateKey::from_bytes(<Scalar as PrimeField>::Repr::default()),
      PrivateKey::random(&mut OsRng),
    ] {
      assert_eq!((decoded1 * &private_key).as_ref(), (public_key * &private_key).as_ref());
      assert_eq!((decoded2 * &private_key).as_ref(), (public_key * &private_key).as_ref());
    }
  }
}
