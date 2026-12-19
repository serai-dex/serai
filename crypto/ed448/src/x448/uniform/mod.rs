use super::*;

mod elligator2;
mod montgomery;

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
