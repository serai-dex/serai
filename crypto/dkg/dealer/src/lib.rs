#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

use core::ops::Deref as _;
use std_shims::{vec::Vec, collections::HashMap};

use zeroize::{Zeroize, Zeroizing};
use rand_core::{RngCore, CryptoRng};

use ciphersuite::{
  group::ff::{Field as _, PrimeField},
  GroupIo,
};
pub use dkg::*;

/// Deal shares of a key.
pub fn share<R: RngCore + CryptoRng, C: GroupIo>(
  rng: &mut R,
  key: Zeroizing<C::F>,
  threshold: u16,
  participants: u16,
) -> Result<HashMap<Participant, ThresholdKeys<C>>, DkgError> {
  if participants == 0 {
    Err(DkgError::ZeroParameter { t: threshold, n: participants })?;
  }

  let mut coefficients = Vec::with_capacity(usize::from(participants));
  coefficients.push(key);
  for _ in 1 .. threshold {
    coefficients.push(Zeroizing::new(C::F::random(&mut *rng)));
  }

  fn polynomial<F: PrimeField + Zeroize>(
    coefficients: &[Zeroizing<F>],
    l: Participant,
  ) -> Zeroizing<F> {
    let l = F::from(u64::from(u16::from(l)));
    // This should never be reached since Participant is explicitly non-zero
    assert!(l != F::ZERO, "zero participant passed to polynomial");
    let mut share = Zeroizing::new(F::ZERO);
    for (idx, coefficient) in coefficients.iter().rev().enumerate() {
      *share += coefficient.deref();
      if idx != (coefficients.len() - 1) {
        *share *= l;
      }
    }
    share
  }

  let group_key = C::generator() * coefficients[0].deref();
  let mut secret_shares = HashMap::with_capacity(usize::from(participants));
  let mut verification_shares = HashMap::with_capacity(usize::from(participants));
  for i in 1 ..= participants {
    let i = Participant::new(i).expect("non-zero u16 wasn't a valid Participant index");
    let secret_share = polynomial(&coefficients, i);
    secret_shares.insert(i, secret_share.clone());
    verification_shares.insert(i, C::generator() * *secret_share);
  }

  let mut res = HashMap::with_capacity(usize::from(participants));
  for (i, secret_share) in secret_shares {
    let keys = ThresholdKeys::new(
      ThresholdParams::new(threshold, participants, i)?,
      Interpolation::Lagrange,
      secret_share,
      verification_shares.clone(),
    )?;
    debug_assert_eq!(keys.group_key(), group_key);
    res.insert(i, keys);
  }
  Ok(res)
}

/// Create a key via a dealer key generation protocol.
pub fn key_gen<R: RngCore + CryptoRng, C: GroupIo>(
  rng: &mut R,
  threshold: u16,
  participants: u16,
) -> Result<HashMap<Participant, ThresholdKeys<C>>, DkgError> {
  let key = Zeroizing::new(C::F::random(&mut *rng));
  share::<R, C>(rng, key, threshold, participants)
}

#[test]
fn ristretto() {
  use rand_core::OsRng;

  use ciphersuite::WrappedGroup;
  use dalek_ff_group::Ristretto;

  const THRESHOLD: u16 = 3;
  const PARTICIPANTS: u16 = 5;

  let key = Zeroizing::new(<Ristretto as WrappedGroup>::F::random(&mut OsRng));
  let public_key = Ristretto::generator() * *key;
  let keys = share::<_, Ristretto>(&mut OsRng, key, THRESHOLD, PARTICIPANTS).unwrap();

  let mut verification_shares = HashMap::new();
  for keys in keys.values() {
    verification_shares.insert(
      keys.params().i(),
      <Ristretto as WrappedGroup>::generator() * **keys.original_secret_share(),
    );
  }

  // All created keys should have a consistent view of each other
  assert_eq!(keys.len(), usize::from(PARTICIPANTS));
  for (i, keys) in &keys {
    assert_eq!(keys.params().i(), *i);
    assert_eq!(keys.params().t(), THRESHOLD);
    assert_eq!(keys.params().n(), PARTICIPANTS);
    for (l, verification_share) in &verification_shares {
      assert_eq!(keys.original_verification_share(*l), *verification_share);
    }
    assert_eq!(keys.group_key(), public_key);
  }

  // The keys should (de)serialize successfully
  for keys in keys.values() {
    let serialization = keys.serialize();
    let mut serialization = serialization.as_slice();
    let deserialized = ThresholdKeys::<Ristretto>::read(&mut serialization).unwrap();
    assert_eq!(serialization, []);

    assert_eq!(deserialized.current_scalar(), <Ristretto as WrappedGroup>::F::ONE);
    assert_eq!(deserialized.current_offset(), <Ristretto as WrappedGroup>::F::ZERO);
    assert_eq!(keys.params(), deserialized.params());
    assert_eq!(keys.original_group_key(), deserialized.original_group_key());
    assert!(matches!(keys.interpolation(), Interpolation::Lagrange));
    assert!(matches!(deserialized.interpolation(), Interpolation::Lagrange));
    assert_eq!(keys.group_key(), deserialized.group_key());
    assert_eq!(keys.original_secret_share(), deserialized.original_secret_share());
    for l in Participant::iter().take(usize::from(PARTICIPANTS)) {
      assert_eq!(keys.original_verification_share(l), deserialized.original_verification_share(l));
    }
  }
}
