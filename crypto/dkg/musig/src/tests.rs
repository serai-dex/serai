use alloc::vec::Vec;
use std_shims::collections::HashMap;

use zeroize::Zeroizing;
use rand_core::OsRng;

use dalek_ff_group::Ristretto;
use ciphersuite::WrappedGroup;

use dkg_recovery::recover_key;
use crate::{Participant, Interpolation, ThresholdKeys, MusigKeyError, MusigError};

const CONTEXT: [u8; 32] = *b"MuSig Test                      ";

#[test]
fn empty_signing_set() {
  assert!(matches!(
    crate::musig::<Ristretto>(CONTEXT, Zeroizing::new(<Ristretto as WrappedGroup>::F::ZERO), &[]),
    Err(MusigError::MusigKeyError(MusigKeyError::NoKeysProvided))
  ));
}

#[test]
fn not_part_of() {
  assert!(matches!(
    crate::musig::<Ristretto>(
      CONTEXT,
      Zeroizing::new(<Ristretto as WrappedGroup>::F::ZERO),
      &[<Ristretto as WrappedGroup>::generator()],
    ),
    Err(MusigError::DkgError(dkg::DkgError::NotParticipating))
  ));
}

#[test]
fn duplicates() {
  match crate::musig::<Ristretto>(
    CONTEXT,
    Zeroizing::new(<Ristretto as WrappedGroup>::F::ONE),
    &[<Ristretto as WrappedGroup>::generator(), <Ristretto as WrappedGroup>::generator()],
  ) {
    Err(MusigError::MusigKeyError(MusigKeyError::DuplicatedParticipant(duplicated))) => {
      assert_eq!(duplicated, <Ristretto as WrappedGroup>::generator());
    }
    _ => panic!("duplicate participants didn't raise an error"),
  }
}

#[test]
fn musig() {
  const PARTICIPANTS: u16 = 5;

  let mut keys = Vec::with_capacity(usize::from(PARTICIPANTS));
  let mut pub_keys = Vec::with_capacity(usize::from(PARTICIPANTS));
  for _ in 0 .. PARTICIPANTS {
    let key = Zeroizing::new(<Ristretto as WrappedGroup>::F::random(&mut OsRng));
    pub_keys.push(<Ristretto as WrappedGroup>::generator() * *key);
    keys.push(key);
  }

  // Test with n keys
  {
    let mut created_keys = HashMap::new();
    let mut verification_shares = HashMap::new();
    let group_key = crate::musig_key::<Ristretto>(CONTEXT, &pub_keys).unwrap();
    for (i, key) in keys.iter().enumerate() {
      let these_keys = crate::musig::<Ristretto>(CONTEXT, key.clone(), &pub_keys).unwrap();
      assert_eq!(these_keys.params().t(), PARTICIPANTS);
      assert_eq!(these_keys.params().n(), PARTICIPANTS);
      assert_eq!(usize::from(u16::from(these_keys.params().i())), i + 1);

      verification_shares.insert(
        these_keys.params().i(),
        <Ristretto as WrappedGroup>::generator() * **these_keys.original_secret_share(),
      );

      assert_eq!(these_keys.group_key(), group_key);

      created_keys.insert(these_keys.params().i(), these_keys);
    }

    fn interpolation(keys: &ThresholdKeys<Ristretto>) -> &[<Ristretto as WrappedGroup>::F] {
      let Interpolation::Constant(interpolation) = keys.interpolation() else {
        panic!("unexpected interpolation for MuSig keys");
      };
      interpolation
    }

    // All created keys should have a consistent view of each other
    {
      let mut expected_interpolation = None;
      for keys in created_keys.values() {
        for (l, verification_share) in &verification_shares {
          assert_eq!(keys.original_verification_share(*l), *verification_share);
        }
        let interpolation = interpolation(keys);
        assert_eq!(*expected_interpolation.get_or_insert(interpolation), interpolation);
      }
    }

    assert_eq!(
      <Ristretto as WrappedGroup>::generator() *
        *recover_key(&created_keys.values().cloned().collect::<Vec<_>>()).unwrap(),
      group_key
    );

    // The keys should (de)serialize successfully
    for keys in created_keys.values() {
      let serialization = keys.serialize();
      let mut serialization = serialization.as_slice();
      let deserialized = ThresholdKeys::<Ristretto>::read(&mut serialization).unwrap();
      assert_eq!(serialization, []);

      assert_eq!(deserialized.current_scalar(), <Ristretto as WrappedGroup>::F::ONE);
      assert_eq!(deserialized.current_offset(), <Ristretto as WrappedGroup>::F::ZERO);
      assert_eq!(keys.params(), deserialized.params());
      assert_eq!(keys.original_group_key(), deserialized.original_group_key());
      assert_eq!(interpolation(keys), interpolation(&deserialized));
      assert_eq!(keys.group_key(), deserialized.group_key());
      assert_eq!(keys.original_secret_share(), deserialized.original_secret_share());
      for l in Participant::iter().take(usize::from(PARTICIPANTS)) {
        assert_eq!(
          keys.original_verification_share(l),
          deserialized.original_verification_share(l)
        );
      }
    }
  }
}
