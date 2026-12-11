#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

use core::ops::{Deref as _, DerefMut as _};
extern crate alloc;
use alloc::{vec::Vec, vec};

use zeroize::Zeroizing;

use ciphersuite::{
  group::{
    ff::{Field as _, PrimeField},
    Group as _,
  },
  GroupIo,
};

pub use dkg::*;

/// Errors encountered when recovering a secret-shared key.
#[derive(Clone, Debug, thiserror::Error)]
pub enum RecoveryError {
  /// No keys were provided.
  #[error("no keys provided")]
  NoKeysProvided,
  /// The keys had inconsistent parameters.
  #[error("keys had inconsistent parameters")]
  InconsistentParameters,
  /// The keys are from distinct secret-sharing sessions or otherwise corrupt.
  #[error("recovery failed")]
  Failure,
  /// An error propagated from the underlying `dkg` crate.
  #[error("error from dkg ({0})")]
  DkgError(DkgError),
}

/// Verify these keys consistently describe a secret-sharing polynomial.
fn verify_polynomial<C: GroupIo>(keys: &ThresholdKeys<C>) -> Result<(), RecoveryError> {
  match keys.interpolation() {
    Interpolation::Constant(scalars) => {
      if multiexp::multiexp_vartime(
        &scalars
          .iter()
          .zip(Participant::iter().take(usize::from(keys.params().n())))
          .map(|(scalar, i)| (*scalar, keys.original_verification_share(i)))
          .collect::<Vec<_>>(),
      ) != keys.original_group_key()
      {
        Err(RecoveryError::Failure)?;
      }
    }

    Interpolation::Lagrange => {
      fn lagrange<F: PrimeField>(i: Participant, included: &[Participant]) -> F {
        let i_f = F::from(u64::from(u16::from(i)));

        let mut num = F::ONE;
        let mut denom = F::ONE;
        for l in included {
          if i == *l {
            continue;
          }

          let l_f = F::from(u64::from(u16::from(*l)));
          num *= l_f;
          denom *= l_f - i_f;
        }

        // Safe as this will only be 0 if we're part of the above loop
        // (which we have an if case to avoid)
        num * denom.invert().unwrap()
      }

      // Reconstruct each coefficient of the original secret-sharing polynomial
      let coefficients = {
        let included = || Participant::iter().take(usize::from(keys.params().t()));
        let lagrange = {
          let included = included().collect::<Vec<_>>();
          included.iter().map(|i| lagrange::<C::F>(*i, &included)).collect::<Vec<_>>()
        };

        let mut evaluations =
          included().map(|i| keys.original_verification_share(i)).collect::<Vec<_>>();
        let mut coefficients = vec![C::G::identity(); usize::from(keys.params().t())];
        for coefficient in &mut coefficients {
          // Interpolate to the 0'th coefficient
          for (i, evaluation) in Participant::iter().zip(&evaluations) {
            *coefficient += (*evaluation) * lagrange[usize::from(u16::from(i)) - 1];
          }
          // Subtract out the 0'th coefficient and shift each evaluation down
          for (i, evaluation) in Participant::iter().zip(&mut evaluations) {
            *evaluation -= *coefficient;
            *evaluation *= C::F::from(u64::from(u16::from(i))).invert().unwrap();
          }
        }
        coefficients
      };

      if coefficients[0] != keys.original_group_key() {
        Err(RecoveryError::Failure)?;
      }

      // Evaluate the polynomial in exponent and verify the verification shares are consistent
      for i in Participant::iter().take(usize::from(keys.params().n())) {
        let mut exponent = C::F::ONE;
        let mut evaluation = C::G::identity();
        for coefficient in &coefficients {
          evaluation += (*coefficient) * exponent;
          exponent *= C::F::from(u64::from(u16::from(i)));
        }
        if evaluation != keys.original_verification_share(i) {
          Err(RecoveryError::Failure)?;
        }
      }
    }
  }

  Ok(())
}

/// Recover a shared secret from a list of of [`ThresholdKeys`].
pub fn recover_key<C: GroupIo>(
  keys: &[ThresholdKeys<C>],
) -> Result<Zeroizing<C::F>, RecoveryError> {
  let first_keys = keys.first().ok_or(RecoveryError::NoKeysProvided)?;

  // Find a subset of the keys which are able to reconstruct the secret-sharing polynomial
  let included = {
    #[expect(clippy::type_complexity)]
    fn parameters<C: GroupIo>(
      keys: &ThresholdKeys<C>,
    ) -> (u16, u16, C::G, C::F, C::F, Option<&[C::F]>) {
      (
        keys.params().t(),
        keys.params().n(),
        keys.original_group_key(),
        keys.current_scalar(),
        keys.current_offset(),
        match keys.interpolation() {
          Interpolation::Constant(scalars) => Some(scalars),
          Interpolation::Lagrange => None,
        },
      )
    }
    let (params, first_parameters) = (first_keys.params(), parameters(first_keys));

    let mut included = Vec::with_capacity(usize::from(params.t()));
    for keys in keys {
      // Check these keys are consistent in describing the access structure
      {
        if parameters(keys) != first_parameters {
          Err(RecoveryError::InconsistentParameters)?;
        }
        for i in Participant::iter().take(usize::from(first_keys.params().n())) {
          if keys.original_verification_share(i) != first_keys.original_verification_share(i) {
            Err(RecoveryError::InconsistentParameters)?;
          }
        }
      }

      // Check these keys are well-formed with regards to their own secret share
      if (C::generator() * keys.original_secret_share().deref()) !=
        keys.original_verification_share(keys.params().i())
      {
        Err(RecoveryError::Failure)?;
      }

      // If we do not yet have enough keys to reconstruct the secret-sharing polynomial, and these
      // keys are distinct from those already included, include them
      if (included.len() < usize::from(params.t())) &&
        (!included.iter().any(|included_keys: &&ThresholdKeys<_>| {
          included_keys.params().i() == keys.params().i()
        }))
      {
        included.push(keys);
      }
    }

    // Ensure our subset of keys is sufficient for reconstruction
    if included.len() < usize::from(params.t()) {
      Err(RecoveryError::DkgError(DkgError::IncorrectAmountOfParticipants {
        t: params.t(),
        n: params.n(),
        amount: included.len(),
      }))?;
    }

    included
  };

  verify_polynomial(first_keys)?;

  Ok({
    let mut result: Zeroizing<_> = Zeroizing::new(C::F::ZERO);
    let included_i = included.iter().map(|keys| keys.params().i()).collect::<Vec<_>>();
    for keys in included {
      *result.deref_mut() +=
        keys.view(included_i.clone()).map_err(RecoveryError::DkgError)?.secret_share().deref();
    }
    result
  })
}
