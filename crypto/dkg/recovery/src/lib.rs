#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

use core::ops::{Deref as _, DerefMut as _};
extern crate alloc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use ciphersuite::{group::ff::Field as _, GroupIo};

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
  /// An error propagated from the underlying `dkg` crate.
  #[error("error from dkg ({0})")]
  DkgError(DkgError),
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
    included
  };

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
