use borsh::{io, BorshSerialize, BorshDeserialize};

mod external_key;
pub use external_key::*;
mod embedded_elliptic_curve_keys;
pub use embedded_elliptic_curve_keys::*;

pub use sp_core::crypto::{KeyTypeId, key_types};
use sp_core::crypto::DeriveJunction;

use crate::address::SeraiAddress;

/// A Ristretto public key.
///
/// This does not validate the 32-byte blob is actually a valid public key. It solely associates
/// the idea this 32-byte blob will be used as a public key.
///
/// This is approximate to [`sp_core::sr25519::Public`] but implements the APIs from `borsh`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, BorshSerialize, BorshDeserialize)]
#[cfg_attr(feature = "scale", derive(scale::MaxEncodedLen))]
pub struct Public(pub [u8; 32]);
#[cfg(feature = "scale")]
crate::borsh_as_scale!(Public);

impl From<sp_core::sr25519::Public> for Public {
  fn from(public: sp_core::sr25519::Public) -> Self {
    Self(public.0)
  }
}
impl From<Public> for sp_core::sr25519::Public {
  fn from(public: Public) -> Self {
    Self::from_raw(public.0)
  }
}

#[cfg(feature = "scale")]
impl scale::EncodeLike<sp_core::sr25519::Public> for Public {}
#[cfg(feature = "scale")]
impl scale::EncodeLike<Public> for sp_core::sr25519::Public {}

/// A Ristretto (sr25519) signature.
///
/// This does not validate the 64-byte blob is actually a valid signature (even syntactically). It
/// solely associates the idea this 64-byte blob will be used as a signature.
///
/// This is approximate to [`sp_core::sr25519::Signature`] but implements the APIs from `borsh`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, BorshSerialize, BorshDeserialize)]
pub struct RistrettoSignature(pub [u8; 64]);
#[cfg(feature = "scale")]
crate::borsh_as_scale!(RistrettoSignature);

impl From<schnorrkel::Signature> for RistrettoSignature {
  fn from(signature: schnorrkel::Signature) -> Self {
    Self(signature.to_bytes())
  }
}

impl From<sp_core::sr25519::Signature> for RistrettoSignature {
  fn from(signature: sp_core::sr25519::Signature) -> Self {
    Self(signature.0)
  }
}
impl From<RistrettoSignature> for sp_core::sr25519::Signature {
  fn from(signature: RistrettoSignature) -> Self {
    Self::from_raw(signature.0)
  }
}

#[cfg(feature = "scale")]
impl scale::EncodeLike<sp_core::sr25519::Signature> for RistrettoSignature {}
#[cfg(feature = "scale")]
impl scale::EncodeLike<RistrettoSignature> for sp_core::sr25519::Signature {}

/// A general-purpose signature for a validator set within the Serai protocol.
///
/// This is variadic in order to support distinct signature algorithms in the future without
/// having to break the wire format.
#[derive(Clone, Copy, PartialEq, Eq, Debug, BorshSerialize, BorshDeserialize)]
pub enum SetSignature {
  /// A Ristretto (sr25519) signature.
  Ristretto(RistrettoSignature),
}
#[cfg(feature = "scale")]
crate::borsh_as_scale!(SetSignature);

impl From<schnorrkel::Signature> for SetSignature {
  fn from(signature: schnorrkel::Signature) -> Self {
    Self::Ristretto(signature.into())
  }
}

impl From<sp_core::sr25519::Signature> for SetSignature {
  fn from(signature: sp_core::sr25519::Signature) -> Self {
    Self::Ristretto(signature.into())
  }
}

impl From<RistrettoSignature> for SetSignature {
  fn from(signature: RistrettoSignature) -> Self {
    Self::Ristretto(signature)
  }
}

/// The key pair for a validator set.
///
/// This is their Ristretto key, used for publishing data onto Serai, and their key on the external
/// network.
#[derive(Clone, PartialEq, Eq, Debug, BorshSerialize, BorshDeserialize)]
#[cfg_attr(feature = "scale", derive(scale::MaxEncodedLen))]
pub struct KeyPair(pub Public, pub ExternalKey);
#[cfg(feature = "scale")]
crate::borsh_as_scale!(KeyPair);

mod sealed {
  use super::*;

  /// [`sp_crypto::core::Derive`], for public keys _and_ pairs.
  pub trait Derive: Sized {
    fn derive(&self, path: impl Iterator<Item = DeriveJunction>) -> Option<Self>;
  }
  impl Derive for sp_core::sr25519::Public {
    fn derive(&self, path: impl Iterator<Item = DeriveJunction>) -> Option<Self> {
      sp_core::crypto::Derive::derive(self, path)
    }
  }
  impl Derive for sp_core::sr25519::Pair {
    fn derive(&self, path: impl Iterator<Item = DeriveJunction>) -> Option<Self> {
      sp_core::crypto::Pair::derive(self, path, None).map(|(pair, _seed)| pair).ok()
    }
  }
}

/// Derive a subkey for a validator.
pub fn subkey<K: sealed::Derive>(key: &K, key_type: KeyTypeId) -> K {
  let key_type: [u8; 4] = key_type.0;
  let mut derivation = [0; 32];
  derivation[28 ..].copy_from_slice(&key_type);

  /*
    This is safe as `Derive::derive` is documented to return `None` when a hard junction (requiring
    a private key) is used with a public key (without a private key). We explicitly use a soft
    junction, as possible with solely the public key.

    https://docs.rs/sp-core/39.0.0/sp_core/crypto/trait.Derive.html#method.derive
  */
  key.derive(core::iter::once(DeriveJunction::Soft(derivation))).unwrap()
}

fn borsh_serialize_fixed_as_ref<W: io::Write, T: AsRef<[u8]>>(
  value: &T,
  writer: &mut W,
) -> Result<(), io::Error> {
  writer.write_all(value.as_ref())
}

fn borsh_deserialize_fixed_as_mut<R: io::Read, T: Default + AsMut<[u8]>>(
  reader: &mut R,
) -> Result<T, io::Error> {
  let mut result = T::default();
  reader.read_exact(result.as_mut())?;
  Ok(result)
}

/// A general-purpose key for a user within the Serai protocol.
///
/// This is variadic in order to support distinct signature algorithms in the future without
/// having to break the wire format.
#[derive(Clone, PartialEq, Eq, Debug, BorshSerialize, BorshDeserialize)]
pub enum UserKey {
  /// A ML-DSA 65 key.
  MlDsa65(
    #[borsh(
      serialize_with = "borsh_serialize_fixed_as_ref",
      deserialize_with = "borsh_deserialize_fixed_as_mut"
    )]
    ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65>,
  ),
}
#[cfg(feature = "scale")]
crate::borsh_as_scale!(UserKey);

impl From<ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65>> for UserKey {
  fn from(signature: ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65>) -> Self {
    UserKey::MlDsa65(signature)
  }
}

/// A general-purpose signature for a user within the Serai protocol.
///
/// This is variadic in order to support distinct signature algorithms in the future without
/// having to break the wire format.
#[derive(Clone, PartialEq, Eq, Debug, BorshSerialize, BorshDeserialize)]
pub enum UserSignature {
  /// A ML-DSA 65 signature.
  MlDsa65(
    #[borsh(
      serialize_with = "borsh_serialize_fixed_as_ref",
      deserialize_with = "borsh_deserialize_fixed_as_mut"
    )]
    ml_dsa::EncodedSignature<ml_dsa::MlDsa65>,
  ),
}
#[cfg(feature = "scale")]
crate::borsh_as_scale!(UserSignature);

impl From<ml_dsa::EncodedSignature<ml_dsa::MlDsa65>> for UserSignature {
  fn from(signature: ml_dsa::EncodedSignature<ml_dsa::MlDsa65>) -> Self {
    UserSignature::MlDsa65(signature)
  }
}

/// An error with a user's cryptography.
pub enum UserError {
  /// The signer was invalid.
  InvalidSigner,
  /// The signature was invalid.
  InvalidSignature,
}

impl UserKey {
  /// The address for this key.
  pub fn address(&self) -> SeraiAddress {
    // TODO: Don't allocate
    SeraiAddress(sp_crypto_hashing::blake2_256(&borsh::to_vec(self).unwrap()))
  }

  /// Verify this key corresponds to this address, and the signature was valid.
  pub fn verify(
    &self,
    address: &SeraiAddress,
    message: &[u8],
    signature: &UserSignature,
  ) -> Result<(), UserError> {
    if self.address() != *address {
      Err(UserError::InvalidSigner)?;
    }

    match self {
      #[expect(unreachable_patterns)]
      Self::MlDsa65(key) => match signature {
        UserSignature::MlDsa65(signature) => {
          use ml_dsa::Verifier as _;

          let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(key);
          let Some(signature) = ml_dsa::Signature::decode(signature) else {
            Err(UserError::InvalidSignature)?
          };
          match key.verify(message, &signature) {
            Ok(()) => {}
            Err(_) => Err(UserError::InvalidSignature)?,
          }
        }
        _ => Err(UserError::InvalidSignature)?,
      },
    }

    Ok(())
  }
}

#[test]
fn public() {
  use rand_core::{RngCore as _, OsRng};

  let mut public = [0; 32];
  OsRng.fill_bytes(&mut public);
  let public = Public(public);

  assert_eq!(
    Public::deserialize_reader(&mut borsh::to_vec(&public).unwrap().as_slice()).unwrap(),
    public
  );

  #[cfg(feature = "scale")]
  {
    use scale::{Encode as _, DecodeAll as _, MaxEncodedLen as _};
    assert_eq!(borsh::to_vec(&public).unwrap(), public.encode());
    assert_eq!(Public::decode_all(&mut public.encode().as_slice()).unwrap(), public);
    assert_eq!(public.encode().len(), Public::max_encoded_len());
    assert_eq!(sp_core::sr25519::Public::from(public).encode(), public.encode());
  }
}

#[test]
fn set_signature() {
  use rand_core::{RngCore as _, OsRng};

  let mut signature = [0; 64];
  OsRng.fill_bytes(&mut signature);
  let signature = RistrettoSignature(signature);

  assert_eq!(
    RistrettoSignature::deserialize_reader(&mut borsh::to_vec(&signature).unwrap().as_slice())
      .unwrap(),
    signature
  );

  #[cfg(feature = "scale")]
  {
    use scale::{Encode as _, DecodeAll as _};
    assert_eq!(borsh::to_vec(&signature).unwrap(), signature.encode());
    assert_eq!(
      RistrettoSignature::decode_all(&mut signature.encode().as_slice()).unwrap(),
      signature
    );
    assert_eq!(sp_core::sr25519::Signature::from(signature).encode(), signature.encode());
  }

  {
    let signature = SetSignature::Ristretto(signature);
    assert_eq!(
      SetSignature::deserialize_reader(&mut borsh::to_vec(&signature).unwrap().as_slice()).unwrap(),
      signature
    );

    #[cfg(feature = "scale")]
    {
      use scale::{Encode as _, DecodeAll as _};
      assert_eq!(borsh::to_vec(&signature).unwrap(), signature.encode());
      assert_eq!(SetSignature::decode_all(&mut signature.encode().as_slice()).unwrap(), signature);
    }
  }
}

#[cfg(feature = "std")]
#[test]
fn subkeys() {
  use rand_core::OsRng;

  use sp_core::Pair as _;

  let pair = sp_core::sr25519::Pair::from(schnorrkel::Keypair::generate_with(&mut OsRng));
  let public = pair.public();

  for key_type in [key_types::BABE, key_types::GRANDPA, key_types::AUTHORITY_DISCOVERY] {
    // The subkey for a key pair should be the public key of the subpair.
    assert_eq!(subkey(&pair, key_type).public(), subkey(&public, key_type));
  }
}

#[test]
fn key_pair() {
  use alloc::vec;
  use rand_core::{RngCore as _, OsRng};

  #[cfg(feature = "scale")]
  use scale::{Encode as _, MaxEncodedLen as _};

  // Check `max_encoded_len` is correctly defined
  #[cfg(feature = "scale")]
  assert_eq!(
    KeyPair::max_encoded_len(),
    KeyPair(
      Public([0; 32]),
      ExternalKey({
        let mut vec = sp_core::bounded::BoundedVec::new();
        while vec.try_push(0).is_ok() {}
        vec
      })
    )
    .encode()
    .len()
  );

  // Fuzz test various `KeyPair`s
  for _ in 0 .. 100 {
    let key_pair = {
      let mut public = Public([0; 32]);
      OsRng.fill_bytes(&mut public.0);
      let mut vec =
        vec![0; usize::try_from(OsRng.next_u64() % u64::from(ExternalKey::MAX_SIZE)).unwrap()];
      OsRng.fill_bytes(&mut vec);
      let external_key = ExternalKey(vec.try_into().unwrap());
      KeyPair(public, external_key)
    };

    assert_eq!(
      KeyPair::deserialize_reader(&mut borsh::to_vec(&key_pair).unwrap().as_slice()).unwrap(),
      key_pair
    );

    #[cfg(feature = "scale")]
    use scale::{Encode as _, DecodeAll as _};
    #[cfg(feature = "scale")]
    assert_eq!(
      KeyPair::decode_all(&mut borsh::to_vec(&key_pair).unwrap().as_slice()).unwrap(),
      key_pair
    );
    #[cfg(feature = "scale")]
    assert_eq!(KeyPair::deserialize_reader(&mut key_pair.encode().as_slice()).unwrap(), key_pair);
  }
}
