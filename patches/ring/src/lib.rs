#![no_std]

pub mod aead {
  use aes_gcm::{Error, KeyInit, AeadInPlace, Aes256Gcm};
  use chacha20poly1305::ChaCha20Poly1305;

  #[allow(non_camel_case_types)]
  pub enum Aead {
    AES_256_GCM,
    CHACHA20_POLY1305,
  }
  pub use Aead::AES_256_GCM;
  pub use Aead::CHACHA20_POLY1305;

  pub struct Nonce([u8; 12]);
  impl Nonce {
    pub fn assume_unique_for_key(nonce_bytes: [u8; 12]) -> Self {
      Self(nonce_bytes)
    }
  }

  #[allow(clippy::large_enum_variant)]
  pub enum UnboundKey {
    Aes256Gcm(Aes256Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
  }
  impl UnboundKey {
    pub fn new(aead: &Aead, key: &[u8; 32]) -> Result<Self, !> {
      Ok(match aead {
        Aead::AES_256_GCM => Self::Aes256Gcm(Aes256Gcm::new(key.into())),
        Aead::CHACHA20_POLY1305 => Self::ChaCha20Poly1305(ChaCha20Poly1305::new(key.into())),
      })
    }
  }

  pub struct Aad<'a>(&'a [u8]);
  impl<'a> From<&'a [u8]> for Aad<'a> {
    fn from(aad: &'a [u8]) -> Self {
      Self(aad)
    }
  }

  pub const TAG_LEN: usize = 16;

  pub struct LessSafeKey(UnboundKey);
  impl LessSafeKey {
    pub fn new(key: UnboundKey) -> Self {
      Self(key)
    }

    pub fn seal_in_place_separate_tag(
      &self,
      nonce: Nonce,
      aad: Aad,
      out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], Error> {
      match &self.0 {
        UnboundKey::Aes256Gcm(aes_256_gcm) => aes_256_gcm
          .encrypt_in_place_detached((&nonce.0).into(), aad.0, out.into())
          .map(Into::into),
        UnboundKey::ChaCha20Poly1305(chacha20poly1305) => chacha20poly1305
          .encrypt_in_place_detached((&nonce.0).into(), aad.0, out.into())
          .map(Into::into),
      }
    }

    pub fn open_in_place<'in_out>(
      &self,
      nonce: Nonce,
      aad: Aad,
      in_out: &'in_out mut [u8],
    ) -> Result<&'in_out [u8], Error> {
      let Some((message, tag)) = in_out.split_last_chunk_mut::<TAG_LEN>() else { Err(Error)? };
      let tag = (&*tag).into();

      match &self.0 {
        UnboundKey::Aes256Gcm(aes_256_gcm) => {
          aes_256_gcm.decrypt_in_place_detached((&nonce.0).into(), aad.0, message.into(), tag)?;
        }
        UnboundKey::ChaCha20Poly1305(chacha20poly1305) => {
          chacha20poly1305.decrypt_in_place_detached(
            (&nonce.0).into(),
            aad.0,
            message.into(),
            tag,
          )?;
        }
      }

      Ok(message)
    }
  }
}

pub mod digest {
  use sha2::{Digest as _, Sha256, Sha512};

  #[allow(non_camel_case_types)]
  pub enum Hash {
    SHA256,
    SHA512,
  }
  pub use Hash::SHA256;
  pub use Hash::SHA512;

  pub enum Output {
    Sha256([u8; 32]),
    Sha512([u8; 64]),
  }
  impl AsRef<[u8]> for Output {
    fn as_ref(&self) -> &[u8] {
      match self {
        Self::Sha256(output) => output.as_ref(),
        Self::Sha512(output) => output.as_ref(),
      }
    }
  }

  #[derive(Clone)]
  pub enum Context {
    Sha256(Sha256),
    Sha512(Sha512),
  }
  impl Context {
    pub fn new(hash: &Hash) -> Self {
      match hash {
        Hash::SHA256 => Self::Sha256(Sha256::new()),
        Hash::SHA512 => Self::Sha512(Sha512::new()),
      }
    }
    pub fn update(&mut self, buf: &[u8]) {
      match self {
        Self::Sha256(sha256) => sha256.update(buf),
        Self::Sha512(sha512) => sha512.update(buf),
      }
    }
    pub fn finish(self) -> Output {
      match self {
        Self::Sha256(sha256) => Output::Sha256(sha256.finalize().into()),
        Self::Sha512(sha512) => Output::Sha512(sha512.finalize().into()),
      }
    }
  }
}

pub mod rand {
  pub trait SecureRandom {
    fn new() -> Self;
    fn fill(&mut self, out: &mut [u8]) -> Result<(), getrandom::Error>;
  }

  use core::marker::PhantomData;
  pub struct SystemRandom(PhantomData<()>);
  impl SecureRandom for SystemRandom {
    fn new() -> Self {
      SystemRandom(PhantomData)
    }
    fn fill(&mut self, out: &mut [u8]) -> Result<(), getrandom::Error> {
      getrandom::fill(out)
    }
  }
}
