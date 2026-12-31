use std::io;

use subtle::ConstantTimeEq as _;
use zeroize::Zeroize as _;

use chacha20::{
  cipher::{
    array::typenum::Unsigned, BlockSizeUser, StreamCipher, StreamCipherSeek as _, KeyIvInit as _,
  },
  Nonce, ChaCha20,
};
pub(super) use chacha20::Key as EncryptionKey;

use blake2::{digest::array::typenum::U32, Blake2b256};
use hmac::{KeyInit as _, Mac, SimpleHmac};

use crate::{PacketSize, LenEncoding, MacLen, UsablePacketSize};

type MacKey = [u8; 32];
const LEN_ENCODING_USIZE: usize = <LenEncoding as Unsigned>::USIZE;
const MAC_LEN_USIZE: usize = <MacLen as Unsigned>::USIZE;

pub(super) struct Encryption {
  nonce: Nonce,
  key: EncryptionKey,
  pub(super) packet: [u8; <PacketSize as Unsigned>::USIZE],
  pub(super) packet_progress: u16,
  pub(super) message: [u8; <UsablePacketSize as Unsigned>::USIZE],
  pub(super) message_progress: u16,
  invalid: bool,
}

impl Drop for Encryption {
  fn drop(&mut self) {
    let Self { nonce, key, packet, packet_progress, message, message_progress, invalid } = self;
    <_ as AsMut<[_]>>::as_mut(nonce).zeroize();
    <_ as AsMut<[_]>>::as_mut(key).zeroize();
    packet.zeroize();
    packet_progress.zeroize();
    message.zeroize();
    message_progress.zeroize();
    invalid.zeroize();
  }
}

impl Encryption {
  pub(super) fn new(key: &EncryptionKey, packet_progress: u16, message_progress: u16) -> Self {
    let mut result = Self {
      nonce: [0; 12].into(),
      key: EncryptionKey::default(),
      packet: [0; _],
      packet_progress,
      message: [0; _],
      message_progress,
      invalid: false,
    };
    <_ as AsMut<[u8]>>::as_mut(&mut result.key).copy_from_slice(key.as_ref());
    result
  }

  pub(super) fn packet_in_progress(&self) -> bool {
    usize::from(self.packet_progress) < self.packet.len()
  }

  /*
    If the transport reaches a fatal state where it's no longer safe to use, it invalidates the
    encryption. This prevents further use of cryptography, i.e., continued encryption or decryption
    of further messages.

    As practice, the underlying IO returning an error is not itself considered fatal. If the
    transport does continue to misbheave, the cryptography will detect it, and a cryptographic
    error will be considered fatal.
  */
  pub(super) fn invalidate(&mut self) {
    self.invalid = true;
  }

  pub(super) fn cipher(
    &mut self,
  ) -> io::Result<(impl use<> + StreamCipher, impl use<> + Mac<OutputSize = U32>)> {
    if self.invalid {
      Err(io::Error::other("encryption requested after a fatal state was reached"))?;
    }

    let mut chacha20 = ChaCha20::new(&self.key, &self.nonce);

    // Increment the nonce so it isn't reused
    {
      let nonce: &mut [u8] = self.nonce.as_mut();
      let mut carry = true;
      for b in nonce {
        (*b, carry) = b.carrying_add(0, carry);
      }
      if carry {
        self.invalidate();
        Err(io::Error::other("nonce limit exceeded"))?;
      }
    }

    let mac = {
      // Set the MAC key to the first 32 bytes of the first ChaCha20 block
      const CHACHA_BLOCK_SIZE: usize = <<chacha20::ChaChaCore<
        chacha20::R20,
        chacha20::variants::Ietf,
      > as BlockSizeUser>::BlockSize as Unsigned>::USIZE;
      const {
        let mac_key: MacKey = [0; _];
        assert!(mac_key.len() <= CHACHA_BLOCK_SIZE);
      }
      let mut mac_key: MacKey = [0; _];
      chacha20.apply_keystream(&mut mac_key);
      chacha20.seek(CHACHA_BLOCK_SIZE);

      match SimpleHmac::<Blake2b256>::new_from_slice(&mac_key) {
        Ok(mac) => mac,
        Err(e) => {
          self.invalidate();
          Err(io::Error::other(e))?
        }
      }
    };

    Ok((chacha20, mac))
  }

  pub(super) fn decrypt_now(&mut self) -> io::Result<()> {
    debug_assert!(!self.packet_in_progress());
    debug_assert_eq!(usize::from(self.message_progress), self.message.len());

    // Verify the MAC and decrypt the packet
    let packet: &_ = {
      let (mut chacha20, mac) = self.cipher()?;
      let packet = &mut self.packet;
      let (packet, packet_mac): (&mut _, &mut _) =
        packet.split_last_chunk_mut::<MAC_LEN_USIZE>().unwrap();
      let packet_mac: &_ = packet_mac;
      let mac = mac.chain_update(&*packet).finalize().into_bytes().split::<MacLen>().0;
      if !bool::from(mac.ct_eq(packet_mac)) {
        self.invalidate();
        return Err(io::Error::other("MAC failed"));
      }
      chacha20.apply_keystream(packet);
      packet
    };

    // Retrieve the message
    {
      let (packet, message_len): (&_, &_) =
        packet.split_last_chunk::<LEN_ENCODING_USIZE>().unwrap();
      debug_assert_eq!(packet.len(), self.message.len());

      let message_len = u16::from_le_bytes(*message_len);
      if message_len == 0 {
        self.invalidate();
        return Err(io::Error::other("packet had a zero-length message"));
      }
      if message_len > <UsablePacketSize as Unsigned>::U16 {
        self.invalidate();
        return Err(io::Error::other("packet had a message larger than its usable size"));
      }
      let padding = <UsablePacketSize as Unsigned>::U16 - message_len;

      self.message[usize::from(padding) ..].copy_from_slice(&packet[.. usize::from(message_len)]);
      self.message_progress = padding;
    }

    /*
      We zeroize the packet here as it curently contains a copy of the plaintext and we pass this
      buffer to the underlying transport's `poll_read` implementation (for it to read into).
    */
    self.packet.zeroize();
    self.packet_progress = 0;

    Ok(())
  }

  pub(super) fn encrypt_now(&mut self) -> io::Result<()> {
    debug_assert!(!self.packet_in_progress());

    {
      let (mut chacha20, mac) = self.cipher()?;

      let (packet, mac_dst) = self.packet.split_last_chunk_mut::<MAC_LEN_USIZE>().unwrap();
      {
        let (message, message_len_dst) =
          packet.split_last_chunk_mut::<LEN_ENCODING_USIZE>().unwrap();

        message.copy_from_slice(&self.message);
        /*
          Reset the message to zeroes, so if our next message is partial, the padding will be
          zeroes.

          We could, instead, just zero-fill the padding of the buffer which we encrypt in-place.
          That would make this function run in time variable to the length of the message however.
        */
        self.message.fill(0);

        *message_len_dst = self.message_progress.to_le_bytes();
      }

      chacha20.apply_keystream(packet);
      *mac_dst = mac.chain_update(packet).finalize().into_bytes().split::<MacLen>().0.into();
    }

    self.packet_progress = 0;
    self.message_progress = 0;

    Ok(())
  }
}
