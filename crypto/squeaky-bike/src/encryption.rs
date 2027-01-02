use subtle::{Choice, ConstantTimeEq as _, ConditionallySelectable as _};
use zeroize::{Zeroize as _, Zeroizing};

use chacha20::cipher::{
  array::{
    typenum::{Unsigned, U4, U16},
    Array, SliceExt as _,
  },
  BlockSizeUser, StreamCipherCore as _, KeyIvInit as _,
};
pub(super) use chacha20::Key as EncryptionKey;

use crate::{PacketSize, LenEncoding, MacLen, MessageSize};

const LEN_ENCODING_USIZE: usize = <LenEncoding as Unsigned>::USIZE;
const MAC_LEN_USIZE: usize = <MacLen as Unsigned>::USIZE;
type Mac = [u8; MAC_LEN_USIZE];

type ChaCha20 = chacha20::ChaChaCore<chacha20::R20, chacha20::variants::Ietf>;

#[expect(clippy::as_conversions)]
const BLOCKS_PER_PACKET: u8 = const {
  let chacha20_block_size = <<ChaCha20 as BlockSizeUser>::BlockSize as Unsigned>::USIZE;

  let result = <PacketSize as Unsigned>::USIZE / chacha20_block_size;
  #[expect(clippy::cast_possible_truncation)]
  let result = result as u8;

  // Check we can rebuild the packet size from our truncated result
  assert!(<PacketSize as Unsigned>::USIZE == ((result as usize) * chacha20_block_size));
  // The protocol specification documents one packet consumes exactly 16 blocks
  assert!(result == 16);

  result
};

const MAC_KEY_LEN: usize = 16;
fn mac(key: &[u8; MAC_KEY_LEN], bytes: &[u8]) -> Mac {
  crate::siphash::hash::<2, 4>(key, bytes)
}

/// Increment the counter by a packet's worth of blocks.
///
/// This returns if the counter overflows. If so, the channel MUST be invalidated.
fn increment_counter(counter: &mut Array<u8, U16>) -> Choice {
  let mut carry = u16::from(BLOCKS_PER_PACKET);
  for b in counter {
    let sum = u16::from(*b).wrapping_add(carry);
    carry = sum >> u8::BITS;
    #[expect(clippy::as_conversions, clippy::cast_possible_truncation)]
    let sum = sum as u8;
    *b = sum;
  }
  !carry.ct_eq(&0)
}

/// Apply [`ChaCha20`] to a packet.
///
/// The packet MUST be passed in _excluding_ its MAC field.
///
/// This returns the packet's MAC.
fn apply_chacha20(mut chacha20: ChaCha20, encrypt: bool, packet: &mut [u8]) -> Mac {
  debug_assert_eq!(packet.len(), <PacketSize as Unsigned>::USIZE - MAC_LEN_USIZE);

  let mut result = None;
  #[cfg(debug_assertions)]
  let block_pos: u32 = chacha20.get_block_pos();

  let mut keystream = Zeroizing::new(Array::<u8, <ChaCha20 as BlockSizeUser>::BlockSize>([0; _]));
  chacha20.write_keystream_block(keystream.as_mut());
  let (mac_key, keystream) = keystream.split_first_chunk::<MAC_KEY_LEN>().unwrap();
  if !encrypt {
    result = Some(mac(mac_key, packet));
  }

  // Apply ChaCha20 to the packet
  {
    let packet_chunks = {
      let (packet_rem, packet_chunks) = packet.split_at_mut(keystream.len());
      for (dst, keystream) in packet_rem.iter_mut().zip(keystream) {
        *dst ^= keystream;
      }
      packet_chunks
    };

    let (packet_chunks, packet_rem) =
      packet_chunks.as_hybrid_chunks_mut::<<ChaCha20 as BlockSizeUser>::BlockSize>();
    #[expect(clippy::assert_is_empty)]
    {
      debug_assert!(packet_rem.is_empty());
    }
    chacha20.apply_keystream_blocks(packet_chunks);
  }

  debug_assert_eq!(block_pos.wrapping_add(u32::from(BLOCKS_PER_PACKET)), chacha20.get_block_pos());

  if encrypt { mac(mac_key, packet) } else { result.unwrap() }
}

/// The encryption for one direction of a channel.
///
/// This manages:
/// - The ChaCha20 encryption key (and associated counter)
/// - The buffer for the encrypted packet in progress
/// - The buffer for the plaintext message in progress
///
/// It encrypts from its buffer for the plaintext message to the encrypted packet and decrypts
/// from the encrypted packet to the plaintext message.
///
/// The caller is expected to know if this is being used for encryption _or_ decryption, and to
/// consistently use it for its singular intent.
pub(super) struct Encryption {
  counter: Array<u8, U16>,
  key: EncryptionKey,
  pub(super) packet: [u8; <PacketSize as Unsigned>::USIZE],
  pub(super) packet_progress: u16,
  pub(super) message: [u8; <MessageSize as Unsigned>::USIZE],
  pub(super) message_progress: u16,
  invalid: Choice,
}

impl Drop for Encryption {
  fn drop(&mut self) {
    let Self { counter, key, packet, packet_progress, message, message_progress, invalid } = self;
    <_ as AsMut<[_]>>::as_mut(counter).zeroize();
    <_ as AsMut<[_]>>::as_mut(key).zeroize();
    packet.zeroize();
    packet_progress.zeroize();
    message.zeroize();
    message_progress.zeroize();
    *invalid = <_>::conditional_select(
      invalid,
      &Choice::from(1u8),
      core::hint::black_box(Choice::from(1u8)),
    );
  }
}

/// An error with the encryption.
///
/// This is intentionally opaque as to not allow insight into the cryptography.
pub(super) struct EncryptionError;

impl Encryption {
  pub(super) fn new(key: &EncryptionKey) -> Self {
    let mut result = Self {
      counter: [0; 16].into(),
      key: EncryptionKey::default(),
      packet: [0; _],
      packet_progress: 0,
      message: [0; _],
      message_progress: 0,
      invalid: Choice::from(0u8),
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

    As a general practice, the underlying IO returning an error is not itself considered fatal. If
    the transport does continue to misbehave, the cryptography will detect it, and a cryptographic
    error will be considered fatal.
  */
  #[must_use]
  pub(super) fn invalidate(&mut self) -> EncryptionError {
    self.invalid = Choice::from(1u8);
    EncryptionError
  }

  /// Obtain the [`ChaCha20`] for the next packet.
  pub(super) fn cipher(&mut self) -> Result<ChaCha20, EncryptionError> {
    // If this was invalidated, do not yield the cipher
    if bool::from(self.invalid) {
      Err(EncryptionError)?;
    }

    /*
      `ChaCha20` effectively has $2^{128}$ blocks output per key.

      Within the state, the 4 32-bit words 12-15 serve to index which block to yield. The original
      ChaCha20 design split these into a 64-bit counter for blocks within a message and a 64-bit
      nonce. Then, the IRTF RFC delineated it as a 32-bit counter and a 96-bit nonce.

      https://www.rfc-editor.org/info/rfc8439/#section-2.3

      We require the ability to encrypt ~$2^{128}$ bytes, which at 1,006 bytes per packet, requires
      the ability to encrypt ~$2^{118}$ packets. A 96-bit nonce would be insufficient for this.

      Instead of using the counter, nonce, as intended (two explicitly designated parts of the
      128-bit index), we revert to the 128-bit index which we fully control ourselves. We
      effectively allocate all 128 bits to the counter (where even if we did use nonces, it'd be
      with a counter). This is done without violating the standardized API via mapping our 128-bit
      counter into a 32-bit block and 96-bit nonce.
    */
    let chacha20 = {
      let (counter, nonce) = self.counter.split_ref::<U4>();
      let mut chacha20 = ChaCha20::new(&self.key, nonce);
      let block = u32::from_le_bytes(<[u8; 4]>::from(*counter));
      chacha20.set_block_pos(block);
      chacha20
    };

    // Increment the counter
    let overflow = increment_counter(&mut self.counter);
    /*
      We invalidate this for future use but do not return an error _now_. This packet is still
      well-defined and secure. It's the _next_ packet which is invalid.
    */
    self.invalid |= overflow;

    Ok(chacha20)
  }

  /// Decrypt the packet.
  pub(super) fn decrypt_now(&mut self) -> Result<(), EncryptionError> {
    debug_assert!(!self.packet_in_progress());
    debug_assert_eq!(usize::from(self.message_progress), self.message.len());

    // Verify the MAC and decrypt the packet
    let packet: &_ = {
      let chacha20 = self.cipher()?;
      let packet = &mut self.packet;
      let (packet, packet_mac): (&mut _, &mut _) =
        packet.split_last_chunk_mut::<MAC_LEN_USIZE>().unwrap();
      let packet_mac: &_ = packet_mac;

      let mac = apply_chacha20(chacha20, false, packet);
      if !bool::from(packet_mac.ct_eq(&mac)) {
        return Err(self.invalidate());
      }
      packet
    };

    // Retrieve the message
    {
      let (packet, message_len): (&_, &_) =
        packet.split_last_chunk::<LEN_ENCODING_USIZE>().unwrap();
      debug_assert_eq!(packet.len(), self.message.len());

      let message_len = u16::from_le_bytes(*message_len);
      if message_len == 0 {
        return Err(self.invalidate());
      }
      if message_len > <MessageSize as Unsigned>::U16 {
        return Err(self.invalidate());
      }
      let padding = <MessageSize as Unsigned>::U16 - message_len;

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

  pub(super) fn encrypt_now(&mut self) -> Result<(), EncryptionError> {
    debug_assert!(!self.packet_in_progress());
    debug_assert_ne!(self.message_progress, 0);

    {
      let chacha20 = self.cipher()?;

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

      let mac = apply_chacha20(chacha20, true, packet);
      mac_dst.copy_from_slice(&mac);
    }

    self.packet_progress = 0;
    self.message_progress = 0;

    Ok(())
  }
}

#[test]
fn test_increment_counter() {
  let mut counter = Array::<u8, U16>::from_fn(|_| 0);
  let mut counter_u32 = 0u32;
  #[expect(clippy::checked_conversions)]
  while counter_u32 <= u32::from(u16::MAX) {
    counter_u32 += u32::from(BLOCKS_PER_PACKET);
    let overflow = increment_counter(&mut counter);
    assert!(!bool::from(overflow));
    assert_eq!(&counter[.. 4], counter_u32.to_le_bytes());
    for b in &counter[4 ..] {
      assert_eq!(*b, 0);
    }
  }

  counter.fill(0xff);
  counter[0] = 0u8.wrapping_sub(2 * BLOCKS_PER_PACKET);
  let overflow = increment_counter(&mut counter);
  assert!(!bool::from(overflow));
  let overflow = increment_counter(&mut counter);
  assert!(bool::from(overflow));
}

#[test]
fn test_apply_chacha20() {
  use rand_core::{RngCore as _, OsRng};
  use chacha20::cipher::StreamCipher as _;

  let mut key = [0; 32];
  OsRng.fill_bytes(&mut key);
  let mut nonce = [0; 12];
  OsRng.fill_bytes(&mut nonce);

  // Run our `apply_chacha20` over a packet
  let mut packet = [0; <PacketSize as Unsigned>::USIZE - MAC_LEN_USIZE];
  let packet_mac = apply_chacha20(ChaCha20::new((&key).into(), (&nonce).into()), true, &mut packet);

  // Run the provided `<ChaCha20 as StreamCipher>::apply_keystream`
  {
    let mut chacha20 = chacha20::ChaCha20::new((&key).into(), (&nonce).into());

    let mut mac_key = [0; 16];
    chacha20.apply_keystream(mac_key.as_mut());
    assert_eq!(packet_mac, mac(&mac_key, &packet));

    chacha20.apply_keystream(&mut packet);
  }

  // They should XOR back to 0
  for b in &packet {
    assert_eq!(*b, 0);
  }
}

#[test]
fn packet() {
  use rand_core::{RngCore as _, OsRng};

  let mut encryption_key = [0; 32];
  OsRng.fill_bytes(&mut encryption_key);

  let mut encrypt = Encryption::new((&encryption_key).into());
  encrypt.packet_progress = <PacketSize as Unsigned>::U16;
  let mut decrypt = Encryption::new((&encryption_key).into());
  decrypt.message_progress = <MessageSize as Unsigned>::U16;
  let mut counter_u32 = 0u32;

  let mut message = [0; <MessageSize as Unsigned>::USIZE];
  for message_len in 1 ..= <MessageSize as Unsigned>::U16 {
    assert_eq!(encrypt.message_progress, 0);
    assert_eq!(encrypt.packet_progress, <PacketSize as Unsigned>::U16);

    assert_eq!(decrypt.message_progress, <MessageSize as Unsigned>::U16);
    assert_eq!(decrypt.packet_progress, 0);

    let message = &mut message[.. usize::from(message_len)];
    OsRng.fill_bytes(message);
    encrypt.message[.. usize::from(message_len)].copy_from_slice(message);
    encrypt.message_progress = message_len;
    let () = encrypt.encrypt_now().map_err(|EncryptionError| ()).unwrap();

    assert_eq!(encrypt.message_progress, 0);
    assert_eq!(encrypt.packet_progress, 0);
    for b in &encrypt.message {
      assert_eq!(*b, 0);
    }

    decrypt.packet.copy_from_slice(&encrypt.packet);
    encrypt.packet_progress = <PacketSize as Unsigned>::U16;
    decrypt.packet_progress = <PacketSize as Unsigned>::U16;

    let () = decrypt.decrypt_now().map_err(|EncryptionError| ()).unwrap();
    assert_eq!(decrypt.packet_progress, 0);
    for b in &decrypt.packet {
      assert_eq!(*b, 0);
    }
    assert_eq!(&decrypt.message[usize::from(decrypt.message_progress) ..], message);
    decrypt.message_progress += message_len;

    counter_u32 += u32::from(BLOCKS_PER_PACKET);
    let check_counter = |counter: &[u8]| {
      assert_eq!(&counter[.. 4], counter_u32.to_le_bytes());
      for b in &counter[4 ..] {
        assert_eq!(*b, 0);
      }
    };
    check_counter(&encrypt.counter);
    check_counter(&decrypt.counter);
  }
}

#[test]
fn packet_at_threshold() {
  use rand_core::{RngCore as _, OsRng};

  let mut encryption_key = [0; 32];
  OsRng.fill_bytes(&mut encryption_key);

  let mut encrypt = Encryption::new((&encryption_key).into());
  encrypt.packet_progress = <PacketSize as Unsigned>::U16;
  let mut decrypt = Encryption::new((&encryption_key).into());
  decrypt.message_progress = <MessageSize as Unsigned>::U16;

  let set_counter = |counter: &mut [u8]| {
    counter[0] = 0u8.wrapping_sub(BLOCKS_PER_PACKET);
    for b in &mut counter[1 ..] {
      *b = 0xff;
    }
  };
  set_counter(&mut encrypt.counter);
  set_counter(&mut decrypt.counter);

  // This packet should work
  {
    let mut message = [0; <MessageSize as Unsigned>::USIZE];
    OsRng.fill_bytes(&mut message);

    encrypt.message[.. usize::from(<MessageSize as Unsigned>::U16)].copy_from_slice(&message);
    encrypt.message_progress = <MessageSize as Unsigned>::U16;
    let () = encrypt.encrypt_now().map_err(|EncryptionError| ()).unwrap();

    decrypt.packet.copy_from_slice(&encrypt.packet);
    encrypt.packet_progress = <PacketSize as Unsigned>::U16;
    decrypt.packet_progress = <PacketSize as Unsigned>::U16;

    let () = decrypt.decrypt_now().map_err(|EncryptionError| ()).unwrap();
    assert_eq!(&decrypt.message[usize::from(decrypt.message_progress) ..], message);
    decrypt.message_progress += <MessageSize as Unsigned>::U16;
  }

  // The counter should have overflowed
  let check_counter = |counter: &[u8]| {
    for b in counter {
      assert_eq!(*b, 0);
    }
  };
  check_counter(&encrypt.counter);
  check_counter(&decrypt.counter);

  // Further encryptions should fail
  assert!(bool::from(encrypt.invalid));
  assert!(bool::from(decrypt.invalid));
  encrypt.message_progress = <MessageSize as Unsigned>::U16;
  assert!(matches!(encrypt.encrypt_now(), Err(EncryptionError)));
  // This is necessary to attempt a further decryption, though it shouldn't be reachable between
  // honest participants
  decrypt.packet_progress = <PacketSize as Unsigned>::U16;
  assert!(matches!(decrypt.decrypt_now(), Err(EncryptionError)));
}
