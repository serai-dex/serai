use zeroize::Zeroizing;

use blake2::{digest::Digest as _, Blake2b512};

use rand_core::{RngCore, CryptoRng};
use minimal_ed448::{ciphersuite::group::GroupEncoding, x448};

use crate::PACKET_SIZE_USIZE;

pub(super) type SharedSecret = Zeroizing<blake2::digest::Output<Blake2b512>>;

pub(super) struct Kem {
  our_kem: [u8; PACKET_SIZE_USIZE],
  x448: x448::PrivateKey,
}

impl Kem {
  pub(super) fn new(rng: &mut (impl RngCore + CryptoRng)) -> (Self, [u8; PACKET_SIZE_USIZE]) {
    let (x448_private_key, x448_public_key) = loop {
      let private_key = x448::PrivateKey::random(rng);
      let Some(public_key) = private_key.public_key().to_uniform_bytes_compact(rng) else {
        continue;
      };
      break (private_key, public_key);
    };

    let mut key_exchange = [0u8; PACKET_SIZE_USIZE];
    {
      let key_exchange = &mut key_exchange;

      // Write in the key exchange
      let x448 = x448_public_key.as_ref();
      let (x448_dst, key_exchange) = key_exchange.split_at_mut(x448.len());
      x448_dst.copy_from_slice(x448);

      // Fill whatever remains of the packet with random bytes
      rng.fill_bytes(key_exchange);
    }
    (Self { our_kem: key_exchange, x448: x448_private_key }, key_exchange)
  }

  pub(super) fn shared_secret(
    self,
    is_dialer: bool,
    packet: &[u8; PACKET_SIZE_USIZE],
  ) -> SharedSecret {
    let mut x448 = <minimal_ed448::Decaf448 as GroupEncoding>::Repr::default();
    {
      let mut packet = packet.as_ref();

      let x448 = x448.as_mut();
      let x448_src;
      (x448_src, packet) = packet.split_at(x448.len());
      x448.copy_from_slice(x448_src);

      let _ = packet;
    }
    let x448 = x448::PublicKey::from_uniform_bytes_compact(x448) * &self.x448;

    let (dialer_kem, listener_kem) =
      if is_dialer { (&self.our_kem, packet) } else { (packet, &self.our_kem) };

    Zeroizing::new(
      Blake2b512::new()
        .chain_update(dialer_kem)
        .chain_update(listener_kem)
        .chain_update(x448)
        .finalize(),
    )
  }
}
