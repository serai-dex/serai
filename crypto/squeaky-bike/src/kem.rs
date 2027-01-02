use zeroize::Zeroizing;

use blake2::{digest::Digest as _, Blake2b512};

use rand_core::{RngCore, CryptoRng};
use minimal_ed448::{ciphersuite::group::GroupEncoding, x448};

pub(super) type SharedSecret = Zeroizing<blake2::digest::Output<Blake2b512>>;

struct RandCore10<R>(R);
impl<R: RngCore> rand_core_10::TryRng for RandCore10<R> {
  type Error = core::convert::Infallible;
  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    Ok(self.0.next_u32())
  }
  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    Ok(self.0.next_u64())
  }
  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    self.0.fill_bytes(dst);
    Ok(())
  }
}
impl<R: RngCore + CryptoRng> rand_core_10::TryCryptoRng for RandCore10<R> {}

fn x448(
  mut rng: impl RngCore + CryptoRng,
) -> (x448::PrivateKey, <minimal_ed448::Decaf448 as GroupEncoding>::Repr) {
  loop {
    let private_key = x448::PrivateKey::random(&mut rng);
    let Some(public_key) = private_key.public_key().to_uniform_bytes_compact(&mut rng) else {
      continue;
    };
    break (private_key, public_key);
  }
}

pub(super) type KemPacket = [u8; 2 * crate::PACKET_SIZE_USIZE];

pub(super) struct Kem {
  transcript: Blake2b512,
  x448: x448::PrivateKey,
  bike: bike::DecapsulationKey<bike::SleekLt128>,
}

impl Kem {
  pub(super) fn dialer(mut rng: impl RngCore + CryptoRng) -> (Self, KemPacket) {
    let (x448_private_key, x448_public_key) = x448(&mut rng);
    let mut bike_rng = RandCore10(rng);
    let (_seed, (bike_decapsulation_key, bike_encapsulation_key)) =
      bike::DecapsulationKey::<bike::SleekLt128>::sample(&mut bike_rng);

    let mut key_exchange: KemPacket = [0u8; _];
    {
      let key_exchange = &mut key_exchange;

      // Write in the key exchanges
      let x448 = x448_public_key.as_ref();
      let (x448_dst, key_exchange) = key_exchange.split_at_mut(x448.len());
      x448_dst.copy_from_slice(x448);

      let bike = bike_encapsulation_key.to_uniform_bytes(&mut bike_rng);
      let bike = bike.as_ref();
      let (bike_dst, key_exchange) = key_exchange.split_at_mut(bike.len());
      bike_dst.copy_from_slice(bike);

      // Fill whatever remains of the packet with random bytes
      let RandCore10(mut rng) = bike_rng;
      rng.fill_bytes(key_exchange);
    }

    #[expect(clippy::needless_borrows_for_generic_args)]
    let transcript = Blake2b512::new().chain_update(&key_exchange);

    (Self { transcript, x448: x448_private_key, bike: bike_decapsulation_key }, key_exchange)
  }

  #[expect(clippy::large_types_passed_by_value)]
  pub(super) fn listener(
    mut rng: impl RngCore + CryptoRng,
    key_exchange: KemPacket,
  ) -> (SharedSecret, KemPacket) {
    let mut dialer_x448 = <minimal_ed448::Decaf448 as GroupEncoding>::Repr::default();
    let mut bike = bike::EncapsulationKeyBytes::<bike::SleekLt128, true>::default();
    {
      let mut key_exchange = key_exchange.as_ref();

      let x448 = dialer_x448.as_mut();
      let x448_src;
      (x448_src, key_exchange) = key_exchange.split_at(x448.len());
      x448.copy_from_slice(x448_src);

      let bike = bike.as_mut();
      let bike_src;
      (bike_src, key_exchange) = key_exchange.split_at(bike.len());
      bike.copy_from_slice(bike_src);

      let _ = key_exchange;
    }

    #[expect(clippy::needless_borrows_for_generic_args)]
    let transcript = Blake2b512::new().chain_update(&key_exchange);

    let (x448_private_key, x448_public_key) = x448(&mut rng);
    let x448 = x448::PublicKey::from_uniform_bytes_compact(dialer_x448) * &x448_private_key;
    let bike = bike::EncapsulationKey::<bike::SleekLt128>::from_uniform_bytes(bike);
    let mut bike_rng = RandCore10(rng);
    let (bike, bike_encapsulation) = bike.encapsulate(&mut bike_rng);

    let mut key_exchange = key_exchange;
    {
      let key_exchange = &mut key_exchange;

      let x448 = x448_public_key.as_ref();
      let (x448_dst, key_exchange) = key_exchange.split_at_mut(x448.len());
      x448_dst.copy_from_slice(x448);

      let bike = bike_encapsulation.to_uniform_bytes(&mut bike_rng);
      let bike = bike.as_ref();
      let (bike_dst, key_exchange) = key_exchange.split_at_mut(bike.len());
      bike_dst.copy_from_slice(bike);

      let RandCore10(mut rng) = bike_rng;
      rng.fill_bytes(key_exchange);
    }

    #[expect(clippy::needless_borrows_for_generic_args)]
    let shared_secret = Zeroizing::new(
      transcript.chain_update(&key_exchange).chain_update(x448).chain_update(bike).finalize(),
    );

    (shared_secret, key_exchange)
  }

  #[expect(clippy::large_types_passed_by_value)]
  pub(super) fn shared_secret(self, key_exchange: KemPacket) -> SharedSecret {
    let mut x448 = <minimal_ed448::Decaf448 as GroupEncoding>::Repr::default();
    let mut bike = bike::EncapsulationBytes::<bike::SleekLt128, true>::default();
    {
      let mut key_exchange = key_exchange.as_ref();

      let x448 = x448.as_mut();
      let x448_src;
      (x448_src, key_exchange) = key_exchange.split_at(x448.len());
      x448.copy_from_slice(x448_src);

      let bike = bike.as_mut();
      let bike_src;
      (bike_src, key_exchange) = key_exchange.split_at(bike.len());
      bike.copy_from_slice(bike_src);

      let _ = key_exchange;
    }

    let x448 = x448::PublicKey::from_uniform_bytes_compact(x448) * &self.x448;
    let bike = bike::Encapsulation::<bike::SleekLt128>::from_uniform_bytes(&bike);
    let bike = self.bike.decapsulate(bike);

    Zeroizing::new(
      self.transcript.chain_update(key_exchange).chain_update(x448).chain_update(bike).finalize(),
    )
  }
}

#[test]
fn test() {
  use rand_core::OsRng;

  for _ in 0 .. 128 {
    let (kem, dialer_packet) = Kem::dialer(OsRng);
    let (listener_shared_secret, listener_packet) = Kem::listener(OsRng, dialer_packet);
    let dialer_shared_secret = kem.shared_secret(listener_packet);
    assert_eq!(listener_shared_secret, dialer_shared_secret);
  }
}
