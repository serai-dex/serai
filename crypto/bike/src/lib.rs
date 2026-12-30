#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![expect(non_camel_case_types)] // Used for `typenum` types, which we interpret as constants
#![expect(non_snake_case)] // Used for parity with the specification
#![no_std]

use core::ops::Mul;

use rand_core::CryptoRng;
use hybrid_array::{
  typenum::{Unsigned, U0, U2},
  Array,
};
use crypto_bigint::{
  zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing},
  ctutils::{CtEq as _, CtSelect as _},
  Limb,
};
use shake::{
  digest::{Update as _, ExtendableOutput as _},
  Shake256,
};

mod ring;
use ring::RingElement;

mod decoder;
use decoder::{popcnt, decode};

mod sample;
use sample::{SampleReason, constant_weight_words};

mod L_K;
use L_K::{L, K};

mod parameters;
use parameters::RHO_BYTES;
pub use parameters::{Parameters, Bike128, Bike192, Bike256, SleekLt128, SleekLt192, SleekLt256};

mod bytes;
pub use bytes::{RingElementBytes as EncapsulationKeyBytes, EncapsulationBytes};

/// $\mu$ from BIKE.
///
/// This is approximate to an encapsulation key's (cryptographically insecure) fingerprint, being
/// its truncation to just $\rho$ bytes.
#[derive(Clone)]
struct Mu(Array<u8, RHO_BYTES>);

/// A BIKE decapsulation key.
pub struct DecapsulationKey<P: Parameters> {
  h_0: RingElement<P::R_LIMBS>,
  h_1: RingElement<P::R_LIMBS>,
  mu: Mu,
  sigma: Array<u8, RHO_BYTES>,
}

impl<P: Parameters> Clone for DecapsulationKey<P> {
  fn clone(&self) -> Self {
    let Self { h_0, h_1, mu, sigma } = self;
    Self { h_0: h_0.clone(), h_1: h_1.clone(), mu: mu.clone(), sigma: *sigma }
  }
}

impl<P: Parameters> Drop for DecapsulationKey<P> {
  fn drop(&mut self) {
    let Self { h_0, h_1, mu: Mu(mu), sigma } = self;
    h_0.zeroize();
    h_1.zeroize();
    mu.zeroize();
    sigma.zeroize();
  }
}
impl<P: Parameters> ZeroizeOnDrop for DecapsulationKey<P> {}

/// A BIKE encapsulation key.
pub struct EncapsulationKey<P: Parameters>(RingElement<P::R_LIMBS>);
impl<P: Parameters> Clone for EncapsulationKey<P> {
  fn clone(&self) -> Self {
    let Self(key) = self;
    Self(key.clone())
  }
}

impl Mu {
  /// Sample the error vector `e` from $H(m, \mu)$.
  ///
  /// This uses the methodology defined in section 2.4 of the BIKE specification.
  fn e<P: Parameters>(&self, m: &[u8]) -> (RingElement<P::R_LIMBS>, RingElement<P::R_LIMBS>) {
    #[expect(clippy::needless_borrows_for_generic_args)]
    let mut e = Shake256::default().chain(m).chain(&self.0).finalize_xof();
    let e = constant_weight_words::<P::R_LIMBS, P::R_LIMBS>(
      &mut e,
      SampleReason::Error,
      P::T,
      2 * u32::from(P::R),
    );

    let r_limbs = u32::from(P::R).div_ceil(Limb::BITS);
    #[expect(clippy::as_conversions)] // `(u16 / u32) <= u16::MAX`, `usize::from(u16::MAX)`
    let r_limbs = r_limbs as usize;
    let in_limb = u32::from(P::R) % Limb::BITS;
    let offset = Limb::BITS - in_limb;

    // Set `e_1` to `concat(e.0, e.1)[r_limbs .. (2 * r_limbs)]`
    let mut e_1 = Array::<Limb, P::R_LIMBS>::from_fn(|_| Limb::ZERO);
    for (i, limb) in e.0[r_limbs ..].iter().chain(&e.1).take(r_limbs).enumerate() {
      e_1[i] = *limb;
    }
    // Shift `e_1` up while setting its lowest bits to `e.0[r_limbs - 1][in_limb ..]`
    if in_limb != 0 {
      let mut carry = e.0[r_limbs - 1] >> in_limb;
      for i in 0 .. r_limbs {
        let next_carry = e_1[i] >> in_limb;
        e_1[i] = (e_1[i] << offset) | carry;
        carry = next_carry;
      }
      debug_assert!(bool::from(carry.is_zero()));
    }
    let e_1 = RingElement::from_limbs(e_1);

    // Set `e_0` to `e.0[.. r_limbs]`
    let mut e_0 = e.0;
    for limb in &mut e_0[r_limbs ..] {
      *limb = Limb::ZERO;
    }
    // Clear the bits belong to `e_1` from `e.0[r_limbs - 1]`
    if in_limb != 0 {
      e_0[r_limbs - 1] &= (Limb::ONE << in_limb) - Limb::ONE;
    }
    let e_0 = RingElement::from_limbs(e_0);

    (e_0, e_1)
  }
}

impl<P: Parameters> EncapsulationKey<P> {
  fn mu(&self) -> Mu {
    let mut mu = Array::<u8, RHO_BYTES>::default();

    {
      let mut limbs = self.0.as_limbs().iter();
      let mut mu: &mut [u8] = mu.as_mut();
      while !mu.is_empty() {
        let Some(limb) = limbs.next() else { break };
        let limb = limb.to_le_bytes();
        let len = mu.len().min(limb.len());
        let dst = mu.split_off_mut(.. len).expect("range is within `mu`'s length");
        dst.copy_from_slice(&limb[.. len]);
      }
    }

    Mu(mu)
  }
}

impl<P: Parameters> DecapsulationKey<P> {
  /// Derive a new decapsulation key from a seed.
  ///
  /// This returns the decapsulation key and the corresponding encapsulation key.
  pub fn new(
    seed: &Array<u8, <RHO_BYTES as Mul<U2>>::Output>,
  ) -> (DecapsulationKey<P>, EncapsulationKey<P>) {
    let mut rng =
      Shake256::default().chain(&seed[.. <RHO_BYTES as Unsigned>::USIZE]).finalize_xof();

    let (h_0, Array([])) = constant_weight_words::<P::R_LIMBS, U0>(
      &mut rng,
      SampleReason::Key,
      P::W_DIV_2,
      u32::from(P::R),
    );
    let h_0 = RingElement::from_limbs(h_0);

    let (h_1, Array([])) = constant_weight_words::<P::R_LIMBS, U0>(
      &mut rng,
      SampleReason::Key,
      P::W_DIV_2,
      u32::from(P::R),
    );
    let h_1 = RingElement::from_limbs(h_1);

    let h = h_0.clone().invert(P::R).mul(&h_1, P::R);
    let h = EncapsulationKey(h);

    let mut sigma = Array::<u8, RHO_BYTES>::default();
    sigma.copy_from_slice(&seed[<RHO_BYTES as Unsigned>::USIZE ..]);

    (DecapsulationKey { h_0, h_1, mu: h.mu(), sigma }, h)
  }

  /// Sample a new decapsulation key.
  ///
  /// This returns its seed, the decapsulation key, and the corresponding encapsulation key.
  #[expect(clippy::type_complexity)]
  pub fn sample(
    mut rng: impl CryptoRng,
  ) -> (
    Zeroizing<Array<u8, <RHO_BYTES as Mul<U2>>::Output>>,
    (DecapsulationKey<P>, EncapsulationKey<P>),
  ) {
    let mut seed = Zeroizing::new(Array::<u8, <RHO_BYTES as Mul<U2>>::Output>::default());
    rng.fill_bytes(seed.as_mut());
    let key_pair = Self::new(&seed);
    (seed, key_pair)
  }
}

/// A BIKE-encapsulated key.
pub struct Encapsulation<P: Parameters> {
  c_0: RingElement<P::R_LIMBS>,
  c_1: Array<u8, RHO_BYTES>,
}

impl<P: Parameters> EncapsulationKey<P> {
  /// Encapsulate a randomly-sampled key.
  ///
  /// This returns the derived shared key and the corresponding encapsulation.
  pub fn encapsulate(
    &self,
    mut rng: impl CryptoRng,
  ) -> (Zeroizing<Array<u8, RHO_BYTES>>, Encapsulation<P>) {
    let mut m = Zeroizing::new(Array::<u8, RHO_BYTES>::default());
    rng.fill_bytes(&mut m);

    let (e_0, e_1) = self.mu().e::<P>(&m);

    let mut c_1 = *m;
    for (dst, src) in c_1.iter_mut().zip(L::<RHO_BYTES>::hash(P::R, &e_0, &e_1).as_ref()) {
      *dst ^= src;
    }
    let c_0 = e_0 + &e_1.mul(&self.0, P::R);

    K::<RHO_BYTES>::hash(P::R, &mut m, &c_0, &c_1);
    (m, Encapsulation { c_0, c_1 })
  }
}

impl<P: Parameters> DecapsulationKey<P> {
  /// Decpasulate an encapsulated key.
  ///
  /// This returns the derived shared key.
  pub fn decapsulate(&self, encapsulation: Encapsulation<P>) -> Zeroizing<Array<u8, RHO_BYTES>> {
    let Encapsulation { c_0, c_1 } = encapsulation;
    let (mut e_apo_0, mut e_apo_1) =
      decode::<P>((self.h_0.clone(), self.h_1.clone()), &c_0.clone().mul(&self.h_0, P::R));

    let mut m_apo = c_1;
    for (dst, src) in m_apo.iter_mut().zip(L::<RHO_BYTES>::hash(P::R, &e_apo_0, &e_apo_1).as_ref())
    {
      *dst ^= src;
    }

    let (mut e_0, mut e_1) = self.mu.e::<P>(&m_apo);
    let correct = e_0.ct_eq(&e_apo_0) & e_1.ct_eq(&e_apo_1);
    e_0.zeroize();
    e_apo_0.zeroize();
    e_1.zeroize();
    e_apo_1.zeroize();

    let mut m = Zeroizing::new(Array::<u8, RHO_BYTES>::default());
    for i in 0 .. <RHO_BYTES as Unsigned>::USIZE {
      m[i] = <_>::ct_select(&self.sigma[i], &m_apo[i], correct);
    }
    m_apo.zeroize();

    K::<RHO_BYTES>::hash(P::R, &mut m, &c_0, &c_1);
    m
  }
}

#[cfg(test)]
fn test_for_parameters<P: Parameters>() {
  extern crate std;
  use std::time::Instant;

  use getrandom::SysRng;
  use rand_core::{Rng as _, UnwrapErr};
  let mut rng = UnwrapErr(SysRng);

  let mut seed = Array::default();
  rng.fill_bytes(&mut seed);

  let start = Instant::now();
  let (decapsulation_key, encapsulation_key) = DecapsulationKey::<P>::new(&seed);
  std::println!("Key pair in {}ms", start.elapsed().as_millis());

  for encapsulation_key in [
    encapsulation_key.clone(),
    EncapsulationKey::<P>::from_bytes(encapsulation_key.clone().to_bytes()).unwrap(),
    EncapsulationKey::from_uniform_bytes(encapsulation_key.to_uniform_bytes(rng)),
  ] {
    let start = Instant::now();
    let (shared_key, encapsulation) = encapsulation_key.encapsulate(rng);
    std::println!("Encapsulation in {}ms", start.elapsed().as_millis());

    for encapsulation in [
      Encapsulation::<P> { c_0: encapsulation.c_0.clone(), c_1: encapsulation.c_1 },
      Encapsulation::<P>::from_bytes(
        &Encapsulation::<P> { c_0: encapsulation.c_0.clone(), c_1: encapsulation.c_1 }.to_bytes(),
      )
      .unwrap(),
      Encapsulation::from_uniform_bytes(&encapsulation.to_uniform_bytes(rng)),
    ] {
      let start = Instant::now();
      let decoded_shared_key = decapsulation_key.decapsulate(encapsulation);
      std::println!("Decapsulation in {}ms", start.elapsed().as_millis());

      assert!(bool::from(shared_key.ct_eq(&decoded_shared_key)));
    }
  }
}
#[test]
fn bike128() {
  test_for_parameters::<Bike128>();
}
#[test]
fn bike192() {
  test_for_parameters::<Bike192>();
}
#[test]
fn bike256() {
  test_for_parameters::<Bike256>();
}
#[test]
fn sleek_lt128() {
  test_for_parameters::<SleekLt128>();
}
#[test]
fn sleek_lt192() {
  test_for_parameters::<SleekLt192>();
}
#[test]
fn sleek_lt256() {
  test_for_parameters::<SleekLt256>();
}
