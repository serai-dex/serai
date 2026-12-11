#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

use core::{
  ops::Deref as _,
  fmt::{self, Debug},
};
extern crate alloc;
use alloc::{boxed::Box, sync::Arc};
use std_shims::{prelude::*, collections::HashMap, io};

use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

use ciphersuite::{
  group::{
    ff::{Field as _, PrimeField},
    Group as _, GroupEncoding,
  },
  GroupIo,
};

/// The ID of a participant.
///
/// This is defined as a non-zero [`u16`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Participant(u16);
impl Participant {
  /// Create a new Participant identifier from a [`u16`].
  pub const fn new(i: u16) -> Option<Participant> {
    if i == 0 { None } else { Some(Participant(i)) }
  }

  /// Convert a Participant identifier to bytes.
  ///
  /// This is scheduled for removal as it's unclear in which method, and no inverse is provided.
  // TODO
  #[doc(hidden)]
  pub const fn to_bytes(&self) -> [u8; 2] {
    self.0.to_le_bytes()
  }

  /// Create an iterator over all possible participant indexes.
  pub fn iter() -> impl Iterator<Item = Participant> {
    struct ParticipantIterator(u16);
    impl Iterator for ParticipantIterator {
      type Item = Participant;
      fn next(&mut self) -> Option<Self::Item> {
        self.0 = self.0.checked_add(1)?;
        Some(Participant(self.0))
      }
    }
    ParticipantIterator(0)
  }
}

impl From<Participant> for u16 {
  fn from(participant: Participant) -> u16 {
    participant.0
  }
}

impl fmt::Display for Participant {
  fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
    write!(f, "{}", self.0)
  }
}

/// Errors encountered when working with threshold keys.
#[derive(Clone, Debug)]
pub enum DkgError {
  /// A parameter was zero.
  ZeroParameter {
    /// The specified threshold.
    t: u16,
    /// The specified total amount of participants.
    n: u16,
  },

  /// The threshold exceeded the amount of participants.
  InvalidThreshold {
    /// The specified threshold.
    t: u16,
    /// The specified total amount of participants.
    n: u16,
  },

  /// Invalid participant identifier.
  InvalidParticipant {
    /// The total amount of participants.
    n: u16,
    /// The specified participant.
    participant: Participant,
  },

  /// An incorrect amount of participants was specified.
  IncorrectAmountOfVerificationShares {
    /// The amount of participants.
    n: u16,
    /// The amount of shares provided.
    shares: usize,
  },

  /// The secret share was not consistent with the context.
  IncorrectSecretShare,

  /// An inapplicable method of interpolation was specified.
  InapplicableInterpolation(&'static str),

  /// An incorrect amount of participants was specified.
  IncorrectAmountOfParticipants {
    /// The threshold required.
    t: u16,
    /// The total amount of participants.
    n: u16,
    /// The amount of participants specified.
    amount: usize,
  },

  /// A participant was duplicated.
  DuplicatedParticipant(Participant),

  /// Not participating in declared signing set.
  NotParticipating,
}

impl fmt::Display for DkgError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::ZeroParameter { t, n } => {
        write!(f, "a parameter was 0 (threshold {t}, participants {n})")
      }
      Self::InvalidThreshold { t, n } => {
        write!(f, "invalid threshold (max {n}, got {t})")
      }
      Self::InvalidParticipant { n, participant } => {
        write!(f, "invalid participant (1 <= participant <= {n}, yet participant is {participant})")
      }
      Self::IncorrectAmountOfVerificationShares { n, shares } => {
        write!(f, "incorrect amount of verification shares (n = {n} yet {shares} provided)")
      }
      Self::IncorrectSecretShare => {
        write!(f, "secret share inconsistent with the context")
      }
      Self::InapplicableInterpolation(method) => {
        write!(f, "inapplicable method of interpolation ({method})")
      }
      Self::IncorrectAmountOfParticipants { t, n, amount } => {
        write!(f, "incorrect amount of participants. {t} <= amount <= {n}, yet amount is {amount}")
      }
      Self::DuplicatedParticipant(l) => {
        write!(f, "a participant ({l}) was duplicated")
      }
      Self::NotParticipating => {
        write!(f, "not participating in declared signing set")
      }
    }
  }
}

impl core::error::Error for DkgError {}

/// Parameters for a multisig.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ThresholdParams {
  /// Participants needed to sign on behalf of the group.
  t: u16,
  /// Amount of participants.
  n: u16,
  /// Index of the participant being acted for.
  i: Participant,
}

/// An iterator over all participant indexes.
struct AllParticipantIndexes {
  i: u16,
  n: u16,
}
impl Iterator for AllParticipantIndexes {
  type Item = Participant;
  fn next(&mut self) -> Option<Participant> {
    if self.i > self.n {
      None?;
    }
    let res = Participant::new(self.i).unwrap();

    // If i == n == u16::MAX, we cause `i > n` by setting `n` to `0` so the iterator becomes empty
    if self.i == u16::MAX {
      self.n = 0;
    } else {
      self.i += 1;
    }

    Some(res)
  }
}

impl ThresholdParams {
  /// Create a new set of parameters.
  pub const fn new(t: u16, n: u16, i: Participant) -> Result<ThresholdParams, DkgError> {
    if (t == 0) || (n == 0) {
      return Err(DkgError::ZeroParameter { t, n });
    }

    if t > n {
      return Err(DkgError::InvalidThreshold { t, n });
    }
    if i.0 > n {
      return Err(DkgError::InvalidParticipant { n, participant: i });
    }

    Ok(ThresholdParams { t, n, i })
  }

  /// The threshold for a multisig with these parameters.
  pub const fn t(&self) -> u16 {
    self.t
  }
  /// The amount of participants for a multisig with these parameters.
  pub const fn n(&self) -> u16 {
    self.n
  }
  /// The participant index of the share with these parameters.
  pub const fn i(&self) -> Participant {
    self.i
  }

  /// An iterator over all participant indexes.
  pub fn all_participant_indexes(&self) -> impl Iterator<Item = Participant> {
    AllParticipantIndexes { i: 1, n: self.n }
  }
}

/// A method of interpolation.
#[derive(Clone, Debug)]
pub enum Interpolation<F: PrimeField> {
  /// A list of constant coefficients, one for each of the secret key shares.
  /*
    There's no benefit to using a full linear combination here, as the additive term would have
    an entirely known evaluation with a fixed, public coefficient of `1`. Accordingly, the entire
    key can simply be offset with the additive term to achieve the same effect.
  */
  Constant(Box<[F]>),
  /// Lagrange interpolation.
  Lagrange,
}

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

impl<F: PrimeField> Interpolation<F> {
  /// The interpolation factor for this participant, for the included set of participants.
  ///
  /// This MAY panic or return an undefined value for inapplicable choices of `i`, `included` (such
  /// as a non-existent `i` or a included set of size less than the threshold).
  fn interpolation_factor(&self, i: Participant, included: &[Participant]) -> F {
    match self {
      Interpolation::Constant(c) => c[usize::from(u16::from(i) - 1)],
      Interpolation::Lagrange => lagrange::<F>(i, included),
    }
  }
}

/// A key share for a thresholdized secret key.
///
/// This is the 'core' structure containing all relevant data, expected to be wrapped into an
/// heap-allocated pointer to minimize copies on the stack (`ThresholdKeys`, the publicly exposed
/// type).
#[derive(Clone)]
struct ThresholdCore<C: GroupIo> {
  params: ThresholdParams,
  group_key: C::G,
  verification_shares: HashMap<Participant, C::G>,
  interpolation: Interpolation<C::F>,
  secret_share: Zeroizing<C::F>,
}

impl<C: GroupIo> fmt::Debug for ThresholdCore<C> {
  fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt
      .debug_struct("ThresholdCore")
      .field("params", &self.params)
      .field("group_key", &self.group_key)
      .field("verification_shares", &self.verification_shares)
      .field("interpolation", &self.interpolation)
      .finish_non_exhaustive()
  }
}

impl<C: GroupIo> Drop for ThresholdCore<C> {
  fn drop(&mut self) {
    let Self { params, group_key, verification_shares, interpolation, secret_share } = self;

    let ThresholdParams { t, n, i } = params;
    t.zeroize();
    n.zeroize();
    i.0.zeroize();

    group_key.zeroize();

    for share in verification_shares.values_mut() {
      share.zeroize();
    }

    match interpolation {
      Interpolation::Constant(weights) => weights.zeroize(),
      Interpolation::Lagrange => {}
    }
    *interpolation = Interpolation::Lagrange;

    secret_share.zeroize();
  }
}
impl<C: GroupIo> ZeroizeOnDrop for ThresholdCore<C> {}

/// Threshold keys usable for signing.
#[derive(Clone, Debug)]
pub struct ThresholdKeys<C: GroupIo> {
  // Core keys.
  core: Arc<ThresholdCore<C>>,

  // Scalar applied to these keys.
  scalar: C::F,
  // Offset applied to these keys.
  offset: C::F,
}

impl<C: GroupIo> Drop for ThresholdKeys<C> {
  fn drop(&mut self) {
    let Self { core: _, scalar, offset } = self;
    scalar.zeroize();
    offset.zeroize();
  }
}
impl<C: GroupIo> ZeroizeOnDrop for ThresholdKeys<C> {}

/// View of keys, interpolated and with the expected linear combination taken for usage.
#[derive(Clone)]
pub struct ThresholdView<C: GroupIo> {
  interpolation: Interpolation<C::F>,
  scalar: C::F,
  offset: C::F,
  group_key: C::G,
  included: Box<[Participant]>,
  secret_share: Zeroizing<C::F>,
  original_verification_shares: HashMap<Participant, C::G>,
  verification_shares: HashMap<Participant, C::G>,
}

impl<C: GroupIo> fmt::Debug for ThresholdView<C> {
  fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt
      .debug_struct("ThresholdView")
      .field("interpolation", &self.interpolation)
      .field("scalar", &self.scalar)
      .field("offset", &self.offset)
      .field("group_key", &self.group_key)
      .field("included", &self.included)
      .field("original_verification_shares", &self.original_verification_shares)
      .field("verification_shares", &self.verification_shares)
      .finish_non_exhaustive()
  }
}

impl<C: GroupIo> Drop for ThresholdView<C> {
  fn drop(&mut self) {
    let Self {
      interpolation,
      scalar,
      offset,
      group_key,
      included,
      secret_share,
      original_verification_shares,
      verification_shares,
    } = self;

    match interpolation {
      Interpolation::Constant(weights) => weights.zeroize(),
      Interpolation::Lagrange => {}
    }
    *interpolation = Interpolation::Lagrange;

    scalar.zeroize();
    offset.zeroize();
    group_key.zeroize();
    for i in included {
      i.0.zeroize();
    }
    secret_share.zeroize();
    for share in original_verification_shares.values_mut() {
      share.zeroize();
    }
    for share in verification_shares.values_mut() {
      share.zeroize();
    }
  }
}
impl<C: GroupIo> ZeroizeOnDrop for ThresholdView<C> {}

impl<C: GroupIo> ThresholdKeys<C> {
  /// Create a new set of ThresholdKeys.
  pub fn new(
    params: ThresholdParams,
    interpolation: Interpolation<C::F>,
    secret_share: Zeroizing<C::F>,
    verification_shares: HashMap<Participant, C::G>,
  ) -> Result<ThresholdKeys<C>, DkgError> {
    if verification_shares.len() != usize::from(params.n()) {
      Err(DkgError::IncorrectAmountOfVerificationShares {
        n: params.n(),
        shares: verification_shares.len(),
      })?;
    }
    for participant in verification_shares.keys().copied() {
      if u16::from(participant) > params.n() {
        Err(DkgError::InvalidParticipant { n: params.n(), participant })?;
      }
    }

    if (C::generator() * secret_share.deref()) != verification_shares[&params.i] {
      Err(DkgError::IncorrectSecretShare)?;
    }

    let group_key = match &interpolation {
      Interpolation::Constant(scalars) => {
        if params.t() != params.n() {
          Err(DkgError::InapplicableInterpolation("constant interpolation for keys where t != n"))?;
        }
        if scalars.len() != usize::from(params.n()) {
          Err(DkgError::InapplicableInterpolation(
            "constant interpolation for a different amount of participants than present",
          ))?;
        }

        multiexp::multiexp_vartime(
          &scalars
            .iter()
            .zip(Participant::iter().take(usize::from(params.n())))
            .map(|(scalar, i)| (*scalar, verification_shares[&i]))
            .collect::<Box<[_]>>(),
        )
      }

      Interpolation::Lagrange => {
        // Reconstruct each coefficient of the original secret-sharing polynomial
        let coefficients = {
          let included = || Participant::iter().take(usize::from(params.t()));
          let lagrange = {
            let included = included().collect::<Box<[_]>>();
            included.iter().map(|i| lagrange::<C::F>(*i, &included)).collect::<Box<[_]>>()
          };
          let inverses = included()
            .map(|i| C::F::from(u64::from(u16::from(i))).invert().unwrap())
            .collect::<Box<[_]>>();

          let mut evaluations = included().map(|i| verification_shares[&i]).collect::<Box<[_]>>();
          let mut coefficients = vec![C::G::identity(); usize::from(params.t())].into_boxed_slice();
          for coefficient in &mut coefficients {
            // Interpolate to the 0'th coefficient
            for (lagrange, evaluation) in lagrange.iter().zip(&evaluations) {
              *coefficient += (*evaluation) * lagrange;
            }
            // Subtract out the 0'th coefficient and shift each evaluation down
            for (inverse, evaluation) in inverses.iter().zip(&mut evaluations) {
              *evaluation -= *coefficient;
              *evaluation *= inverse;
            }
          }
          coefficients
        };

        // Evaluate the polynomial in exponent and verify the verification shares are consistent
        for i in Participant::iter().take(usize::from(params.n())) {
          let mut exponent = C::F::ONE;
          let mut evaluation = C::G::identity();
          for coefficient in &coefficients {
            evaluation += (*coefficient) * exponent;
            exponent *= C::F::from(u64::from(u16::from(i)));
          }
          if evaluation != verification_shares[&i] {
            Err(DkgError::InapplicableInterpolation(
              "Lagrange interpolation but the evaluations aren't of a degree-`t - 1` polynomial",
            ))?;
          }
        }

        coefficients[0]
      }
    };

    Ok(ThresholdKeys {
      core: Arc::new(ThresholdCore {
        params,
        interpolation,
        secret_share,
        group_key,
        verification_shares,
      }),
      scalar: C::F::ONE,
      offset: C::F::ZERO,
    })
  }

  /// Scale the keys by a given scalar to allow for various account and privacy schemes.
  ///
  /// This scalar is ephemeral and will not be included when these keys are serialized. The
  /// scalar is applied on top of any already-existing scalar/offset.
  ///
  /// This returns `None` if the scalar is equal to `0`.
  // TODO: `CtOption`
  #[must_use]
  pub fn scale(mut self, scalar: C::F) -> Option<ThresholdKeys<C>> {
    if bool::from(scalar.is_zero()) {
      None?;
    }
    self.scalar *= scalar;
    self.offset *= scalar;
    Some(self)
  }

  /// Offset the keys by a given scalar to allow for various account and privacy schemes.
  ///
  /// This offset is ephemeral and will not be included when these keys are serialized. The
  /// offset is applied on top of any already-existing scalar/offset.
  #[must_use]
  pub fn offset(mut self, offset: C::F) -> ThresholdKeys<C> {
    self.offset += offset;
    self
  }

  /// Return the current scalar in-use for these keys.
  pub fn current_scalar(&self) -> C::F {
    self.scalar
  }

  /// Return the current offset in-use for these keys.
  pub fn current_offset(&self) -> C::F {
    self.offset
  }

  /// Return the parameters for these keys.
  pub fn params(&self) -> ThresholdParams {
    self.core.params
  }

  /// Return the original group key, without any tweaks applied.
  pub fn original_group_key(&self) -> C::G {
    self.core.group_key
  }

  /// Return the interpolation method for these keys.
  pub fn interpolation(&self) -> &Interpolation<C::F> {
    &self.core.interpolation
  }

  /// Return the group key, with the expected linear combination taken.
  pub fn group_key(&self) -> C::G {
    (self.core.group_key * self.scalar) + (C::generator() * self.offset)
  }

  /// Return the underlying secret share for these keys, without any tweaks applied.
  pub fn original_secret_share(&self) -> &Zeroizing<C::F> {
    &self.core.secret_share
  }

  /// Return the original (untweaked) verification share for the specified participant.
  ///
  /// This will panic if the participant index is invalid for these keys.
  pub fn original_verification_share(&self, l: Participant) -> C::G {
    self.core.verification_shares[&l]
  }

  /// Obtain a view of these keys.
  ///
  /// This view will be interpolated for the specified signing set, with the specified linear
  /// combination taken.
  pub fn view(&self, mut included: Vec<Participant>) -> Result<ThresholdView<C>, DkgError> {
    if (included.len() < self.params().t.into()) ||
      (usize::from(self.params().n()) < included.len())
    {
      Err(DkgError::IncorrectAmountOfParticipants {
        t: self.params().t,
        n: self.params().n,
        amount: included.len(),
      })?;
    }
    included.sort();
    {
      let mut found = included[0] == self.params().i();
      for i in 1 .. included.len() {
        if included[i - 1] == included[i] {
          Err(DkgError::DuplicatedParticipant(included[i]))?;
        }
        found |= included[i] == self.params().i();
      }
      if !found {
        Err(DkgError::NotParticipating)?;
      }
    }
    {
      let last = *included.last().unwrap();
      if u16::from(last) > self.params().n() {
        Err(DkgError::InvalidParticipant { n: self.params().n(), participant: last })?;
      }
    }

    // The interpolation occurs multiplicatively, letting us scale by the scalar now
    let secret_share_scaled = Zeroizing::new(self.scalar * self.original_secret_share().deref());
    let mut secret_share = Zeroizing::new(
      self.core.interpolation.interpolation_factor(self.params().i(), &included) *
        secret_share_scaled.deref(),
    );

    let mut verification_shares = HashMap::with_capacity(included.len());
    for i in &included {
      let verification_share = self.core.verification_shares[i];
      let verification_share = verification_share *
        self.scalar *
        self.core.interpolation.interpolation_factor(*i, &included);
      verification_shares.insert(*i, verification_share);
    }

    /*
      The offset is included by adding it to the participant with the lowest ID.

      This is done after interpolating to ensure, regardless of the method of interpolation, that
      the method of interpolation does not scale the offset. For Lagrange interpolation, we could
      add the offset to every key share before interpolating, yet for Constant interpolation, we
      _have_ to add it as we do here (which also works even when we intend to perform Lagrange
      interpolation).
    */
    if included[0] == self.params().i() {
      *secret_share += self.offset;
    }
    *verification_shares.get_mut(&included[0]).unwrap() += C::generator() * self.offset;

    Ok(ThresholdView {
      interpolation: self.core.interpolation.clone(),
      scalar: self.scalar,
      offset: self.offset,
      group_key: self.group_key(),
      secret_share,
      original_verification_shares: self.core.verification_shares.clone(),
      verification_shares,
      included: included.into_boxed_slice(),
    })
  }

  /// Write these keys to a type satisfying `std::io::Write`.
  ///
  /// This will not include the ephemeral scalar/offset.
  pub fn write(&self, mut writer: impl io::Write) -> io::Result<()> {
    writer.write_all(&self.core.params.t.to_le_bytes())?;
    writer.write_all(&self.core.params.n.to_le_bytes())?;
    writer.write_all(&u16::from(self.core.params.i).to_le_bytes())?;
    match &self.core.interpolation {
      Interpolation::Constant(c) => {
        writer.write_all(&[0])?;
        for c in c {
          writer.write_all(c.to_repr().as_ref())?;
        }
      }
      Interpolation::Lagrange => writer.write_all(&[1])?,
    }
    let mut share_bytes = self.core.secret_share.to_repr();
    writer.write_all(share_bytes.as_ref())?;
    share_bytes.as_mut().zeroize();
    for l in Participant::iter().take(usize::from(self.core.params.n)) {
      if l == self.core.params.i {
        continue;
      }
      writer.write_all(self.core.verification_shares[&l].to_bytes().as_ref())?;
    }
    Ok(())
  }

  /// Serialize these keys to a `Box<[u8]>`.
  ///
  /// This serialization will not include the ephemeral scalar/offset.
  pub fn serialize(&self) -> Zeroizing<Box<[u8]>> {
    let len = {
      let scalar_len = <C::F as PrimeField>::Repr::default().as_ref().len();
      let point_len = <C::G as GroupEncoding>::Repr::default().as_ref().len();

      let params_len = 3 * 0u16.to_le_bytes().len();
      let interpolation_len = 1 +
        (match &self.core.interpolation {
          Interpolation::Constant(c) => c.len() * scalar_len,
          Interpolation::Lagrange => 0,
        });
      let share_len = scalar_len;
      let verification_shares_len = usize::from(self.core.params.n - 1) * point_len;

      params_len + interpolation_len + share_len + verification_shares_len
    };

    let mut serialized = Zeroizing::new(vec![0; len].into_boxed_slice());
    #[expect(clippy::assert_is_empty)]
    {
      let mut serialized: &mut [u8] = serialized.as_mut();
      self.write(&mut serialized).unwrap();
      assert!(serialized.is_empty());
    }
    serialized
  }

  /// Read keys from a type satisfying `std::io::Read`.
  ///
  /// This will check the contained values are syntactically valid but does not enforce any actual
  /// relationship nor the consistency of these values.
  pub fn read(mut reader: impl io::Read) -> io::Result<ThresholdKeys<C>> {
    let (t, n, i) = {
      let mut read_u16 = || -> io::Result<u16> {
        let mut value = [0; 2];
        reader.read_exact(&mut value)?;
        Ok(u16::from_le_bytes(value))
      };
      (
        read_u16()?,
        read_u16()?,
        Participant::new(read_u16()?).ok_or(io::Error::other("invalid participant index"))?,
      )
    };

    let mut interpolation = [0xff];
    reader.read_exact(&mut interpolation)?;
    let interpolation = match interpolation[0] {
      0 => Interpolation::Constant({
        let mut res = Vec::with_capacity(usize::from(n));
        for _ in 0 .. n {
          res.push(C::read_F(&mut reader)?);
        }
        res.into_boxed_slice()
      }),
      1 => Interpolation::Lagrange,
      _ => Err(io::Error::other("invalid interpolation method"))?,
    };

    let secret_share = Zeroizing::new(C::read_F(&mut reader)?);

    let mut verification_shares = HashMap::new();
    for l in Participant::iter().take(usize::from(n)) {
      if l == i {
        verification_shares.insert(l, C::generator() * secret_share.deref());
      } else {
        verification_shares.insert(l, C::read_G(&mut reader)?);
      }
    }

    ThresholdKeys::new(
      ThresholdParams::new(t, n, i).map_err(io::Error::other)?,
      interpolation,
      secret_share,
      verification_shares,
    )
    .map_err(io::Error::other)
  }
}

impl<C: GroupIo> ThresholdView<C> {
  /// Return the scalar applied to this view.
  pub fn scalar(&self) -> C::F {
    self.scalar
  }

  /// Return the offset applied to this view.
  pub fn offset(&self) -> C::F {
    self.offset
  }

  /// Return the group key.
  pub fn group_key(&self) -> C::G {
    self.group_key
  }

  /// Return the included signers.
  pub fn included(&self) -> &[Participant] {
    &self.included
  }

  /// Return the interpolation factor for a signer.
  pub fn interpolation_factor(&self, participant: Participant) -> Option<C::F> {
    if !self.included.contains(&participant) {
      None?;
    }
    Some(self.interpolation.interpolation_factor(participant, &self.included))
  }

  /// Return the interpolated secret share, with the expected linear combination taken.
  pub fn secret_share(&self) -> &Zeroizing<C::F> {
    &self.secret_share
  }

  /// Return the original (untweaked) verification share for the specified participant.
  ///
  /// This will panic if the participant index is invalid for these keys.
  pub fn original_verification_share(&self, l: Participant) -> C::G {
    self.original_verification_shares[&l]
  }

  /// Return the interpolated verification share, with the expected linear combination taken,
  /// for the specified participant.
  ///
  /// This will panic if the participant was not included in the signing set.
  pub fn verification_share(&self, l: Participant) -> C::G {
    self.verification_shares[&l]
  }
}

#[test]
fn participant_iter() {
  assert_eq!(
    Participant::iter().map(u16::from).collect::<Box<[_]>>(),
    (1 ..= u16::MAX).collect::<Box<[_]>>()
  );

  assert_eq!(
    ThresholdParams::new(1, 1, Participant::new(1).unwrap())
      .unwrap()
      .all_participant_indexes()
      .map(u16::from)
      .collect::<Box<[_]>>(),
    (1 ..= 1).collect::<Box<[_]>>()
  );
  assert_eq!(
    ThresholdParams::new(1, 5, Participant::new(1).unwrap())
      .unwrap()
      .all_participant_indexes()
      .map(u16::from)
      .collect::<Box<[_]>>(),
    (1 ..= 5).collect::<Box<[_]>>()
  );
  assert_eq!(
    ThresholdParams::new(1, u16::MAX, Participant::new(1).unwrap())
      .unwrap()
      .all_participant_indexes()
      .map(u16::from)
      .collect::<Box<[_]>>(),
    (1 ..= u16::MAX).collect::<Box<[_]>>()
  );
}
