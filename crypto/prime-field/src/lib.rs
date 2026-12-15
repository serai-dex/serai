#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

pub use subtle;
pub use zeroize;
pub use rand_core;
pub use ff;

#[doc(hidden)]
pub mod private;

/// Construct a odd-prime field with a specified `Repr`.
///
/// The length of the `modulus_as_be_hex` string will effect the size of the underlying
/// representation and the encoding. It MAY have a "0x" prefix, if preferred. It MUST be the
/// big-endian encoding an odd prime number.
///
/// `multiplicative_generator_as_be_hex` MAY have a "0x" prefix. It MAY be short and of a length
/// less than `modulus_as_be_hex`. It MUST meet the requirements as stated in the documentation for
/// [`prime_field::ff::PrimeField::MULTIPLICATIVE_GENERATOR`].
///
/// `big_endian` controls if the encoded representation will be big-endian or not.
///
/// `repr` MUST satisfy the requirements for `PrimeField::Repr`.
#[doc(hidden)]
#[macro_export]
macro_rules! odd_prime_field_with_specific_repr {
  (
    $name: ident,
    $modulus_as_be_hex: expr,
    $multiplicative_generator_as_be_hex: expr,
    $big_endian: literal,
    $repr: path,
  ) => {
    prime_field::private::paste::paste! {
      mod [<$name __prime_field_private>] {
        use core::{
          ops::{Add, AddAssign, Sub, SubAssign, Mul, MulAssign, Neg},
          iter::{Sum, Product},
        };
        use prime_field::{
          subtle::{Choice, CtOption, ConstantTimeEq, ConditionallySelectable},
          zeroize::Zeroize,
          rand_core::RngCore,
          ff::{Field, PrimeField, FieldBits, PrimeFieldBits},
          private::{
            crypto_bigint::{
              ctutils::{self, CtEq as _, CtSelect as _, CtNeg as _},
              Limb, Encoding, Integer, Uint,
              modular::{FixedMontyParams, ConstMontyParams, ConstMontyForm},
            },
            trim_hex_prefix, be_hex_to_uint, const_equals, uint_to_le_u64_words,
          },
        };

        const MODULUS_BYTES: usize = trim_hex_prefix($modulus_as_be_hex).len() / 2;
        type UnderlyingUint = Uint<{ MODULUS_BYTES.div_ceil(Limb::BYTES) }>;

        #[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
        struct Params;
        impl ConstMontyParams<{ UnderlyingUint::LIMBS }> for Params {
          const LIMBS: usize = UnderlyingUint::LIMBS;
          const PARAMS: FixedMontyParams<{ UnderlyingUint::LIMBS }> =
            FixedMontyParams::new_vartime(
              be_hex_to_uint::<
                { UnderlyingUint::LIMBS }, { 2 * UnderlyingUint::BYTES },
              >($modulus_as_be_hex).to_odd().expect_copied("modulus wasn't odd")
            );
        }
        type Underlying = ConstMontyForm<Params, { UnderlyingUint::LIMBS }>;

        const MODULUS: &UnderlyingUint = Params::PARAMS.modulus().as_ref();

        const MULTIPLICATIVE_GENERATOR: Underlying = Underlying::new(
          &be_hex_to_uint::<
            { UnderlyingUint::LIMBS }, { 2 * UnderlyingUint::BYTES },
          >($multiplicative_generator_as_be_hex)
        );

        /// The solution for [`prime_field::ff::PrimeField::S`].
        ///
        /// "This is the number of leading zero bits in the little-endian bit representation of
        /// `modulus - 1`".
        const S: u32 = {
          let modulus = Params::PARAMS.modulus().as_ref();
          let modulus_minus_one = modulus.wrapping_sub(&UnderlyingUint::ONE);
          // `trailing_zeros_vartime` is used as this considers a _big-endian_ bit representation
          modulus_minus_one.trailing_zeros_vartime()
        };

        /// The solution for `t`.
        ///
        /// `t` is referenced in the equations for [`prime_field::ff::PrimeField::S`] and
        /// [`prime_field::ff::PrimeField::ROOT_OF_UNITY`]. It is explicitly defined as
        /// `t = (modulus - 1) >> S`. It is also defined as satisfying
        /// `2.pow(S) * t = modulus - 1`, where `t` is odd.
        ///
        /// This is used to calculate [`prime_field::ff::PrimeField::ROOT_OF_UNITY`], and
        /// potentially used to calculate square roots.
        const T: UnderlyingUint = {
          let t = MODULUS.wrapping_sub(&UnderlyingUint::ONE).shr_vartime($name::S);
          assert!({
            let lhs = UnderlyingUint::ONE.shl_vartime(S).checked_mul(&t);
            let lhs = lhs.expect_copied(
              "`2.pow(S) * t` overflowed the `Uint` for the modulus they were derived from"
            );
            let rhs = {
              let modulus = Params::PARAMS.modulus().as_ref();
              modulus.wrapping_sub(&UnderlyingUint::ONE)
            };
            const_equals(lhs, rhs)
          });
          assert!(t.is_odd().to_bool());
          t
        };

        /// The solution for [`prime_field::ff::PrimeField::ROOT_OF_UNITY`].
        ///
        /// "It can be calculated by exponentiating `Self::MULTIPLICATIVE_GENERATOR` by `t`".
        ///
        /// This is a `2.pow(S)`-root of unity.
        const ROOT_OF_UNITY: Underlying = {
          let root_of_unity = MULTIPLICATIVE_GENERATOR.pow(&T);
          assert!(const_equals(
            root_of_unity.pow(&UnderlyingUint::ONE.shl_vartime(S)).retrieve(),
            UnderlyingUint::ONE,
          ));
          root_of_unity
        };

        /// The solution for [`prime_field::ff::PrimeField::DELTA`].
        ///
        /// "It can be calculated by exponentiating `Self::MULTIPLICATIVE_GENERATOR` by `2^s`".
        ///
        /// This is a generator of a `T`-order subgroup of the multiplicative group over the
        /// modulus.
        const DELTA: Underlying = {
          let delta = MULTIPLICATIVE_GENERATOR.pow(&UnderlyingUint::ONE.shl_vartime(S));
          assert!(const_equals(delta.pow(&T).retrieve(), UnderlyingUint::ONE));
          delta
        };

        /// A field automatically generated with [`prime-field`].
        #[derive(Clone, Copy, Debug)]
        #[repr(transparent)]
        pub struct $name(Underlying);

        impl Default for $name {
          fn default() -> Self {
            Self::ZERO
          }
        }

        impl From<u64> for $name {
          fn from(value: u64) -> Self {
            Self(Underlying::new(&UnderlyingUint::from(value)))
          }
        }

        impl ConstantTimeEq for $name {
          fn ct_eq(&self, other: &Self) -> Choice {
            self.0.ct_eq(&other.0).into()
          }
        }
        impl PartialEq for $name {
          fn eq(&self, other: &Self) -> bool {
            bool::from(self.ct_eq(other))
          }
        }
        impl Eq for $name {}

        impl ConditionallySelectable for $name {
          fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
            Self(<_>::ct_select(&a.0, &b.0, choice.into()))
          }
        }

        impl Zeroize for $name {
          fn zeroize(&mut self) {
            self.0.zeroize();
          }
        }

        impl Add for $name {
          type Output = Self;
          fn add(self, other: Self) -> Self {
            Self(self.0 + other.0)
          }
        }
        impl AddAssign for $name {
          fn add_assign(&mut self, other: Self) {
            self.0 += other.0;
          }
        }
        impl<'a> Add<&'a Self> for $name {
          type Output = Self;
          fn add(self, other: &'a Self) -> Self {
            Self(self.0 + &other.0)
          }
        }
        impl<'a> AddAssign<&'a Self> for $name {
          fn add_assign(&mut self, other: &'a Self) {
            self.0 += &other.0;
          }
        }

        impl Sub for $name {
          type Output = Self;
          fn sub(self, other: Self) -> Self {
            Self(self.0 - other.0)
          }
        }
        impl SubAssign for $name {
          fn sub_assign(&mut self, other: Self) {
            self.0 -= other.0;
          }
        }
        impl<'a> Sub<&'a Self> for $name {
          type Output = Self;
          fn sub(self, other: &'a Self) -> Self {
            Self(self.0 - &other.0)
          }
        }
        impl<'a> SubAssign<&'a Self> for $name {
          fn sub_assign(&mut self, other: &'a Self) {
            self.0 -= &other.0;
          }
        }

        impl Mul for $name {
          type Output = Self;
          fn mul(self, other: Self) -> Self {
            Self(self.0 * other.0)
          }
        }
        impl MulAssign for $name {
          fn mul_assign(&mut self, other: Self) {
            self.0 *= other.0;
          }
        }
        impl<'a> Mul<&'a Self> for $name {
          type Output = Self;
          fn mul(self, other: &'a Self) -> Self {
            Self(self.0 * &other.0)
          }
        }
        impl<'a> MulAssign<&'a Self> for $name {
          fn mul_assign(&mut self, other: &'a Self) {
            self.0 *= &other.0;
          }
        }

        impl Neg for $name {
          type Output = Self;
          fn neg(self) -> Self {
            Self(-self.0)
          }
        }

        impl Sum for $name {
          fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
            let mut res = Self::ZERO;
            for item in iter {
              res += item;
            }
            res
          }
        }
        impl<'a> Sum<&'a Self> for $name {
          fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
            let mut res = Self::ZERO;
            for item in iter {
              res += item;
            }
            res
          }
        }

        impl Product for $name {
          fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
            let mut res = Self::ONE;
            for item in iter {
              res *= item;
            }
            res
          }
        }
        impl<'a> Product<&'a Self> for $name {
          fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
            let mut res = Self::ONE;
            for item in iter {
              res *= item;
            }
            res
          }
        }

        impl $name {
          /// Create a [`$name`] from bytes within a `const` context.
          ///
          /// This function executes in variable time. `<$name as PrimeField>::from_repr` SHOULD
          /// be used instead.
          pub const fn const_from_repr(value: &[u8; MODULUS_BYTES]) -> Option<Self> {
            let mut bytes = [0; UnderlyingUint::BYTES];
            let value = if $big_endian {
              let start = UnderlyingUint::BYTES - MODULUS_BYTES;
              let mut i = 0;
              while i < MODULUS_BYTES {
                bytes[start + i] = value[i];
                i += 1;
              }
              UnderlyingUint::from_be_slice(&bytes)
            } else {
              let mut i = 0;
              while i < MODULUS_BYTES {
                bytes[i] = value[i];
                i += 1;
              }
              UnderlyingUint::from_le_slice(&bytes)
            };
            let reduced = Underlying::new(&value);
            if const_equals(reduced.retrieve(), value) {
              Some(Self(reduced))
            } else {
              None
            }
          }

          /// Create a [`$name`] from a slice of uniform bytes.
          ///
          /// This is intended to fulfill implementations of [`prime_field::ff::FromUniformBytes`].
          /// It interprets the byte slice as the little-endian encoding of an unreduced field
          /// element.
          #[expect(clippy::same_name_method)]
          pub fn from_uniform_slice(mut bytes: &[u8]) -> $name {
            let mut result = $name::ZERO;
            let mut scalar = None;
            while {
              // Read the next chunk of `bytes` into `this`
              let mut this = [0u8; UnderlyingUint::BYTES];
              {
                let len = bytes.len().min(this.len());
                this[.. len].copy_from_slice(&bytes[.. len]);
                // Advance `bytes`
                bytes = &bytes[len ..];
              }

              // Convert `this` into a member of the field
              let this = $name(Underlying::new(&Uint::from_le_slice(&this)));

              // Sum it, as scaled into position
              result += match scalar {
                Some(scalar) => scalar * this,
                None => this,
              };

              !bytes.is_empty()
            } {
              // Advance the scalar by how many bits we consume per iteration
              const TWO_POW_BITS: $name = $name({
                let two = Underlying::new(&UnderlyingUint::from_u8(2u8));
                two.pow(&UnderlyingUint::from_u32(UnderlyingUint::BITS))
              });
              match scalar.as_mut() {
                Some(scalar) => {
                  *scalar *= TWO_POW_BITS;
                }
                None => {
                  scalar = Some(TWO_POW_BITS);
                },
              }
            }
            result
          }
        }

        impl Field for $name {
          const ZERO: Self = Self(Underlying::ZERO);
          const ONE: Self = Self(Underlying::ONE);

          fn random(mut rng: impl RngCore) -> Self {
            /// The amount of uniform bytes needed to perform a reduction into the field, with
            /// statistical security proportional to the computational security of the
            /// elliptic-curve discrete-log problem for an elliptic curve with this modulus as its
            /// order.
            ///
            /// This does not assume any structure of the modulus itself. Depending on its
            /// structure, fewer bytes MAY be sufficient to achieve the stated statistical
            /// security.
            ///
            /// This assumes the computational security of the elliptic-discrete log problem is the
            /// square root of its order.
            #[expect(clippy::as_conversions)]
            const WITH_PROPORTIONAL_SECURITY_BYTES: usize = {
              let modulus_bits = MODULUS.bit_width();
              let security_level = modulus_bits.div_ceil(2);
              (modulus_bits + security_level).div_ceil(8) as usize
            };

            let mut bytes = [0; WITH_PROPORTIONAL_SECURITY_BYTES];
            rng.fill_bytes(&mut bytes);
            Self::from_uniform_slice(&bytes)
          }

          fn square(&self) -> Self {
            Self(self.0.square())
          }
          fn double(&self) -> Self {
            Self(self.0.double())
          }
          fn invert(&self) -> CtOption<Self> {
            self.0.invert().map(Self).into()
          }

          fn sqrt(&self) -> CtOption<Self> {
            let sqrt = match const {
              let modulus_le_bits = MODULUS.as_limbs()[0];
              (
                modulus_le_bits.bit_vartime(1),
                modulus_le_bits.bit_vartime(2)
              )
            } {
              // 3 modulo 4
              (true, _) => {
                // `x.pow((p + 1) // 4)`
                const SQRT_EXP: UnderlyingUint =
                  MODULUS.shr_vartime(2).wrapping_add(&UnderlyingUint::ONE);
                Self(self.0.pow(&SQRT_EXP))
              }
              // 5 modulo 8
              (false, true) => {
                // `y = x.pow((p + 3) // 8)`
                const SQRT_EXP: UnderlyingUint =
                  MODULUS.shr_vartime(3).wrapping_add(&UnderlyingUint::ONE);
                let y = self.0.pow(&SQRT_EXP);

                // `y` or `y * 2.pow((p - 1) // 4)`
                const ALT_SQRT_SCALAR: Underlying =
                  Underlying::new(&UnderlyingUint::from_u8(2u8)).pow(&MODULUS.shr_vartime(2));
                Self(<_>::ct_select(&(y * ALT_SQRT_SCALAR), &y, y.square().ct_eq(&self.0)))
              }
              // 1 modulo 8
              (false, false) => {
                prime_field::ff::helpers::sqrt_tonelli_shanks::<Self, _>(
                  self,
                  const {
                    uint_to_le_u64_words::<
                      _,
                      { (UnderlyingUint::BITS.div_ceil(u64::BITS)) as usize }
                    >(
                      T.shr_vartime(1)
                    )
                  },
                ).unwrap_or(Self::ZERO)
              }
            };

            // Normalize to the even choice of square root
            let sqrt = <_>::conditional_select(&sqrt, &-sqrt, sqrt.is_odd());

            CtOption::new(sqrt, sqrt.square().ct_eq(self).into())
          }
          fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
            prime_field::ff::helpers::sqrt_ratio_generic(num, div)
          }
        }

        /// The encoded representation of a `$name`, unless a specific representation was chosen.
        // This is required to be bespoke to satisfy `Default`.
        #[derive(Clone, Copy)]
        #[repr(transparent)]
        pub struct Repr([u8; MODULUS_BYTES]);
        impl Default for Repr {
          fn default() -> Self {
            Self([0; _])
          }
        }
        impl AsRef<[u8]> for Repr {
          fn as_ref(&self) -> &[u8] {
            self.0.as_ref()
          }
        }
        impl AsMut<[u8]> for Repr {
          fn as_mut(&mut self) -> &mut [u8] {
            self.0.as_mut()
          }
        }

        impl PrimeField for $name {
          type Repr = $repr;
          const MODULUS: &str = $modulus_as_be_hex;

          const NUM_BITS: u32 = MODULUS.bit_width();
          const CAPACITY: u32 = Self::NUM_BITS - 1;

          const TWO_INV: Self = Self(
            Underlying::new(&UnderlyingUint::from_u8(2))
              .invert()
              .expect_copied("`2` is coprime to an odd moduli")
          );

          const MULTIPLICATIVE_GENERATOR: Self = Self(MULTIPLICATIVE_GENERATOR);
          const S: u32 = S;
          const ROOT_OF_UNITY: Self = Self(ROOT_OF_UNITY);
          const ROOT_OF_UNITY_INV: Self = Self(
            ROOT_OF_UNITY.invert().expect_copied("root of unity is coprime to its prime moduli")
          );
          const DELTA: Self = Self(DELTA);

          fn to_repr(&self) -> Self::Repr {
            let mut res = Self::Repr::default();
            {
              let res: &mut [u8] = res.as_mut();
              if $big_endian {
                let be_bytes = self.0.retrieve().to_be_bytes();
                res.copy_from_slice(
                  &be_bytes.as_slice()[(UnderlyingUint::BYTES - MODULUS_BYTES) ..]
                );
              } else {
                res.copy_from_slice(&self.0.retrieve().to_le_bytes().as_slice()[.. MODULUS_BYTES]);
              }
            }
            res
          }
          fn from_repr(repr: Self::Repr) -> CtOption<Self> {
            let mut expanded_repr = <UnderlyingUint as Encoding>::Repr::default();
            let repr: &[u8] = repr.as_ref();
            let result = Self(if $big_endian {
              const START_BYTE: usize = UnderlyingUint::BYTES - MODULUS_BYTES;
              expanded_repr.as_mut()[START_BYTE ..].copy_from_slice(repr);
              Underlying::new(&UnderlyingUint::from_be_bytes(expanded_repr))
            } else {
              expanded_repr.as_mut()[.. MODULUS_BYTES].copy_from_slice(repr);
              Underlying::new(&UnderlyingUint::from_le_bytes(expanded_repr))
            });
            CtOption::new(result, ctutils::CtEq::ct_eq(repr, &result.to_repr().as_ref()).into())
          }

          fn is_odd(&self) -> Choice {
            self.0.retrieve().is_odd().into()
          }
        }

        impl PrimeFieldBits for $name {
          type ReprBits = [u8; MODULUS_BYTES];
          fn to_le_bits(&self) -> FieldBits<Self::ReprBits> {
            let encoded_bytes = self.0.retrieve().to_le_bytes();
            let mut result = [0; MODULUS_BYTES];
            result.copy_from_slice(&encoded_bytes.as_ref()[.. MODULUS_BYTES]);
            result.into()
          }
          fn char_le_bits() -> FieldBits<Self::ReprBits> {
            let encoded_bytes = MODULUS.to_le_bytes();
            let mut result = [0; MODULUS_BYTES];
            result.copy_from_slice(&encoded_bytes.as_ref()[.. MODULUS_BYTES]);
            result.into()
          }
        }

        #[cfg(feature = "std")]
        #[test]
        fn test() {
          use prime_field::private::ff_group_tests;
          use ff_group_tests::prime_field::test_prime_field_bits;
          test_prime_field_bits::<_, $name>(&mut prime_field::rand_core::OsRng);
        }
      }

      pub use [<$name __prime_field_private>]::$name;
    }
  };
}

/// Construct a odd-prime field with a generated choice of representation.
///
/// Please see [`odd_prime_field_with_specific_repr`] for the bounds on this.
#[macro_export]
macro_rules! odd_prime_field {
  (
    $name: ident,
    $modulus_as_be_hex: expr,
    $multiplicative_generator_as_be_hex: expr,
    $big_endian: literal,
  ) => {
    prime_field::odd_prime_field_with_specific_repr!(
      $name,
      $modulus_as_be_hex,
      $multiplicative_generator_as_be_hex,
      $big_endian,
      Repr,
    );
  };
}
