use core::{
  marker::PhantomData,
  ops::{AddAssign, Neg},
};

use alloc::{vec, vec::Vec};

use zeroize::Zeroize as _;
use subtle::ConditionallySelectable;

use ff::PrimeFieldBits;
use group::{Group, Curve};

use crate::{
  Algorithm, prep_bits, prep_bits_vartime, write_multiples, straus_tables, straus_vartime_tables,
  straus_operations, pippenger_vartime, pippenger_operations,
};

// Window 5 benchmarked fastest
const WINDOW: u8 = 5;
const TABLE_LEN: usize = (1 << (WINDOW - 1)) + 1;

/// Precomputed multiples of a series of points, for points used in many multiexponentiations.
///
/// `new` stores the multiples as elements of the group `G`. For groups implementing
/// `group::Curve`, `normalize` converts them into affine points, which add faster and use less
/// memory.
#[derive(Clone)]
pub struct PrecomputedTables<G, P = G> {
  tables: Vec<[P; TABLE_LEN]>,
  group: PhantomData<G>,
}

impl<G: Group> PrecomputedTables<G> {
  /// Create a new `PrecomputedTables` from a series of points.
  pub fn new(points: &[G]) -> Self {
    let mut tables = vec![[G::identity(); TABLE_LEN]; points.len()];
    for (point, table) in points.iter().zip(&mut tables) {
      write_multiples(*point, table);
    }
    PrecomputedTables { tables, group: PhantomData }
  }
}

impl<G: Curve<AffineRepr: Copy>> PrecomputedTables<G> {
  /// Convert the multiples into affine points.
  pub fn normalize(self) -> PrecomputedTables<G, G::AffineRepr> {
    let mut tables = vec![[G::identity().to_affine(); TABLE_LEN]; self.tables.len()];
    G::batch_normalize(self.tables.as_flattened(), tables.as_flattened_mut());
    PrecomputedTables { tables, group: PhantomData }
  }
}

impl<G: Group<Scalar: PrimeFieldBits> + AddAssign<P> + From<P>, P: Copy + Neg<Output = P>>
  PrecomputedTables<G, P>
{
  pub(crate) fn algorithm(len: usize) -> Algorithm {
    if len == 0 {
      Algorithm::Null
    } else if len == 1 {
      Algorithm::Single
    } else {
      let len = u64::try_from(len).unwrap();

      let (_, straus) = straus_operations::<G::Scalar>(len, WINDOW);
      let (pippenger, window) = (1 ..= 14)
        .map(|window| (pippenger_operations::<G::Scalar>(len, window), window))
        .min()
        .unwrap();

      if straus <= pippenger { Algorithm::Straus(WINDOW) } else { Algorithm::Pippenger(window) }
    }
  }

  /// Perform a multiexponentiation using the precomputed points, in variable time.
  pub fn multiexp_vartime(&self, pairs: &[(G::Scalar, usize)]) -> G {
    match Self::algorithm(pairs.len()) {
      Algorithm::Null => G::identity(),
      Algorithm::Single => G::from(self.tables[pairs[0].1][1]) * pairs[0].0,
      Algorithm::Straus(_) => {
        let tables = pairs.iter().map(|(_, i)| &self.tables[*i]).collect::<Vec<_>>();
        let groupings = prep_bits_vartime(pairs, WINDOW);
        straus_vartime_tables(&groupings, &tables, WINDOW)
      }
      Algorithm::Pippenger(window) => {
        let pairs =
          pairs.iter().map(|(scalar, i)| (*scalar, self.tables[*i][1])).collect::<Vec<_>>();
        pippenger_vartime(&pairs, window)
      }
    }
  }
}

impl<G: Group<Scalar: PrimeFieldBits> + AddAssign<P>, P: ConditionallySelectable + Neg<Output = P>>
  PrecomputedTables<G, P>
{
  /// Perform a multiexponentiation of the precomputed points.
  ///
  /// Each pair is a scalar and the index of the point passed to `new`.
  ///
  /// This only keeps the scalars secret. The points and indices MUST NOT be secret. Negating the
  /// tables' entries, and adding them to elements of the group (including the identity), MUST run
  /// in constant time.
  pub fn multiexp(&self, pairs: &[(G::Scalar, usize)]) -> G {
    if pairs.is_empty() {
      return G::identity();
    }

    let tables = pairs.iter().map(|(_, i)| &self.tables[*i]).collect::<Vec<_>>();
    let mut groupings = prep_bits(pairs, WINDOW);

    let res = straus_tables(&groupings, &tables, WINDOW);
    groupings.zeroize();
    res
  }
}
