use core::ops::{AddAssign, Neg};

use alloc::{vec, vec::Vec};

use zeroize::Zeroize;
use subtle::{ConstantTimeEq as _, ConditionallySelectable};

use ff::PrimeFieldBits;
use group::Group;

use crate::{digits, prep_bits, prep_bits_vartime, split_digit};

// Fill `table` with the multiples of `point`, from the identity
pub(crate) fn write_multiples<G: Group>(point: G, table: &mut [G]) {
  table[0] = G::identity();
  table[1] = point;
  for i in 2 .. table.len() {
    table[i] = if (i % 2) == 0 { table[i / 2].double() } else { table[i - 1] + point };
  }
}

// Create tables for every included point of size 2^(window - 1) + 1
fn prep_tables<G: Group>(pairs: &[(G::Scalar, G)], window: u8) -> Vec<Vec<G>> {
  let mut tables = Vec::with_capacity(pairs.len());
  for pair in pairs {
    let p = tables.len();
    tables.push(vec![G::identity(); 2_usize.pow((window - 1).into()) + 1]);
    write_multiples(pair.1, &mut tables[p]);
  }
  tables
}

// Straus's algorithm for multiexponentiation, as published in The American Mathematical Monthly
// DOI: 10.2307/2310929
pub(crate) fn straus_tables<
  G: Group + AddAssign<P>,
  P: ConditionallySelectable + Neg<Output = P>,
>(
  groupings: &[Vec<u16>],
  tables: &[impl AsRef<[P]>],
  window: u8,
) -> G {
  let mut res = G::identity();
  for b in (0 .. groupings[0].len()).rev() {
    if b != (groupings[0].len() - 1) {
      for _ in 0 .. window {
        res = res.double();
      }
    }

    for s in 0 .. tables.len() {
      let table = tables[s].as_ref();
      let (magnitude, negative) = split_digit(groupings[s][b]);
      let mut elem_to_add = table[0];
      for (i, elem) in table.iter().enumerate().skip(1) {
        elem_to_add.conditional_assign(elem, i.ct_eq(&magnitude));
      }
      elem_to_add.conditional_assign(&-elem_to_add, negative.ct_eq(&1));
      res += elem_to_add;
    }
  }
  res
}

pub(crate) fn straus<G: Zeroize + ConditionallySelectable + Group<Scalar: PrimeFieldBits>>(
  pairs: &[(G::Scalar, G)],
  window: u8,
) -> G {
  let mut groupings = prep_bits(pairs, window);
  let mut tables = prep_tables(pairs, window);
  let res = straus_tables(&groupings, &tables, window);
  groupings.zeroize();
  tables.zeroize();
  res
}

pub(crate) fn straus_vartime_tables<
  G: Group + AddAssign<P> + From<P>,
  P: Copy + Neg<Output = P>,
>(
  groupings: &[Vec<u16>],
  tables: &[impl AsRef<[P]>],
  window: u8,
) -> G {
  let mut res: Option<G> = None;
  for b in (0 .. groupings[0].len()).rev() {
    if b != (groupings[0].len() - 1) {
      for _ in 0 .. window {
        res = res.map(|res| res.double());
      }
    }

    for s in 0 .. tables.len() {
      let table = tables[s].as_ref();
      let (magnitude, negative) = split_digit(groupings[s][b]);
      if magnitude != 0 {
        let elem = if negative == 1 { -table[magnitude] } else { table[magnitude] };
        if let Some(res) = res.as_mut() {
          *res += elem;
        } else {
          res = Some(G::from(elem));
        }
      }
    }
  }

  res.unwrap_or_else(G::identity)
}

pub(crate) fn straus_vartime<G: Group<Scalar: PrimeFieldBits>>(
  pairs: &[(G::Scalar, G)],
  window: u8,
) -> G {
  let groupings = prep_bits_vartime(pairs, window);
  let tables = prep_tables(pairs, window);
  straus_vartime_tables(&groupings, &tables, window)
}

// The group operations `straus_vartime` performs in the worst case, to build then use the tables
pub(crate) fn straus_operations<F: PrimeFieldBits>(len: u64, window: u8) -> (u64, u64) {
  let digits = u64::try_from(digits::<F>(window)).unwrap();
  let half = 1 << (window - 1);
  let doublings = (digits - 1) * u64::from(window);

  // Straus builds `half - 1` table entries per point, then adds one per point per digit
  (len * (half - 1), (len * digits) - 1 + doublings)
}
