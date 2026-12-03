use core::ops::{AddAssign, Neg};

use alloc::vec::Vec;

use rand_core::OsRng;

use subtle::ConditionallySelectable;

use ff::{Field, PrimeFieldBits};
use group::{Group, Curve};

use k256::ProjectivePoint;

use crate::{Algorithm, PrecomputedTables};

fn points<G: Group>() -> Vec<G> {
  let mut points = (0 .. 100).map(|_| G::random(&mut OsRng)).collect::<Vec<_>>();
  points[1] = G::identity();
  points
}

fn pairs<F: Field>(points: usize, len: usize) -> Vec<(F, usize)> {
  let mut pairs =
    (0 .. len).map(|i| (F::random(&mut OsRng), points - 1 - (i % points))).collect::<Vec<_>>();

  if len > 3 {
    pairs[2].0 = -F::ONE;
    pairs[3].0 = F::ZERO;
  }
  pairs
}

fn test_tables<
  G: Group<Scalar: PrimeFieldBits> + AddAssign<P> + From<P>,
  P: ConditionallySelectable + Neg<Output = P>,
>(
  points: &[G],
  tables: &PrecomputedTables<G, P>,
) {
  assert_eq!(tables.multiexp(&[]), G::identity());
  assert_eq!(tables.multiexp_vartime(&[]), G::identity());
  if points.is_empty() {
    return;
  }

  // Test a lone zero scalar, identity point, and the largest scalar
  for pair in [(G::Scalar::ZERO, 0), (G::Scalar::ONE, 1), (G::Scalar::ONE.neg(), 0)] {
    let sum = points[pair.1] * pair.0;
    assert_eq!(tables.multiexp(&[pair]), sum);
    assert_eq!(tables.multiexp_vartime(&[pair]), sum);
  }

  // Test Straus's algorithm, then Pippenger's, which both curves switch to before 512 pairs
  for len in [1, 2, 100, 512] {
    let pairs = pairs(points.len(), len);
    let sum = pairs.iter().map(|(scalar, i)| points[*i] * scalar).sum::<G>();
    assert_eq!(tables.multiexp(&pairs), sum);
    assert_eq!(tables.multiexp_vartime(&pairs), sum);
  }
}

pub(crate) fn test_precomputed_tables<
  G: ConditionallySelectable + Group<Scalar: PrimeFieldBits>,
>() {
  test_tables(&[], &PrecomputedTables::<G>::new(&[]));
  let points = points::<G>();
  test_tables(&points, &PrecomputedTables::new(&points));
}

pub(crate) fn test_precomputed_tables_affine<
  G: Group<Scalar: PrimeFieldBits>
    + Curve<AffineRepr: ConditionallySelectable + Neg<Output = G::AffineRepr>>
    + From<G::AffineRepr>,
>() {
  test_tables(&[], &PrecomputedTables::<G>::new(&[]).normalize());
  let points = points::<G>();
  test_tables(&points, &PrecomputedTables::new(&points).normalize());
}

#[test]
fn test_precomputed_tables_algorithm() {
  assert_eq!(PrecomputedTables::<ProjectivePoint>::algorithm(0), Algorithm::Null);
  assert_eq!(PrecomputedTables::<ProjectivePoint>::algorithm(1), Algorithm::Single);
  assert_eq!(PrecomputedTables::<ProjectivePoint>::algorithm(2), Algorithm::Straus(5));
  assert_eq!(PrecomputedTables::<ProjectivePoint>::algorithm(146), Algorithm::Straus(5));
  assert_eq!(PrecomputedTables::<ProjectivePoint>::algorithm(147), Algorithm::Pippenger(6));
  assert_eq!(PrecomputedTables::<ProjectivePoint>::algorithm(100_000), Algorithm::Pippenger(14));
}
