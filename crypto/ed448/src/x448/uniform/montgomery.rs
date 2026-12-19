use prime_field::{
  subtle::{Choice, CtOption, ConstantTimeEq as _, ConditionallySelectable},
  ff::Field as _,
};

use crate::field_element::FieldElement;

#[derive(Clone, Copy, Default)]
pub(crate) struct Uv {
  pub(crate) u: FieldElement,
  pub(crate) v: FieldElement,
}

impl ConditionallySelectable for Uv {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self {
      u: <_>::conditional_select(&a.u, &b.u, choice),
      v: <_>::conditional_select(&a.v, &b.v, choice),
    }
  }
}

// This is the affine addition formula from https://hyperelliptic.org/EFD/g1p/auto-montgom.html
pub(crate) fn incomplete_add(
  (u1, v1): (FieldElement, FieldElement),
  (u2, v2): (FieldElement, FieldElement),
) -> CtOption<Uv> {
  (u2 - u1).invert().map(|u2_minus_u1_inv| {
    let slope = (v2 - v1) * u2_minus_u1_inv;
    let slope2 = slope.square();
    let u3 = slope2 - FieldElement::A - u1 - u2;
    let v3 = ((u1.double() + u2 + FieldElement::A - slope2) * slope) - v1;
    Uv { u: u3, v: v3 }
  })
}

// https://hyperelliptic.org/EFD/g1p/auto-montgom-xz.html#doubling-mdbl-1987-m
pub(crate) fn double(u1: FieldElement) -> CtOption<FieldElement> {
  let u12 = u1.square();
  let u3 = (u12 - FieldElement::ONE).square();
  let z3 = u1.double().double() * (u12 + (FieldElement::A * u1) + FieldElement::ONE);
  z3.invert().map(|z| u3 * z)
}

pub(crate) fn add(
  (u1, v1): (FieldElement, FieldElement),
  (u2, v2): (FieldElement, FieldElement),
) -> CtOption<FieldElement> {
  incomplete_add((u1, v1), (u2, v2))
    .map(|uv| uv.u)
    .or_else(|| double(u1).and_then(|u3| CtOption::new(u3, v1.ct_eq(&v2))))
}

pub(crate) const SMALL_ORDER: [(FieldElement, FieldElement); 3] = [
  (
    FieldElement::NEG_ONE,
    crate::const_fe_from_hex(concat!(
      "93b15175e1217ad35a63beab1208993f5b4222051632cbf88ad6e7d2",
      "fd50ba3669558eb48eb01cbcbe2abba01be512882f11b629083a4dba",
    )),
  ),
  (FieldElement::ZERO, FieldElement::ZERO),
  (
    FieldElement::NEG_ONE,
    crate::const_fe_from_hex(concat!(
      "6c4eae8a1ede852ca59c4154edf766c0a4bdddfae9cd34077529182d",
      "01af45c996aa714b714fe34341d5445fe41aed77d0ee49d6f7c5b245",
    )),
  ),
];

#[cfg(test)]
mod tests {
  use super::*;

  use prime_field::ff::PrimeField;

  fn clear_cofactor(input: FieldElement, output_hex: &'static str) {
    let mut output = double(double(input).unwrap()).unwrap().to_repr();
    let () = output.as_mut().reverse();
    assert_eq!(hex::encode(output), output_hex);
  }

  // https://www.rfc-editor.org/rfc/rfc9380.html#name-curve448
  #[test]
  fn vectors() {
    let from_hex = |hex| {
      let mut x = <FieldElement as PrimeField>::Repr::default();
      x.as_mut().copy_from_slice(&hex::decode(hex).unwrap());
      let () = x.as_mut().reverse();
      FieldElement::from_repr(x).unwrap()
    };

    for (output, u0, v0, u1, v1) in [
      (
        concat!(
          "5ea5ff623d27c75e73717514134e73e419f831a875ca9e82915fdfc7",
          "069d0a9f8b532cfb32b1d8dd04ddeedbe3fa1d0d681c01e825d6a9ea"
        ),
        concat!(
          "3ba318806f89c19cc019f51e33eb6b8c038dab892e858ce7c7f2c2ac",
          "58618d06146a5fef31e49af49588d4d3db1bcf02bd4e4a733e37065d"
        ),
        concat!(
          "b30b4cfc2fd14d9d4b70456c0f5c6f6070be551788893d570e795567",
          "5a20f6c286d01d6e90d2fb500d2efb8f4e18db7f8268bb9b7fbc5975"
        ),
        concat!(
          "f03a48cf003f63be61ca055fec87c750434da07a15f8aa6210389ff8",
          "5943b5166484339c8bea1af9fc571313d35ed2fbb779408b760c4cbd"
        ),
        concat!(
          "23943a33b2954dc54b76a8222faf5b7e18405a41f5ecc61bf1b8df1f",
          "9cbfad057307ed0c7b721f19c0390b8ee3a2dec223671f9ff905fda7"
        ),
      ),
      (
        concat!(
          "9b2f7ce34878d7cebf34c582db14958308ea09366d1ec71f646411d3",
          "de0ae564d082b06f40cd30dfc08d9fb7cb21df390cf207806ad9d0e4"
        ),
        concat!(
          "26714783887ec444fbade9ae350dc13e8d5a64150679232560726a73",
          "d36e28bd56766d7d0b0899d79c8d1c889ae333f601c57532ff3c4f09"
        ),
        concat!(
          "080e486f8f5740dbbe82305160cab9fac247b0b22a54d961de675037",
          "c3036fa68464c8756478c322ae0aeb9ba386fe626cebb0bcca46840c"
        ),
        concat!(
          "0d9741d10421691a8ebc7778b5f623260fdf8b28ae28d776efcb8e0d",
          "5fbb65139a2f828617835f527cb2ca24a8f5fc8e84378343c43d096d"
        ),
        concat!(
          "54f4c499bf3d5b154511913f9615bd914969b65cfb74508d7ae5a169",
          "e9595b7cbcab9a1485e07b2ce426e4fbed052f03842c4313b7dbe39a"
        ),
      ),
      (
        concat!(
          "f54ecd14b85a50eeeee0618452df3a75be7bfba11da5118774ae4ea5",
          "5ac204e153f77285d780c4acee6c96abe3577a0c0b00be6e790cf194"
        ),
        concat!(
          "946d91bd50c90ef70743e0dd194bddd68bb630f4e67e5b93e15a9b94",
          "e62cb85134467993501759525c1f4fdbf06f10ddaf817847d735e062"
        ),
        concat!(
          "185cf511262ec1e9b3c3cbdc015ab93df4e71cbe87766917d81c9f34",
          "19d480407c1462385122c84982d4dae60c3ae4acce0089e37ad65934"
        ),
        concat!(
          "01778f4797b717cd6f83c193b2dfb92a1606a36ede941b0f6ab0ac71",
          "ad0eac756d17604bf054398887da907e41065d3595f178ae802f2087"
        ),
        concat!(
          "b4ca727d0bda895e0eee7eb3cbc28710fa2e90a73b568cae26bd7c2e",
          "73b70a9fa0affe1096f0810198890ed65d8935886b6e60dc4c569dc6"
        ),
      ),
      (
        concat!(
          "5bd67c4f88adf6beb10f7e0d0054659776a55c97b809ec8b3101729e",
          "104fd0f684e103792f267fd87cc4afc25a073956ef4f268fb02824d5"
        ),
        concat!(
          "c2d275826d6ad55e41a22318f6b6240f1f862a2e231120ff41eadbec",
          "319756032e8cef2a7ac6c10214fa0608c17fcaf61ec2694a8a2b358b"
        ),
        concat!(
          "93d2e092762b135509840e609d413200df800d99da91d8b82840666c",
          "ac30e7a3520adbaa4b089bfdc86132e42729f651d022f4782502f12c"
        ),
        concat!(
          "3c0880ece7244036e9a45944a85599f9809d772f770cc237ac41b21a",
          "a71615e4f3bb08f64fca618896e4f6cf5bd92e16b89d2cf6e1956bfb"
        ),
        concat!(
          "45cce4beb96505cac5976b3d2673641e9bcd18d3462bbb453d293e52",
          "82740a6389cfeae610adc7bd425c728541ceec83fcc999164af43fb5"
        ),
      ),
      (
        concat!(
          "ea441c10b3636ecedd5c0dfcae96384cc40de8390a0ab648765b4508",
          "da12c586d55dc981275776507ebca0e4d1bcaa302bb69dcfa31b3451"
        ),
        concat!(
          "4321ab02a9849128691e9b80a5c5576793a218de14885fddccb91f17",
          "ceb1646ea00a28b69ad211e1f14f17739612dbde3782319bdf009689"
        ),
        concat!(
          "1b8a7b539519eec0ea9f7a46a43822e16cba39a439733d6847ac44a8",
          "06b8adb3e1a75ea48a1228b8937ba85c6cb6ee01046e10cad8953b1e"
        ),
        concat!(
          "126d744da6a14fddec0f78a9cee4571c1320ac7645b600187812e4d7",
          "021f98fc4703732c54daec787206e1f34d9dbbf4b292c68160b8bfbd"
        ),
        concat!(
          "136eebe6020f2389d448923899a1a38a4c8ad74254e0686e91c4f93c",
          "1f8f8e1bd619ffb7c1281467882a9c957d22d50f65c5b72b2aee11af"
        ),
      ),
    ] {
      clear_cofactor(
        add((from_hex(u0), from_hex(v0)), (from_hex(u1), from_hex(v1))).unwrap(),
        output,
      );
    }

    for (output, input) in [
      (
        concat!(
          "b65e8dbb279fd656f926f68d463b13ca7a982b32f5da9c7cc58afcf6",
          "199e4729863fb75ca9ae3c95c6887d95a5102637a1c5c40ff0aafadc"
        ),
        concat!(
          "e6304424de5af3f556d3e645600530c53ad949891c3e60ba041dd5f6",
          "8a93901beff8440164477d348c13d28e27bfcd360c44c80b4c7d4cea"
        ),
      ),
      (
        concat!(
          "51aceca4fa95854bbaba58d8a5e17a86c07acadef32e1188cafda262",
          "32131800002cc2f27c7aec454e5e0c615bddffb7df6a5f7f0f14793f"
        ),
        concat!(
          "de0dc93df9ce7953452f20e270699c1e7dacd5d571c226d77f53b7e3",
          "053d16f8a81b1601efb362054e973c8e733b663af93f00cb81baf130"
        ),
      ),
      (
        concat!(
          "c6d65987f146b8d0cb5d2c44e1872ac3af1f458f6a8bd8c232ffe8b9",
          "d09496229a5a27f350eb7d97305bcc4e0f38328718352e8e3129ed71"
        ),
        concat!(
          "dc29532761f03c24d57f530da4c24acc4c676d185becaa89fcc08326",
          "6541fb7f10ecec91dac64a34cd988274633ae25c4d784aee52de47a8"
        ),
      ),
      (
        concat!(
          "9b8d008863beb4a02fb9e4efefd2eba867307fb1c7ce01746115d32e",
          "1db551bb254e8e3e4532d5c74a83949a69a60519ecc9178083cbe943"
        ),
        concat!(
          "512803d89f59c57376e6570cd54c4e901643e089cd9456f549daa437",
          "2b8b52679860b68aa8bedfaa88970f15ab6098d5f252083ac98a58c9"
        ),
      ),
      (
        concat!(
          "8746dc34799112d1f20acda9d7f722c9abb29b1fb6b7e9e566983843",
          "c20bd7c9bfad21b45c5166b808d2f5d44e188f1fdaf29cdee8a72e4c"
        ),
        concat!(
          "08aed6480793218034fd3b3b0867943d7e0bd1b6f76b4929e0885bd0",
          "82b84d4449341da6038bb08229ad9eb7d518dff2c7ea50148e70a4db"
        ),
      ),
    ] {
      clear_cofactor(from_hex(input), output);
    }
  }

  #[test]
  fn small_order() {
    // If this quadratic residue was non-zero, there would be three order-2 points, not just one
    assert!(bool::from((FieldElement::A.square() - FieldElement::from(4u64)).sqrt().is_none()));

    // Check all points are on-curve
    for (u, v) in SMALL_ORDER {
      let u2 = u.square();
      let v2 = (u2 * u) + (FieldElement::A * u2) + u;
      assert_eq!(v.square(), v2);
    }
    assert_eq!(SMALL_ORDER[1].1, -SMALL_ORDER[1].1);
    assert_eq!(SMALL_ORDER[0].1, -SMALL_ORDER[2].1);

    assert_eq!(double(SMALL_ORDER[0].0).unwrap(), SMALL_ORDER[1].0);
    assert!(bool::from(double(SMALL_ORDER[1].0).is_none()));
  }
}
