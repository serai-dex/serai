use prime_field::{
  subtle::{Choice, CtOption, ConditionallySelectable as _},
  ff::{Field as _, PrimeField},
};

use crate::field_element::{FieldElement, FieldElement_from_uniform_slice};

/// Map a uniform bytestring to a point on Curve448.
///
/// This is implemented via the Elligator 2 map as specified in
/// [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html#name-elligator-2-method).
///
/// The map is technically from a uniform field element to a point, however a uniform field element
/// _is_ statistically indistinguishable from random due to the modulus, `2^448 - 2^224 - 1`. This
/// function accepts unreduced field elements to ensure the applicability to any/all bytestrings,
/// with negligible bias accordingly.
pub(crate) fn map(bytes: <FieldElement as PrimeField>::Repr) -> (FieldElement, FieldElement) {
  let r = FieldElement_from_uniform_slice(bytes.as_ref());
  let r2 = r.square();
  let u1 = FieldElement::NEG_A * (FieldElement::ONE - r2).invert().unwrap_or(FieldElement::ZERO);
  let u1 = <_>::conditional_select(&u1, &FieldElement::NEG_A, u1.is_zero());
  let u12 = u1.square();
  let u13 = u12 * u1;
  let gu1 = u13 + (FieldElement::A * u12) + u1;
  let u2 = -(u1 + FieldElement::A);
  let u22 = u2.square();
  let u23 = u22 * u2;
  let gu2 = u23 + (FieldElement::A * u22) + u2;

  let gu1_is_square = gu1.sqrt().is_some();
  let u = <_>::conditional_select(&u2, &u1, gu1_is_square);
  // Either `gu1` or `gu2` is square
  let v_square = <_>::conditional_select(&gu2, &gu1, gu1_is_square);
  let v = v_square.sqrt().unwrap();
  let v = <_>::conditional_select(&v, &-v, v.is_odd() ^ gu1_is_square);
  (u, v)
}

/// The inverse of the Elligator 2 map.
pub(crate) fn inverse_map(u: FieldElement, v_odd: Choice, r_odd: Choice) -> CtOption<FieldElement> {
  let neg_u_plus_a = -(u + FieldElement::A);
  let r1 = (-u) * neg_u_plus_a.invert().unwrap_or(FieldElement::ZERO);
  let r2 = r1.invert().unwrap_or(FieldElement::ZERO);
  let result = <_>::conditional_select(&r1, &r2, v_odd).sqrt();
  // Filter `u = -A`
  let result = result.and_then(|result| CtOption::new(result, !neg_u_plus_a.is_zero()));
  // Filter `v = 0` but `u != 0`
  let result = result.and_then(|result| {
    CtOption::new(result, {
      let u2 = u.square();
      let v2 = (u2 * u) + (FieldElement::A * u2) + u;
      let v_zero_but_not_u_zero = v2.is_zero() & (!u.is_zero());
      !v_zero_but_not_u_zero
    })
  });
  // Select one of the two possible results
  result.map(|r| <_>::conditional_select(&r, &-r, r.is_odd() ^ r_odd))
}

// https://www.rfc-editor.org/rfc/rfc9380.html#name-curve448
#[test]
fn vectors() {
  for (r_hex, u_hex, v_hex) in [
    (
      concat!(
        "c704c7b3d3b36614cf3eedd0324fe6fe7d1402c50efd16cff89ff63f",
        "50938506280d3843478c08e24f7842f4e3ef45f6e3c4897f9d976148"
      ),
      concat!(
        "3ba318806f89c19cc019f51e33eb6b8c038dab892e858ce7c7f2c2ac",
        "58618d06146a5fef31e49af49588d4d3db1bcf02bd4e4a733e37065d"
      ),
      concat!(
        "b30b4cfc2fd14d9d4b70456c0f5c6f6070be551788893d570e795567",
        "5a20f6c286d01d6e90d2fb500d2efb8f4e18db7f8268bb9b7fbc5975"
      ),
    ),
    (
      concat!(
        "c25427dc97fff7a5ad0a78654e2c6c27b1c1127b5b53c7950cd1fd6e",
        "dd2703646b25f341e73deedfebf022d1d3cecd02b93b4d585ead3ed7"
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
        "2dd95593dfee26fe0d218d3d9a0a23d9e1a262fd1d0b602483d08415",
        "213e75e2db3c69b0a5bc89e71bcefc8c723d2b6a0cf263f02ad2aa70"
      ),
      concat!(
        "26714783887ec444fbade9ae350dc13e8d5a64150679232560726a73",
        "d36e28bd56766d7d0b0899d79c8d1c889ae333f601c57532ff3c4f09"
      ),
      concat!(
        "080e486f8f5740dbbe82305160cab9fac247b0b22a54d961de675037",
        "c3036fa68464c8756478c322ae0aeb9ba386fe626cebb0bcca46840c"
      ),
    ),
    (
      concat!(
        "272e4c79a1290cc6d2bc4f4f9d31bf7fbe956ca303c04518f117d77c",
        "0e9d850796fc3e1e2bcb9c75e8eaaded5e150333cae9931868047c9d"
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
        "6aab71a38391639f27e49eae8b1cb6b7172a1f478190ece293957e7c",
        "db2391e7cc1c4261970d9c1bbf9c3915438f74fbd7eb5cd4d4d17ace"
      ),
      concat!(
        "946d91bd50c90ef70743e0dd194bddd68bb630f4e67e5b93e15a9b94",
        "e62cb85134467993501759525c1f4fdbf06f10ddaf817847d735e062"
      ),
      concat!(
        "185cf511262ec1e9b3c3cbdc015ab93df4e71cbe87766917d81c9f34",
        "19d480407c1462385122c84982d4dae60c3ae4acce0089e37ad65934"
      ),
    ),
    (
      concat!(
        "c80b8380ca47a3bcbf76caa75cef0e09f3d270d5ee8f676cde11aedf",
        "41aaca6741bd81a86232bd336ccb42efad39f06542bc06a67b65909e"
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
        "cb5c27e51f9c18ee8ffdb6be230f4eb4f2c2481963b2293484f08da2",
        "241c1ff59f80978e6defe9d70e34abba2fcbe12dc3a1eb2c5d3d2e4a"
      ),
      concat!(
        "c2d275826d6ad55e41a22318f6b6240f1f862a2e231120ff41eadbec",
        "319756032e8cef2a7ac6c10214fa0608c17fcaf61ec2694a8a2b358b"
      ),
      concat!(
        "93d2e092762b135509840e609d413200df800d99da91d8b82840666c",
        "ac30e7a3520adbaa4b089bfdc86132e42729f651d022f4782502f12c"
      ),
    ),
    (
      concat!(
        "c895e8afecec5466e126fa70fc4aa784b8009063afb10e3ee06a9b22",
        "318256aa8693b0c85b955cf2d6540b8ed71e729af1b8d5ca3b116cd7"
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
        "8cba93a007bb2c801b1769e026b1fa1640b14a34cf3029db3c7fd639",
        "2745d6fec0f7870b5071d6da4402cedbbde28ae4e50ab30e1049a238"
      ),
      concat!(
        "4321ab02a9849128691e9b80a5c5576793a218de14885fddccb91f17",
        "ceb1646ea00a28b69ad211e1f14f17739612dbde3782319bdf009689"
      ),
      concat!(
        "1b8a7b539519eec0ea9f7a46a43822e16cba39a439733d6847ac44a8",
        "06b8adb3e1a75ea48a1228b8937ba85c6cb6ee01046e10cad8953b1e"
      ),
    ),
    (
      concat!(
        "4223746145069e4b8a981acc3404259d1a2c3ecfed5d864798a89d45",
        "f81a2c59e2d40eb1d5f0fe11478cbb2bb30246dd388cb932ad7bb330"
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
    (
      concat!(
        "242c70f74eac8184116c71630d284cf8a742fc463e710545847ff64d",
        "8e9161cb9f599728a18a32dbd8b67c3bec5d64c9b1d2f2cde7b5888d"
      ),
      concat!(
        "e6304424de5af3f556d3e645600530c53ad949891c3e60ba041dd5f6",
        "8a93901beff8440164477d348c13d28e27bfcd360c44c80b4c7d4cea"
      ),
      concat!(
        "4160a8f2043a347185406a6a7e50973b98b82edbdfa3209b0e1c9011",
        "8e10eeb45045b0990d4b2b0708a30eca17df40ad53c9100f20c10b44"
      ),
    ),
    (
      concat!(
        "ef6dcb75b696d325fb36d66b104700df1480c4c17ea9190d447eee1e",
        "7e4c9b7f36bbfb8ba7ba7c4cb6b07fed16531c1ac7a26a3618b40b34"
      ),
      concat!(
        "de0dc93df9ce7953452f20e270699c1e7dacd5d571c226d77f53b7e3",
        "053d16f8a81b1601efb362054e973c8e733b663af93f00cb81baf130"
      ),
      concat!(
        "8c5bdec6fa6690905f6eff966b0f98f5a8161493bd04976684d4ec1f",
        "4512fa8743d86860b2ff2c5d67e9c145fd906f2cb89ff812c6b9883f"
      ),
    ),
    (
      concat!(
        "3012ba5d9b3bb648e4613833a26ecaeadb3e8c8bba07fc90ac3da037",
        "5769289c44d3dc87474b23df7f45f9a4030892cda689e343aeeea6ad"
      ),
      concat!(
        "dc29532761f03c24d57f530da4c24acc4c676d185becaa89fcc08326",
        "6541fb7f10ecec91dac64a34cd988274633ae25c4d784aee52de47a8"
      ),
      concat!(
        "a5f6da11259c69f2e07fce6a7b6afec4c25bd2df83426765f9c07041",
        "11da24c6a0550d5c7aac7d648d55f7640d50be99c926195e852adaac"
      ),
    ),
    (
      concat!(
        "fe952ac0149f92436bba12ea2e542aa226f4fc074d79ff462c41b327",
        "968a649a495a8a93b6c3044af2273456abb5e166ce4fb8c9b10c8c2e"
      ),
      concat!(
        "512803d89f59c57376e6570cd54c4e901643e089cd9456f549daa437",
        "2b8b52679860b68aa8bedfaa88970f15ab6098d5f252083ac98a58c9"
      ),
      concat!(
        "3d9b6593c7941a20d76161c9a171f1e507495a08f03dfcae33a2ac36",
        "02698e46a74d1039b583c984036f590eaa43d20ba5aada3ffb552f77"
      ),
    ),
    (
      concat!(
        "afd3d7ad9d819be7561706e050d4f30b634b203387ab682739365f62",
        "cd7393ca2cf18cd07a3d3af8dd163f043ac7457c2eb145b4a56170a9"
      ),
      concat!(
        "08aed6480793218034fd3b3b0867943d7e0bd1b6f76b4929e0885bd0",
        "82b84d4449341da6038bb08229ad9eb7d518dff2c7ea50148e70a4db"
      ),
      concat!(
        "e00d32244561ebd4b5f4ef70fcac75a06416be0a1c1b304e7bd361a6",
        "a6586915bb902a323eaf73cf7738e70d34282f61485395ab2833d2c1"
      ),
    ),
  ] {
    let mut r = <FieldElement as PrimeField>::Repr::default();
    // The vectors are big-endian, while our encodings are little-endian
    r.as_mut().copy_from_slice(&hex::decode(r_hex).unwrap());
    let () = r.as_mut().reverse();

    let (u, v) = map(r);
    let inverse_0 = inverse_map(u, v.is_odd(), Choice::from(0u8)).unwrap();
    let inverse_1 = inverse_map(u, v.is_odd(), Choice::from(1u8)).unwrap();
    assert_eq!(map(inverse_0.to_repr()), (u, v));
    assert_eq!(map(inverse_1.to_repr()), (u, v));
    let r = FieldElement::from_repr(r).unwrap();
    assert!((inverse_0 == r) || (inverse_1 == r));

    let mut u = u.to_repr();
    let () = u.as_mut().reverse();
    assert_eq!(hex::encode(u), u_hex);

    let mut v = v.to_repr();
    let () = v.as_mut().reverse();
    assert_eq!(hex::encode(v), v_hex);
  }

  assert!(bool::from(
    inverse_map(-FieldElement::A, Choice::from(0u8), Choice::from(0u8)).is_none()
  ));
  assert!(bool::from(
    inverse_map(-FieldElement::A, Choice::from(1u8), Choice::from(0u8)).is_none()
  ));
}
