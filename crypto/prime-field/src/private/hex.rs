use crypto_bigint::Uint;

/// Remove the "0x"-prefix from a hex string.
///
/// This MAY panic if the string isn't valid hex.
pub const fn trim_hex_prefix(hex: &str) -> &str {
  if hex.len() < 2 {
    return hex;
  }

  if hex.as_bytes()[1] == b'x' {
    assert!(hex.as_bytes()[0] == b'0', "invalid hex string for modulus");
    hex.split_at(2).1
  } else {
    hex
  }
}

#[test]
fn test_trim_hex_prefix() {
  assert_eq!(trim_hex_prefix(""), "");
  assert_eq!(trim_hex_prefix("0"), "0");
  assert_eq!(trim_hex_prefix("00"), "00");
  assert_eq!(trim_hex_prefix("0x"), "");
  assert_eq!(trim_hex_prefix("0x00"), "00");
}

/// Convert big-endian hex to a `Uint`.
///
/// The hex MAY be prefixed with "0x". The hex MAY represent less bytes than
/// `Uint::<LIMBS>::BYTES`. `HEX_BYTES` MUST be equal to `2 * Uint::<LIMBS>::BYTES`.
///
/// This panics on invalid input.
pub const fn be_hex_to_uint<const LIMBS: usize, const HEX_BYTES: usize>(hex: &str) -> Uint<LIMBS> {
  // Trim the prefix, if present
  let hex = trim_hex_prefix(hex);

  // Pad so that the hex is of the same capacity as the `Uint`
  let hex = hex.as_bytes();
  let mut bytes = [b'0'; HEX_BYTES];
  let start = bytes.len().checked_sub(hex.len()).unwrap();
  let mut i = 0;
  while i < hex.len() {
    assert!(hex[i].is_ascii_hexdigit());
    bytes[start + i] = hex[i];
    i += 1;
  }

  // SAFETY: `bytes` was initialized to be a buffer of valid ASCII characters.
  // The bytes written to it were checked to be ASCII hexadecimal digits.
  let hex = unsafe { str::from_utf8_unchecked(&bytes) };

  Uint::from_be_hex(hex)
}
