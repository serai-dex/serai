# Minimal Ed448

A minimal implementation of x448, Ed448, and Decaf448, making use of the
[`group`](https://docs.rs/group) and
[`ciphersuite`](https://docs.rs/ciphersuite) APIs.

Ed448 has a composite order yet this library restricts points to the
odd-prime-order subgroup, as allowing the implementation of
[`PrimeGroup`](https://docs.rs/group/0.13.0/group/prime/trait.PrimeGroup.html).
While incomplete to the entire elliptic curve group, this is an intentional
shortcoming due to the expectation the desired usage will be within the
prime-order subgroup, simplifying the overall API.

Decaf448 inherently has an odd-prime order and this library is complete to it,
as defined in [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496.html).

Unfortunately, the `Scalar` type is distinct between Ed448 and Decaf448. This
is due to Decaf448 specifying a 56-byte encoding for its scalars while RFC 8032
specifies a 57-byte encoding of Ed448 scalars (despite the final byte always
being zero for reduced scalars).

### Uniform x448 Public Keys

This library supports a non-standard method for encoding and decoding x448
public keys such that they're indistinguishable from random bytes. This
encoding is premised on the Elligator 2 map (as standardized within RFC 9380)
and its inverse. However, Elligator 2 only works with a subset of points on
the curve. To resolve this, the uniform encoding outputs a twice-as-long
encoding for _two_ points, their sum the x448 public key.

The two points which sum to the x448 public key are chosen randomly, causing
the uniform encoding to differ on each invocation. Despite this, with two
uniform encodings, an adversary can distinguish if they encode the same public
key. Uniform encodings MUST only be used with ephemeral public keys (public
keys which are only used once).

The 'compact' variant maintains the same encoding length as a regular public
key but is only applicable to a subset of honestly-generated public keys. The
same limitations otherwise apply. Additionally, if a public key's compact
encoding is queried but `None` is returned, it MUST be discarded.

### Status

This library has not been audited. While it is considered complete, and
decently tested, any usage of it should be carefully considered.

This library executes in constant time (unless otherwise documented) and
supports no-`std`.
