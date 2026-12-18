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

This library has not been audited. While it is considered complete, and
decently tested, any usage of it should be carefully considered.

This library executes in constant time (unless otherwise documented) and
supports no-`std`.
