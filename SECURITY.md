# Security

Serai hosts a bug bounty program via
[Immunefi](https://immunefi.com/bounty/serai/). For in-scope critical
vulnerabilities, we will reward whitehats with up to $30,000.

Anything not in-scope should still be submitted through Immunefi, with rewards
issued at the discretion of the Immunefi program managers.

Alternatively to Immunefi, security issues may be reported via
[GitHub](https://github.com/serai-dex/serai/security) or mailed to
[`security@serai.exchange`](mailto:security@serai.exchange) (preferably from an
address hosted with Protonmail).

### Scope for Libraries

Serai maintains and publishes libraries as public goods. These libraries can
generally be distinguished by the lack of the `publish = false` marker from
their `Cargo.toml`s. We intend to maintain a very high standard for these
libraries, our Bug Bounty Program including in its scope any
"Undocumented panic reachable from a public API".

Our libraries frequently rely on generic arguments. While the bound traits do
_attempt_ to clearly and explicitly document the expectations, intentionally
antagonistic implementations, or implementations which would break
near-immediately and not pass basic testing, will not be considered security
issues. In order to be a security issue, a _good faith_ implementation
(even if naïve) must expose a problem, though antagonistic usage of the API
_with correct implementations of the traits_ will still be recognized as
security issues.

As one example of behavior which would not be considered in good-faith,

```rs
struct Buffer([u8; 256]);
impl AsRef<[u8]> for Buffer {
  fn as_ref(&self) -> &[u8] {
    &self.0[.. (getrandom::u64().unwrap() as u8)]
  }
}
```

The following implementation of a custom buffer, which can be used as a
reference to underlying bytes, is inconsistent across calls and nonsensical for
actual usage. However, generic arguments which bind `AsRef<[u8]>` _may_ not
always specify that the implementation of `AsRef<[u8]>` MUST be consistent,
returning the same underlying slice upon each call.

Similarly, implementations of encodings which do not actually encode the value,
the provision of insecure/incorrect cryptography, or cryptography which there's
no reasonable assumption _should_ work (e.g. an elliptic curve whose prime
order is the even prime `2`) would not be considered in good faith.

### Scope for Services

Serai maintains a variety of libraries _for use within the Serai project_.
These libraries can generally be distinguished by the presence of the
`publish = false` marker from their `Cargo.toml`s. Note some variant of these
libraries _may_ still be published (for example, to achieve publication via
https://crates.io), or used by third parties (for building derivative or
supplemental services), but that does not mean these libraries are intended for
arbitrary public consumption.

Within a Serai service, or any component library intended for use within the
Serai project, the claimed impact MUST be achievable when viewed through the
Serai service. For example, the presence of a panic on an invariant will only
be considered a security issue if the invariant is reachable through a public
API such as a publicly exposed RPC or a message/transaction on a relevant
network.

Serai's services largely assume they are run on a secure infrastructure, with
direct communication only between services available, without public exposure.
Problems which require access to ports only intended to be accessible from
infrastructure will not be considered security issues.

### Vulnerabilities in Dependencies

If a _dependency_ used by a Serai library or service (whether intended for
public consumption or not) has a vulnerability or security issue which Serai
propagates, it will NOT be considered a security issue within Serai UNLESS:

A) Serai's propagation of the security issue is due to misuse of the
   dependency. This would mean it's Serai's usage of the library which should
   be patched, not the library itself, even though the library may not be
   designed in a secure/robust fashion.

B) The dependency has published an advisory, announcement, or fix for the
   relevant security issue, and Serai has not acknowledged the applicability to
   Serai within a reasonable time frame (on the scale of weeks to months).

This is intended to prevent published security advisories, which may or may
not cover parts of Serai's dependency tree, from immediately being submitted as
security issues within Serai which are eligible for financial rewards. It is
also intended to prevent liability due to reasonable consumption of the Rust
ecosystem (e.g. the usage of the Rust
[`libp2p`](https://github.com/libp2p/rust-libp2p) libraries, which sometimes
have remotely reachable panics disclosed against them/their dependencies).

Exceptions MAY be made if a vulnerability in a dependency does actively impact
Serai's services (e.g. if a panic is dependency is reachable over a service's
publicly exposed peer-to-peer communication). However, any/all such rewards
would be considered by the goodwill of the Serai project.
