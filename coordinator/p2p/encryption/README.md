# Transport Encryption

This module offers encryption and authentication over a transport. The
authentication property is _solely_ that the message is from someone with
knowledge of the shared secret and that the message has not been tampered with.
This prevents a man-in-the-middle from tampering with messages or replacing the
connected-to party without it being detected.

The primary goal of this is to prevent a man-in-the-middle from tampering, Any
consumers which require a message be encrypted SHOULD independently apply
encryption with the necessary properties. Any consumers which require
authentication of a message's origin MUST independently apply a method of
message authentication.

This transport intends to offer 128 bits of computational security, with any
statistical security, correctness parameters set equivalently. For post-quantum
protocols, NIST's definition of Level I (paraphrased, as computationally secure
as AES-128 in a certain model) is considered to be _equivalent_ to a 128-bit
computational security parameter.

At this time,

- A 448-bit elliptic curve is used, where this is only expected to provide
  128-bit security. This assumes the (at the time of writing) speculation that
  384-bit elliptic curves only offer 128-bits of security, even in a classical
  setting. A 384-bit elliptic curve is not used due to the efficiency of the
  chosen 448-bit elliptic curve key exchange (x448), and for further margin
  against improved cryptanalysis.

- BIKE is used with the parameters submitted to NIST for a target of 192-bit
  security, where this is only expected to provide 128-bit security. This is
  due to the [following analysis](https://eprint.iacr.org/2025/153) which
  showed the submitted parameters to not meet the target
  Decoding Failure Rate (DFR) and for further margin against the alleged
  immaturity of such analyses of BIKE's DFR.

- A 256-bit encryption key is used.

- A 128-bit Message authentication Code (MAC) is used.

The bytes of each packet from this transport attempt to be indistinguishable
from random. If the bytes of a packet from this transport _can_ be
distinguished from random, with less than 128 bits of work, it will be
considered a bug but with _no impact to security_. The offering of packets
indistinguishable from random is solely presented on a good faith, best effort
basis.

### Methodology

When a connection is made, the dialer creates an ephemeral x448 private key
whose corresponding public key can have the inverse of the Elligator 2 map
applied. The encoding of this public key is statistically indistinguishable
from uniform due to the methodology from the
[`minimal-ed448`](https://docs.rs/minimal-ed448) crate, while the key exchange
itself is otherwise x448 as standardized in
[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html). The dialer also
creates an ephemeral BIKE key pair. The encoding of this encapsulation key is
_computationally_ indistinguishable from uniform due to the methodology from
the [`bike`](https://docs.rs/bike) crate, while the key encapsulation itself is
otherwise BIKE as specified in its
[last submission in NIST](
  https://bikesuite.org/files/v5.2/BIKE_Spec.2024.10.10.1.pdf
).

The dialer sends the indistinguishably encoded x448 public key concatenated
with the indistinguishably encoded BIKE encapsulation key to the listener,
padded with random bytes to the length of a multiple of a packet's length.

The listener receives the dialer's public key and encapsulation key, before
sampling their own ephemeral x448 private key whose corresponding public key
can have the inverse of the Elligator 2 map applied. They also encapsulate a
randomly-sampled ephemeral key with the dialer's encapsulation key. The
encoding of this encapsulation is _computationally_ indistinguishable from
uniform due to the methodology from the [`bike`](https://docs.rs/bike) crate.

The listener sends the indistinguishably encoded x448 public key concatenated
with the indistinguishably encoded BIKE encapsulation to the listener, padded
with random bytes to the length of a multiple of a packet's length.

The shared secret is the Blake2b-512 hash of the concatenation of:

- the dialer's key-exchange bytes
- listener's key-exchange bytes
- the x448 shared key
- the BIKE encapsulated key

This is approximate to the
[UG hybrid framework from the CFRG draft for hybrid key exchanges](
  https://www.ietf.org/archive/id/draft-irtf-cfrg-hybrid-kems-12.html#name-ug-framework-universal-comb
),
the security of which was analyzed in
[StarFortress: Hybrid KEMs with Diffie-Hellman Inlining](
  https://eprint.iacr.org/2026/125
) by Deirdre Connolly and Paul Grubbs.

The first half of the digest is used as the encryption key for the dialer's
messages, the second half as the encryption key for the listener's.

Encryption is performed via via ChaCha20 as standardized in
[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html). Its nonce is a simple
counter incremented for each packet encrypted or decrypted. This does mean the
underlying transport MUST be in-order without packet loss.

Message authentication is achieved not via Poly1305 but via HMAC, as specified
in [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104.html), with Blake2b-256.
This decision was made due to Poly1305 targeting only up to 106-bit security.
The usage of HMAC-Blake2b-256 is identical to the specified usage of Poly1305
within RFC 8439, except only the ciphertext is hashed (without additional
authenticated data, padding, or suffixing lengths). In the future,
[SipHash-2-4-128](https://github.com/veorq/SipHash) is planned to be adopted
instead, but this requires an implementation ready for cryptographic use.

### Packets

A packet is defined as 1 KiB (1,024 bytes).

-----------------------------------------------------------------------------
|       Message      |           Padding          | len(Message) |    MAC   |
| len(Message) bytes | 1,006 - len(Message) bytes |    2 bytes   | 16 bytes |
-----------------------------------------------------------------------------

The "Message" field contains the message bytes.

The "Padding" field is the dynamically-sized padding to ensure the packet is
1 KiB. It MAY contain any value and is ignored by the packet's recipient.

The `len(Message)` field is the 2-byte little-endian encoding of
`len(Message)`, where `1 <= len(Message) <= 1006`.

The entire packet (except the MAC field) is encrypted with ChaCha20. The MAC
field is set to the result of applying HMAC-Blake2b-256 to the ciphertext, with
the output truncated to 16 bytes.

### Flow

The implementation wraps a transport and double-buffers IO.

- One buffer is used for bytes from the socket.
- One buffer is used for the plaintext messages.

Because of this, complete consumption of a plaintext is not required to begin
reading/writing the next ciphertext from/to the socket. However, only a single
such buffer exists, maintaining backpressure and bounding memory use.

Once 1,006 bytes of plaintext has been written, or as instructed to flush, a
packet is created and sent across the underlying socket.

Once 1 KiB (one packet) has been read, its MAC is checked, and the plaintext is
decrypted. The length of the padding is checked before the "Message" field is
yielded as the packet's plaintext.
