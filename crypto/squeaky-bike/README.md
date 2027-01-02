# Squeaky Bike

Squeaky Bike is a channel encryption protocol which protects messages from
third parties.

### Motivation

In late 2026, the security of 256-bit elliptic curves came into question
_even in the pre-quantum setting_. The popular
[Noise Protocol](https://noiseprotocol.org) defined only
[x25519 and x448](https://www.rfc-editor.org/rfc/rfc7748.html) key exchanges,
while [`snow`](https://docs.rs/snow/0.10.3/snow) only supported
256-bit-elliptic-curve key exchanges. While the Noise Protocol did announce the
upcoming specification of support for ML-KEM,

- ML-KEM is alleged to be encumbered by patents, licensed as standardized.
- This was not immediately available.

In response, development of Squeaky Bike began to provide a simple protocol
with support for stronger key exchanges. This was with the following goals:

- Achieve at least 128-bit computational security, with at least 128-bit
  statistical and correctness parameters (as relevant). For post-quantum
  protocols, NIST's definition of Level I (paraphrased, as computationally
  secure as AES-128 in a certain model) is considered to be _equivalent_ to
  (and interchangeably referred to as) a 128-bit computational security
  parameter.
- Achieve _authentication_, preventing a man-in-the-middle from tampering with
  an established connection.
- Achieve _confidentiality_, encrypting messages such that third parties learn
  nothing about their contents.
- Achieve _indistinguishability_ such that the bytes sent by Squeaky Bike are
  indistinguishable from a random sample from the uniform distribution.

The last goal is not achieved by the Noise Protocol _in practice_, as while it
does mention [Elligator](https://eprint.iacr.org/2013/325) _can_ be applied,
this is not concretely specified nor required.

The following properties were set as non-goals:

- Support for static keys. If a party wants to confirm their presence in a
  channel with a long-lived key, they should sign the channel _after_ the
  handshake has been performed ('channel binding').
- Support for multiple methods ('patterns') of handshaking.
- Support for negotiating the cryptography in use. The cryptography is fixed to
  a single ciphersuite intended to be reasonable but still comprehensive.
- Support for unreliable/unordered transports (such as UDP).
- Defense against traffic flow analysis (the timing and rate of packets).
- Confidentiality and indistinguishability into the indefinite future. The
  128-bit security target does not leave margin against cryptanalysis, and the
  key exchange does not attempt to be secure upon just one of as many
  assumptions as possible.

### Key Exchange

Squeaky Bike uses a hybrid key exchange following the methodology of the
[UG hybrid framework from the CFRG draft for hybrid key exchanges](
  https://www.ietf.org/archive/id/draft-irtf-cfrg-hybrid-kems-12.html#name-ug-framework-universal-comb
),
the security of which was analyzed in
[StarFortress: Hybrid KEMs with Diffie-Hellman Inlining](
  https://eprint.iacr.org/2026/125
).

#### x448 (with Elligator 2)

The [x448](https://www.rfc-editor.org/rfc/rfc7748.html) key exchange is
performed largely as specified. However, public keys are mapped to be
_statistically close to uniform bytes_ via the methodology described by the
[`minimal-ed448` crate](https://docs.rs/minimal-ed448).

We consider the contribution of this key exchange with regards to the
Strong Diffie-Hellman (SDH) problem, as defined within
[X-Wing: The Hybrid KEM You've Been Looking For](
  https://eprint.iacr.org/2024/039
), for the relevant subgroup of Curve448.

It is expected to provide confidentiality against adversaries for which the
SDH problem requires more than 128 bits of computation to solve.

The indistinguishability of this key exchange does not require the SDH problem
to be hard (and we do not assume it is). Its encodings are statistically close
to uniform except with negligible probability $2^{-224}$.

This key exchange is perfectly correct.

##### Rationale

We assume the speculation (at the time of writing) 384-bit elliptic curve that
384-bit elliptic curves offer at most 128-bits of security
(even in a pre-quantum setting) is true. x448 was specifically chosen for:

- its efficient arithmetic
- its standardization by the IRTF and widespread recognition
- the applicability of Elligator 2
- further margin against improved cryptanalysis

To quote
[Ed448-Goldilocks, a new elliptic curve](https://eprint.iacr.org/2015/625.pdf),

> It is tempting to suggest a 384- and a 521-bit curve to match the existing
> NIST and Brainpool sizes. But there is really no need to have an “overkill”
> curve and a “more overkill” curve: users will just use one and not the other.

While we do not consider Curve448 "overkill", we do avoid the decision between
whether 384-bit elliptic curves are sufficient or if we should use a 512-bit
elliptic curve by choosing a 448-bit elliptic curve.

#### BIKE

[BIKE](https://bikesuite.org/files/v5.2/BIKE_Spec.2024.10.10.1.pdf) is
performed as specified, except for the following modifications:

- The SLEEK-LT 128-2-128 parameters from
  [SLEEK: Sparse Quasi-Cyclic Codes with Closed-Form DFR Key Encapsulation](
    https://eprint.iacr.org/2026/2512
  )
  are used. These _can_ be considered BIKE parameters, with the `threshold`
  function defined within the BIKE specification replaced by
  `[th_1, th_2, th_3][i]`.

- Encapsulation keys and encapsulations are encoded with the methodology
  described by the [`bike`](https://docs.rs/bike) crate.

We consider the contribution of this key exchange with regards to the
(2, 1)-Computational Quasi-Cyclic Syndrome Decoding ((2, 1)-CQCSD) problem,
(2, 1)-Decisional Quasi-Cyclic Syndrome Decoding ((2, 1)-DQCSD) problem, and
the (2, 1)-Decisional Quasi-Cyclic Codeword Finding ((2, 1)-DQCCF) problem.

It is expected to provide confidentiality against adversaries for which the
(2, 1)-CQCSD and (2, 1)-DQCCF problems require more than 128 bits of
computation to solve.

The indistinguishability of this key exchange
(and therefore a Squeaky Bike handshake) does require the
(2, 1)-DQCSD and (2, 1)-DQCCF problems to be hard.

This key exchange is correct except with negligible probability $2^{-128}$.

##### Rationale

Unfortunately, among post-quantum key exchanges, there does not appear to be an
option which is _statistically_ indistinguishable from uniform bits. While
[NTRU _can_ have encapsulation keys statistically close to uniform](
  https://www.iacr.org/archive/eurocrypt2011/66320027/66320027
), the encapsulations would still only be indistinguishable from uniform under
a computational assumption. This _may_ (in practice) be related to the
prevalence of key encapsulation methods instead of non-interactive key
exchanges.

For the two methods of post-quantum non-interactive key exchanges,

- [Isogenies lack a mapping from uniform bits without revealing their ring](
    https://eprint.iacr.org/2022/518
  )
- Learning With Errors is only computationally hard to distinguish from
  uniform, not statistically close to uniform

This leaves us to consider post-quantum key exchanges which are
_computationally_ indistinguishable from uniform.

[Kemeleon](https://eprint.iacr.org/2024/1086) and
[Kopis](https://eprint.iacr.org/2026/2268) are key encapsulation methods with
the explicit intent of being indistinguishable from uniform. Unfortunately,
they're built around/derived from Kyber/Saber
(each alleged to be encumbered by patents).

From [Anonymity of NIST PQC Round 3 KEMs](https://eprint.iacr.org/2021/1323),
the premises for NTRU and NTRU LPrime being indistinguishable from uniform were
not preferred. HQC('s 192-bit parameter set) and BIKE were proven
indistinguishable from uniform under assumptions believed to be reasonable
however. As HQC is alleged to be encumbered by patents, focus shifted to BIKE
which is notable for its relatively small encapsulations and fast
encapsulating.

BIKE, as submitted to NIST as a candidate for standardization, was more
incorrect than expected.
[Efficient QC-MDPC Cryptosystems with Bounded Decoding Failure Rate](
  https://eprint.iacr.org/2025/1043
) discussed
"Niederreiter-style post quantum systems based on QC-MDPC codes, such as BIKE",
where the described scheme does overlap with BIKE (for the right parameters).
The only functional change required was the replacement of the `threshold`
function, but BIKE allows for different decoders
(per section 4.2.1 of its specification). This work bounded the scheme's
incorrectness, resolving the ability to confidently choose parameters.

More recently,
[SLEEK: Sparse Quasi-Cyclic Codes with Closed-Form DFR Key Encapsulation](
  https://eprint.iacr.org/2026/2512
) was published by an overlapping set of authors. This work continues to
discuss the prior Niederreiter-style key encapsulation from QC-MDPC codes,
further optimizing the decoder and providing parameters with bounded
incorrectness. The SLEEK-LT 128-2-128 parameters are used by Squeaky Bike.

Alternatively, if we relaxed our correctness requirements, SLEEK-E could be
used. While our keys are ephemeral (E), not long term (LT), we still expect the
handshake to be correct if the participants are honest except in statistically
negligible cases. This prevents questioning if a handshake failed due to an
unlikely (instead of statistically negligible) circumstance or due to the
peer's misbehavior. Additionally, the bandwidth of the two schemes is
approximate, with the notable benefit being to decapsulation time
(which isn't the priority here).

We refer to the key exchange as BIKE, despite using the parameters from SLEEK,
for a few reasons:

- We solely discuss the $n_0 = 2$ case of SLEEK, as in the case of BIKE. This
  balances the sizes of the encapsulation keys and the encapsulations.
- The implementation of SLEEK for $n_0 = 2$ is quickly derived from an
  implementation of BIKE.
- BIKE is recognized as a (former) candidate for standardization with
  associated discussions, research, and existing implementations. We wish to
  associate with that, even if BIKE was 'just' one specific proposal for
  Niederreiter-style key encapsulation from QC-MDPC codes, and this is
  technically a distinct scheme.
- It is BIKE's submission to NIST which is the basis for the exact behavior of
  the implementation.

That does not change the deployed design, and its efficiency, is thanks to
those who successfully bound the scheme's failure rate and/or authored SLEEK:

- Alessandro Annechini
- Alessandro Barenghi
- Marco Gianvecchio
- Gerardo Pelosi
- Simone Perriello

along with the many others who worked on, and continued to work on,
Niederreiter-style key encpasulation with QC-MDPC codes. This, of course, also
includes the BIKE team:

- Nicolas Aragon
- Paulo L. Barreto
- Slim Bettaieb
- Loïc Bidoux
- Olivier Blazy
- Jean-Christophe Deneuville
- Philippe Gaborit
- Santosh Ghosh
- Shay Gueron
- Tim Güneysu
- Carlos Aguilar Melchor
- Rafael Misoczki
- Edoardo Persichetti
- Jan Richter-Brockmann
- Nicolas Sendrier
- Jean-Pierre Tillich
- Valentin Vasseur
- Gilles Zémor

### Encryption

The confidentiality and indistinguishability of packets is achieved with
ChaCha20, as standardized in
[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html).

We associate a 128-bit counter with each ChaCha20 encryption key. The
least significant 32 bits determine the ChaCha20 _block_. The little-endian
encoding of the remaining 96 bits form the _nonce_. The counter is incremented
for each block of ChaCha20 output consumed. If the counter overflows, the
channel MUST close without encrypting/decrypting any further packets. This
would require the channel to have consumed $2^{128}$ ChaCha20 blocks.

### Authentication

Message authentication is achieved with SipHash-2-4-128.
[SipHash](https://eprint.iacr.org/2012/351) is extended to a 128-bit output as
follows:

- [At the start, XOR `v1` with the constant `0xee`](
    https://github.com/veorq/SipHash/blob/32d067603b93b47828700880649198e0bfbbcffa//siphash.c#L112-L113
  )
- [When finalizing, XOR `v2` with `0xee` instead of `0xff`](
    https://github.com/veorq/SipHash/blob/32d067603b93b47828700880649198e0bfbbcffa//siphash.c#L160-L163
  )
- [After the first 64-bit output, XOR `v1` with the constant `0xdd`, apply `d` rounds, and output
  the 64-bit little-endian encoding of `v0 ^ v1 ^ v2 ^ v3`](
    https://github.com/veorq/SipHash/blob/32d067603b93b47828700880649198e0bfbbcffa//siphash.c#L175-L182
  )

### Handshake

When a connection is made, the dialer samples their public key and encapsulation
key. The dialer sends the concatenated indistinguishable-from-uniform encodings
of their public key and encapsulation key to the listener, padded with random
bytes to the smallest sufficient multiple of a packet's length.

The listener receives the dialer's public key and encapsulation key before
sampling their own public key and encapsulating a freshly sampled key. The
listener sends the concatenated indistinguishable-from-uniform encodings of
their public key and the encapsulation to the dialer, padded with random bytes
to the smallest sufficient multiple of a packet's length.

The output shared secret is the Blake2b-512 hash of the concatenation of:

- the dialer's key-exchange bytes
- the listener's key-exchange bytes
- the x448 shared secret
- the BIKE encapsulated key

The first half of the digest is used as the encryption key for the dialer's
packets, the second half as the encryption key for the listener's.

### Packets

A packet is defined as 1 KiB (1,024 bytes).

```
-----------------------------------------------------------------------------
|       Message      |           Padding          | len(Message) |    MAC   |
| len(Message) bytes | 1,006 - len(Message) bytes |    2 bytes   | 16 bytes |
-----------------------------------------------------------------------------
```

The "Message" field contains the message's bytes.

The "Padding" field is the dynamically-sized padding to ensure the packet is
1 KiB. It MAY contain any value and is ignored by the packet's recipient.

The `len(Message)` field is the 2-byte little-endian encoding of
`len(Message)`, where `1 <= len(Message) <= 1006`.

Encryption:

- Set the SipHash key to the first 16 bytes of output from ChaCha20
- XOR the packet, excluding its MAC field, with the rest of the ChaCha20 output
- Set the MAC field to the SipHash of the packet, excluding its MAC field

Decryption:

- Set the SipHash key to the first 16 bytes of output from ChaCha20
- Set the MAC field to the SipHash of the packet, excluding its MAC field
- XOR the packet, excluding its MAC field, with the rest of the ChaCha20 output

Each packet consumes 16 blocks of output from the relevant
ChaCha20 encryption key.

If any MAC field is not equal to the expected value, the packet's message
MUST NOT be yielded by the channel and the channel MUST NOT yield _any_
further messages.

### Implementation

The implementation wraps a 'socket',
`S: futures_io::AsyncRead + futures_io::AsyncWrite`,
 and double-buffers IO.

- One buffer is used for bytes from the socket.
- One buffer is used for the plaintext messages.

Because of this, complete consumption of a plaintext is not required to begin
reading/writing the next ciphertext from/to the socket. However, only a single
such buffer exists, maintaining backpressure and bounding memory use.

Once 1,006 bytes of plaintext has been written, or as instructed to flush, a
packet is created and sent across the underlying socket.

Once 1 KiB (one packet) has been read, its authentication is checked, and the
plaintext is decrypted. The length of the padding is checked before the
"Message" field is yielded as the packet's plaintext.

The cryptography runs in time independent of the secret data unless otherwise
stated.

### Security Issues

This library is maintained under the
[Serai](https://github.com/serai-dex/serai) project. Security issues with the
design of Squeaky Bike, or this library's implementation of it, may be
submitted as detailed in their
[security policy](https://github.com/serai-dex/serai/tree/next/SECURITY.md).

The Serai project offers a bug bounty over some of its libraries. Security
issues with Squeaky Bike _may_ be in-scope to it. While issues impacting a
channel's indistinguishability will be considered security issues with
Squeaky Bike, they will not be eligible for any bounties except possible
good-will rewards at the maintainers' discretion.
