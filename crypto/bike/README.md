# Bit Flipping Key Encapsulation (BIKE)

A Rust implementation of [BIKE](https://bikesuite.org)'s
[fourth round submission to NIST's Post-Quantum Cryptography Standardization Process](
  https://bikesuite.org/files/v5.2/BIKE_Spec.2024.10.10.1.pdf
).

### Why BIKE?

BIKE was extensively reviewed as part of its candidacy for standardization. To
quote
[NIST IR 8545](https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8545.pdf),

> While NIST has confidence in the indistinguishability under chosen-plaintext
> attack (IND-CPA) security of BIKE and HQC, both schemes require a
> sufficiently low decryption failure rate (DFR) in order to be
> IND-CCA2-secure. There is evidence that HQC has a sufficiently low DFR and
> recent work indicates that with minor modifications, BIKE achieves the
> same [26]. However, NIST does not consider the DFR analysis for BIKE to be as
> mature as that for HQC. Additionally, HQC is not believed to require
> additional modifications to achieve the desired security properties. Given
> the critical need for strong IND-CCA2 security in a general-purpose KEM, HQC
> was selected for standardization.

Citation 26 is
[Error floor prediction with Markov models for QC-MDPC codes](
  https://eprint.iacr.org/2025/153
)
by Sarah Arpin, Jun Bo Lau, Antoine Mesnard, Ray Perlner, Angela Robinson,
Jean-Pierre Tillich, and Valentin Vasseur.

However, HQC is alleged to be encumbered by patents. In contrast, only the
BIKE-3 algorithm was alleged to be encumbered by patents, and the fourth round
submission of BIKE had consolidated to solely the BIKE-2-CCA algorithm (without
any allegations of being encumbered by patents).

BIKE is also prominent for relatively small encapsulations and a remarkably
efficient encapsulation procedure, despite a relatively slower key generation
and decapsulation procedures.

For Serai's own use-case, securing ephemeral connections, the _dialer_
(the client) generates a key, the _listener_ (the server, the entity considered
to be at risk of Denial-of-Service attacks) encapsulates a key, and then the
_dialer_ decapsulates the key. In this use case, asymmetry favoring
_the listener_ is actually preferable.

### What parameters are defined within this crate?

The parameters submitted by the BIKE Team in the fourth round are included,
_despite how these parameters are known to not achieve the targeted security_.

Following the modeling of
[Efficient QC-MDPC Cryptosystems with Bounded Decoding Failure Rate](
  https://eprint.iacr.org/2025/1043
)
by
Alessandro Annechini, Alessandro Barenghi, Gerardo Pelosi, and Simone Perriello,
[SLEEK: Sparse Quasi-Cyclic Codes with Closed-Form DFR Key Encapsulation](
  https://eprint.iacr.org/2026/2512
) by
Alessandro Annechini, Alessandro Barenghi, Marco Gianvecchio, and Gerardo Pelosi
presented a further optimized decoder and a variety of parameters with bounded
decoder failure rates. From those, the following parameters are also included,

- SLEEK-LT 128-2-128
- SLEEK-LT 192-2-192
- SLEEK-LT 256-2-256

The SLEEK-LT parameters SHOULD be used.

The crate's API does allow users to define their own parameter sets but no
correctness or safety is promised for user-defined parameter sets, even if they
are reasonably chosen and satisfy all documented requirements.

If this crate does have incorrect behavior for non-standard parameters (or any
undocumented assumptions), these will still be considered bug reports, but with
no impact to security.

### Indistinguishable Encodings

[Anonymity of NIST PQC Round 3 KEMs](https://eprint.iacr.org/2021/1323) by
Keita Xagawa proved BIKE encapsulation keys and ciphertexts are
indistinguishable from uniform elements of their domains under the
_decisional_ (2, 1)-QCSD and decisional (2, 1)-QCCF assumptions. BIKE itself
was proven secure under the _search_ (2, 1)-QCSD and decisional (2, 1)-QCCF
assumptions, which means this proof of indistinguishability only requires the
existing assumptions and relaxing from _search_ to _decisional_ (2, 1)-QCSD.

The _decisional_ (2, 1)-QCSD was used by Xagawa for proofs of BIKE's security
in the Quantum Random Oracle Model, though this may solely be an artifact of
their methodology and not strictly required for such a proof. Depending on
one's modeling, and the (lack of) existence of other proofs, the
_decisional_ (2, 1)-QCSD may not actually be an additional assumption.

Regarding this (potentially not) additional assumption, the
_decisional_ (2, 1)-QCSD was used by the HQC Team to prove the security of HQC,
as selected for standardization. In general, the BIKE Team and HQC Team
(which overlap) appear to consider _decisional_ versions of problems in coding
theory to not be a concern compared to the _search_ versions of these problems,
as visible with how BIKE requires the _decisional_ version of the (2, 1)-QCCF
problem for its own security proofs. With this context in mind, the
_decisional_ (2, 1)-QCSD assumption is considered reasonable.

This crate implements encodings which are assumed to be indistinguishable from
random bytes under these assumptions. To encode a bit vector
$v \in \mathbb{F}_2^r$ with parity `b`, the following algorithm is applied.

```py
  bytes = secrets.token_bytes((r + 7) / 8)
  for b in range(r - 1):
    bytes[b / 8] &= !(1 << (b % 8))
    bytes[b / 8] |= v[b] << (b % 8)
```

Effectively, the vector is encoded to bytes
_except for its last element_, with all bits not written to being randomly
filled.

Decoding is reading the first `r - 1` bits from the encoding as the first
`r - 1` elements of the vector, with the last element set as necessary to have
the expected parity `b`.

This method of encoding is assumed to have bias $1/2^r$, which is statistically
negligible for sufficiently large choices of `r` (for the included parameters,
the smallest `r` is `12,323`).

This method of encoding does consume randomness, causing encodings of the same
key to differ across invocations. While one encoding is computationally
indistinguishable to a uniformly-sampled bitstring, it is trivial to
distinguish if multiple encodings represent the same public key. Uniform
encodings MUST only be used once with ephemeral keys (keys that are themselves
only used once).

If the encodings are distinguishable with less work than the target amount of
security for the parameter set (e.g. the _decisional_ (2, 1)-QCSD problem is
demonstrated to have less than the target amount of security for the parameter
set or if the method of communicating the bit vectors is shown to have an
unexpected amount of bias), such findings will still be considered bug reports
but with no impact to security. The offering of indistinguishable encodings is
solely presented on a good faith, best effort basis.

### Status

This library has not been audited. Any usage of it should be carefully
considered.

This library executes in constant time (unless otherwise documented) and
supports no-`std`.
