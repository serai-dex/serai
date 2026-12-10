# Distributed Key Generation - MuSig

This implements the
[MuSig key generation protocol](https://eprint.iacr.org/2018/068) with the
[`dkg`](https://docs.rs/dkg) crate's types. Note the multiset of keys is
restricted to a set for practical reasons, specifically so that if a
participant would be present multiple times, they do not need to have multiple
[`ThresholdKeys`] yielded. Note the access structure is identical between a
multiset and its without-multiple-presences set (both requiring all listed
participants).

This crate was originally part of (in some form) the `dkg` crate, which was
[audited by Cypher Stack in March 2023](
  https://github.com/serai-dex/serai/raw/e1bb2c191b7123fd260d008e31656d090d559d21/audits/Cypher%20Stack%20crypto%20March%202023/Audit.pdf
), culminating in commit
[669d2dbffc1dafb82a09d9419ea182667115df06](
  https://github.com/serai-dex/serai/tree/669d2dbffc1dafb82a09d9419ea182667115df06
). Any subsequent changes have not undergone auditing.
