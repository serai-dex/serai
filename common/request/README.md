# Simple Request

A simple library for making HTTP requests.

This intends to be sufficient as an alternative to
[`reqwest`](https://docs.rs/reqwest) for a large amount of use-cases, but with
a small fraction of the dependencies.

### Stack

`simple-request` is built directly on top of [`hyper`](https://docs.rs/hyper),
and with the `tls` feature, supports TLS via
[`hyper-rustls`](https://docs.rs/hyper-rustls) with
[`aws-lc-rs`](https://docs.rs/aws-lc-rs) as the provider.

### Asynchronous Runtime

`simple-request` attempts to be runtime agnostic with the `Client` being
generic to the asynchronous executor. However, `hyper` does force the inclusion
of `tokio` in the dependency tree
(https://github.com/serai-dex/serai/issues/682).

Due to this, `simple-request` uses `tokio` (as it's already in tree) for its
asynchronous `Mutex`.

Other runtimes are not tested at this time and MAY unexpectedly panic.
