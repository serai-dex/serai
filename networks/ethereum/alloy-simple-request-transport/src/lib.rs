#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

use core::task;
use std::io;

use alloy_json_rpc::{RequestPacket, ResponsePacket};
use alloy_transport::{TransportError, TransportErrorKind, TransportFut};

use simple_request::{hyper, Error, Request, TokioClient as Client};

use tower::Service;

/// [`simple_request::Client`] wrapped to be used with [`alloy_transport`].
#[derive(Clone, Debug)]
pub struct SimpleRequest {
  client: Client,
  url: String,
}

impl SimpleRequest {
  /// Construct a new transport to the stated URL.
  ///
  /// This relies on [`simple_request::Client::with_connection_pool`] internally. Please defer to
  /// its documentation for more information.
  pub fn new(url: String) -> Result<Self, Error> {
    Ok(Self { client: Client::with_connection_pool()?, url })
  }
}

impl Service<RequestPacket> for SimpleRequest {
  type Response = ResponsePacket;
  type Error = TransportError;
  type Future = TransportFut<'static>;

  #[inline]
  fn poll_ready(&mut self, _cx: &mut task::Context<'_>) -> task::Poll<Result<(), Self::Error>> {
    task::Poll::Ready(Ok(()))
  }

  #[inline]
  fn call(&mut self, req: RequestPacket) -> Self::Future {
    let inner = self.clone();
    Box::pin(async move {
      let request = Request::from(
        hyper::Request::post(&inner.url)
          .header("Content-Type", "application/json")
          .body(serde_json::to_vec(&req).map_err(TransportError::SerError)?.into())
          .map_err(|e| TransportErrorKind::custom(io::Error::other(format!("{e:?}"))))?,
      );

      let mut res = inner
        .client
        .request(request)
        .await
        .map_err(|e| TransportErrorKind::custom(io::Error::other(format!("{e:?}"))))?
        .body()
        .await
        .map_err(|e| TransportErrorKind::custom(io::Error::other(format!("{e:?}"))))?;

      serde_json::from_reader(&mut res).map_err(|e| TransportError::deser_err(e, ""))
    })
  }
}
