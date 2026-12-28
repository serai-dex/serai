use core::{
  pin::Pin,
  task::{Poll, Context},
};
use std::io;

use zeroize::Zeroizing;
use rand_core::{RngCore as _, OsRng};

use blake2::{
  digest::{Digest as _, FixedOutput as _},
  Blake2b256,
};
use hmac::{KeyInit as _, Mac as _, SimpleHmac};
use schnorrkel::{Keypair, PublicKey, Signature};

use serai_client_serai::abi::primitives::crypto::Public;

use futures_util::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use libp2p_identity::PeerId;
use libp2p_core::upgrade::{UpgradeInfo, InboundConnectionUpgrade, OutboundConnectionUpgrade};

use serai_transport_encryption::Encrypted;

use crate::peer_id_from_public;

#[repr(transparent)]
struct UnwrapJoinHandle<T>(tokio::task::JoinHandle<T>);
impl<T> Future for UnwrapJoinHandle<T> {
  type Output = T;
  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
    match (unsafe { self.map_unchecked_mut(|Self(future)| future) }).poll(cx) {
      Poll::Ready(result) => Poll::Ready(result.expect("failed to join task")),
      Poll::Pending => Poll::Pending,
    }
  }
}
struct TokioSpawnBlocking;
impl serai_transport_encryption::SpawnBlocking for TokioSpawnBlocking {
  type Future<R> = UnwrapJoinHandle<R>;
  fn spawn_blocking<R: 'static + Send, F: 'static + Send + FnOnce() -> R>(f: F) -> Self::Future<R> {
    UnwrapJoinHandle(tokio::task::spawn_blocking(f))
  }
}

const PROTOCOL: &str = "/serai/coordinator/validators";

#[derive(Clone)]
pub(crate) struct OnlyValidators {
  pub(crate) serai_key: Zeroizing<Keypair>,
}

impl OnlyValidators {
  /// The ephemeral challenge protocol for authentication.
  ///
  /// We use ephemeral challenges to prevent replaying signatures from historic sessions.
  ///
  /// We don't immediately send the challenge. We only send a commitment to it. This prevents our
  /// remote peer from choosing their challenge in response to our challenge, in case there was any
  /// benefit to doing so.
  async fn challenges<S: Unpin + AsyncRead + AsyncWrite>(
    socket: &mut S,
  ) -> io::Result<([u8; 32], [u8; 32])> {
    let mut our_challenge = [0; 32];
    OsRng.fill_bytes(&mut our_challenge);

    // Write the hash of our challenge
    socket.write_all(&Blake2b256::digest(our_challenge)).await?;
    socket.flush().await?;

    // Read the hash of their challenge
    let mut their_challenge_commitment = [0; 32];
    socket.read_exact(&mut their_challenge_commitment).await?;

    // Reveal our challenge
    socket.write_all(&our_challenge).await?;
    socket.flush().await?;

    // Read their challenge
    let mut their_challenge = [0; 32];
    socket.read_exact(&mut their_challenge).await?;

    // Verify their challenge
    if <[u8; 32]>::from(Blake2b256::digest(their_challenge)) != their_challenge_commitment {
      Err(io::Error::other("challenge didn't match challenge commitment"))?;
    }

    Ok((our_challenge, their_challenge))
  }

  // We sign the hash of the ephemeral challenges and the encryption's shared secret.
  //
  // Signing the encryption's shared secret ensures we're authenticating this encrypted and
  // authenticated connection. The only expectations placed on the encryption is for it to prevent
  // a MITM from impersonating the other end or modifying any messages sent.
  //
  // The ephemeral challenges contribute entropy, preventing this from being a raw signature oracle
  // for this validator's key (though the signature is still domain-separated).
  async fn authenticate<S: Unpin + AsyncRead + AsyncWrite>(
    &self,
    socket: &mut S,
    dialer_challenge: [u8; 32],
    listener_challenge: [u8; 32],
    shared_secret: Zeroizing<[u8; 64]>,
  ) -> io::Result<PeerId> {
    // Write our public key
    socket.write_all(&self.serai_key.public.to_bytes()).await?;
    socket.flush().await?;

    let msg = {
      let key = Blake2b256::new()
        .chain_update(dialer_challenge)
        .chain_update(listener_challenge)
        .finalize();
      SimpleHmac::<Blake2b256>::new_from_slice(key.as_ref())
        .map_err(io::Error::other)?
        .chain_update(shared_secret)
        .finalize_fixed()
    };
    let signature = self.serai_key.sign_simple(PROTOCOL.as_bytes(), msg.as_ref());
    socket.write_all(&signature.to_bytes()).await?;
    socket.flush().await?;

    let mut public_key_and_sig = [0; 96];
    socket.read_exact(&mut public_key_and_sig).await?;
    let public_key = PublicKey::from_bytes(&public_key_and_sig[.. 32])
      .map_err(|_| io::Error::other("invalid public key"))?;
    let sig = Signature::from_bytes(&public_key_and_sig[32 ..])
      .map_err(|_| io::Error::other("invalid signature serialization"))?;

    public_key
      .verify_simple(PROTOCOL.as_bytes(), msg.as_ref(), &sig)
      .map_err(|_| io::Error::other("invalid signature"))?;

    Ok(peer_id_from_public(Public(public_key.to_bytes())))
  }
}

impl UpgradeInfo for OnlyValidators {
  type Info = &'static str;
  type InfoIter = core::iter::Once<Self::Info>;
  fn protocol_info(&self) -> Self::InfoIter {
    core::iter::once(PROTOCOL)
  }
}

impl<S: 'static + Send + Unpin + AsyncRead + AsyncWrite> InboundConnectionUpgrade<S>
  for OnlyValidators
{
  type Output = (PeerId, Encrypted<S>);
  type Error = io::Error;
  type Future = Pin<Box<dyn Send + Future<Output = Result<Self::Output, Self::Error>>>>;

  fn upgrade_inbound(
    self,
    socket: S,
    _info: <Self as UpgradeInfo>::Info,
  ) -> <Self as InboundConnectionUpgrade<S>>::Future {
    Box::pin(async move {
      let mut socket = Encrypted::new::<TokioSpawnBlocking>(OsRng, false, socket).await?;
      let shared_secret = Zeroizing::new(*socket.shared_secret());
      let (our_challenge, dialer_challenge) = OnlyValidators::challenges(&mut socket).await?;
      let dialer_serai_validator =
        self.authenticate(&mut socket, dialer_challenge, our_challenge, shared_secret).await?;
      Ok((dialer_serai_validator, socket))
    })
  }
}

impl<S: 'static + Send + Unpin + AsyncRead + AsyncWrite> OutboundConnectionUpgrade<S>
  for OnlyValidators
{
  type Output = (PeerId, Encrypted<S>);
  type Error = io::Error;
  type Future = Pin<Box<dyn Send + Future<Output = Result<Self::Output, Self::Error>>>>;

  fn upgrade_outbound(
    self,
    socket: S,
    _info: <Self as UpgradeInfo>::Info,
  ) -> <Self as OutboundConnectionUpgrade<S>>::Future {
    Box::pin(async move {
      let mut socket = Encrypted::new::<TokioSpawnBlocking>(OsRng, true, socket).await?;
      let shared_secret = Zeroizing::new(*socket.shared_secret());
      let (our_challenge, listener_challenge) = OnlyValidators::challenges(&mut socket).await?;
      let listener_serai_validator =
        self.authenticate(&mut socket, our_challenge, listener_challenge, shared_secret).await?;
      Ok((listener_serai_validator, socket))
    })
  }
}
