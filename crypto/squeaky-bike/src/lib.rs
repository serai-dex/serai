#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

use core::{
  ops::Deref as _,
  pin::Pin,
  task::{Poll, Waker, Context},
};
extern crate std;
use std::io;

use hybrid_array::{
  typenum::{Unsigned, Diff, U16, U1024},
  AssocArraySize,
};

use rand_core::{RngCore, CryptoRng};

use futures_util::{AsyncRead, AsyncBufRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

mod kem;
use kem::{SharedSecret, KemPacket, Kem};

mod siphash;

mod encryption;
use encryption::{EncryptionKey, Encryption, EncryptionError};

type PacketSize = U1024;
const PACKET_SIZE_USIZE: usize = <PacketSize as Unsigned>::USIZE;
type LenEncoding = <[u8; 2] as AssocArraySize>::Size;
type MacLen = U16;
type MessageSize = Diff<Diff<PacketSize, MacLen>, LenEncoding>;

fn encryption_to_io_error(EncryptionError: EncryptionError) -> io::Error {
  io::Error::other("cryptography failure (opaque)")
}

mod socket_with_deferred_err {
  use core::pin::Pin;
  use std::io::Error;

  pin_project_lite::pin_project! {
    pub(super) struct Socket<S> {
      #[pin]
      socket: S,
      deferred_error: Option<Error>,
    }
  }

  impl<S> Socket<S> {
    pub(super) fn new(socket: S) -> Self {
      Socket { socket, deferred_error: None }
    }

    pub(super) fn socket(self: Pin<&mut Self>) -> Result<Pin<&mut S>, Error> {
      let projection = self.project();
      if let Some(e) = projection.deferred_error.take() {
        return Err(e);
      }
      Ok(projection.socket)
    }

    pub(super) fn defer_err(self: Pin<&mut Self>, error: Error) {
      *self.project().deferred_error = Some(error);
    }
  }
}
use socket_with_deferred_err::Socket;

pin_project_lite::pin_project! {
  /// A Squeaky Bike channel.
  ///
  /// This is the result of a handshake, with all bytes written/read authenticated, confidential,
  /// and indistinguishable per the Squeaky Bike specification.
  ///
  /// IO calls _may_ defer their errors to later IO calls, if the immediate operation can still
  /// successfully complete. This means `<Channel as AsyncRead>::poll_read` MAY return a deferred
  /// error from a prior call to `<Channel as AsyncWrite>::poll_write`.
  pub struct Channel<S> {
    is_dialer: bool,
    shared_secret: SharedSecret,
    dialer: Encryption,
    listener: Encryption,
    #[pin]
    socket: Socket<S>,
  }
}

/// A way to spawn blocking functions on a thread pool, with the API of a future.
///
/// This is explicitly intended to not block the asynchronous executor by doing non-trivial compute
/// within a future. However, rather than this library simply spawning a thread itself, it lets the
/// caller define how to actually execute the function.
///
/// For those who use the [`tokio`](https://docs.rs/tokio) executor, this should be its
/// [`spawn_blocking`](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html).
pub trait SpawnBlocking {
  /// The future for the result of a spawned task.
  type Future<R>: Future<Output = R>;
  /// Spawn a blocking function onto a thread.
  fn spawn_blocking<R: 'static + Send, F: 'static + Send + FnOnce() -> R>(f: F) -> Self::Future<R>;
}

impl<S: Unpin + AsyncRead + AsyncWrite> Channel<S> {
  /// Layer encryption onto this 'socket'.
  ///
  /// `E` will be used to perform the key exchange that secures this connection.
  pub async fn new<E: SpawnBlocking>(
    rng: impl 'static + Send + RngCore + CryptoRng,
    is_dialer: bool,
    mut socket: S,
  ) -> io::Result<Self> {
    let shared_secret = {
      if is_dialer {
        let (key_exchange, mut key_exchange_packet) =
          E::spawn_blocking(move || Kem::dialer(rng)).await;
        socket.write_all(&key_exchange_packet).await?;
        socket.flush().await?;
        socket.read_exact(&mut key_exchange_packet).await?;
        E::spawn_blocking(move || key_exchange.shared_secret(key_exchange_packet)).await
      } else {
        let mut key_exchange_packet: KemPacket = [0; _];
        socket.read_exact(&mut key_exchange_packet).await?;
        let (shared_secret, key_exchange_packet) =
          E::spawn_blocking(move || Kem::listener(rng, key_exchange_packet)).await;
        socket.write_all(&key_exchange_packet).await?;
        socket.flush().await?;
        shared_secret
      }
    };

    let (dialer, listener): (&EncryptionKey, &EncryptionKey) =
      shared_secret.split_ref::<<EncryptionKey as AssocArraySize>::Size>();
    let mut dialer = Encryption::new(dialer);
    let mut listener = Encryption::new(listener);
    if is_dialer {
      dialer.packet_progress = <PacketSize as Unsigned>::U16;
      listener.message_progress = <MessageSize as Unsigned>::U16;
    } else {
      dialer.message_progress = <MessageSize as Unsigned>::U16;
      listener.packet_progress = <PacketSize as Unsigned>::U16;
    }

    let socket = Socket::new(socket);

    Ok(Self { is_dialer, shared_secret, dialer, listener, socket })
  }

  /// The shared secret which secures this connection.
  pub fn shared_secret(&self) -> &[u8; 64] {
    self.shared_secret.deref().into()
  }
}

struct Progress {
  scheduled_wake_up: bool,
}

impl<S: AsyncRead> Channel<S> {
  /// Progress the encryption layer's reader.
  ///
  /// This will read from the underlying socket to the buffered packet, and if there's no message
  /// in progress but a complete packet, decrypt it into a message.
  ///
  /// This schedules a wake-up if the underlying call to `poll_read` does or if this would make
  /// progress if immediately called again.
  fn progress_reader(self: Pin<&mut Self>, cx: &mut Context<'_>) -> io::Result<Progress> {
    let projection = self.project();
    let encryption: &mut Encryption =
      if *projection.is_dialer { projection.listener } else { projection.dialer };

    // If we can read from the underlying socket, do so
    let mut poll_read_scheduled_wake_up = false;
    if encryption.packet_in_progress() {
      let remaining = &mut encryption.packet[usize::from(encryption.packet_progress) ..];
      let remaining_len = remaining.len();
      let read_len = match projection.socket.socket()?.poll_read(cx, remaining) {
        Poll::Ready(Ok(read_len)) => {
          /*
            `futures_io::{AsyncRead, AsyncWrite}` do not specify a way of handling EOF. The
            following is specified by `futures_io::AsyncRead::poll_read`:

            > If no data is available for reading, the method returns Poll::Pending and arranges
            > for the current task (via cx.waker().wake_by_ref()) to receive a notification when
            > the object becomes readable or is closed.

            Presumably, `io::ErrorKind::UnexpectedEof` would be used for a socket which is read
            from after being closed. as if no data is avilable (due to it being closed), it should
            otherwise return `Poll::Pending`.

            However, `tokio::{AsyncRead, AsyncWrite}` explicitly considers `Ok(0)` as the signifier
            for EOF (unless the buffer to read into is empty, which is not the case here).
            `libp2p-tcp`, at this time, maps `tokio::net::TcpStream` _directly_ from `tokio`'s APIs
            to `future-io`'s, propagating this design choice (despite the incoherent traits):

            https://github.com/libp2p/rust-libp2p/issues/6907

            It should be noted `std::io::{Read, Write}` also consider `Ok(0)` as an EOF signifier,
            and this _may_ be the undocumented intent for `futures-io`?

            https://github.com/rust-lang/futures-rs/issues/2713#issuecomment-1449254194

            Regardless, `Ok(0)` is either an incorrect implementation of `futures_io::AsyncRead`,
            _or_ it's an EOF signifier which is still incorrect in this location _or_ it's an EOF
            signifier which is correct to the intent but was actually documented or defined as
            correct behavior.

            For these reasons, we error on `Ok(0)` for having a faulty implementation of
            `AsyncRead`. If it is in fact an EOF signifier, while we do not gracefully propagate
            it, we hopefully still successfully communicate the end of the socket's validity.
          */
          if read_len == 0 {
            // Invalidate further operations because the socket is misbehaving and unreliable
            let EncryptionError = encryption.invalidate();
            Err(io::Error::other("`AsyncRead` implementation returned `Ok(0)` (EOF?)"))?;
          }
          read_len
        }
        Poll::Pending => {
          poll_read_scheduled_wake_up = true;
          0
        }
        Poll::Ready(Err(e)) => Err(e)?,
      };
      if read_len > remaining_len {
        let EncryptionError = encryption.invalidate();
        Err(io::Error::other("socket read more bytes than in buffer"))?;
      }
      encryption.packet_progress += u16::try_from(read_len).unwrap();
    }

    // If we can decrypt the packet, do so
    if (!encryption.packet_in_progress()) &&
      (usize::from(encryption.message_progress) == encryption.message.len())
    {
      let () = encryption.decrypt_now().map_err(encryption_to_io_error)?;
    }

    let mut scheduled_wake_up = poll_read_scheduled_wake_up;
    // If we can read more of the message, wake ourselves back up
    if usize::from(encryption.message_progress) < encryption.message.len() {
      cx.waker().wake_by_ref();
      scheduled_wake_up = true;
    }

    Ok(Progress { scheduled_wake_up })
  }
}

impl<S: AsyncRead> AsyncBufRead for Channel<S> {
  fn poll_fill_buf(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
    let projection = self.as_mut().project();
    let encryption: &mut Encryption =
      if *projection.is_dialer { projection.listener } else { projection.dialer };
    let buf = &encryption.message[usize::from(encryption.message_progress) ..];

    if buf.is_empty() {
      match self.progress_reader(cx) {
        Err(e) => return Poll::Ready(Err(e)),
        Ok(Progress { scheduled_wake_up: true }) => {}
        Ok(Progress { scheduled_wake_up: false }) => {
          cx.waker().wake_by_ref();
        }
      }
      return Poll::Pending;
    }

    /*
      Make progress with the underlying socket.

      This function only schedules a wake-up if this function returns `Poll::Pending`. To still
      make progress on the underlying socket, despite how it may wish to schedule a wake-up, we
      give it the NOP waker so any wake-ups it schedules are irrelevant.

      As this is solely to relieve pressure on the socket (as we do already have a non-empty buffer
      to return), if an error occurs, we defer it. This ensures an error with the socket for data
      _after_ this message doesn't prevent accessing this successfully received message.
    */
    match self.as_mut().progress_reader(&mut Context::from_waker(Waker::noop())) {
      Ok(Progress { scheduled_wake_up: _ }) => {}
      Err(e) => self.as_mut().project().socket.defer_err(e),
    }

    let projection = self.project();
    let encryption: &mut Encryption =
      if *projection.is_dialer { projection.listener } else { projection.dialer };
    let buf = &encryption.message[usize::from(encryption.message_progress) ..];

    Poll::Ready(Ok(buf))
  }

  /// `bytes` MUST be less than the amount of bytes remaining in the current buffer.
  fn consume(mut self: Pin<&mut Self>, bytes: usize) {
    let projection = self.as_mut().project();
    let encryption: &mut Encryption =
      if *projection.is_dialer { projection.listener } else { projection.dialer };
    let buf = &encryption.message[usize::from(encryption.message_progress) ..];

    assert!(bytes <= buf.len(), "consuming more bytes than in buffer");
    // Safe since `buf.len() <= encryption.message.len() <= u16::MAX`
    let bytes = u16::try_from(bytes).unwrap();
    encryption.message_progress += bytes;
  }
}

impl<S: AsyncRead> AsyncRead for Channel<S> {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let remaining = match self.as_mut().poll_fill_buf(cx) {
      Poll::Ready(Ok(buf)) => buf,
      Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
      Poll::Pending => {
        if buf.is_empty() {
          return Poll::Ready(Ok(0));
        }
        return Poll::Pending;
      }
    };

    let bytes_to_yield = buf.len().min(remaining.len());
    buf[.. bytes_to_yield].copy_from_slice(&remaining[.. bytes_to_yield]);
    self.consume(bytes_to_yield);

    Poll::Ready(Ok(bytes_to_yield))
  }
}

impl<S: AsyncWrite> Channel<S> {
  /// Progress the encryption layer's writer.
  ///
  /// This will write a buffered packet to the underlying socket, and if there's no packet in
  /// progress but a ready message, encrypt it into a packet.
  ///
  /// This schedules a wake-up if the underlying call to `poll_write` does or if it would make
  /// progress if immediately called again.
  fn progress_writer(self: Pin<&mut Self>, cx: &mut Context<'_>) -> io::Result<Progress> {
    let projection = self.project();
    let encryption: &mut Encryption =
      if *projection.is_dialer { projection.dialer } else { projection.listener };

    // If we can write to the underlying socket, do so
    let mut poll_write_scheduled_wake_up = false;
    if encryption.packet_in_progress() {
      let remaining = &mut encryption.packet[usize::from(encryption.packet_progress) ..];
      let remaining_len = remaining.len();
      let written_len = match projection.socket.socket()?.poll_write(cx, remaining) {
        Poll::Ready(Ok(written_len)) => {
          if written_len == 0 {
            let EncryptionError = encryption.invalidate();
            Err(io::Error::other("`AsyncWrite` implementation returned `Ok(0)` (EOF?)"))?;
          }
          written_len
        }
        Poll::Pending => {
          poll_write_scheduled_wake_up = true;
          0
        }
        Poll::Ready(Err(e)) => Err(e)?,
      };
      if written_len > remaining_len {
        let EncryptionError = encryption.invalidate();
        Err(io::Error::other("wrote more bytes than in buffer"))?;
      }
      encryption.packet_progress += u16::try_from(written_len).unwrap();
    }

    // If we can encrypt the message, do so
    if (!encryption.packet_in_progress()) &&
      (usize::from(encryption.message_progress) == encryption.message.len())
    {
      let () = encryption.encrypt_now().map_err(encryption_to_io_error)?;
    }

    let mut scheduled_wake_up = poll_write_scheduled_wake_up;
    // If we can write more of the packet, wake ourselves back up
    if (!poll_write_scheduled_wake_up) && encryption.packet_in_progress() {
      cx.waker().wake_by_ref();
      scheduled_wake_up = true;
    }

    Ok(Progress { scheduled_wake_up })
  }
}

impl<S: AsyncWrite> AsyncWrite for Channel<S> {
  /// The underlying socket will only be written to once a complete packet (one with no padding)
  /// can be formed _regardless of how long data has been in the write buffer_.
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    let projection = self.as_mut().project();
    let encryption: &mut Encryption =
      if *projection.is_dialer { projection.dialer } else { projection.listener };

    // If we can write the message, do so
    let bytes_written = if usize::from(encryption.message_progress) < encryption.message.len() {
      let remaining = &mut encryption.message[usize::from(encryption.message_progress) ..];
      let bytes_to_write = buf.len().min(remaining.len());
      remaining[.. bytes_to_write].copy_from_slice(&buf[.. bytes_to_write]);
      encryption.message_progress += u16::try_from(bytes_to_write).unwrap();
      bytes_to_write
    } else {
      0
    };

    if (bytes_written == 0) && (!buf.is_empty()) {
      match self.progress_writer(cx) {
        Err(e) => return Poll::Ready(Err(e)),
        Ok(Progress { scheduled_wake_up: true }) => {}
        Ok(Progress { scheduled_wake_up: false }) => {
          cx.waker().wake_by_ref();
        }
      }
      return Poll::Pending;
    }

    match self.as_mut().progress_writer(&mut Context::from_waker(Waker::noop())) {
      Ok(Progress { scheduled_wake_up: _ }) => {}
      Err(e) => self.as_mut().project().socket.defer_err(e),
    }

    /*
      Make progress with the underlying socket.

      This function only schedules a wake-up if this function returns `Poll::Pending`. To still
      make progress on the underlying socket, despite how it may wish to schedule a wake-up, we
      give it the NOP waker so any wake-ups it schedules are irrelevant.
    */
    Poll::Ready(Ok(bytes_written))
  }

  /// If there were bytes written but a complete packet (one with no padding) cannot be formed yet,
  /// this will force the creation of an incomplete packet
  /// _so long as there isn't an existing packet still being sent_.
  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let projection = self.as_mut().project();

    // Flush the underlying socket
    let socket = match projection.socket.socket() {
      Ok(socket) => socket,
      Err(e) => return Poll::Ready(Err(e)),
    };
    let poll_flush_result = match socket.poll_flush(cx) {
      Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
      result @ (Poll::Ready(Ok(())) | Poll::Pending) => result,
    };

    let encryption: &mut Encryption =
      if *projection.is_dialer { projection.dialer } else { projection.listener };
    let packet_in_progress = encryption.packet_in_progress();
    let partial_message = encryption.message_progress != 0;

    match (packet_in_progress, partial_message) {
      // If we have a packet in progress, make progress on it
      (true, _) => match self.progress_writer(cx) {
        Err(e) => Poll::Ready(Err(e)),
        Ok(Progress { scheduled_wake_up: true }) => Poll::Pending,
        Ok(Progress { scheduled_wake_up: false }) => {
          cx.waker().wake_by_ref();
          Poll::Pending
        }
      },
      // If we have no packet in progress, but a partial message, convert it to a packet now
      (false, true) => {
        match encryption.encrypt_now() {
          Ok(()) => {}
          Err(e) => return Poll::Ready(Err(encryption_to_io_error(e))),
        }
        cx.waker().wake_by_ref();
        Poll::Pending
      }
      // If we have nothing else to flush ourselves (no packet in progress nor partial message),
      // our result is the result of flushing the underlying the socket
      (false, false) => poll_flush_result,
    }
  }

  /// This will flush _itself_ before close. This guarantees:
  ///
  /// - All bytes written have been turned into packets.
  /// - All packets have been written to the underlying socket.
  ///
  /// It DOES NOT guarantee the underlying socket has been flushed before being closed. That
  /// behavior is dependent on the socket's implementation of [`AsyncWrite::poll_close`].
  /*
    If we were to flush the underlying socket before close, we'd have to track what state of
    closing we're in. With only the current variables and available functions, we have no way to
    determine if the underlying socket is flushed without calling its `poll_flush`, but we do not
    want to call its `poll_flush` if we've already called it's `poll_close` before.

    Instead of storing the extra state for this, we solely provide our behavior of
    flush-ourselves-on-close and we leave its behavior as-is. If it also implements flush-on-close,
    then the summary result will be flush-on-close.
  */
  fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let encryption: &Encryption = if self.is_dialer { &self.dialer } else { &self.listener };
    let packet_in_progress = encryption.packet_in_progress();
    let partial_message = encryption.message_progress != 0;

    if packet_in_progress || partial_message {
      match self.as_mut().poll_flush(cx) {
        Poll::Ready(Ok(())) => {}
        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        Poll::Pending => return Poll::Pending,
      }
    }

    match self.project().socket.socket() {
      Ok(socket) => socket.poll_close(cx),
      Err(e) => Poll::Ready(Err(e)),
    }
  }
}

#[cfg(test)]
#[tokio::test]
async fn test() {
  extern crate alloc;
  use alloc::vec;
  use rand_core::OsRng;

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
  impl SpawnBlocking for TokioSpawnBlocking {
    type Future<R> = UnwrapJoinHandle<R>;
    fn spawn_blocking<R: 'static + Send, F: 'static + Send + FnOnce() -> R>(
      f: F,
    ) -> Self::Future<R> {
      UnwrapJoinHandle(tokio::task::spawn_blocking(f))
    }
  }

  let mut context = Context::from_waker(Waker::noop());

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let listener_addr = listener.local_addr().unwrap();

  for close_dialer in [false, true] {
    let listener = listener.accept();
    let dialer = tokio::net::TcpStream::connect(listener_addr);
    let (listener, dialer) = tokio::join!(listener, dialer);
    let listener = listener.unwrap().0;
    let dialer = dialer.unwrap();

    listener.set_nodelay(true).unwrap();
    dialer.set_nodelay(true).unwrap();

    // Wrap into `futures-io`
    let listener = async_compat::Compat::new(listener);
    let dialer = async_compat::Compat::new(dialer);

    let dialer = Channel::new::<TokioSpawnBlocking>(OsRng, true, dialer);
    let listener = Channel::new::<TokioSpawnBlocking>(OsRng, false, listener);
    let (listener, dialer) = tokio::join!(listener, dialer);
    let listener = listener.unwrap();
    let dialer = dialer.unwrap();

    assert_eq!(dialer.shared_secret(), listener.shared_secret());

    let mut listener = core::pin::pin!(listener);
    let mut dialer = core::pin::pin!(dialer);

    {
      let mut send = [0; 256];
      OsRng.fill_bytes(&mut send);
      let () = dialer.write_all(&send).await.unwrap();
      {
        let dialer = dialer.as_mut().project();
        assert_eq!(dialer.dialer.message_progress, 256);
        assert_eq!(dialer.dialer.packet_progress, <PacketSize as Unsigned>::U16);
      }

      // Writing `[]` returns `Ok(0)`
      assert!(matches!(dialer.as_mut().poll_write(&mut context, &[]), Poll::Ready(Ok(0))));

      let () = dialer.flush().await.unwrap();
      {
        let dialer = dialer.as_mut().project();
        assert_eq!(dialer.dialer.message_progress, 0);
        assert_eq!(dialer.dialer.packet_progress, <PacketSize as Unsigned>::U16);
      }

      assert_eq!(
        listener.as_mut().project().dialer.message_progress,
        <MessageSize as Unsigned>::U16
      );
      while listener.as_mut().project().dialer.message_progress !=
        (<MessageSize as Unsigned>::U16 - 256)
      {
        assert_eq!(listener.read(&mut []).await.unwrap(), 0);
      }

      let mut recv = [0; 256];
      assert_eq!(listener.read_exact(&mut recv).await.unwrap(), ());
      assert_eq!(send, recv);
    }

    let mut dialer_listener_msg = vec![];
    let mut listener_dialer_msg = vec![];
    for _ in 0 .. 128 {
      // Write to a channel
      {
        let (channel, existing_msg) = if (OsRng.next_u32() & 1) == 1 {
          (&mut dialer, &mut dialer_listener_msg)
        } else {
          (&mut listener, &mut listener_dialer_msg)
        };
        let mut next =
          vec![0; usize::try_from(OsRng.next_u64() % (2 * <PacketSize as Unsigned>::U64)).unwrap()];
        OsRng.fill_bytes(&mut next);
        let written = channel.write(&next).await.unwrap();
        let next = &next[.. written];
        let () = existing_msg.extend(next);

        // Flush it a fraction of the time
        let mask = (1 << 5) - 1;
        assert_eq!(mask + 1, 32);
        if (OsRng.next_u32() & mask) == 1 {
          for _ in 0 .. 4 {
            // Yield before each call to `poll` as `tokio` misbehaves
            // if we don't return to the runtime often enough
            tokio::task::yield_now().await;
            match channel.as_mut().poll_flush(&mut context) {
              Poll::Ready(result) => {
                let () = result.unwrap();
                break;
              }
              Poll::Pending => {}
            }
          }
        }
      }

      // Read from a channel
      {
        let (channel, existing_msg) = if (OsRng.next_u32() & 1) == 1 {
          (&mut dialer, &mut listener_dialer_msg)
        } else {
          (&mut listener, &mut dialer_listener_msg)
        };
        let mut next =
          vec![0; usize::try_from(OsRng.next_u64() % (2 * <PacketSize as Unsigned>::U64)).unwrap()];
        tokio::task::yield_now().await;
        let read_len = match channel.as_mut().poll_read(&mut context, &mut next) {
          Poll::Ready(read_len) => read_len.unwrap(),
          Poll::Pending => 0,
        };
        let next = &next[.. read_len];
        assert_eq!(&existing_msg[.. read_len], next);
        *existing_msg = existing_msg[read_len ..].to_vec();
      }
    }

    // We now close one of the channels, and expect the other channel to receive _all_ packets sent
    let (closing, recipient, msg) = if close_dialer {
      (&mut dialer, &mut listener, &mut dialer_listener_msg)
    } else {
      (&mut listener, &mut dialer, &mut listener_dialer_msg)
    };
    let mut closed = false;

    while (!closed) || (!msg.is_empty()) {
      if !closed {
        tokio::task::yield_now().await;
        match closing.as_mut().poll_close(&mut context) {
          Poll::Ready(result) => {
            let () = result.unwrap();
            closed = true;
          }
          Poll::Pending => {}
        }
      }

      if !msg.is_empty() {
        let mut next = vec![0; msg.len()];
        tokio::task::yield_now().await;
        let read_len = match recipient.as_mut().poll_read(&mut context, &mut next) {
          Poll::Ready(read_len) => read_len.unwrap(),
          Poll::Pending => 0,
        };
        let next = &next[.. read_len];
        assert_eq!(next, &msg[.. read_len]);
        *msg = msg[read_len ..].to_vec();
      }
    }
  }
}
