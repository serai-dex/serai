use core::{fmt::Write as _, time::Duration};
use std::{io, collections::HashMap};

use rand_core::OsRng;
use blake2::{
  digest::{consts::U32, Digest as _},
  Blake2b,
};
use chacha20::{
  cipher::{Unsigned as _, IvSizeUser, KeyIvInit as _, StreamCipher as _},
  ChaCha20,
};

use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_TABLE, Scalar};

use tokio::{
  io::{AsyncReadExt as _, AsyncWriteExt as _},
  net::TcpStream,
};

use dockertest::OperationalContainer;

// The port services listen on to receive their environment.
const SECRET_STORE_PORT: u32 = 59119;

// Attempt to send an encoded environment to the service at this address.
async fn send_environment(address: &str, environment: &[u8]) -> io::Result<()> {
  let mut socket = TcpStream::connect(address).await?;

  // send our public key
  let our_scalar = Scalar::random(&mut OsRng);
  socket.write_all((RISTRETTO_BASEPOINT_TABLE * &our_scalar).compress().as_bytes()).await?;
  socket.flush().await?;

  // read their public key
  let mut their_point = [0; 32];
  socket.read_exact(&mut their_point).await?;
  let their_point = curve25519_dalek::ristretto::CompressedRistretto(their_point)
    .decompress()
    .ok_or(io::Error::other("invalid Ristretto point for ECDH"))?;

  // create the shared secret & cipher
  let ecdh = (our_scalar * their_point).compress().to_bytes();
  let shared_secret = <[u8; 32]>::from(Blake2b::<U32>::digest(ecdh));
  let mut cipher =
    ChaCha20::new(&shared_secret.into(), &[0; <ChaCha20 as IvSizeUser>::IvSize::USIZE].into());

  // encrypt the data & send
  let mut environment = environment.to_vec();
  cipher.apply_keystream(&mut environment);
  socket.write_all(&environment).await?;

  // the service reads its environment until the end of the stream
  socket.shutdown().await
}

/// Provide the service within this container with its environment, as the Secret Store would.
/// This will panic if the service doesn't accept its environment within a minute.
pub async fn provide_environment(
  container: &OperationalContainer,
  environment: &HashMap<String, String>,
) {
  let (ip, port) = container
    .host_port(SECRET_STORE_PORT)
    .expect("container didn't publish the port to provide its environment over");
  let address = format!("{ip}:{port}");

  let mut encoded = String::new();
  for (key, value) in environment {
    // TODO: we should have a better schema for these? eg. separate each pair with ",".
    write!(&mut encoded, r#""{key}"="{value}""#).unwrap();
  }

  // service may still be booting, so this retries until it accepts its environment.
  for _ in 0 .. 60 {
    let attempt = send_environment(&address, encoded.as_bytes());

    // use the same timeout as the secret store
    if matches!(tokio::time::timeout(Duration::from_secs(5), attempt).await, Ok(Ok(()))) {
      return;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
  }
  panic!("couldn't provide the service at {address} with its environment");
}
