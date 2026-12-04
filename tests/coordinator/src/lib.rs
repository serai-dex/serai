#![expect(clippy::std_instead_of_alloc)]

use core::time::Duration;
use std::{
  sync::{OnceLock, Arc},
  collections::HashMap,
};

use tokio::{
  task::AbortHandle,
  sync::{Mutex as AsyncMutex, mpsc},
};

use rand_core::{RngCore as _, OsRng};
use zeroize::Zeroizing;
use blake2::{
  digest::{consts::U32, Digest as _},
  Blake2b,
};
use ciphersuite::{
  group::{ff::PrimeField as _, GroupEncoding as _},
  WrappedGroup, WithPreferredHash,
};
use dalek_ff_group::Ristretto;
use embedwards25519::Embedwards25519;
use secq256k1::Secq256k1;

use serai_abi::primitives::network_id::ExternalNetworkId;

use serai_message_queue::{Service, Metadata};
use serai_message_queue_client::Client as MessageQueue;
use serai_client::serai::Serai;
use serai_cosign_types::{COSIGN_CONTEXT, Cosign};

use sp_core::{sr25519::Pair, Pair as _};

use messages::{
  CoordinatorMessage, ProcessorMessage,
  sign::{SignId, VariantSignId},
};

use dockertest::{PullPolicy, Image, TestBodySpecification, DockerOperations};

// TODO: move these 3 functions to primitives and use it everywhere?
fn insecure_arbitrary_key_from_name<C: WithPreferredHash>(name: &str) -> C::F {
  C::hash_to_F([b"insecure arbitrary key".as_slice(), name.as_bytes()].concat())
}

fn insecure_keypair_from_name(name: &str) -> Pair {
  Pair::from_string(&format!("//{name}"), None).unwrap()
}

pub fn insecure_account_pair_from_name(name: &str) -> Pair {
  Pair::from_seed(&<[u8; 32]>::from(Blake2b::<U32>::digest(format!("//{name}").as_bytes())))
}

#[cfg(test)]
mod tests;

pub fn coordinator_instance(
  name: &str,
  message_queue_key: <Ristretto as WrappedGroup>::F,
) -> (TestBodySpecification, HashMap<String, String>) {
  serai_docker_tests::build("coordinator".to_owned());

  let composition = TestBodySpecification::with_image(
    Image::with_repository("serai-dev-coordinator").pull_policy(PullPolicy::Never),
  )
  .replace_env(
    [(
      "RUST_LOG".to_owned(),
      "serai_coordinator=trace,".to_owned() + "tributary_chain=trace," + "tendermint=trace",
    )]
    .into(),
  );

  let environment = [
    ("MESSAGE_QUEUE_KEY".to_owned(), hex::encode(message_queue_key.to_repr())),
    ("DB_PATH".to_owned(), "./coordinator-db".to_owned()),
    ("SERAI_AUXILIARY_KEY".to_owned(), {
      hex::encode(&insecure_keypair_from_name(name).as_ref().secret.to_bytes()[.. 32])
    }),
  ]
  .into();

  (composition, environment)
}

pub fn serai_composition(name: &str) -> TestBodySpecification {
  serai_docker_tests::build("serai".to_owned());
  TestBodySpecification::with_image(
    Image::with_repository("serai-dev-serai").pull_policy(PullPolicy::Never),
  )
  .replace_env(
    [("SERAI_NAME".to_owned(), name.to_lowercase()), ("KEY".to_owned(), " ".to_owned())].into(),
  )
  .set_publish_all_ports(true)
}

fn is_cosign_message(msg: &CoordinatorMessage) -> bool {
  matches!(
    msg,
    CoordinatorMessage::Coordinator(
      messages::coordinator::CoordinatorMessage::CosignSubstrateBlock { .. }
    )
  ) || matches!(
    msg,
    CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Preprocesses {
      id: SignId { id: VariantSignId::Cosign(_), .. },
      ..
    }),
  ) || matches!(
    msg,
    CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Shares {
      id: SignId { id: VariantSignId::Cosign(_), .. },
      ..
    }),
  )
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Handles {
  pub(crate) serai: String,
  pub(crate) message_queue: String,
}

pub struct Processor {
  network: ExternalNetworkId,

  serai_rpc: String,
  #[expect(unused)]
  handles: Handles,

  msgs: mpsc::UnboundedReceiver<messages::CoordinatorMessage>,
  queue_for_sending: MessageQueue,
  abort_handle: Option<Arc<AbortHandle>>,

  evrf_public_keys: ([u8; 32], Vec<u8>),

  substrate_key: Arc<AsyncMutex<Option<Zeroizing<<Ristretto as WrappedGroup>::F>>>>,
}

impl Drop for Processor {
  fn drop(&mut self) {
    if let Some(abort_handle) = self.abort_handle.take() {
      abort_handle.abort();
    }
  }
}

impl Processor {
  pub async fn new(
    name: &'static str,
    network: ExternalNetworkId,
    ops: &DockerOperations,
    handles: Handles,
    processor_key: <Ristretto as WrappedGroup>::F,
  ) -> Processor {
    let message_queue_rpc = ops.handle(&handles.message_queue).host_port(2287).unwrap();
    let message_queue_rpc = format!("{}:{}", message_queue_rpc.0, message_queue_rpc.1);

    // Sleep until the Substrate RPC starts
    let serai_rpc = ops.handle(&handles.serai).host_port(9944).unwrap();
    let serai_rpc = format!("http://{}:{}", serai_rpc.0, serai_rpc.1);
    // Bound execution to 60 seconds
    for _ in 0 .. 60 {
      tokio::time::sleep(Duration::from_secs(1)).await;
      let Ok(client) = Serai::new(serai_rpc.clone()) else { continue };
      if client.latest_finalized_block_number().await.is_err() {
        continue;
      }
      break;
    }

    // The Serai RPC may or may not be started
    // Assume it is and continue, so if it's a few seconds late, it's still within tolerance

    // Create the queue
    let mut queue = (
      0,
      Arc::new(MessageQueue::new(
        Service::Processor(network),
        message_queue_rpc.clone(),
        Zeroizing::new(processor_key),
      )),
    );

    let (msg_send, msg_recv) = mpsc::unbounded_channel();

    let substrate_key = Arc::new(AsyncMutex::new(None));
    let embedwards25519_evrf_key = (Embedwards25519::generator() *
      insecure_arbitrary_key_from_name::<Embedwards25519>(name))
    .to_bytes();
    let mut res = Processor {
      network,

      serai_rpc,
      handles,

      queue_for_sending: MessageQueue::new(
        Service::Processor(network),
        message_queue_rpc,
        Zeroizing::new(processor_key),
      ),
      msgs: msg_recv,
      abort_handle: None,

      evrf_public_keys: (
        embedwards25519_evrf_key,
        match network {
          ExternalNetworkId::Bitcoin | ExternalNetworkId::Ethereum => {
            let key = (Secq256k1::generator() *
              insecure_arbitrary_key_from_name::<Secq256k1>(name))
            .to_bytes();
            let key: &[u8] = key.as_ref();
            key.to_vec()
          }
          ExternalNetworkId::Monero => embedwards25519_evrf_key.to_vec(),
        },
      ),

      substrate_key: substrate_key.clone(),
    };

    // Spawn a task to handle cosigns and forward messages as appropriate
    let abort_handle = tokio::spawn({
      async move {
        loop {
          // Get new messages
          let (next_recv_id, queue) = &mut queue;
          let msg = queue.next(Service::Coordinator).await;
          assert_eq!(msg.metadata.from, Service::Coordinator);
          assert_eq!(msg.id, *next_recv_id);
          queue.ack(Service::Coordinator, msg.id).await;
          *next_recv_id += 1;

          let msg_msg = borsh::from_slice(&msg.message).unwrap();

          // Remove any BatchReattempts clogging the pipe
          // TODO: Set up a wrapper around serai-client so we aren't throwing this away yet
          // leave it for the tests
          if matches!(
            msg_msg,
            messages::CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Reattempt {
              id: SignId { id: VariantSignId::Batch(_), .. },
              ..
            })
          ) {
            continue;
          }

          if !is_cosign_message(&msg_msg) {
            msg_send.send(msg_msg).unwrap();
            continue;
          }
          let msg = msg_msg;

          let send_message = async move |msg: ProcessorMessage| {
            queue
              .queue(
                Metadata {
                  from: Service::Processor(network),
                  to: Service::Coordinator,
                  intent: msg.intent(),
                },
                borsh::to_vec(&msg).unwrap(),
              )
              .await
              .unwrap();
          };

          static CURRENT_COSIGN: OnceLock<AsyncMutex<Option<Cosign>>> = OnceLock::new();
          let mut current_cosign =
            CURRENT_COSIGN.get_or_init(|| AsyncMutex::new(None)).lock().await;

          #[expect(clippy::wildcard_enum_match_arm)]
          match msg {
            // If this is a CosignSubstrateBlock, reset the CurrentCosign
            // While technically, each processor should individually track the current cosign,
            // this is fine for current testing purposes
            CoordinatorMessage::Coordinator(
              messages::coordinator::CoordinatorMessage::CosignSubstrateBlock { session, cosign },
            ) => {
              if current_cosign.is_none() ||
                (current_cosign.as_ref().unwrap().block_hash != cosign.block_hash)
              {
                *current_cosign = Some(cosign.clone());
              }
              let mut preprocess = [0; 64];
              preprocess[.. name.len()].copy_from_slice(name.as_ref());
              send_message(ProcessorMessage::Sign(
                messages::sign::ProcessorMessage::Preprocesses {
                  id: SignId {
                    session,
                    id: VariantSignId::Cosign(cosign.block_number),
                    attempt: 0,
                  },
                  preprocesses: vec![preprocess.to_vec()],
                },
              ))
              .await;
            }
            CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Preprocesses {
              id,
              ..
            }) => {
              // TODO: Assert the ID matches CURRENT_COSIGN
              // TODO: Verify the received preprocesses
              let mut share = [0; 32];
              share[.. name.len()].copy_from_slice(name.as_bytes());
              send_message(
                messages::sign::ProcessorMessage::Shares { id, shares: vec![share.to_vec()] }
                  .into(),
              )
              .await;
            }
            CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Shares { .. }) => {
              // TODO: Assert the ID matches CURRENT_COSIGN
              // TODO: Verify the shares

              let substrate_key = substrate_key.lock().await.clone().unwrap();

              // Expand to a key pair as Schnorrkel expects
              // It's the private key + 32-bytes of entropy for nonces + the public key
              let mut schnorrkel_key_pair = [0; 96];
              schnorrkel_key_pair[.. 32].copy_from_slice(&substrate_key.to_repr());
              OsRng.fill_bytes(&mut schnorrkel_key_pair[32 .. 64]);
              schnorrkel_key_pair[64 ..].copy_from_slice(
                &(<Ristretto as WrappedGroup>::generator() * *substrate_key).to_bytes(),
              );
              let signature = schnorrkel::keys::Keypair::from_bytes(&schnorrkel_key_pair)
                .unwrap()
                .sign_simple(COSIGN_CONTEXT, &current_cosign.as_ref().unwrap().signature_message())
                .to_bytes();

              send_message(
                messages::coordinator::ProcessorMessage::CosignedBlock {
                  cosign: serai_cosign_types::SignedCosign {
                    cosign: current_cosign.as_ref().unwrap().clone(),
                    signature,
                  },
                }
                .into(),
              )
              .await;
            }
            _ => panic!("unexpected message passed is_cosign_message"),
          }
        }
      }
    })
    .abort_handle();

    res.abort_handle = Some(Arc::new(abort_handle));

    res
  }

  pub fn network(&self) -> ExternalNetworkId {
    self.network
  }

  pub fn evrf_public_keys(&self) -> ([u8; 32], Vec<u8>) {
    self.evrf_public_keys.clone()
  }

  pub fn serai(&self) -> Serai {
    Serai::new(self.serai_rpc.clone()).unwrap()
  }

  /// Send a message to the coordinator as a processor.
  pub async fn send_message(&mut self, msg: impl Into<ProcessorMessage>) {
    let msg: ProcessorMessage = msg.into();

    self
      .queue_for_sending
      .queue(
        Metadata {
          from: Service::Processor(self.network),
          to: Service::Coordinator,
          intent: msg.intent(),
        },
        borsh::to_vec(&msg).unwrap(),
      )
      .await
      .unwrap();
  }

  /// Receive a message from the coordinator as a processor.
  pub async fn recv_message(&mut self) -> CoordinatorMessage {
    // Set a timeout of 20 minutes to allow effectively any protocol to occur without a fear of
    // an arbitrary timeout cutting it short
    tokio::time::timeout(Duration::from_secs(20 * 60), self.msgs.recv()).await.unwrap().unwrap()
  }

  pub async fn set_substrate_key(
    &mut self,
    substrate_key: Zeroizing<<Ristretto as WrappedGroup>::F>,
  ) {
    *self.substrate_key.lock().await = Some(substrate_key);
  }
}
