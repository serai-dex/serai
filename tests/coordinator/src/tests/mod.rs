use core::{pin::Pin, future::Future};
use std::{sync::OnceLock, collections::HashMap};

use ciphersuite::WrappedGroup;

use tokio::sync::Mutex;

use dockertest::{StartPolicy, TestBodySpecification, DockerOperations, DockerTest};
use serai_docker_tests::{fresh_logs_folder, log_options, provide_environment};

use serai_abi::{
  Call, SignedCalls, Transaction,
  primitives::{
    balance::{Amount, Balance},
    coin::Coin,
  },
};

use crate::*;

mod key_gen;
pub use key_gen::key_gen;

mod batch;
pub use batch::batch;

mod sign;
#[expect(unused_imports)]
pub use sign::sign;

mod rotation;

pub(crate) const COORDINATORS: usize = 4;
pub(crate) const THRESHOLD: usize = ((COORDINATORS * 2) / 3) + 1;

// Provide a unique ID and ensures only one invocation occurs at a time.
static UNIQUE_ID: OnceLock<Mutex<u16>> = OnceLock::new();

pub(crate) trait TestBody: 'static + Send + Sync {
  fn body(&self, processors: Vec<Processor>) -> Pin<Box<dyn '_ + Send + Future<Output = ()>>>;
}
impl<F: Send + Future, TB: 'static + Send + Sync + Fn(Vec<Processor>) -> F> TestBody for TB {
  fn body(&self, processors: Vec<Processor>) -> Pin<Box<dyn '_ + Send + Future<Output = ()>>> {
    Box::pin(async move {
      (self)(processors).await;
    })
  }
}

pub async fn sign_tx(serai: &Serai, pair: &Pair, call: impl Into<Call>, nonce: u32) -> Transaction {
  let genesis = serai.block_by_number(0).await.unwrap().unwrap().header.hash();
  serai
    .sign_tx(
      pair,
      SignedCalls::try_from(vec![call.into()]).unwrap(),
      None,
      genesis,
      nonce,
      Balance { coin: Coin::Serai, amount: Amount(100_000) },
    )
    .await
    .unwrap()
}

fn name(i: usize) -> &'static str {
  match i {
    0 => "Alice",
    1 => "Bob",
    2 => "Charlie",
    3 => "Dave",
    4 => "Eve",
    5 => "Ferdie",
    _ => panic!("needed a 7th name for a serai node"),
  }
}

pub(crate) async fn new_test(test_body: impl TestBody) {
  let mut unique_id_lock = UNIQUE_ID.get_or_init(|| Mutex::new(0)).lock().await;

  let mut coordinators = vec![];
  // each message queue and coordinator environments, respectively.
  let mut environments = vec![];
  let mut test = DockerTest::new().with_network(dockertest::Network::Isolated);
  let mut coordinator_compositions = vec![];
  // Spawn one extra coordinator which isn't in-set
  #[expect(clippy::range_plus_one)]
  for i in 0 .. (COORDINATORS + 1) {
    let name = name(i);
    let serai_composition = serai_composition(name);

    let (processor_key, message_queue_keys, message_queue_composition, message_queue_environment) =
      serai_message_queue_tests::instance();

    let (coordinator_composition, coordinator_environment) =
      coordinator_instance(name, processor_key);
    environments.push((message_queue_environment, coordinator_environment));

    // Give every item in this stack a unique ID
    // Uses a Mutex as we can't generate a 8-byte random ID without hitting hostname length limits
    let (first, unique_id) = {
      let first = *unique_id_lock == 0;
      let unique_id = *unique_id_lock;
      *unique_id_lock += 1;
      (first, unique_id)
    };

    let logs_path = fresh_logs_folder(first, "coordinator");

    let mut compositions = vec![];
    let mut handles = HashMap::new();
    for (name, composition) in [
      ("serai_node", serai_composition),
      ("message_queue", message_queue_composition),
      ("coordinator", coordinator_composition),
    ] {
      let handle = format!("coordinator-{name}-{unique_id}");

      compositions.push(
        composition
          .set_start_policy(StartPolicy::Strict)
          .set_handle(handle.clone())
          .set_log_options(Some(log_options(logs_path.clone()))),
      );

      handles.insert(name, handle);
    }

    let processor_key = message_queue_keys[&ExternalNetworkId::Bitcoin];

    coordinators.push((
      Handles {
        serai: handles.remove("serai_node").unwrap(),
        message_queue: handles.remove("message_queue").unwrap(),
      },
      processor_key,
    ));
    coordinator_compositions.push(compositions.pop().unwrap());
    for composition in compositions {
      test.provide_container(composition);
    }
  }

  struct Context {
    pending_coordinator_compositions: Mutex<Vec<TestBodySpecification>>,
    handles_and_keys: Vec<(Handles, <Ristretto as WrappedGroup>::F)>,
    environments: Vec<(HashMap<String, String>, HashMap<String, String>)>,
    test_body: Box<dyn TestBody>,
  }
  static CONTEXT: OnceLock<Mutex<Option<Context>>> = OnceLock::new();
  *CONTEXT.get_or_init(|| Mutex::new(None)).lock().await = Some(Context {
    pending_coordinator_compositions: Mutex::new(coordinator_compositions),
    handles_and_keys: coordinators,
    environments,
    test_body: Box::new(test_body),
  });

  // The DockerOperations from the first invocation, containing the Message Queue servers and the
  // Serai nodes.
  static OUTER_OPS: OnceLock<Mutex<Option<DockerOperations>>> = OnceLock::new();

  // Reset OUTER_OPS
  *OUTER_OPS.get_or_init(|| Mutex::new(None)).lock().await = None;

  // Spawns a coordinator, if one has yet to be spawned, or else runs the test.
  async fn spawn_coordinator_or_run_test(inner_ops: DockerOperations) {
    // If the outer operations have yet to be set, these *are* the outer operations
    let outer_ops = OUTER_OPS.get().unwrap();
    if outer_ops.lock().await.is_none() {
      *outer_ops.lock().await = Some(inner_ops);
    }

    let context_lock = CONTEXT.get().unwrap().lock().await;
    let Context {
      pending_coordinator_compositions,
      handles_and_keys: coordinators,
      environments,
      test_body,
    } = context_lock.as_ref().unwrap();

    // Check if there is a coordinator left
    let maybe_coordinator = {
      let mut remaining = pending_coordinator_compositions.lock().await;
      let maybe_coordinator = (!remaining.is_empty()).then(|| {
        let handles = coordinators[coordinators.len() - remaining.len()].0.clone();
        let composition = remaining.remove(0);
        (composition, handles)
      });
      drop(remaining);
      maybe_coordinator
    };

    if let Some((composition, handles)) = maybe_coordinator {
      let network = {
        let outer_ops = outer_ops.lock().await;
        let outer_ops = outer_ops.as_ref().unwrap();
        // Spawn it by building another DockerTest which recursively calls this function
        // TODO: Spawn this outside of DockerTest so we can remove the recursion
        let serai_container = outer_ops.handle(&handles.serai);

        format!("container:{}", serai_container.name())
      };
      let mut test = DockerTest::new().with_network(dockertest::Network::External(network));
      test.provide_container(composition);

      drop(context_lock);
      fn recurse(ops: DockerOperations) -> core::pin::Pin<Box<impl Send + Future<Output = ()>>> {
        Box::pin(spawn_coordinator_or_run_test(ops))
      }
      test.run_async(recurse).await;
    } else {
      let outer_ops = outer_ops.lock().await.take().unwrap();

      // provide every service with its environment.
      for ((handles, _), (message_queue_environment, coordinator_environment)) in
        coordinators.iter().zip(environments)
      {
        let serai_container = outer_ops.handle(&handles.serai);
        let message_queue_container = outer_ops.handle(&handles.message_queue);
        provide_environment(message_queue_container, message_queue_environment).await;

        let mut coordinator_environment = coordinator_environment.clone();
        coordinator_environment
          .insert("SERAI_HOSTNAME".to_owned(), serai_container.ip().to_string());
        coordinator_environment
          .insert("MESSAGE_QUEUE_RPC".to_owned(), message_queue_container.ip().to_string());
        provide_environment(serai_container, &coordinator_environment).await;
      }

      // Wait for the Serai node to boot, and for the Tendermint chain to get past the first block
      // TODO: Replace this with a Coordinator RPC we can query
      tokio::time::sleep(Duration::from_mins(1)).await;

      // Connect to the Message Queues as the processor
      let mut processors: Vec<Processor> = vec![];
      for (i, (handles, key)) in coordinators.iter().enumerate() {
        processors.push(
          Processor::new(name(i), ExternalNetworkId::Bitcoin, &outer_ops, handles.clone(), *key)
            .await,
        );
      }

      test_body.body(processors).await;
    }
  }

  test.run_async(spawn_coordinator_or_run_test).await;
}

#[expect(clippy::disallowed_methods)]
pub(crate) fn github_ci() -> bool {
  std::env::var("GITHUB_CI") == Ok("true".to_owned())
}

// TODO: Don't use a pessimistic sleep
// Use an RPC to evaluate if a condition was met, with the following time being a timeout
// https://github.com/serai-dex/serai/issues/340
pub(crate) async fn wait_for_tributary() {
  tokio::time::sleep(Duration::from_secs(15)).await;
  if github_ci() {
    tokio::time::sleep(Duration::from_secs(6)).await;
  }
}
