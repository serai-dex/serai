use core::time::Duration;
use std::collections::{HashSet, HashMap};

use zeroize::Zeroizing;
use rand_core::OsRng;

use blake2::{digest::consts::U32, Blake2b};
use ciphersuite::WrappedGroup;
use ciphersuite_kp256::Secp256k1;
use dalek_ff_group::Ristretto;
use dkg::Participant;

use serai_abi::{
  in_instructions::Event as InInstructionsEvent,
  primitives::{
    BlockHash,
    crypto::Signature,
    instructions::{Batch, SignedBatch},
    validator_sets::Session,
  },
};
use messages::{
  substrate::{InInstructionResult, ExecutedBatch},
  CoordinatorMessage,
};

use crate::tests::*;

pub async fn batch(
  processors: &mut [Processor],
  processor_is: &[u8],
  session: Session,
  substrate_key: &Zeroizing<<Ristretto as WrappedGroup>::F>,
  batch: Batch,
) -> u64 {
  let batch_hash = <[u8; 32]>::from(Blake2b::<U32>::digest(borsh::to_vec(&batch).unwrap()));
  let id = SignId { session, id: VariantSignId::Batch(batch_hash), attempt: 0 };

  // Select a random participant to exclude, so we know for sure who *is* participating
  assert_eq!(COORDINATORS - THRESHOLD, 1);
  let excluded_signer =
    usize::try_from(OsRng.next_u64() % u64::try_from(processors.len()).unwrap()).unwrap();
  for (i, processor) in processors.iter_mut().enumerate() {
    if i == excluded_signer {
      continue;
    }

    processor
      .send_message(messages::sign::ProcessorMessage::Preprocesses {
        id,
        preprocesses: vec![[processor_is[i]; 64].to_vec()],
      })
      .await;
  }
  // Before this Batch is signed, the Tributary will agree this block occurred, adding an extra
  // step of latency
  wait_for_tributary().await;
  wait_for_tributary().await;

  // Send from the excluded signer so they don't stay stuck
  processors[excluded_signer]
    .send_message(messages::sign::ProcessorMessage::Preprocesses {
      id,
      preprocesses: vec![[processor_is[excluded_signer]; 64].to_vec()],
    })
    .await;

  // Read from a known signer to find out who was selected to sign
  let known_signer = (excluded_signer + 1) % COORDINATORS;
  let first_preprocesses = processors[known_signer].recv_message().await;

  #[expect(clippy::wildcard_enum_match_arm)]
  let participants = match first_preprocesses {
    CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Preprocesses {
      id: this_id,
      preprocesses,
    }) => {
      assert_eq!(&id, &this_id);
      assert_eq!(preprocesses.len(), THRESHOLD - 1);
      let known_signer_i = Participant::new(u16::from(processor_is[known_signer])).unwrap();
      assert!(!preprocesses.contains_key(&known_signer_i));

      let mut participants = preprocesses.keys().copied().collect::<HashSet<_>>();
      for (p, preprocess) in preprocesses {
        assert_eq!(preprocess, [u8::try_from(u16::from(p)).unwrap(); 64]);
      }
      participants.insert(known_signer_i);
      participants
    }
    other => panic!("coordinator didn't send back SubstratePreprocesses: {other:?}"),
  };

  for i in participants.clone() {
    if u16::from(i) == u16::from(processor_is[known_signer]) {
      continue;
    }

    let processor =
      &mut processors[processor_is.iter().position(|p_i| u16::from(*p_i) == u16::from(i)).unwrap()];
    let mut preprocesses = participants
      .clone()
      .into_iter()
      .map(|i| (i, [u8::try_from(u16::from(i)).unwrap(); 64].to_vec()))
      .collect::<HashMap<_, _>>();
    preprocesses.remove(&i);

    assert_eq!(
      processor.recv_message().await,
      CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Preprocesses {
        id,
        preprocesses
      })
    );
  }

  for i in participants.clone() {
    let processor =
      &mut processors[processor_is.iter().position(|p_i| u16::from(*p_i) == u16::from(i)).unwrap()];
    processor
      .send_message(messages::sign::ProcessorMessage::Shares {
        id,
        shares: vec![vec![u8::try_from(u16::from(i)).unwrap(); 32]],
      })
      .await;
  }
  wait_for_tributary().await;
  for i in participants.clone() {
    let processor =
      &mut processors[processor_is.iter().position(|p_i| u16::from(*p_i) == u16::from(i)).unwrap()];
    let mut shares = participants
      .clone()
      .into_iter()
      .map(|i| (i, vec![u8::try_from(u16::from(i)).unwrap(); 32]))
      .collect::<HashMap<_, _>>();
    shares.remove(&i);

    assert_eq!(
      processor.recv_message().await,
      CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Shares { id, shares })
    );
  }

  // Expand to a key pair as Schnorrkel expects
  // It's the private key + 32-bytes of entropy for nonces + the public key
  let mut schnorrkel_key_pair = [0; 96];
  schnorrkel_key_pair[.. 32].copy_from_slice(&substrate_key.to_repr());
  OsRng.fill_bytes(&mut schnorrkel_key_pair[32 .. 64]);
  schnorrkel_key_pair[64 ..]
    .copy_from_slice(&(<Ristretto as WrappedGroup>::generator() * **substrate_key).to_bytes());
  let signature = Signature::from(
    schnorrkel::keys::Keypair::from_bytes(&schnorrkel_key_pair)
      .unwrap()
      .sign_simple(b"substrate", &batch.publish_batch_message()),
  );

  let batch = SignedBatch { batch, signature };

  let serai = processors[0].serai();
  let mut last_serai_block = serai.latest_finalized_block_number().await.unwrap();

  for (i, processor) in processors.iter_mut().enumerate() {
    if i == excluded_signer {
      continue;
    }
    processor
      .send_message(messages::coordinator::ProcessorMessage::SignedBatch { batch: batch.clone() })
      .await;
  }

  // set up instruction hash & result
  let in_instructions_hash =
    <[u8; 32]>::from(Blake2b::<U32>::digest(borsh::to_vec(batch.batch.instructions()).unwrap()));
  let in_instruction_results = bitvec::vec::BitVec::new();

  // Verify the Batch was published to Substrate
  'outer: for _ in 0 .. 20 {
    tokio::time::sleep(Duration::from_secs(6)).await;
    if github_ci() {
      tokio::time::sleep(Duration::from_secs(6)).await;
    }

    while last_serai_block <= serai.latest_finalized_block_number().await.unwrap() {
      let batch_events = serai
        .events(serai.block_by_number(last_serai_block).await.unwrap().unwrap().header.hash())
        .await
        .unwrap()
        .in_instructions()
        .batch_events()
        .cloned()
        .collect::<Vec<_>>();

      if !batch_events.is_empty() {
        assert_eq!(batch_events.len(), 1);
        assert_eq!(
          batch_events[0],
          InInstructionsEvent::Batch {
            network: batch.batch.network(),
            publishing_session: session,
            id: batch.batch.id(),
            external_network_block_hash: batch.batch.external_network_block_hash(),
            in_instructions_hash,
            in_instruction_results: in_instruction_results.clone().try_into().unwrap(),
          }
        );
        break 'outer;
      }
      last_serai_block += 1;
    }
  }

  // Verify the coordinator sends substrate block to all processors
  let last_block = serai.block_by_number(last_serai_block).await.unwrap().unwrap();
  for processor in &mut *processors {
    // Handle a potential re-attempt message in the pipeline
    let mut received = processor.recv_message().await;
    if matches!(
      received,
      messages::CoordinatorMessage::Sign(messages::sign::CoordinatorMessage::Reattempt {
        id: SignId { id: VariantSignId::Batch(_), .. },
      })
    ) {
      received = processor.recv_message().await;
    }

    assert_eq!(
      received,
      messages::CoordinatorMessage::Substrate(messages::substrate::CoordinatorMessage::Block {
        serai_block_number: last_serai_block,
        batch: Some(ExecutedBatch {
          id: batch.batch.id(),
          publisher: session,
          external_network_block_hash: batch.batch.external_network_block_hash().0,
          in_instructions_hash,
          in_instruction_results: in_instruction_results
            .iter()
            .map(|b| if *b { InInstructionResult::Succeeded } else { InInstructionResult::Failed })
            .collect(),
        }),
        burns: vec![],
      })
    );

    // Send the ack as expected
    processor
      .send_message(messages::ProcessorMessage::Substrate(
        messages::substrate::ProcessorMessage::SubstrateBlockAck {
          block: last_block.header.hash().0,
          plans: vec![],
        },
      ))
      .await;
  }
  last_block.header.number()
}

#[tokio::test]
async fn batch_test() {
  new_test(async move |mut processors: Vec<Processor>| {
    // pop the last participant since genesis keygen has only 4 participants
    processors.pop().unwrap();
    assert_eq!(processors.len(), COORDINATORS);

    let (processor_is, substrate_key, _) = key_gen::<Secp256k1>(&mut processors, Session(0)).await;
    batch(
      &mut processors,
      &processor_is,
      Session(0),
      &substrate_key,
      Batch::new(ExternalNetworkId::Bitcoin, 0, BlockHash([0x22; 32])),
    )
    .await;
  })
  .await;
}
