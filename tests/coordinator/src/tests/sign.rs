use core::time::Duration;
use std::collections::{HashSet, HashMap};

use rand_core::OsRng;

use ciphersuite_kp256::Secp256k1;

use dkg::Participant;

use serai_abi::{
  primitives::{
    BlockHash,
    address::{SeraiAddress, ExternalAddress},
    coin::{Coin, ExternalCoin},
    balance::{Amount, Balance, ExternalBalance},
    instructions::{
      Batch, InInstruction, InInstructionWithBalance, OutInstruction, OutInstructionWithBalance,
    },
    validator_sets::Session,
  },
  coins::{Call as CoinsCall, Event as CoinsEvent},
};
use messages::{substrate::PlanMeta, CoordinatorMessage};

use crate::tests::*;

pub async fn sign(
  processors: &mut [Processor],
  processor_is: &[u8],
  session: Session,
  plan_id: [u8; 32],
) {
  let id = SignId { session, id: VariantSignId::Transaction(plan_id), attempt: 0 };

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
        preprocesses: vec![vec![processor_is[i]; 128]],
      })
      .await;
  }
  // Before this plan is signed, the Tributary will agree the triggering Substrate block occurred,
  // adding an extra step of latency
  wait_for_tributary().await;
  wait_for_tributary().await;

  // Send from the excluded signer so they don't stay stuck
  processors[excluded_signer]
    .send_message(messages::sign::ProcessorMessage::Preprocesses {
      id,
      preprocesses: vec![vec![processor_is[excluded_signer]; 128]],
    })
    .await;

  // Read from a known signer to find out who was selected to sign
  let known_signer = (excluded_signer + 1) % COORDINATORS;

  #[expect(clippy::wildcard_enum_match_arm)]
  let participants = match processors[known_signer].recv_message().await {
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
        assert_eq!(preprocess, vec![u8::try_from(u16::from(p)).unwrap(); 128]);
      }
      participants.insert(known_signer_i);
      participants
    }
    _ => panic!("coordinator didn't send back Preprocesses"),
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
      .map(|i| (i, vec![u8::try_from(u16::from(i)).unwrap(); 128]))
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
}

#[tokio::test]
async fn sign_test() {
  new_test(async move |mut processors: Vec<Processor>| {
    // pop the last participant since genesis keygen has only 4 participant.
    processors.pop().unwrap();
    assert_eq!(processors.len(), COORDINATORS);

    let (participant_is, substrate_key, _) =
      key_gen::<Secp256k1>(&mut processors, Session(0)).await;

    // 'Send' external coins into Serai
    let serai = processors[0].serai();
    let (serai_pair, serai_addr) = {
      let mut name = [0; 4];
      OsRng.fill_bytes(&mut name);
      let pair = insecure_keypair_from_name(&hex::encode(name));
      let address = SeraiAddress::from(pair.public());

      // Fund the new account to pay for fees
      let balance = Balance { coin: Coin::Serai, amount: Amount(1_000_000_000) };
      // Eve is endowed within the genesis yet isn't a validator
      let funder = insecure_account_pair_from_name("Eve");
      serai
        .publish_transaction(
          &sign_tx(&serai, &funder, CoinsCall::transfer { to: address, coins: balance }, 0).await,
        )
        .await
        .unwrap();

      (pair, address)
    };

    #[expect(clippy::inconsistent_digit_grouping)]
    let amount = Amount(1_000_000_00);
    let balance = ExternalBalance { coin: ExternalCoin::Bitcoin, amount };

    let coin_block = BlockHash([0x33; 32]);
    let mut in_instructions = Batch::new(balance.coin.network(), 0, coin_block);
    in_instructions
      .push_instruction(InInstructionWithBalance {
        instruction: InInstruction::Transfer { to: serai_addr },
        balance,
      })
      .unwrap();
    let block_included_in =
      batch(&mut processors, &participant_is, Session(0), &substrate_key, in_instructions).await;

    {
      let block_included_in_hash =
        serai.block_by_number(block_included_in).await.unwrap().unwrap().header.hash();

      let state = serai.state().await.unwrap();
      assert_eq!(state.balance(serai_addr, Coin::Serai).await.unwrap(), Amount(1_000_000_000));

      // Verify the mint occurred as expected
      assert_eq!(
        serai
          .events(block_included_in_hash)
          .await
          .unwrap()
          .coins()
          .mint_events()
          .cloned()
          .collect::<Vec<_>>(),
        vec![CoinsEvent::Mint { to: serai_addr, coins: balance.into() }]
      );
      assert_eq!(state.supply(ExternalCoin::Bitcoin.into()).await.unwrap(), amount);
      assert_eq!(state.balance(serai_addr, ExternalCoin::Bitcoin.into()).await.unwrap(), amount);
    }

    // Trigger a burn
    let out_instruction = OutInstructionWithBalance {
      balance,
      instruction: OutInstruction::Transfer(
        ExternalAddress::try_from(b"external".to_vec()).unwrap(),
      ),
    };
    serai
      .publish_transaction(
        &sign_tx(
          &serai,
          &serai_pair,
          CoinsCall::burn_with_instruction { instruction: out_instruction.clone() },
          0,
        )
        .await,
      )
      .await
      .unwrap();

    // TODO: We *really* need a helper for this pattern
    let mut last_serai_block = block_included_in;
    'outer: for _ in 0 .. 20 {
      tokio::time::sleep(Duration::from_secs(6)).await;
      if github_ci() {
        tokio::time::sleep(Duration::from_secs(6)).await;
      }

      while last_serai_block <= serai.latest_finalized_block_number().await.unwrap() {
        let events = serai
          .events(serai.block_by_number(last_serai_block).await.unwrap().unwrap().header.hash())
          .await
          .unwrap();
        let burn_events =
          events.coins().burn_with_instruction_events().cloned().collect::<Vec<_>>();

        if !burn_events.is_empty() {
          assert_eq!(burn_events.len(), 1);
          assert_eq!(
            burn_events[0],
            CoinsEvent::BurnWithInstruction {
              from: serai_addr,
              instruction: out_instruction.clone()
            }
          );
          break 'outer;
        }
        last_serai_block += 1;
      }
    }

    let last_serai_block_hash =
      serai.block_by_number(last_serai_block).await.unwrap().unwrap().header.hash();
    let state = serai.state().await.unwrap();
    assert_eq!(state.supply(ExternalCoin::Bitcoin.into()).await.unwrap(), Amount(0));
    assert_eq!(state.balance(serai_addr, ExternalCoin::Bitcoin.into()).await.unwrap(), Amount(0));

    let mut plan_id = [0; 32];
    OsRng.fill_bytes(&mut plan_id);
    let plan_id = plan_id;

    // We should now get a Block
    for processor in &mut processors {
      assert_eq!(
        processor.recv_message().await,
        messages::CoordinatorMessage::Substrate(messages::substrate::CoordinatorMessage::Block {
          serai_block_number: last_serai_block,
          batch: None,
          burns: vec![out_instruction.clone()],
        })
      );

      // Send the ACK, claiming there's a plan to sign
      processor
        .send_message(messages::ProcessorMessage::Substrate(
          messages::substrate::ProcessorMessage::SubstrateBlockAck {
            block: last_serai_block_hash.0,
            plans: vec![PlanMeta { session: Session(0), transaction_plan_id: plan_id }],
          },
        ))
        .await;
    }

    sign(&mut processors, &participant_is, Session(0), plan_id).await;
  })
  .await;
}
