use tokio::time::{sleep, Duration};

use ciphersuite_kp256::Secp256k1;

use serai_abi::{
  primitives::{
    address::SeraiAddress,
    balance::Amount,
    crypto::SignedEmbeddedEllipticCurveKeys,
    network_id::NetworkId,
    validator_sets::{KeyShares, Session, ValidatorSet},
  },
  validator_sets::{Call as ValidatorSetsCall, Event as ValidatorSetsEvent},
};

use sp_core::sr25519::Pair;

use crate::{*, tests::*};

async fn set_embedded_elliptic_curve_keys(
  serai: &Serai,
  keys: SignedEmbeddedEllipticCurveKeys,
  pair: &Pair,
  nonce: u32,
) {
  let tx =
    sign_tx(serai, pair, ValidatorSetsCall::set_embedded_elliptic_curve_keys { keys }, nonce).await;
  serai.publish_transaction(&tx).await.unwrap();
}

async fn allocate_stake(
  serai: &Serai,
  network: NetworkId,
  amount: Amount,
  pair: &Pair,
  nonce: u32,
) {
  let tx = sign_tx(serai, pair, ValidatorSetsCall::allocate { network, amount }, nonce).await;
  serai.publish_transaction(&tx).await.unwrap();
}

// The most recently decided set for this network, with its validators
async fn most_recent_decided_set(
  serai: &Serai,
  network: NetworkId,
) -> (ValidatorSet, Vec<(SeraiAddress, KeyShares)>) {
  let mut current_block = serai.latest_finalized_block_number().await.unwrap();
  loop {
    let block_hash = serai.block_by_number(current_block).await.unwrap().unwrap().header.hash();
    let events = serai.events(block_hash).await.unwrap();
    for event in events.validator_sets().set_decided_events() {
      let ValidatorSetsEvent::SetDecided { set, validators } = event else {
        panic!("set_decided_events gave non-SetDecided event: {event:?}");
      };
      if set.network == network {
        return (*set, validators.clone());
      }
    }
    current_block -= 1;
  }
}

// The session of the most recently decided set for this network
async fn get_session(serai: &Serai, network: NetworkId) -> Session {
  most_recent_decided_set(serai, network).await.0.session
}

async fn wait_till_session_1(serai: &Serai, network: NetworkId) {
  let mut current_session = get_session(serai, network).await;

  while current_session.0 < 1 {
    sleep(Duration::from_secs(6)).await;
    current_session = get_session(serai, network).await;
  }
}

#[tokio::test]
async fn set_rotation_test() {
  new_test(async move |mut processors: Vec<Processor>| {
    // exclude the last processor from keygen since we will add him later
    let mut excluded = processors.pop().unwrap();
    assert_eq!(processors.len(), COORDINATORS);

    // excluded participant
    let pair5 = insecure_account_pair_from_name("Eve");
    let validator5 = SeraiAddress::from(pair5.public());
    let network = excluded.network();
    let amount = Amount(1_000_000 * 10_u64.pow(8));
    let serai = processors[0].serai();

    // allocate now for the last participant so that it is guaranteed to be included into session
    // 1 set. This doesn't affect the genesis set at all since that is a predetermined set.

    // The key the validator's coordinator runs with
    let serai_key = Zeroizing::new(
      <Ristretto as WrappedGroup>::F::from_repr(
        insecure_keypair_from_name("Eve").to_raw_vec()[.. 32].try_into().unwrap(),
      )
      .unwrap(),
    );
    let serai_keys = SignedEmbeddedEllipticCurveKeys::serai(&mut OsRng, validator5, &serai_key);
    set_embedded_elliptic_curve_keys(&serai, serai_keys, &pair5, 0).await;

    // The keys the validator's processor runs with
    let embedwards25519_key =
      Zeroizing::new(insecure_arbitrary_key_from_name::<Embedwards25519>("Eve"));
    let secq256k1_key = Zeroizing::new(insecure_arbitrary_key_from_name::<Secq256k1>("Eve"));
    let network_keys = match network {
      ExternalNetworkId::Bitcoin => SignedEmbeddedEllipticCurveKeys::bitcoin(
        &mut OsRng,
        validator5,
        &embedwards25519_key,
        &secq256k1_key,
      ),
      ExternalNetworkId::Ethereum => SignedEmbeddedEllipticCurveKeys::ethereum(
        &mut OsRng,
        validator5,
        &embedwards25519_key,
        &secq256k1_key,
      ),
      ExternalNetworkId::Monero => {
        SignedEmbeddedEllipticCurveKeys::monero(&mut OsRng, validator5, &embedwards25519_key)
      }
    };
    set_embedded_elliptic_curve_keys(&serai, network_keys, &pair5, 1).await;

    allocate_stake(&serai, network.into(), amount, &pair5, 2).await;

    // genesis keygen
    let _ = key_gen::<Secp256k1>(&mut processors, Session(0)).await;
    // Even the excluded processor should receive the key pair confirmation
    #[expect(clippy::wildcard_enum_match_arm)]
    match excluded.recv_message().await {
      CoordinatorMessage::Substrate(messages::substrate::CoordinatorMessage::SetKeys {
        session,
        ..
      }) => assert_eq!(session, Session(0)),
      _ => panic!("excluded got message other than SetKeys"),
    }

    // wait until next session to see the effect on coordinator
    wait_till_session_1(&serai, network.into()).await;

    // Ensure the new validator was included in the new set
    let (set, validators) = most_recent_decided_set(&serai, network.into()).await;
    assert_eq!(set, ValidatorSet { session: Session(1), network: network.into() });
    assert!(validators.iter().any(|(validator, _)| *validator == validator5));

    // add the last participant & do the keygen
    processors.push(excluded);
    let _ = key_gen::<Secp256k1>(&mut processors, Session(1)).await;
  })
  .await;
}
