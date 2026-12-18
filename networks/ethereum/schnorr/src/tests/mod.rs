use std_shims::{prelude::*, sync::Arc};

use rand_core::{RngCore as _, OsRng};

use group::ff::{Field as _, PrimeField as _};
use k256::{Scalar, ProjectivePoint};

use alloy_core::primitives::Address;
use alloy_sol_types::{SolCall as _, abi::AbiDecoderConfig};

use alloy_simple_request_transport::SimpleRequest;
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_rpc_client::ClientBuilder;
use alloy_provider::{Provider as _, RootProvider};

use alloy_node_bindings::{Anvil, AnvilInstance};

use crate::{PublicKey, Signature};

mod public_key;
pub(crate) use public_key::test_key;
mod signature;
mod premise;

#[expect(warnings)]
#[expect(needless_pass_by_value)]
#[expect(clippy::all)]
#[expect(clippy::ignored_unit_patterns)]
#[expect(clippy::redundant_closure_for_method_calls)]
mod abi {
  alloy_sol_types::sol!("contracts/tests/Schnorr.sol");
  pub(crate) use TestSchnorr::*;
}

async fn setup_test() -> (AnvilInstance, Arc<RootProvider>, Address) {
  let anvil = Anvil::new().spawn();

  let provider = Arc::new(RootProvider::new(
    ClientBuilder::default().transport(SimpleRequest::new(anvil.endpoint()).unwrap(), true),
  ));

  let mut address = [0; 20];
  OsRng.fill_bytes(&mut address);
  let address = Address::from(address);
  let _: () = provider
    .raw_request(
      "anvil_setCode".into(),
      [
        address.to_string(),
        include_str!(concat!(
          env!("OUT_DIR"),
          "/ethereum-schnorr-contract/TestSchnorr.bin-runtime"
        ))
        .to_owned(),
      ],
    )
    .await
    .unwrap();

  (anvil, provider, address)
}

async fn call_verify(
  provider: &RootProvider,
  address: Address,
  public_key: &PublicKey,
  message: &[u8],
  signature: &Signature,
) -> bool {
  let public_key: [u8; 32] = public_key.eth_repr();
  let c_bytes: [u8; 32] = signature.c();
  let s_bytes: [u8; 32] = signature.s().to_repr().into();
  let call = TransactionRequest::default().to(address).input(TransactionInput::new(
    abi::verifyCall::new((
      public_key.into(),
      message.to_vec().into(),
      c_bytes.into(),
      s_bytes.into(),
    ))
    .abi_encode()
    .into(),
  ));
  let bytes = provider.call(call).await.unwrap();
  let abi_config = AbiDecoderConfig::new().memory_limit(128).recursion_limit(1).strict(true);
  abi::verifyCall::abi_decode_returns_with_config(&bytes, abi_config).unwrap()
}

#[tokio::test]
async fn test_verify() {
  let (_anvil, provider, address) = setup_test().await;

  for _ in 0 .. 100 {
    let (key, public_key) = test_key();

    let nonce = Scalar::random(&mut OsRng);
    let mut message = vec![0; 1 + usize::try_from(OsRng.next_u32() % 256).unwrap()];
    OsRng.fill_bytes(&mut message);

    let c = Signature::challenge(ProjectivePoint::GENERATOR * nonce, &public_key, &message);
    let c_scalar =
      <Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(&c.into());
    let s = nonce + (c_scalar * key);

    let sig = Signature::new(c, s).unwrap();
    assert!(sig.verify(&public_key, &message));
    assert!(call_verify(&provider, address, &public_key, &message, &sig).await);

    // Test setting `s = 0` doesn't pass verification
    {
      let zero_s = Signature::new(c, Scalar::ZERO).unwrap();
      assert!(!zero_s.verify(&public_key, &message));
      assert!(!call_verify(&provider, address, &public_key, &message, &zero_s).await);
    }

    // Mutate the message and make sure the signature now fails to verify
    {
      let mut message = message.clone();
      message[0] = message[0].wrapping_add(1);
      assert!(!sig.verify(&public_key, &message));
      assert!(!call_verify(&provider, address, &public_key, &message, &sig).await);
    }

    // Mutate c and make sure the signature now fails to verify
    {
      let mutated_c = Signature::new((c_scalar + Scalar::ONE).to_repr().into(), s).unwrap();
      assert!(!mutated_c.verify(&public_key, &message));
      assert!(!call_verify(&provider, address, &public_key, &message, &mutated_c).await);
    }

    // Mutate s and make sure the signature now fails to verify
    {
      let mutated_s = Signature::new(c, s + Scalar::ONE).unwrap();
      assert!(!mutated_s.verify(&public_key, &message));
      assert!(!call_verify(&provider, address, &public_key, &message, &mutated_s).await);
    }
  }
}
