use core::fmt::Write as _;
use std::path::Path;

use zeroize::Zeroizing;

use dalek_ff_group::Ristretto;
use ciphersuite::{group::ff::PrimeField as _, WrappedGroup};

use crate::{Network, Os, mimalloc, os, build_serai_service, write_dockerfile};

#[expect(clippy::needless_pass_by_value)]
pub fn processor(
  orchestration_path: &Path,
  network: Network,
  coin: &'static str,
  _coordinator_key: <Ristretto as WrappedGroup>::G,
  processor_key: Zeroizing<<Ristretto as WrappedGroup>::F>,
  substrate_evrf_key: Zeroizing<Vec<u8>>,
  network_evrf_key: Zeroizing<Vec<u8>>,
) {
  let setup = mimalloc(Os::Debian, network.release()) +
    &build_serai_service(
      if coin == "ethereum" {
        r#"
RUN cargo install svm-rs
RUN svm install 0.8.34
RUN svm use 0.8.34
"#
      } else {
        ""
      },
      Os::Debian,
      network.release(),
      &format!("binaries {} {coin}", network.db()),
      "serai-processor",
    );

  const ADDITIONAL_ROOT: &str = r#"
# Install ca-certificates
RUN apt install -y ca-certificates
"#;

  // TODO: Randomly generate these
  const RPC_USER: &str = "serai";
  const RPC_PASS: &str = "seraidex";
  // TODO: Isolate networks
  let hostname = format!("serai-{}-{coin}", network.label());
  let port = format!(
    "{}",
    match coin {
      "bitcoin" => 8332,
      "ethereum" => 8545,
      "monero" => 18081,
      _ => panic!("unrecognized external network"),
    }
  );

  let mut env_vars = vec![
    ("MESSAGE_QUEUE_RPC", format!("serai-{}-message-queue", network.label())),
    ("MESSAGE_QUEUE_KEY", hex::encode(processor_key.to_repr())),
    ("SUBSTRATE_EVRF_KEY", hex::encode(substrate_evrf_key)),
    ("NETWORK_EVRF_KEY", hex::encode(network_evrf_key)),
    ("NETWORK", coin.to_owned()),
    ("NETWORK_RPC_LOGIN", format!("{RPC_USER}:{RPC_PASS}")),
    ("NETWORK_RPC_HOSTNAME", hostname),
    ("NETWORK_RPC_PORT", port),
    ("DB_PATH", "/volume/processor-db".to_owned()),
    ("RUST_LOG", "info,serai_processor=debug".to_owned()),
  ];
  if coin == "ethereum" {
    env_vars
      .push(("ETHEREUM_RELAYER_HOSTNAME", format!("serai-{}-ethereum-relayer", network.label())));
    env_vars.push(("ETHEREUM_RELAYER_PORT", "20830".to_owned()));
  }
  let mut env_vars_str = String::new();
  for (env_var, value) in env_vars {
    write!(&mut env_vars_str, r#"{env_var}=${{{env_var}:="{value}"}} "#).unwrap();
  }

  let run_processor = format!(
    r#"
# Copy the Processor binary and relevant license
COPY --from=builder --chown=processor /serai/bin/serai-processor /bin/
COPY --from=builder --chown=processor /serai/AGPL-3.0 .

# listen for environment variables from secret store
EXPOSE 59119

# Run processor
CMD {env_vars_str} serai-processor
"#
  );

  let run = os(Os::Debian, network.release(), ADDITIONAL_ROOT, "processor") + &run_processor;
  let res = setup + &run;

  let mut processor_path = orchestration_path.to_path_buf();
  processor_path.push("processor");
  processor_path.push(coin);
  processor_path.push("Containerfile");

  write_dockerfile(processor_path, &res);
}
