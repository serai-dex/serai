#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

use core::{marker::PhantomData, future::Future};
use std::collections::HashMap;

use group::GroupEncoding as _;

use serai_primitives::{
  coin::ExternalCoin,
  balance::{Amount, ExternalBalance},
};

use serai_db::Transaction as DbTxn;

use primitives::{ReceivedOutput as _, Payment};
use scanner::{
  LifetimeStage, ScannerFeed, KeyFor, AddressFor, OutputFor, EventualityFor, BlockFor,
  SchedulerUpdate, KeyScopedEventualities, Scheduler as SchedulerTrait,
};
use scheduler_primitives::*;
use utxo_scheduler_primitives::*;

mod db;
use db::Db;

/// A scheduler of transactions for networks premised on the UTXO model.
#[expect(non_snake_case)]
#[derive(Clone)]
pub struct Scheduler<S: ScannerFeed, P: TransactionPlanner<S, ()>> {
  planner: P,
  _S: PhantomData<S>,
}

impl<S: ScannerFeed, P: TransactionPlanner<S, ()>> Scheduler<S, P> {
  /// Create a new scheduler.
  pub fn new(planner: P) -> Self {
    Self { planner, _S: PhantomData }
  }

  async fn aggregate_inputs(
    &self,
    txn: &mut (impl Send + DbTxn),
    block: &BlockFor<S>,
    key_for_change: KeyFor<S>,
    key: KeyFor<S>,
    coin: ExternalCoin,
  ) -> Result<Vec<EventualityFor<S>>, <Self as SchedulerTrait<S>>::EphemeralError> {
    let mut eventualities = vec![];

    let mut operating_costs = Db::<S>::operating_costs(txn, coin).0;
    let mut outputs = Db::<S>::outputs(txn, key, coin).unwrap();
    outputs.sort_by_key(|output| output.balance().amount.0);
    while outputs.len() > P::MAX_INPUTS {
      let to_aggregate = outputs.drain(.. P::MAX_INPUTS).collect::<Vec<_>>();

      let Some(planned) = self
        .planner
        .plan_transaction_with_fee_amortization(
          &mut operating_costs,
          block,
          to_aggregate,
          vec![],
          Some(key_for_change),
        )
        .await?
      else {
        continue;
      };

      TransactionsToSign::<P::SignableTransaction>::send(txn, &key, &planned.signable);
      eventualities.push(planned.eventuality);
    }

    Db::<S>::set_outputs(txn, key, coin, &outputs);
    Db::<S>::set_operating_costs(txn, coin, Amount(operating_costs));
    Ok(eventualities)
  }

  fn fulfillable_payments(
    txn: &mut impl DbTxn,
    operating_costs: &mut u64,
    key: KeyFor<S>,
    coin: ExternalCoin,
    value_of_outputs: u64,
  ) -> Vec<Payment<AddressFor<S>>> {
    // Fetch all payments for this key
    let mut payments = Db::<S>::queued_payments(txn, key, coin).unwrap();
    if payments.is_empty() {
      return vec![];
    }

    loop {
      // inputs must be >= (payments - operating costs)
      // Accordingly, (inputs + operating costs) must be >= payments
      let value_fulfillable = value_of_outputs + *operating_costs;

      // Drop to just the payments we can currently fulfill
      {
        let mut can_handle = 0;
        let mut value_used = 0;
        for payment in &payments {
          value_used += payment.balance().amount.0;
          if value_fulfillable < value_used {
            break;
          }
          can_handle += 1;
        }

        let remaining_payments = payments.drain(can_handle ..).collect::<Vec<_>>();
        // Restore the rest to the database
        Db::<S>::set_queued_payments(txn, key, coin, &remaining_payments);
      }

      // If these payments are worth less than the operating costs, immediately drop them
      let payments_value = payments.iter().map(|payment| payment.balance().amount.0).sum::<u64>();
      if (!payments.is_empty()) && (payments_value <= *operating_costs) {
        *operating_costs -= payments_value;
        Db::<S>::set_operating_costs(txn, coin, Amount(*operating_costs));

        // Reset payments to the queued payments
        payments = Db::<S>::queued_payments(txn, key, coin).unwrap();
        // If there's no more payments, stop looking for which payments we should fulfill
        if payments.is_empty() {
          return vec![];
        }
        // Find which of these we should handle
        continue;
      }

      return payments;
    }
  }

  fn queue_branches(
    txn: &mut impl DbTxn,
    key: KeyFor<S>,
    coin: ExternalCoin,
    effected_payments: Vec<Amount>,
    tx: TreeTransaction<AddressFor<S>>,
  ) {
    match tx {
      TreeTransaction::Leaves { .. } => {}
      TreeTransaction::Branch { mut children, .. } => {
        children.sort_by_key(TreeTransaction::value);
        children.reverse();

        /*
          This may only be a subset of payments but it'll be the originally-highest-valued
          payments. `zip` will truncate to the first children which will be the highest-valued
          children thanks to our sort.
        */
        for (amount, child) in effected_payments.into_iter().zip(children) {
          Db::<S>::queue_pending_branch(txn, key, ExternalBalance { coin, amount }, &child);
        }
      }
    }
  }

  async fn handle_branch(
    &self,
    txn: &mut (impl Send + DbTxn),
    block: &BlockFor<S>,
    eventualities: &mut Vec<EventualityFor<S>>,
    output: OutputFor<S>,
    tx: TreeTransaction<AddressFor<S>>,
  ) -> Result<bool, <Self as SchedulerTrait<S>>::EphemeralError> {
    let key = output.key();
    let coin = output.balance().coin;
    let Some(payments) = tx.payments::<S>(coin, &P::branch_address(key), output.balance().amount.0)
    else {
      // If this output has become too small to satisfy this branch, drop it
      return Ok(false);
    };

    let Some(planned) = self
      .planner
      .plan_transaction_with_fee_amortization(
        // Uses 0 as there's no operating costs to incur/amortize here
        &mut 0,
        block,
        vec![output],
        payments,
        None,
      )
      .await?
    else {
      // This Branch isn't viable, so drop it (and its children)
      return Ok(false);
    };

    TransactionsToSign::<P::SignableTransaction>::send(txn, &key, &planned.signable);
    eventualities.push(planned.eventuality);

    Self::queue_branches(txn, key, coin, planned.effected_payments, tx);

    Ok(true)
  }

  async fn step(
    &self,
    txn: &mut (impl Send + DbTxn),
    active_keys: &[(KeyFor<S>, LifetimeStage)],
    block: &BlockFor<S>,
    key: KeyFor<S>,
  ) -> Result<Vec<EventualityFor<S>>, <Self as SchedulerTrait<S>>::EphemeralError> {
    let mut eventualities = vec![];

    let key_for_change = match active_keys[0].1 {
      LifetimeStage::ActiveYetNotReporting => {
        panic!("expected to fulfill payments despite not reporting for the oldest key")
      }
      LifetimeStage::Active => active_keys[0].0,
      LifetimeStage::UsingNewForChange | LifetimeStage::Forwarding | LifetimeStage::Finishing => {
        active_keys[1].0
      }
    };
    let branch_address = P::branch_address(key);

    'coin: for coin in S::NETWORK.coins() {
      // Perform any input aggregation we should
      eventualities
        .append(&mut self.aggregate_inputs(txn, block, key_for_change, key, coin).await?);

      // Fetch the operating costs/outputs
      let mut operating_costs = Db::<S>::operating_costs(txn, coin).0;
      let outputs = Db::<S>::outputs(txn, key, coin).unwrap();
      if outputs.is_empty() {
        continue;
      }

      // Fetch the fulfillable payments
      let payments = Self::fulfillable_payments(
        txn,
        &mut operating_costs,
        key,
        coin,
        outputs.iter().map(|output| output.balance().amount.0).sum(),
      );
      if payments.is_empty() {
        continue;
      }

      // Create a tree to fulfill the payments
      let mut tree = vec![P::tree(&payments)];

      // Create the transaction for the root of the tree
      // Try creating this transaction twice, once with a change output and once with increased
      // operating costs to ensure a change output (as necessary to meet the requirements of the
      // scanner API)
      let mut planned_outer = None;
      let starting_operating_costs = operating_costs;
      for i in 0 .. 2 {
        let Some(planned) = self
          .planner
          .plan_transaction_with_fee_amortization(
            &mut operating_costs,
            block,
            outputs.clone(),
            tree[0]
              .payments::<S>(coin, &branch_address, tree[0].value())
              .expect("payments were dropped despite providing an input of the needed value"),
            Some(key_for_change),
          )
          .await?
        else {
          /*
            This should trip on the first iteration or not at all.
            `plan_transaction_with_fee_amortization` will always return a transaction with at least
            one output, either a payment or a change. If it did so on the first iteration, then on
            the second iteration we know for sure we will be able to create one change output.
          */
          assert_eq!(i, 0);
          // This doesn't have inputs even worth aggregating so drop the entire tree
          Db::<S>::set_operating_costs(txn, coin, Amount(operating_costs));
          continue 'coin;
        };

        // If this doesn't have a change output, increase operating costs and try again
        if let Err(gap) = planned.has_change {
          /*
            Since we'll create a change output if it's worth at least dust, amortizing the
            additional amount needed to create a change output from the payments should solve this.
            If the new transaction can't afford those operating costs, then the payments should be
            amortized out, causing there to be a change or no transaction at all.
          */
          operating_costs = starting_operating_costs + gap.0;
          continue;
        }

        // Since this had a change output, move forward with it
        planned_outer = Some(planned);
        break;
      }
      let Some(planned) = planned_outer else {
        panic!("couldn't create a tree root with a change output")
      };
      // Clear the outputs since this planned transaction will consume all of them
      Db::<S>::set_outputs(txn, key, coin, &[]);
      Db::<S>::set_operating_costs(txn, coin, Amount(operating_costs));
      TransactionsToSign::<P::SignableTransaction>::send(txn, &key, &planned.signable);
      eventualities.push(planned.eventuality);

      // Now save the next layer of the tree to the database
      // We'll execute it when it appears
      Self::queue_branches(txn, key, coin, planned.effected_payments, tree.remove(0));
    }

    Ok(eventualities)
  }

  async fn flush_outputs(
    &self,
    txn: &mut (impl Send + DbTxn),
    eventualities: &mut KeyScopedEventualities<S>,
    block: &BlockFor<S>,
    from: KeyFor<S>,
    to: KeyFor<S>,
    coin: ExternalCoin,
  ) -> Result<(), <Self as SchedulerTrait<S>>::EphemeralError> {
    let from_bytes = from.to_bytes().as_ref().to_vec();
    // Ensure our inputs are aggregated
    eventualities
      .entry(from_bytes.clone())
      .or_insert(vec![])
      .append(&mut self.aggregate_inputs(txn, block, to, from, coin).await?);

    // Now that our inputs are aggregated, transfer all of them to the new key
    let mut operating_costs = Db::<S>::operating_costs(txn, coin).0;
    let outputs = Db::<S>::outputs(txn, from, coin).unwrap();
    if outputs.is_empty() {
      return Ok(());
    }
    let planned = self
      .planner
      .plan_transaction_with_fee_amortization(
        &mut operating_costs,
        block,
        outputs,
        vec![],
        Some(to),
      )
      .await?;
    /*
      Clear the outputs since either:
      1) The planned transaction will consume all of them
      2) They're worth less than the fee to forward them
    */
    Db::<S>::set_outputs(txn, from, coin, &[]);
    Db::<S>::set_operating_costs(txn, coin, Amount(operating_costs));
    let Some(planned) = planned else { return Ok(()) };

    TransactionsToSign::<P::SignableTransaction>::send(txn, &from, &planned.signable);
    eventualities.get_mut(&from_bytes).unwrap().push(planned.eventuality);

    Ok(())
  }
}

impl<S: ScannerFeed, P: TransactionPlanner<S, ()>> SchedulerTrait<S> for Scheduler<S, P> {
  type EphemeralError = P::EphemeralError;
  type SignableTransaction = P::SignableTransaction;

  fn activate_key(txn: &mut impl DbTxn, key: KeyFor<S>) {
    for coin in S::NETWORK.coins() {
      assert!(Db::<S>::outputs(txn, key, coin).is_none());
      Db::<S>::set_outputs(txn, key, coin, &[]);
      assert!(Db::<S>::queued_payments(txn, key, coin).is_none());
      Db::<S>::set_queued_payments(txn, key, coin, &[]);
    }
  }

  fn flush_key(
    &self,
    txn: &mut (impl Send + DbTxn),
    block: &BlockFor<S>,
    retiring_key: KeyFor<S>,
    new_key: KeyFor<S>,
  ) -> impl Send + Future<Output = Result<KeyScopedEventualities<S>, Self::EphemeralError>> {
    async move {
      let mut eventualities = HashMap::new();
      for coin in S::NETWORK.coins() {
        // Move the payments to the new key
        {
          let still_queued = Db::<S>::queued_payments(txn, retiring_key, coin).unwrap();
          let mut new_queued = Db::<S>::queued_payments(txn, new_key, coin).unwrap();

          let mut queued = still_queued;
          queued.append(&mut new_queued);

          Db::<S>::set_queued_payments(txn, retiring_key, coin, &[]);
          Db::<S>::set_queued_payments(txn, new_key, coin, &queued);
        }

        // Move the outputs to the new key
        self.flush_outputs(txn, &mut eventualities, block, retiring_key, new_key, coin).await?;
      }
      Ok(eventualities)
    }
  }

  fn retire_key(txn: &mut impl DbTxn, key: KeyFor<S>) {
    for coin in S::NETWORK.coins() {
      assert_eq!(Db::<S>::outputs(txn, key, coin).unwrap(), vec![]);
      Db::<S>::del_outputs(txn, key, coin);
      assert!(Db::<S>::queued_payments(txn, key, coin).unwrap().is_empty());
      Db::<S>::del_queued_payments(txn, key, coin);
    }
  }

  fn update(
    &self,
    txn: &mut (impl Send + DbTxn),
    block: &BlockFor<S>,
    active_keys: &[(KeyFor<S>, LifetimeStage)],
    update: SchedulerUpdate<S>,
  ) -> impl Send + Future<Output = Result<KeyScopedEventualities<S>, Self::EphemeralError>> {
    async move {
      let mut eventualities = HashMap::new();

      // Accumulate the new outputs
      {
        let mut outputs_by_key = HashMap::new();
        for output in update.outputs() {
          // If this aligns for a branch, handle it
          if let Some(branch) = Db::<S>::take_pending_branch(txn, output.key(), output.balance()) &&
            self
              .handle_branch(
                txn,
                block,
                eventualities.entry(output.key().to_bytes().as_ref().to_vec()).or_insert(vec![]),
                output.clone(),
                branch,
              )
              .await?
          {
            // If we could use it for a branch, we do and move on
            // Else, we let it be accumulated by the standard accumulation code
            continue;
          }

          let coin = output.balance().coin;
          outputs_by_key
            // Index by key and coin
            .entry((output.key().to_bytes().as_ref().to_vec(), coin))
            // If we haven't accumulated here prior, read the outputs from the database
            .or_insert_with(|| (output.key(), Db::<S>::outputs(txn, output.key(), coin).unwrap()))
            .1
            .push(output.clone());
        }
        // Write the outputs back to the database
        for ((_key_vec, coin), (key, outputs)) in outputs_by_key {
          Db::<S>::set_outputs(txn, key, coin, &outputs);
        }
      }

      // Fulfill the payments we prior couldn't
      for (key, _stage) in active_keys {
        eventualities
          .entry(key.to_bytes().as_ref().to_vec())
          .or_insert(vec![])
          .append(&mut self.step(txn, active_keys, block, *key).await?);
      }

      // If this key has been flushed, forward all outputs
      match active_keys[0].1 {
        LifetimeStage::ActiveYetNotReporting |
        LifetimeStage::Active |
        LifetimeStage::UsingNewForChange => {}
        LifetimeStage::Forwarding | LifetimeStage::Finishing => {
          for coin in S::NETWORK.coins() {
            self
              .flush_outputs(
                txn,
                &mut eventualities,
                block,
                active_keys[0].0,
                active_keys[1].0,
                coin,
              )
              .await?;
          }
        }
      }

      // Create the transactions for the forwards/returns
      {
        let mut planned_txs = vec![];
        for forward in update.forwards() {
          let key = forward.key();

          assert_eq!(active_keys.len(), 2);
          assert_eq!(active_keys[0].1, LifetimeStage::Forwarding);
          assert_eq!(active_keys[1].1, LifetimeStage::Active);
          let forward_to_key = active_keys[1].0;

          let Some(plan) = self
            .planner
            .plan_transaction_with_fee_amortization(
              // This uses 0 for the operating costs as we don't incur any here
              // If the output can't pay for itself to be forwarded, we simply drop it
              &mut 0,
              block,
              vec![forward.clone()],
              vec![Payment::new(P::forwarding_address(forward_to_key), forward.balance())],
              None,
            )
            .await?
          else {
            continue;
          };
          planned_txs.push((key, plan));
        }
        for to_return in update.returns() {
          let key = to_return.output().key();
          let out_instruction =
            Payment::new(to_return.address().clone(), to_return.output().balance());
          let Some(plan) = self
            .planner
            .plan_transaction_with_fee_amortization(
              // This uses 0 for the operating costs as we don't incur any here
              // If the output can't pay for itself to be returned, we simply drop it
              &mut 0,
              block,
              vec![to_return.output().clone()],
              vec![out_instruction],
              None,
            )
            .await?
          else {
            continue;
          };
          planned_txs.push((key, plan));
        }

        for (key, planned_tx) in planned_txs {
          // Send the transactions off for signing
          TransactionsToSign::<P::SignableTransaction>::send(txn, &key, &planned_tx.signable);

          // Insert the Eventualities into the result
          eventualities.get_mut(key.to_bytes().as_ref()).unwrap().push(planned_tx.eventuality);
        }

        Ok(eventualities)
      }
    }
  }

  fn fulfill(
    &self,
    txn: &mut (impl Send + DbTxn),
    block: &BlockFor<S>,
    active_keys: &[(KeyFor<S>, LifetimeStage)],
    payments: Vec<Payment<AddressFor<S>>>,
  ) -> impl Send + Future<Output = Result<KeyScopedEventualities<S>, Self::EphemeralError>> {
    async move {
      // Find the key to filfill these payments with
      let fulfillment_key = match active_keys[0].1 {
        LifetimeStage::ActiveYetNotReporting => {
          panic!("expected to fulfill payments despite not reporting for the oldest key")
        }
        LifetimeStage::Active | LifetimeStage::UsingNewForChange => active_keys[0].0,
        LifetimeStage::Forwarding | LifetimeStage::Finishing => active_keys[1].0,
      };

      // Queue the payments for this key
      for coin in S::NETWORK.coins() {
        let mut queued_payments = Db::<S>::queued_payments(txn, fulfillment_key, coin).unwrap();
        queued_payments
          .extend(payments.iter().filter(|payment| payment.balance().coin == coin).cloned());
        Db::<S>::set_queued_payments(txn, fulfillment_key, coin, &queued_payments);
      }

      // Handle the queued payments
      Ok(HashMap::from([(
        fulfillment_key.to_bytes().as_ref().to_vec(),
        self.step(txn, active_keys, block, fulfillment_key).await?,
      )]))
    }
  }
}

#[cfg(test)]
mod fulfill {
  use ciphersuite::WrappedGroup as _;
  use dalek_ff_group::Ed25519;

  use serai_db::{Db as _, MemDb};

  use scheduler_test_primitives::*;

  use super::*;

  #[tokio::test]
  async fn pays_with_enough_outputs() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[1000]));

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], vec![payment(0, 100)])
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    assert!(queued_payments.is_empty());

    let tx_to_sign =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(tx_to_sign.payments, [(TestAddress(0), 80)]);
    assert!(tx_to_sign.change);

    let tx_to_sign = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx_to_sign.is_none());
  }

  #[tokio::test]
  async fn payments_stay_queued_if_outputs_not_enough() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[1000]));

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], vec![payment(0, 1001)])
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 0);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, test_outputs(key, &[1000]));

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    let (queued_addresses, queued_amounts) = get_addresses_and_amounts(&queued_payments);
    assert_eq!(queued_addresses, vec![TestAddress(0)]);
    assert_eq!(queued_amounts, vec![1001]);

    let tx_to_sign = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx_to_sign.is_none());
  }

  #[tokio::test]
  async fn payments_stay_queued_if_no_outputs() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], vec![payment(0, 1000)])
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 0);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    let (queued_addresses, queued_amounts) = get_addresses_and_amounts(&queued_payments);
    assert_eq!(queued_addresses, vec![TestAddress(0)]);
    assert_eq!(queued_amounts, vec![1000]);

    let tx_to_sign = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx_to_sign.is_none());
  }

  #[tokio::test]
  async fn outputs_partly_afford_payments() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[250]));

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .fulfill(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        vec![payment(0, 100), payment(1, 200), payment(2, 50)],
      )
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    let (queued_addresses, queued_amounts) = get_addresses_and_amounts(&queued_payments);
    assert_eq!(queued_addresses, vec![TestAddress(1), TestAddress(2)]);
    assert_eq!(queued_amounts, vec![200, 50]);

    let tx_to_sign =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    // TODO: `100 - TestSignableTransaction::calculate_fee()`, instead of hardcoding `80`
    // This may be best done by having a helper for `calculate_fee`, with a simper set of arguments
    assert_eq!(tx_to_sign.payments, vec![(TestAddress(0), 80)]);
  }

  #[tokio::test]
  async fn plan_retries_if_no_change_on_first_iter() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[105]));

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], vec![payment(0, 100)])
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    assert!(queued_payments.is_empty());

    let tx_to_sign =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(tx_to_sign.payments, vec![(TestAddress(0), 75)]);
    assert!(tx_to_sign.change);

    let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
    assert_eq!(operating_costs, Amount(0));
  }

  #[tokio::test]
  async fn using_new_for_change_key_still_pays() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let retiring_key = Ed25519::generator();
    let new_key = Ed25519::generator() + Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, retiring_key);
    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);
    Db::<TestFeed>::set_outputs(
      &mut txn,
      retiring_key,
      ExternalCoin::Monero,
      &test_outputs(retiring_key, &[1000]),
    );
    Db::<TestFeed>::set_outputs(
      &mut txn,
      new_key,
      ExternalCoin::Monero,
      &test_outputs(new_key, &[1000]),
    );

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .fulfill(
        &mut txn,
        &TestBlock,
        &[(retiring_key, LifetimeStage::UsingNewForChange), (new_key, LifetimeStage::Active)],
        vec![payment(0, 100)],
      )
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);

    let retiring_key_eventualities = &eventualities[retiring_key.to_bytes().as_ref()];
    assert_eq!(retiring_key_eventualities.len(), 1);

    let retiring_key_outputs =
      Db::<TestFeed>::outputs(&txn, retiring_key, ExternalCoin::Monero).unwrap();
    assert_eq!(retiring_key_outputs, []);
    let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
    assert_eq!(new_key_outputs, test_outputs(new_key, &[1000]));

    let retiring_key_queued_payments =
      Db::<TestFeed>::queued_payments(&txn, retiring_key, ExternalCoin::Monero).unwrap();
    assert!(retiring_key_queued_payments.is_empty());
    let new_key_queued_payments =
      Db::<TestFeed>::queued_payments(&txn, new_key, ExternalCoin::Monero).unwrap();
    assert!(new_key_queued_payments.is_empty());

    let retiring_key_tx_to_sign =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &retiring_key).unwrap();
    assert_eq!(retiring_key_tx_to_sign.payments, vec![(TestAddress(0), 80)]);
    let new_key_tx_to_sign =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key);
    assert!(new_key_tx_to_sign.is_none());
  }

  #[tokio::test]
  async fn retiring_key_no_longer_pays() {
    for stage in [LifetimeStage::Forwarding, LifetimeStage::Finishing] {
      let mut db = MemDb::new();
      let mut txn = db.txn();
      let retiring_key = Ed25519::generator();
      let new_key = Ed25519::generator() + Ed25519::generator();

      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, retiring_key);
      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);
      Db::<TestFeed>::set_outputs(
        &mut txn,
        retiring_key,
        ExternalCoin::Monero,
        &test_outputs(retiring_key, &[1000]),
      );
      Db::<TestFeed>::set_outputs(
        &mut txn,
        new_key,
        ExternalCoin::Monero,
        &test_outputs(new_key, &[1000]),
      );

      let scheduler = Scheduler::new(TestPlanner);
      let eventualities = scheduler
        .fulfill(
          &mut txn,
          &TestBlock,
          &[(retiring_key, stage), (new_key, LifetimeStage::Active)],
          vec![payment(0, 100)],
        )
        .await
        .unwrap();
      assert_eq!(eventualities.len(), 1, "{stage:?}");

      let new_key_eventualities = &eventualities
        .get(new_key.to_bytes().as_ref())
        .unwrap_or_else(|| panic!("no entry found for key: {stage:?}"));
      assert_eq!(new_key_eventualities.len(), 1, "{stage:?}");

      let retiring_key_outputs =
        Db::<TestFeed>::outputs(&txn, retiring_key, ExternalCoin::Monero).unwrap();
      assert_eq!(retiring_key_outputs, test_outputs(retiring_key, &[1000]), "{stage:?}");
      let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
      assert!(new_key_outputs.is_empty(), "{stage:?}");

      let retiring_key_queued_payments =
        Db::<TestFeed>::queued_payments(&txn, retiring_key, ExternalCoin::Monero).unwrap();
      assert!(retiring_key_queued_payments.is_empty(), "{stage:?}");
      let new_key_queued_payments =
        Db::<TestFeed>::queued_payments(&txn, new_key, ExternalCoin::Monero).unwrap();
      assert!(new_key_queued_payments.is_empty(), "{stage:?}");

      let retiring_key_tx_to_sign =
        TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &retiring_key);
      assert!(retiring_key_tx_to_sign.is_none(), "{stage:?}");
      let new_key_tx_to_sign =
        TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key).unwrap();
      assert_eq!(new_key_tx_to_sign.payments, vec![(TestAddress(0), 80)], "{stage:?}");
      assert!(new_key_tx_to_sign.change, "{stage:?}");
    }
  }

  #[tokio::test]
  async fn more_payments_than_max_per_tx_splits_them_into_a_tree() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[2000]));

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], payments(4))
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    assert!(queued_payments.is_empty());

    let tx_to_sign =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    const BRANCH_A: u64 = (100 + 200 + 300) - 25_u64.div_ceil(2);
    const BRANCH_B: u64 = 400 - (25 / 2);
    assert_eq!(
      tx_to_sign.payments,
      [(TestAddress(u32::MAX), BRANCH_A), (TestAddress(u32::MAX), BRANCH_B)]
    );
    assert!(tx_to_sign.change);

    for amount in [Amount(BRANCH_A), Amount(BRANCH_B)] {
      let leaves = Db::<TestFeed>::take_pending_branch(
        &mut txn,
        key,
        ExternalBalance { coin: ExternalCoin::Monero, amount },
      );

      let Some(TreeTransaction::Leaves { payments, .. }) = leaves else {
        panic!("expected leaves")
      };

      let (addresses, amounts) = get_addresses_and_amounts(&payments);

      match amount {
        Amount(amount) if amount == BRANCH_A => {
          assert_eq!(addresses, vec![TestAddress(0), TestAddress(1), TestAddress(2)]);
          assert_eq!(amounts, vec![100, 200, 300]);
        }
        Amount(amount) if amount == BRANCH_B => {
          assert_eq!(addresses, vec![TestAddress(3)]);
          assert_eq!(amounts, vec![400]);
        }
        _ => panic!("amount didnt match"),
      }
    }
  }

  #[tokio::test]
  async fn payments_append_into_queue_if_no_outputs() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .fulfill(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        vec![payment(0, 200), payment(1, 100), payment(2, 300)],
      )
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 0);

    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], vec![payment(3, 50)])
      .await
      .unwrap();
    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 0);

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    let (queued_addresses, queued_amounts) = get_addresses_and_amounts(&queued_payments);
    assert_eq!(
      queued_addresses,
      vec![TestAddress(0), TestAddress(1), TestAddress(2), TestAddress(3)]
    );
    assert_eq!(queued_amounts, vec![200, 100, 300, 50]);
  }
}

#[cfg(test)]
mod fulfillable_payments {
  use super::*;
  use ciphersuite::WrappedGroup as _;
  use dalek_ff_group::Ed25519;
  use scheduler_test_primitives::*;
  use serai_db::{Db as _, MemDb};

  fn run(
    queue: &[Payment<TestAddress>],
    operating_costs: u64,
    outputs: u64,
  ) -> (Vec<Payment<TestAddress>>, Vec<Payment<TestAddress>>, u64) {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let mut operating_costs = operating_costs;
    let key = Ed25519::generator();

    Db::<TestFeed>::set_queued_payments(&mut txn, key, ExternalCoin::Monero, queue);

    let fulfilled = Scheduler::<TestFeed, TestPlanner>::fulfillable_payments(
      &mut txn,
      &mut operating_costs,
      key,
      ExternalCoin::Monero,
      outputs,
    );
    let queue_after = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();

    (fulfilled, queue_after, operating_costs)
  }

  #[test]
  fn empty_queue() {
    let (fulfilled, _, _) = run(&[], 0, 100);
    assert!(fulfilled.is_empty());
  }

  #[test]
  fn outputs_afford_queue() {
    let (fulfilled, queue_after, _) = run(&payments(2), 0, 1000);
    let (fulfilled_addresses, fulfilled_amounts) = get_addresses_and_amounts(&fulfilled);
    assert_eq!(fulfilled_addresses, vec![TestAddress(0), TestAddress(1)]);
    assert_eq!(fulfilled_amounts, vec![100, 200]);

    let (queue_after_addresses, queue_after_amounts) = get_addresses_and_amounts(&queue_after);
    assert_eq!(queue_after_addresses, []);
    assert_eq!(queue_after_amounts, []);
  }

  #[test]
  fn outputs_afford_only_a_few_payments() {
    let (fulfilled, queue_after, _) = run(&payments(3), 0, 350);

    let (fulfilled_addresses, fulfilled_amounts) = get_addresses_and_amounts(&fulfilled);
    assert_eq!(fulfilled_addresses, vec![TestAddress(0), TestAddress(1)]);
    assert_eq!(fulfilled_amounts, vec![100, 200]);

    let (queue_after_addresses, queue_after_amounts) = get_addresses_and_amounts(&queue_after);
    assert_eq!(queue_after_addresses, vec![TestAddress(2)]);
    assert_eq!(queue_after_amounts, vec![300]);
  }

  #[test]
  fn stops_when_no_longer_affords() {
    let (fulfilled, queue_after, _) =
      run(&[payment(0, 100), payment(1, 200), payment(2, 50)], 0, 250);

    let (fulfilled_addresses, fulfilled_amounts) = get_addresses_and_amounts(&fulfilled);
    assert_eq!(fulfilled_addresses, vec![TestAddress(0)]);
    assert_eq!(fulfilled_amounts, vec![100]);

    let (queue_after_addresses, queue_after_amounts) = get_addresses_and_amounts(&queue_after);
    assert_eq!(queue_after_addresses, vec![TestAddress(1), TestAddress(2)]);
    assert_eq!(queue_after_amounts, vec![200, 50]);
  }

  #[test]
  fn entire_queue_wiped_if_below_operating_costs() {
    let (fulfilled, queue_after, operating_costs_after) =
      run(&[payment(0, 100), payment(1, 200), payment(2, 50)], 400, 400);
    assert!(fulfilled.is_empty());
    assert!(queue_after.is_empty());
    assert_eq!(operating_costs_after, 50);
  }

  #[test]
  fn operating_costs_raise_budget() {
    let (fulfilled, queue_after, operating_costs_after) =
      run(&[payment(0, 100), payment(1, 200), payment(2, 50)], 50, 250);

    let (fulfilled_addresses, fulfilled_amounts) = get_addresses_and_amounts(&fulfilled);
    assert_eq!(fulfilled_addresses, vec![TestAddress(0), TestAddress(1)]);
    assert_eq!(fulfilled_amounts, vec![100, 200]);

    let (queue_after_addresses, queue_after_amounts) = get_addresses_and_amounts(&queue_after);
    assert_eq!(queue_after_addresses, vec![TestAddress(2)]);
    assert_eq!(queue_after_amounts, vec![50]);

    assert_eq!(operating_costs_after, 50);
  }

  #[test]
  fn first_payment_over_budget_returns_nothing() {
    let (fulfilled, queue_after, operating_costs_after) =
      run(&[payment(0, 500), payment(1, 50)], 0, 100);
    assert!(fulfilled.is_empty());

    let (queue_after_addresses, queue_after_amounts) = get_addresses_and_amounts(&queue_after);
    assert_eq!(queue_after_addresses, vec![TestAddress(0), TestAddress(1)]);
    assert_eq!(queue_after_amounts, vec![500, 50]);

    assert_eq!(operating_costs_after, 0);
  }
}

#[cfg(test)]
mod update {
  use ciphersuite::WrappedGroup as _;
  use dalek_ff_group::Ed25519;

  use scanner::Return;
  use scheduler_test_primitives::*;
  use serai_db::{Db as _, MemDb};
  use super::*;

  #[tokio::test]
  async fn deposit_pays_queued_payment() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_queued_payments(&mut txn, key, ExternalCoin::Monero, &[payment(0, 100)]);

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(test_outputs(key, &[1000]), vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    assert!(queued_payments.is_empty());

    let tx_to_sign =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(tx_to_sign.payments, [(TestAddress(0), 80)]);
    assert!(tx_to_sign.change);

    let tx_to_sign = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx_to_sign.is_none());
  }

  #[tokio::test]
  async fn deposit_with_no_payments_queued_keeps_outputs() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_queued_payments(&mut txn, key, ExternalCoin::Monero, &[]);

    let scheduler = Scheduler::new(TestPlanner);
    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(test_outputs(key, &[1000]), vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);

    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 0);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, test_outputs(key, &[1000]));

    let queued_payments = Db::<TestFeed>::queued_payments(&txn, key, ExternalCoin::Monero).unwrap();
    assert!(queued_payments.is_empty());

    let tx_to_sign = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx_to_sign.is_none());
  }

  #[tokio::test]
  async fn branch_output_pays_its_leaves() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[2000]));

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], payments(4))
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let root_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(root_tx.payments, [(TestAddress(u32::MAX), 587), (TestAddress(u32::MAX), 388)]);
    assert!(root_tx.change);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(test_outputs(key, &[1000, 587, 388]), vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 2);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, test_outputs(key, &[1000]));

    let branch_tx =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(
      branch_tx.payments,
      [(TestAddress(2), 287), (TestAddress(1), 188), (TestAddress(0), 87)]
    );
    assert!(!branch_tx.change);

    let branch_tx =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(branch_tx.payments, [(TestAddress(3), 373)]);
    assert!(!branch_tx.change);

    let next_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(next_tx.is_none());

    let leaf_a = Db::<TestFeed>::take_pending_branch(
      &mut txn,
      key,
      ExternalBalance { coin: ExternalCoin::Monero, amount: Amount(587) },
    );
    assert!(leaf_a.is_none());

    let leaf_b = Db::<TestFeed>::take_pending_branch(
      &mut txn,
      key,
      ExternalBalance { coin: ExternalCoin::Monero, amount: Amount(388) },
    );
    assert!(leaf_b.is_none());
  }

  #[tokio::test]
  async fn branch_outputs_pay_through_multi_level_tree() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[10000]));

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .fulfill(&mut txn, &TestBlock, &[(key, LifetimeStage::Active)], payments(10))
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let root_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(root_tx.payments, [(TestAddress(u32::MAX), 4487), (TestAddress(u32::MAX), 988)]);
    assert!(root_tx.change);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(test_outputs(key, &[4487, 988, 4500]), vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 2);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, test_outputs(key, &[4500]));

    let branch_1_tx =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(
      branch_1_tx.payments,
      [(TestAddress(u32::MAX), 2387), (TestAddress(u32::MAX), 1488), (TestAddress(u32::MAX), 587)]
    );
    assert!(!branch_1_tx.change);

    let branch_2_tx =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(branch_2_tx.payments, [(TestAddress(u32::MAX), 973)]);
    assert!(!branch_2_tx.change);

    let next_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(next_tx.is_none());

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(test_outputs(key, &[587, 1488, 2387, 973]), vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 4);

    let expected_leaves = [
      vec![(TestAddress(2), 287), (TestAddress(1), 188), (TestAddress(0), 87)],
      vec![(TestAddress(5), 587), (TestAddress(4), 488), (TestAddress(3), 388)],
      vec![(TestAddress(8), 887), (TestAddress(7), 788), (TestAddress(6), 687)],
      vec![(TestAddress(9), 958)],
    ];

    for expected_payments in expected_leaves {
      let tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
      assert_eq!(tx.payments, expected_payments);
      assert!(!tx.change);
    }

    let tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx.is_none());

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, test_outputs(key, &[4500]));

    for amount in [4487, 988, 587, 1488, 2387, 973] {
      let leaves = Db::<TestFeed>::take_pending_branch(
        &mut txn,
        key,
        ExternalBalance { coin: ExternalCoin::Monero, amount: Amount(amount) },
      );

      assert!(leaves.is_none());
    }
  }

  #[tokio::test]
  async fn branch_output_amount_accumulated_if_leaves_not_affordable() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);
    Db::<TestFeed>::set_outputs(&mut txn, key, ExternalCoin::Monero, &test_outputs(key, &[5000]));

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .fulfill(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        vec![payment(0, 1000), payment(1, 1000), payment(2, 1000), payment(3, 30)],
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let root_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(root_tx.payments, [(TestAddress(u32::MAX), 2987), (TestAddress(u32::MAX), 18)]);
    assert!(root_tx.change);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(test_outputs(key, &[1970, 2987, 18]), vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, test_outputs(key, &[18, 1970]));

    let leaves_a_tx =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(
      leaves_a_tx.payments,
      [(TestAddress(1), 987), (TestAddress(2), 988), (TestAddress(0), 987)]
    );
    assert!(!leaves_a_tx.change);

    let next_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(next_tx.is_none());

    let leaves_a = Db::<TestFeed>::take_pending_branch(
      &mut txn,
      key,
      ExternalBalance { coin: ExternalCoin::Monero, amount: Amount(2987) },
    );
    assert!(leaves_a.is_none());

    let leaves_b = Db::<TestFeed>::take_pending_branch(
      &mut txn,
      key,
      ExternalBalance { coin: ExternalCoin::Monero, amount: Amount(18) },
    );
    assert!(leaves_b.is_none());
  }

  #[tokio::test]
  async fn retiring_key_outputs_move_to_new_key() {
    for stage in [LifetimeStage::Forwarding, LifetimeStage::Finishing] {
      let mut db = MemDb::new();
      let mut txn = db.txn();
      let old_key = Ed25519::generator();
      let new_key = old_key + old_key;

      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, old_key);
      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);

      let scheduler = Scheduler::new(TestPlanner);

      let update_outputs =
        vec![TestOutput { key: old_key, amount: 1000 }, TestOutput { key: new_key, amount: 600 }];

      let eventualities = scheduler
        .update(
          &mut txn,
          &TestBlock,
          &[(old_key, stage), (new_key, LifetimeStage::Active)],
          SchedulerUpdate::new(update_outputs, vec![], vec![]),
        )
        .await
        .unwrap();

      assert_eq!(eventualities.len(), 2, "{stage:?}");
      let old_key_eventualities = &eventualities[old_key.to_bytes().as_ref()];
      assert_eq!(old_key_eventualities.len(), 1, "{stage:?}");
      let new_key_eventualities = &eventualities[new_key.to_bytes().as_ref()];
      assert_eq!(new_key_eventualities.len(), 0, "{stage:?}");

      let move_tx =
        TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key).unwrap();
      assert_eq!(move_tx.payments, [], "{stage:?}");
      assert!(move_tx.change, "{stage:?}");

      let next_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key);
      assert!(next_tx.is_none(), "{stage:?}");

      let new_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key);
      assert!(new_key_tx.is_none(), "{stage:?}");

      let old_key_outputs = Db::<TestFeed>::outputs(&txn, old_key, ExternalCoin::Monero).unwrap();
      assert_eq!(old_key_outputs, [], "{stage:?}");

      let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
      assert_eq!(new_key_outputs, test_outputs(new_key, &[600]), "{stage:?}");

      let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
      assert_eq!(operating_costs, Amount(15), "{stage:?}");
    }
  }

  #[tokio::test]
  async fn retiring_key_output_too_small_to_move_to_new_key() {
    for stage in [LifetimeStage::Forwarding, LifetimeStage::Finishing] {
      let mut db = MemDb::new();
      let mut txn = db.txn();
      let old_key = Ed25519::generator();
      let new_key = old_key + old_key;

      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, old_key);
      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);

      let scheduler = Scheduler::new(TestPlanner);

      let eventualities = scheduler
        .update(
          &mut txn,
          &TestBlock,
          &[(old_key, stage), (new_key, LifetimeStage::Active)],
          SchedulerUpdate::new(test_outputs(old_key, &[10]), vec![], vec![]),
        )
        .await
        .unwrap();

      assert_eq!(eventualities.len(), 2, "{stage:?}");
      let old_key_eventualities = &eventualities[old_key.to_bytes().as_ref()];
      assert_eq!(old_key_eventualities.len(), 0, "{stage:?}");
      let new_key_eventualities = &eventualities[new_key.to_bytes().as_ref()];
      assert_eq!(new_key_eventualities.len(), 0, "{stage:?}");

      let old_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key);
      assert!(old_key_tx.is_none(), "{stage:?}");

      let new_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key);
      assert!(new_key_tx.is_none(), "{stage:?}");

      let old_key_outputs = Db::<TestFeed>::outputs(&txn, old_key, ExternalCoin::Monero).unwrap();
      assert_eq!(old_key_outputs, [], "{stage:?}");

      let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
      assert_eq!(new_key_outputs, [], "{stage:?}");

      let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
      assert_eq!(operating_costs, Amount(10), "{stage:?}");
    }
  }

  #[tokio::test]
  async fn retiring_key_small_outputs_dont_move_but_rest_does() {
    for stage in [LifetimeStage::Forwarding, LifetimeStage::Finishing] {
      let mut db = MemDb::new();
      let mut txn = db.txn();
      let old_key = Ed25519::generator();
      let new_key = old_key + old_key;

      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, old_key);
      Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);

      let scheduler = Scheduler::new(TestPlanner);

      let eventualities = scheduler
        .update(
          &mut txn,
          &TestBlock,
          &[(old_key, stage), (new_key, LifetimeStage::Active)],
          SchedulerUpdate::new(test_outputs(old_key, &[5, 6, 7, 1000]), vec![], vec![]),
        )
        .await
        .unwrap();

      assert_eq!(eventualities.len(), 2, "{stage:?}");
      let old_key_eventualities = &eventualities[old_key.to_bytes().as_ref()];
      assert_eq!(old_key_eventualities.len(), 1, "{stage:?}");
      let new_key_eventualities = &eventualities[new_key.to_bytes().as_ref()];
      assert_eq!(new_key_eventualities.len(), 0, "{stage:?}");

      let old_key_tx =
        TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key).unwrap();
      assert_eq!(old_key_tx.payments, [], "{stage:?}");
      assert!(old_key_tx.change, "{stage:?}");

      let old_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key);
      assert!(old_key_tx.is_none(), "{stage:?}");

      let new_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key);
      assert!(new_key_tx.is_none(), "{stage:?}");

      let old_key_outputs = Db::<TestFeed>::outputs(&txn, old_key, ExternalCoin::Monero).unwrap();
      assert_eq!(old_key_outputs, [], "{stage:?}");

      let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
      assert_eq!(new_key_outputs, [], "{stage:?}");

      let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
      assert_eq!(operating_costs, Amount(33), "{stage:?}");
    }
  }

  #[tokio::test]
  async fn outputs_over_max_inputs_get_aggregated() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(test_outputs(key, &[100, 200, 300, 400]), vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(tx.payments, []);
    assert!(tx.change);

    let tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx.is_none());

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, test_outputs(key, &[400]));

    let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
    assert_eq!(operating_costs, Amount(15));
  }

  #[tokio::test]
  async fn outputs_for_multiple_keys_accumulate_separately() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let old_key = Ed25519::generator();
    let new_key = old_key + old_key;

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, old_key);
    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);

    Db::<TestFeed>::set_outputs(
      &mut txn,
      old_key,
      ExternalCoin::Monero,
      &test_outputs(old_key, &[100]),
    );

    Db::<TestFeed>::set_outputs(
      &mut txn,
      new_key,
      ExternalCoin::Monero,
      &test_outputs(new_key, &[500]),
    );

    let scheduler = Scheduler::new(TestPlanner);

    let update_outputs = vec![
      TestOutput { key: old_key, amount: 200 },
      TestOutput { key: new_key, amount: 600 },
      TestOutput { key: old_key, amount: 300 },
    ];

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(old_key, LifetimeStage::UsingNewForChange), (new_key, LifetimeStage::Active)],
        SchedulerUpdate::new(update_outputs, vec![], vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 2);
    let old_key_eventualities = &eventualities[old_key.to_bytes().as_ref()];
    assert_eq!(old_key_eventualities.len(), 0);
    let new_key_eventualities = &eventualities[new_key.to_bytes().as_ref()];
    assert_eq!(new_key_eventualities.len(), 0);

    let old_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key);
    assert!(old_key_tx.is_none());
    let new_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key);
    assert!(new_key_tx.is_none());

    let old_key_outputs = Db::<TestFeed>::outputs(&txn, old_key, ExternalCoin::Monero).unwrap();
    assert_eq!(old_key_outputs, test_outputs(old_key, &[100, 200, 300]));
    let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
    assert_eq!(new_key_outputs, test_outputs(new_key, &[500, 600]));

    let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
    assert_eq!(operating_costs, Amount(0));
  }

  #[tokio::test]
  async fn forward_pays_new_key() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let old_key = Ed25519::generator();
    let new_key = old_key + old_key;

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, old_key);
    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(old_key, LifetimeStage::Forwarding), (new_key, LifetimeStage::Active)],
        SchedulerUpdate::new(vec![], test_outputs(old_key, &[25]), vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 2);
    let old_key_eventualities = &eventualities[old_key.to_bytes().as_ref()];
    assert_eq!(old_key_eventualities.len(), 1);
    let new_key_eventualities = &eventualities[new_key.to_bytes().as_ref()];
    assert_eq!(new_key_eventualities.len(), 0);

    let old_key_tx =
      TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key).unwrap();
    assert_eq!(old_key_tx.payments, [(TestPlanner::forwarding_address(new_key), 10)]);
    assert!(!old_key_tx.change);
    let old_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key);
    assert!(old_key_tx.is_none());
    let new_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key);
    assert!(new_key_tx.is_none());

    let old_key_outputs = Db::<TestFeed>::outputs(&txn, old_key, ExternalCoin::Monero).unwrap();
    assert_eq!(old_key_outputs, []);
    let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
    assert_eq!(new_key_outputs, []);

    let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
    assert_eq!(operating_costs, Amount(0));
  }

  #[tokio::test]
  async fn forward_too_small_is_dropped() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let old_key = Ed25519::generator();
    let new_key = old_key + old_key;

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, old_key);
    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, new_key);

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(old_key, LifetimeStage::Forwarding), (new_key, LifetimeStage::Active)],
        SchedulerUpdate::new(vec![], test_outputs(old_key, &[24]), vec![]),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 2);
    let old_key_eventualities = &eventualities[old_key.to_bytes().as_ref()];
    assert_eq!(old_key_eventualities.len(), 0);
    let new_key_eventualities = &eventualities[new_key.to_bytes().as_ref()];
    assert_eq!(new_key_eventualities.len(), 0);

    let old_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &old_key);
    assert!(old_key_tx.is_none());
    let new_key_tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &new_key);
    assert!(new_key_tx.is_none());

    let old_key_outputs = Db::<TestFeed>::outputs(&txn, old_key, ExternalCoin::Monero).unwrap();
    assert_eq!(old_key_outputs, []);
    let new_key_outputs = Db::<TestFeed>::outputs(&txn, new_key, ExternalCoin::Monero).unwrap();
    assert_eq!(new_key_outputs, []);

    let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
    assert_eq!(operating_costs, Amount(0));
  }

  #[tokio::test]
  async fn return_is_paid_back_to_sender() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(
          vec![],
          vec![],
          vec![Return::new(TestAddress(0), TestOutput { key, amount: 25 })],
        ),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 1);

    let tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key).unwrap();
    assert_eq!(tx.payments, [(TestAddress(0), 10)]);
    assert!(!tx.change);

    let tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx.is_none());

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
    assert_eq!(operating_costs, Amount(0));
  }

  #[tokio::test]
  async fn return_too_small_to_pay_fee_is_dropped() {
    let mut db = MemDb::new();
    let mut txn = db.txn();
    let key = Ed25519::generator();

    Scheduler::<TestFeed, TestPlanner>::activate_key(&mut txn, key);

    let scheduler = Scheduler::new(TestPlanner);

    let eventualities = scheduler
      .update(
        &mut txn,
        &TestBlock,
        &[(key, LifetimeStage::Active)],
        SchedulerUpdate::new(
          vec![],
          vec![],
          vec![Return::new(TestAddress(0), TestOutput { key, amount: 24 })],
        ),
      )
      .await
      .unwrap();

    assert_eq!(eventualities.len(), 1);
    let key_eventualities = &eventualities[key.to_bytes().as_ref()];
    assert_eq!(key_eventualities.len(), 0);

    let tx = TransactionsToSign::<TestSignableTransaction>::try_recv(&mut txn, &key);
    assert!(tx.is_none());

    let outputs = Db::<TestFeed>::outputs(&txn, key, ExternalCoin::Monero).unwrap();
    assert_eq!(outputs, []);

    let operating_costs = Db::<TestFeed>::operating_costs(&txn, ExternalCoin::Monero);
    assert_eq!(operating_costs, Amount(0));
  }
}
