#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

use core::{fmt::Debug, future::Future};

use serai_primitives::{
  balance::{Amount, ExternalBalance},
};

use primitives::{ReceivedOutput as _, Payment};
use scanner::{ScannerFeed, KeyFor, AddressFor, OutputFor, EventualityFor, BlockFor};
use scheduler_primitives::*;

mod tree;
pub use tree::*;

/// A planned transaction.
pub struct PlannedTransaction<S: ScannerFeed, ST: SignableTransaction, A> {
  /// The signable transaction.
  pub signable: ST,
  /// The Eventuality to watch for.
  pub eventuality: EventualityFor<S>,
  /// The auxilliary data for this transaction.
  pub auxilliary: A,
}

/// A planned transaction which was created via amortizing the fee.
pub struct AmortizePlannedTransaction<S: ScannerFeed, ST: SignableTransaction, A> {
  /// The amounts the included payments were worth.
  ///
  /// If the payments passed as an argument are sorted from highest to lowest valued, these `n`
  /// amounts will be for the first `n` payments.
  pub effected_payments: Vec<Amount>,
  /// Whether or not the planned transaction had a change output as expected.
  ///
  /// If the transaction wasn't expected to have a change output and has none, or if it was
  /// expected to have a change output and has one, this is `Ok(())`. If the transaction was
  /// expected to have a change output and has none, the error will be the additional amount of the
  /// coin needed to enable creating a change output.
  pub has_change: Result<(), Amount>,
  /// The signable transaction.
  pub signable: ST,
  /// The Eventuality to watch for.
  pub eventuality: EventualityFor<S>,
  /// The auxilliary data for this transaction.
  pub auxilliary: A,
}

/// An object able to plan a transaction.
pub trait TransactionPlanner<S: ScannerFeed, A>: 'static + Send + Sync {
  /// An error encountered when handling planning transactions.
  ///
  /// This MUST be an ephemeral error. Retrying planning transactions MUST eventually resolve
  /// resolve manual intervention/changing the arguments.
  type EphemeralError: Debug;

  /// The type representing a signable transaction.
  type SignableTransaction: SignableTransaction;

  /// The maximum amount of inputs allowed in a transaction.
  const MAX_INPUTS: usize;
  /// The maximum amount of outputs allowed in a transaction, including the change output.
  const MAX_OUTPUTS: usize;

  /// The branch address for this key of Serai's.
  fn branch_address(key: KeyFor<S>) -> AddressFor<S>;
  /// The change address for this key of Serai's.
  fn change_address(key: KeyFor<S>) -> AddressFor<S>;
  /// The forwarding address for this key of Serai's.
  fn forwarding_address(key: KeyFor<S>) -> AddressFor<S>;

  /// Calculate the for a tansaction with this structure.
  ///
  /// The fee rate, inputs, and payments, will all be for the same coin. The returned fee is
  /// denominated in this coin.
  fn calculate_fee(
    &self,
    reference_block: &BlockFor<S>,
    inputs: Vec<OutputFor<S>>,
    payments: Vec<Payment<AddressFor<S>>>,
    change: Option<KeyFor<S>>,
  ) -> impl Send + Future<Output = Result<Amount, Self::EphemeralError>>;

  /// Plan a transaction.
  ///
  /// This must only require the same fee as would be returned by `calculate_fee`. The caller is
  /// trusted to maintain `sum(inputs) - sum(payments) >= if change.is_some() { DUST } else { 0 }`.
  ///
  /// `change` will always be an address belonging to the Serai network. If it is `Some`, a change
  /// output must be created.
  fn plan(
    &self,
    reference_block: &BlockFor<S>,
    inputs: Vec<OutputFor<S>>,
    payments: Vec<Payment<AddressFor<S>>>,
    change: Option<KeyFor<S>>,
  ) -> impl Send
  + Future<
    Output = Result<PlannedTransaction<S, Self::SignableTransaction, A>, Self::EphemeralError>,
  >;

  /// Obtain a PlannedTransaction via amortizing the fee over the payments.
  ///
  /// `operating_costs` is accrued to if Serai faces the burden of a fee or drops inputs not worth
  /// accumulating. `operating_costs` will be amortized along with this transaction's fee as
  /// possible, if there is a change output. Please see `spec/processor/UTXO Management.md` for
  /// more information.
  ///
  /// Returns `None` if:
  ///
  /// - the fee exceeded the payments, and no change was requested
  /// - the fee exceeded the payments, change was requested, but the change was less than the dust
  ///
  /// or `Some` otherwise. This causes any returned transaction to either have at least a payment
  /// or a change output.
  // TODO: Enum for Change of None, Some, Mandatory
  #[expect(clippy::type_complexity)]
  fn plan_transaction_with_fee_amortization(
    &self,
    operating_costs: &mut u64,
    reference_block: &BlockFor<S>,
    inputs: Vec<OutputFor<S>>,
    mut payments: Vec<Payment<AddressFor<S>>>,
    mut change: Option<KeyFor<S>>,
  ) -> impl Send
  + Future<
    Output = Result<
      Option<AmortizePlannedTransaction<S, Self::SignableTransaction, A>>,
      Self::EphemeralError,
    >,
  > {
    async move {
      // If there's no change output, we can't recoup any operating costs we would amortize
      // We also don't have any losses if the inputs are written off/the change output is reduced
      let mut operating_costs_if_no_change = 0;
      let operating_costs_in_effect =
        if change.is_none() { &mut operating_costs_if_no_change } else { operating_costs };

      // Sanity checks
      {
        assert_ne!(inputs, &[]);
        assert!((!payments.is_empty()) || change.is_some());
        let coin = inputs.first().unwrap().balance().coin;
        for input in &inputs {
          assert_eq!(coin, input.balance().coin);
        }
        for payment in &payments {
          assert_eq!(coin, payment.balance().coin);
        }
        assert!(
          (inputs.iter().map(|input| input.balance().amount.0).sum::<u64>() +
            *operating_costs_in_effect) >=
            payments.iter().map(|payment| payment.balance().amount.0).sum::<u64>(),
          "attempted to fulfill payments without a sufficient input set"
        );
      }

      let coin = inputs.first().unwrap().balance().coin;

      // Amortization
      let fee = {
        // Sort payments from high amount to low amount
        payments.sort_by(|a, b| a.balance().amount.0.cmp(&b.balance().amount.0).reverse());

        let mut fee =
          self.calculate_fee(reference_block, inputs.clone(), payments.clone(), change).await?.0;
        let mut amortized = 0;
        while !payments.is_empty() {
          // We need to pay the fee, and any accrued operating costs, minus what we've already
          // amortized
          let adjusted_fee = (*operating_costs_in_effect + fee).saturating_sub(amortized);

          /*
            Ideally, we wouldn't use a ceil div yet would be accurate about it. Any remainder could
            be amortized over the largest outputs, which wouldn't be relevant here as we only work
            with the smallest output. The issue is the theoretical edge case where all outputs have
            the same value and are of the minimum value. In that case, none would be able to have
            the remainder amortized as it'd cause them to need to be dropped. Using a ceil div
            avoids this.
          */
          let per_payment_fee = adjusted_fee.div_ceil(u64::try_from(payments.len()).unwrap());
          // Pop the last payment if it can't pay the fee while remaining at or above the dust limit
          // Caveat to using `<` here is that subtracting dust from a payment may result in a
          // 0-value payment
          if payments.last().unwrap().balance().amount.0 < (per_payment_fee + S::dust(coin).0) {
            amortized += payments.pop().unwrap().balance().amount.0;
            // Recalculate the fee and try again
            fee = self
              .calculate_fee(reference_block, inputs.clone(), payments.clone(), change)
              .await?
              .0;
            continue;
          }
          // Break since all of these payments shouldn't be dropped
          break;
        }

        // If we couldn't amortize the fee over the payments, check if we even have enough to pay it
        if payments.is_empty() {
          // If we don't have a change output, we simply return here
          // We no longer have anything to do here, nor any expectations
          if change.is_none() {
            return Ok(None);
          }

          let inputs = inputs.iter().map(|input| input.balance().amount.0).sum::<u64>();
          // Checks not just if we can pay for it, yet that the would-be change output is at least
          // dust
          if inputs < (fee + S::dust(coin).0) {
            // Write off these inputs
            *operating_costs_in_effect += inputs;
            // Yet also claw back the payments we dropped, as we only lost the change
            // The dropped payments will be worth less than the inputs + operating_costs we started
            // with, so this shouldn't use `saturating_sub`
            *operating_costs_in_effect -= amortized;
            return Ok(None);
          }
        } else {
          // Since we have payments which can pay the fee we ended up with, amortize it
          let adjusted_fee = (*operating_costs_in_effect + fee).saturating_sub(amortized);
          let per_payment_base_fee = adjusted_fee / u64::try_from(payments.len()).unwrap();
          let payments_paying_one_atomic_unit_more =
            usize::try_from(adjusted_fee % u64::try_from(payments.len()).unwrap()).unwrap();

          for (i, payment) in payments.iter_mut().enumerate() {
            let per_payment_fee =
              per_payment_base_fee + u64::from(u8::from(i < payments_paying_one_atomic_unit_more));
            *payment = Payment::new(
              payment.address().clone(),
              ExternalBalance {
                coin: payment.balance().coin,
                amount: (payment.balance().amount - Amount(per_payment_fee)).unwrap(),
              },
            );
            amortized += per_payment_fee;
          }
          assert!(amortized >= (*operating_costs_in_effect + fee));
        }

        // Update the amount of operating costs
        *operating_costs_in_effect = (*operating_costs_in_effect + fee).saturating_sub(amortized);

        fee
      };

      // If the change is less than the dust, drop it
      let has_change = if change.is_none() {
        Ok(())
      } else {
        let would_be_change = inputs.iter().map(|input| input.balance().amount.0).sum::<u64>() -
          payments.iter().map(|payment| payment.balance().amount.0).sum::<u64>() -
          fee;
        let dust = S::dust(coin).0;
        if would_be_change < dust {
          change = None;
          *operating_costs_in_effect += would_be_change;
          Err(Amount(dust - would_be_change))
        } else {
          Ok(())
        }
      };

      // Because we amortized, or accrued as operating costs, the fee, make the transaction
      let effected_payments = payments.iter().map(|payment| payment.balance().amount).collect();

      let PlannedTransaction { signable, eventuality, auxilliary } =
        self.plan(reference_block, inputs, payments, change).await?;
      Ok(Some(AmortizePlannedTransaction {
        effected_payments,
        has_change,
        signable,
        eventuality,
        auxilliary,
      }))
    }
  }

  /// Create a tree to fulfill a set of payments.
  ///
  /// Returns a `TreeTransaction` whose children (and arbitrary children of children) fulfill all
  /// these payments. This tree root will be able to be made with a change output.
  fn tree(payments: &[Payment<AddressFor<S>>]) -> TreeTransaction<AddressFor<S>> {
    // This variable is for the current layer of the tree being built
    let mut tree = Vec::with_capacity(payments.len().div_ceil(Self::MAX_OUTPUTS));

    // Push the branches for the leaves (the payments out)
    for payments in payments.chunks(Self::MAX_OUTPUTS) {
      let value = payments.iter().map(|payment| payment.balance().amount.0).sum::<u64>();
      tree.push(TreeTransaction::<AddressFor<S>>::Leaves { payments: payments.to_vec(), value });
    }

    // While we haven't calculated a tree root, or the tree root doesn't support a change output,
    // keep working
    while (tree.len() != 1) || (tree[0].children() == Self::MAX_OUTPUTS) {
      let mut branch_layer = vec![];
      for children in tree.chunks(Self::MAX_OUTPUTS) {
        branch_layer.push(TreeTransaction::<AddressFor<S>>::Branch {
          children: children.to_vec(),
          value: children.iter().map(TreeTransaction::value).sum(),
        });
      }
      tree = branch_layer;
    }
    assert_eq!(tree.len(), 1);
    let tree_root = tree.remove(0);
    assert!((tree_root.children() + 1) <= Self::MAX_OUTPUTS);
    tree_root
  }
}
