use milhouse::{ProgressiveList, Vector};
use safe_arith::SafeArith;
use ssz_types::FixedVector;
use std::collections::HashMap;
use types::{
    AttestingSetIzar, BeaconState, BeaconStateError as Error, BeaconStateHeze, BeaconStateIzar,
    BuilderPendingPayment, ChainSpec, Epoch, EthSpec, Fork, ValidatorIzar,
    pq_verification::legacy_xmss_pubkey,
};

use super::{
    izar_committees,
    izar_funding::migrate_pending_deposits,
    izar_registry::{
        eligible_builder_registrations, upgrade_builders_to_izar, upgrade_validators_to_izar,
    },
};

pub use types::consts::MAX_EFFECTIVE_BALANCE_IZAR;

/// The Izar profile is selected by the caller. No network activation is implied by this type.
pub struct IzarUpgradeParameters {
    pub fork_epoch: Epoch,
    pub fork_version: [u8; 4],
    pub max_effective_balance: u64,
    pub unregistered_withdrawability_delay: Epoch,
    pub core_size: usize,
    pub orbit_size: usize,
}

/// Convert a Heze state already advanced to the Izar fork slot. The pre-state stays available
/// if migration fails. In particular its original execution bid commitment is retained.
pub fn upgrade_heze_state<E: EthSpec>(
    pre_state: &BeaconState<E>,
    spec: &ChainSpec,
    parameters: &IzarUpgradeParameters,
) -> Result<BeaconStateIzar<E>, Error> {
    let mut clean_pre = pre_state.clone();
    clean_pre.apply_pending_mutations()?;
    let pre = clean_pre.as_heze()?;
    let epoch = parameters.fork_epoch;
    if pre.slot != epoch.start_slot(E::slots_per_epoch()) {
        return Err(Error::IncorrectStateVariant);
    }

    let mut validators = upgrade_validators_to_izar(pre, spec, parameters.max_effective_balance)?;
    let builders = upgrade_builders_to_izar(pre, spec);
    let legacy: Vec<_> = pre
        .validators
        .iter()
        .zip(&validators)
        .map(|(old, new)| legacy_xmss_pubkey(&old.pubkey.serialize()) == new.pubkey)
        .collect();
    let mut balances: Vec<_> = pre.balances.iter().copied().collect();
    migrate_consolidations(pre, &validators, &legacy, &mut balances, epoch, spec)?;
    let pending_deposits =
        ProgressiveList::try_from_iter(migrate_pending_deposits(pre, &validators)?)?;
    let mut retained_withdrawals = Vec::new();
    for withdrawal in pre.pending_partial_withdrawals.iter() {
        let index = withdrawal.validator_index as usize;
        if !*legacy.get(index).ok_or(Error::UnknownValidator(index))? {
            retained_withdrawals.push(withdrawal.clone());
        }
    }
    let pending_partial_withdrawals = ProgressiveList::try_from_iter(retained_withdrawals)?;

    let withdrawal_epoch = epoch.safe_add(parameters.unregistered_withdrawability_delay)?;
    for ((validator, legacy), balance) in validators.iter_mut().zip(&legacy).zip(&balances) {
        if *legacy && !validator.slashed && validator.withdrawable_epoch >= epoch {
            if validator.exit_epoch == spec.far_future_epoch {
                validator.exit_epoch = epoch;
                validator.withdrawable_epoch = withdrawal_epoch;
            } else {
                validator.exit_epoch = validator.exit_epoch.min(epoch);
                validator.withdrawable_epoch = validator.withdrawable_epoch.max(withdrawal_epoch);
            }
        }
        update_effective_balance(validator, *balance, spec)?;
    }

    let total_active_balance = pre
        .validators
        .iter()
        .filter(|validator| validator.is_active_at(epoch))
        .try_fold(0_u64, |balance, validator| {
            balance.safe_add(validator.effective_balance)
        })?
        .max(spec.effective_balance_increment);
    let quorum = total_active_balance
        .safe_div(E::slots_per_epoch())?
        .safe_mul(spec.builder_payment_threshold_numerator)?
        .safe_div(spec.builder_payment_threshold_denominator)?;
    let registered_keys = eligible_builder_registrations(pre, spec);
    let mut payments = Vec::new();
    let mut builder_pending_withdrawals = pre.builder_pending_withdrawals.clone();
    for payment in pre.builder_pending_payments.iter() {
        if payment.withdrawal.amount == 0 {
            payments.push(payment.clone());
            continue;
        }
        let index = payment.withdrawal.builder_index;
        let builder = pre
            .builders
            .get(index as usize)
            .ok_or(Error::UnknownBuilder(index))?;
        if registered_keys.contains_key(&builder.pubkey) {
            payments.push(payment.clone());
        } else {
            if payment.weight >= quorum {
                builder_pending_withdrawals.push(payment.withdrawal.clone())?;
            }
            payments.push(BuilderPendingPayment::default());
        }
    }

    builder_pending_withdrawals.apply_updates()?;
    let mut post = BeaconStateIzar {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            current_version: parameters.fork_version,
            previous_version: pre.fork.current_version,
            epoch,
        },
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        validators: ProgressiveList::try_from_iter(validators)?,
        balances: ProgressiveList::try_from_iter(balances)?,
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        latest_block_hash: pre.latest_block_hash,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits,
        pending_partial_withdrawals,
        pending_consolidations: ProgressiveList::default(),
        proposer_lookahead: pre.proposer_lookahead.clone(),
        builders: ProgressiveList::try_from_iter(builders)?,
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        builder_pending_payments: Vector::new(payments)?,
        builder_pending_withdrawals,
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        payload_expected_withdrawals: pre.payload_expected_withdrawals.clone(),
        ptc_window: Vector::new(
            pre.ptc_window
                .iter()
                .map(|_| FixedVector::default())
                .collect::<Vec<_>>(),
        )?,
        attesting_sets: Vector::new(vec![AttestingSetIzar::default(); 3])?,
        core_entry_balance: 0,
        total_active_balance: Default::default(),
        committee_caches: Default::default(),
        progressive_balances_cache: Default::default(),
        pubkey_cache: Default::default(),
        exit_cache: Default::default(),
        slashings_cache: Default::default(),
        epoch_cache: Default::default(),
    };
    izar_committees::initialize(&clean_pre, &mut post, spec, parameters)?;
    Ok(post)
}

fn migrate_consolidations<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    validators: &[ValidatorIzar],
    legacy: &[bool],
    balances: &mut [u64],
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let mut locked = HashMap::new();
    for withdrawal in pre.pending_partial_withdrawals.iter() {
        let amount: &mut u64 = locked.entry(withdrawal.validator_index).or_default();
        *amount = amount.safe_add(withdrawal.amount)?;
    }
    let mut consolidations: Vec<_> = pre
        .pending_consolidations
        .iter()
        .map(|request| (request.source_index, request.target_index))
        .collect();
    let finalized_slot = pre
        .finalized_checkpoint
        .epoch
        .start_slot(E::slots_per_epoch());
    for registration in pre.validator_pq_registrations.iter() {
        if registration.slot <= finalized_slot
            && registration.validator_index != registration.target_index
        {
            let index = registration.validator_index as usize;
            let source = pre
                .validators
                .get(index)
                .ok_or(Error::UnknownValidator(index))?;
            if source.exit_epoch == spec.far_future_epoch {
                consolidations.push((registration.validator_index, registration.target_index));
            }
        }
    }
    for (source, target) in consolidations {
        let source_index = source as usize;
        let target_index = target as usize;
        let source_validator = validators
            .get(source_index)
            .ok_or(Error::UnknownValidator(source_index))?;
        let target_validator = validators
            .get(target_index)
            .ok_or(Error::UnknownValidator(target_index))?;
        let legacy_target = *legacy
            .get(target_index)
            .ok_or(Error::UnknownValidator(target_index))?;
        if source_validator.activation_epoch > epoch
            || source_validator.slashed
            || target_validator.exit_epoch != spec.far_future_epoch
            || legacy_target
        {
            continue;
        }
        let source_balance = *balances
            .get(source_index)
            .ok_or(Error::BalancesOutOfBounds(source_index))?;
        let target_balance = *balances
            .get(target_index)
            .ok_or(Error::BalancesOutOfBounds(target_index))?;
        let capacity = target_validator
            .max_effective_balance
            .saturating_sub(target_balance);
        let unlocked =
            source_balance.saturating_sub(locked.get(&source).copied().unwrap_or_default());
        let amount = capacity.min(unlocked);
        *balances
            .get_mut(source_index)
            .ok_or(Error::BalancesOutOfBounds(source_index))? = source_balance.safe_sub(amount)?;
        let updated_target = balances
            .get_mut(target_index)
            .ok_or(Error::BalancesOutOfBounds(target_index))?;
        *updated_target = updated_target.safe_add(amount)?;
    }
    Ok(())
}

fn update_effective_balance(
    validator: &mut ValidatorIzar,
    balance: u64,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let increment = spec.effective_balance_increment;
    let hysteresis = increment.safe_div(spec.hysteresis_quotient)?;
    let down = hysteresis.safe_mul(spec.hysteresis_downward_multiplier)?;
    let up = hysteresis.safe_mul(spec.hysteresis_upward_multiplier)?;
    if balance.safe_add(down)? < validator.effective_balance
        || validator.effective_balance.safe_add(up)? < balance
    {
        validator.effective_balance = balance
            .safe_sub(balance.safe_rem(increment)?)?
            .min(validator.max_effective_balance);
    }
    Ok(())
}
