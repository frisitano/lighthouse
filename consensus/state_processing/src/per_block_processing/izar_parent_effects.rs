use safe_arith::{SafeArith, SafeArithIter};
use typenum::Unsigned;
use types::{
    Address, BeaconStateError, BeaconStateIzar, BuilderDepositRequest, BuilderExitRequest,
    BuilderIzarData, BuilderPendingWithdrawal, ChainSpec, ConsolidationRequest, Epoch, EthSpec,
    PendingConsolidation, PendingPartialWithdrawal, WithdrawalRequest,
    consts::gloas::PAYLOAD_BUILDER_VERSION,
    execution::{SetSweepThresholdRequest, VoluntaryExitRequest},
    pq_verification::XmssPublicKey,
};

use super::{errors::BlockProcessingError, izar_parent_requests::VerifiedParentRequests};
use crate::upgrade::izar_funding::apply_izar_parent_funding;

/// Apply the effects of a full authenticated parent. The header slot locates payment and
/// availability entries. The child slot timestamps newly queued funding and builder deposits.
pub fn apply_izar_parent_effects<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    verified: &VerifiedParentRequests<E>,
    spec: &ChainSpec,
    max_effective_balance: u64,
) -> Result<(), BlockProcessingError> {
    let (withdrawals, consolidations, builder_deposits, builder_exits) = match verified {
        VerifiedParentRequests::Empty => return Ok(()),
        VerifiedParentRequests::Heze(parent) => (
            &parent.withdrawals,
            &parent.consolidations,
            &parent.builder_deposits,
            &parent.builder_exits,
        ),
        VerifiedParentRequests::Izar(parent) => (
            &parent.withdrawals,
            &parent.consolidations,
            &parent.builder_deposits,
            &parent.builder_exits,
        ),
    };

    let mut post = state.clone();
    let parent_slot = post.latest_block_header.slot;
    let slots_per_epoch = E::slots_per_epoch();
    let epoch = post.slot.epoch(slots_per_epoch);
    let parent_epoch = parent_slot.epoch(slots_per_epoch);
    let payment_offset = parent_slot.as_u64().safe_rem(slots_per_epoch)?;
    let payment_index = if parent_epoch == epoch {
        Some(slots_per_epoch.safe_add(payment_offset)? as usize)
    } else if parent_epoch == epoch.saturating_sub(1_u64) {
        Some(payment_offset as usize)
    } else {
        None
    };
    if let Some(index) = payment_index {
        let payment = post
            .builder_pending_payments
            .get_mut(index)
            .ok_or(BlockProcessingError::BuilderPaymentIndexOutOfBounds(index))?;
        let withdrawal = std::mem::take(payment).withdrawal;
        if withdrawal.amount > 0 {
            post.builder_pending_withdrawals
                .push(withdrawal)
                .map_err(BeaconStateError::from)?;
        }
    } else if post.latest_execution_payload_bid.value > 0 {
        let bid = &post.latest_execution_payload_bid;
        post.builder_pending_withdrawals
            .push(BuilderPendingWithdrawal {
                fee_recipient: bid.fee_recipient,
                amount: bid.value,
                builder_index: bid.builder_index,
            })
            .map_err(BeaconStateError::from)?;
    }

    // The full Heze commitment has been verified. Its original deposits and both PQ
    // registration lists are retired at the Izar application boundary.
    for request in withdrawals.iter() {
        process_withdrawal(&mut post, request, epoch, spec)?;
    }
    for request in consolidations.iter() {
        process_consolidation(&mut post, request, epoch, spec)?;
    }
    for request in builder_deposits.iter() {
        process_builder_deposit(&mut post, request, epoch, spec)?;
    }
    for request in builder_exits.iter() {
        process_builder_exit(&mut post, request, epoch, spec)?;
    }
    if let VerifiedParentRequests::Izar(parent) = verified {
        for request in parent.voluntary_exits.iter() {
            process_voluntary_exit(&mut post, request, epoch, spec)?;
        }
        for request in parent.sweep_thresholds.iter() {
            process_sweep_threshold(&mut post, request, max_effective_balance, spec)?;
        }
        apply_izar_parent_funding(&mut post, parent)?;
    }
    let availability_index = parent_slot
        .as_u64()
        .safe_rem(E::SlotsPerHistoricalRoot::to_u64())?;
    post.execution_payload_availability
        .set(availability_index as usize, true)
        .map_err(BlockProcessingError::BitfieldError)?;
    post.latest_block_hash = post.latest_execution_payload_bid.block_hash;
    post.validators
        .apply_updates()
        .map_err(BeaconStateError::from)?;
    post.builders
        .apply_updates()
        .map_err(BeaconStateError::from)?;
    post.pending_partial_withdrawals
        .apply_updates()
        .map_err(BeaconStateError::from)?;
    post.pending_consolidations
        .apply_updates()
        .map_err(BeaconStateError::from)?;
    post.builder_pending_payments
        .apply_updates()
        .map_err(BeaconStateError::from)?;
    post.builder_pending_withdrawals
        .apply_updates()
        .map_err(BeaconStateError::from)?;
    *state = post;
    Ok(())
}

fn parse_key(bytes: [u8; 48]) -> Option<XmssPublicKey> {
    let (prefix, key) = bytes.split_last_chunk::<40>()?;
    prefix
        .iter()
        .all(|byte| *byte == 0)
        .then_some(XmssPublicKey::from(*key))
}

fn validator_index<E: EthSpec>(state: &BeaconStateIzar<E>, key: XmssPublicKey) -> Option<usize> {
    state
        .validators
        .iter()
        .position(|validator| validator.pubkey == key)
}

fn can_exit<E: EthSpec>(
    state: &BeaconStateIzar<E>,
    index: usize,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<bool, BeaconStateError> {
    let validator = state
        .validators
        .get(index)
        .ok_or(BeaconStateError::UnknownValidator(index))?;
    Ok(validator.activation_epoch <= epoch
        && validator.exit_epoch == spec.far_future_epoch
        && epoch
            >= validator
                .activation_epoch
                .safe_add(spec.shard_committee_period)?)
}

fn pending_withdrawal<E: EthSpec>(
    state: &BeaconStateIzar<E>,
    index: usize,
) -> Result<u64, BeaconStateError> {
    Ok(state
        .pending_partial_withdrawals
        .iter()
        .filter(|request| request.validator_index == index as u64)
        .map(|request| request.amount)
        .safe_sum()?)
}

fn available_churn<E: EthSpec>(
    state: &BeaconStateIzar<E>,
    epoch: Epoch,
    spec: &ChainSpec,
    consolidation: bool,
) -> Result<u64, BeaconStateError> {
    let set_index = epoch.as_usize().safe_rem(state.attesting_sets.len())?;
    let attesting_set = state
        .attesting_sets
        .get(set_index)
        .filter(|set| set.epoch == epoch)
        .ok_or(BeaconStateError::IncorrectStateVariant)?;
    let active_balance = attesting_set
        .core
        .iter()
        .chain(attesting_set.orbit.iter())
        .try_fold(0_u64, |balance, index| {
            let index = *index as usize;
            let validator = state
                .validators
                .get(index)
                .ok_or(BeaconStateError::UnknownValidator(index))?;
            Ok::<_, BeaconStateError>(balance.safe_add(validator.effective_balance)?)
        })?
        .max(spec.effective_balance_increment);
    let churn = if consolidation {
        active_balance.safe_div(spec.consolidation_churn_limit_quotient)?
    } else {
        active_balance
            .safe_div(spec.churn_limit_quotient_gloas)?
            .max(spec.min_per_epoch_churn_limit_electra)
    };
    Ok(churn.safe_sub(churn.safe_rem(spec.effective_balance_increment)?)?)
}

fn consume_churn(
    earliest_epoch: &mut Epoch,
    balance_remaining: &mut u64,
    epoch: Epoch,
    amount: u64,
    limit: u64,
    spec: &ChainSpec,
) -> Result<Epoch, BeaconStateError> {
    let minimum = epoch.safe_add(1)?.safe_add(spec.max_seed_lookahead)?;
    if *earliest_epoch < minimum {
        *earliest_epoch = minimum;
        *balance_remaining = limit;
    }
    if amount > *balance_remaining {
        let epochs = amount
            .safe_sub(*balance_remaining)?
            .safe_sub(1)?
            .safe_div(limit)?
            .safe_add(1)?;
        *earliest_epoch = earliest_epoch.safe_add(epochs)?;
        *balance_remaining = balance_remaining.safe_add(epochs.safe_mul(limit)?)?;
    }
    *balance_remaining = balance_remaining.safe_sub(amount)?;
    Ok(*earliest_epoch)
}

fn initiate_exit<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    index: usize,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let balance = state
        .validators
        .get(index)
        .ok_or(BeaconStateError::UnknownValidator(index))?
        .effective_balance;
    let limit = available_churn(state, epoch, spec, false)?;
    let exit = consume_churn(
        &mut state.earliest_exit_epoch,
        &mut state.exit_balance_to_consume,
        epoch,
        balance,
        limit,
        spec,
    )?;
    let validator = state
        .validators
        .get_mut(index)
        .ok_or(BeaconStateError::UnknownValidator(index))?;
    validator.exit_epoch = exit;
    validator.withdrawable_epoch = exit.safe_add(spec.min_validator_withdrawability_delay)?;
    Ok(())
}

fn process_withdrawal<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    request: &WithdrawalRequest,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let Some(index) =
        parse_key(request.validator_pubkey.serialize()).and_then(|key| validator_index(state, key))
    else {
        return Ok(());
    };
    let validator = state
        .validators
        .get(index)
        .ok_or(BeaconStateError::UnknownValidator(index))?;
    if validator.execution_address != request.source_address
        || !can_exit(state, index, epoch, spec)?
    {
        return Ok(());
    }
    let pending = pending_withdrawal(state, index)?;
    if request.amount == 0 {
        if pending == 0 {
            initiate_exit(state, index, epoch, spec)?;
        }
        return Ok(());
    }
    if state.pending_partial_withdrawals.len() >= E::PendingPartialWithdrawalsLimit::to_usize()
        || validator.effective_balance < spec.min_activation_balance
    {
        return Ok(());
    }
    let balance = *state
        .balances
        .get(index)
        .ok_or(BeaconStateError::BalancesOutOfBounds(index))?;
    let available = balance.saturating_sub(spec.min_activation_balance.safe_add(pending)?);
    let amount = available.min(request.amount);
    if amount > 0 {
        let limit = available_churn(state, epoch, spec, false)?;
        let exit = consume_churn(
            &mut state.earliest_exit_epoch,
            &mut state.exit_balance_to_consume,
            epoch,
            amount,
            limit,
            spec,
        )?;
        state
            .pending_partial_withdrawals
            .push(PendingPartialWithdrawal {
                validator_index: index as u64,
                amount,
                withdrawable_epoch: exit.safe_add(spec.min_validator_withdrawability_delay)?,
            })?;
    }
    Ok(())
}

fn process_consolidation<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    request: &ConsolidationRequest,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let Some(source) =
        parse_key(request.source_pubkey.serialize()).and_then(|key| validator_index(state, key))
    else {
        return Ok(());
    };
    let Some(target) =
        parse_key(request.target_pubkey.serialize()).and_then(|key| validator_index(state, key))
    else {
        return Ok(());
    };
    if source == target
        || state.pending_consolidations.len() >= E::PendingConsolidationsLimit::to_usize()
    {
        return Ok(());
    }
    let source_validator = state
        .validators
        .get(source)
        .ok_or(BeaconStateError::UnknownValidator(source))?;
    let target_validator = state
        .validators
        .get(target)
        .ok_or(BeaconStateError::UnknownValidator(target))?;
    if source_validator.execution_address != request.source_address
        || !can_exit(state, source, epoch, spec)?
        || target_validator.activation_epoch > epoch
        || target_validator.exit_epoch != spec.far_future_epoch
        || pending_withdrawal(state, source)? != 0
    {
        return Ok(());
    }
    let source_balance = *state
        .balances
        .get(source)
        .ok_or(BeaconStateError::BalancesOutOfBounds(source))?;
    let target_balance = *state
        .balances
        .get(target)
        .ok_or(BeaconStateError::BalancesOutOfBounds(target))?;
    let limit = available_churn(state, epoch, spec, true)?;
    if limit <= spec.min_activation_balance
        || source_balance.safe_add(target_balance)?
            > target_validator
                .max_effective_balance
                .safe_add(spec.effective_balance_increment)?
    {
        return Ok(());
    }
    let exit = consume_churn(
        &mut state.earliest_consolidation_epoch,
        &mut state.consolidation_balance_to_consume,
        epoch,
        source_validator.effective_balance,
        limit,
        spec,
    )?;
    let validator = state
        .validators
        .get_mut(source)
        .ok_or(BeaconStateError::UnknownValidator(source))?;
    validator.exit_epoch = exit;
    validator.withdrawable_epoch = exit.safe_add(spec.min_validator_withdrawability_delay)?;
    state.pending_consolidations.push(PendingConsolidation {
        source_index: source as u64,
        target_index: target as u64,
    })?;
    Ok(())
}

fn process_builder_deposit<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    request: &BuilderDepositRequest,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    if request.withdrawal_credentials.as_slice().first()
        != Some(&spec.builder_withdrawal_prefix_byte)
    {
        return Ok(());
    }
    let wire_pubkey = request.pubkey.serialize();
    let tagged = parse_key(wire_pubkey);
    let key = tagged.unwrap_or_else(|| {
        types::pq_verification::legacy_deposit_pubkey(&wire_pubkey, request.withdrawal_credentials)
    });
    let address = Address::from_word(request.withdrawal_credentials);
    if let Some(index) = state
        .builders
        .iter()
        .position(|builder| builder.pubkey == key)
    {
        let builder = state
            .builders
            .get_mut(index)
            .ok_or(BeaconStateError::UnknownBuilder(index as u64))?;
        if tagged.is_none() && builder.execution_address != address {
            return Ok(());
        }
        if builder.withdrawable_epoch != spec.far_future_epoch && builder.balance == 0 {
            builder.withdrawable_epoch = epoch.safe_add(spec.min_builder_withdrawability_delay)?;
        }
        builder.balance.safe_add_assign(request.amount)?;
    } else {
        let builder = BuilderIzarData {
            pubkey: key,
            version: PAYLOAD_BUILDER_VERSION,
            execution_address: address,
            balance: request.amount,
            deposit_epoch: epoch,
            withdrawable_epoch: if tagged.is_some() {
                spec.far_future_epoch
            } else {
                epoch.safe_add(spec.min_builder_withdrawability_delay)?
            },
        }
        .into();
        if let Some(index) = state
            .builders
            .iter()
            .position(|builder| builder.withdrawable_epoch <= epoch && builder.balance == 0)
        {
            *state
                .builders
                .get_mut(index)
                .ok_or(BeaconStateError::UnknownBuilder(index as u64))? = builder;
        } else {
            state.builders.push(builder)?;
        }
    }
    Ok(())
}

fn process_builder_exit<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    request: &BuilderExitRequest,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let Some(key) = parse_key(request.pubkey.serialize()) else {
        return Ok(());
    };
    let Some(index) = state
        .builders
        .iter()
        .position(|builder| builder.pubkey == key)
    else {
        return Ok(());
    };
    let builder = state
        .builders
        .get(index)
        .ok_or(BeaconStateError::UnknownBuilder(index as u64))?;
    if builder.deposit_epoch >= state.finalized_checkpoint.epoch
        || builder.withdrawable_epoch != spec.far_future_epoch
        || builder.execution_address != request.source_address
    {
        return Ok(());
    }
    let pending = state
        .builder_pending_payments
        .iter()
        .map(|payment| &payment.withdrawal)
        .chain(state.builder_pending_withdrawals.iter())
        .any(|withdrawal| withdrawal.builder_index == index as u64 && withdrawal.amount > 0);
    if !pending {
        state
            .builders
            .get_mut(index)
            .ok_or(BeaconStateError::UnknownBuilder(index as u64))?
            .withdrawable_epoch = epoch.safe_add(spec.min_builder_withdrawability_delay)?;
    }
    Ok(())
}

fn process_voluntary_exit<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    request: &VoluntaryExitRequest,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    if let Some(index) = validator_index(state, request.pubkey)
        && can_exit(state, index, epoch, spec)?
        && pending_withdrawal(state, index)? == 0
    {
        initiate_exit(state, index, epoch, spec)?;
    }
    Ok(())
}

fn process_sweep_threshold<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    request: &SetSweepThresholdRequest,
    maximum: u64,
    spec: &ChainSpec,
) -> Result<(), BeaconStateError> {
    let Some(index) = validator_index(state, request.validator_pubkey) else {
        return Ok(());
    };
    let balance = *state
        .balances
        .get(index)
        .ok_or(BeaconStateError::BalancesOutOfBounds(index))?;
    let validator = state
        .validators
        .get_mut(index)
        .ok_or(BeaconStateError::UnknownValidator(index))?;
    if validator.execution_address == request.source_address
        && validator.exit_epoch == spec.far_future_epoch
        && request.threshold >= balance
        && (spec.min_activation_balance..=maximum).contains(&request.threshold)
        && request
            .threshold
            .safe_rem(spec.effective_balance_increment)?
            == 0
    {
        validator.max_effective_balance = request.threshold;
    }
    Ok(())
}

#[cfg(all(test, not(feature = "fake_crypto")))]
mod tests {
    use super::*;
    use crate::{
        per_block_processing::izar_parent_requests::verify_izar_parent_requests,
        upgrade::izar::{IzarUpgradeParameters, upgrade_heze_state},
    };
    use beacon_chain::test_utils::InteropGenesisBuilder;
    use bls::{Keypair, PublicKeyBytes, SecretKey, SignatureBytes};
    use tree_hash::TreeHash;
    use types::{
        BuilderPendingPayment, DepositRequest, ExecutionBlockHash, ForkName, Hash256,
        MinimalEthSpec, PendingDeposit, Slot, ValidatorPqRegistration,
        core::{Bytes40, Bytes80},
        execution::{ExecutionRequestsHeze, ParentExecutionRequests},
        pq_registration::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest},
    };

    #[test]
    fn izar_retires_all_three_heze_lists_after_authenticating_full_parent() {
        type E = MinimalEthSpec;

        let spec = ForkName::Heze.make_genesis_spec(E::default_spec());
        let keypairs = (1..=64)
            .map(|seed| {
                let secret = SecretKey::deserialize(&[seed; 32]).unwrap();
                Keypair::from_components(secret.public_key(), secret)
            })
            .collect::<Vec<_>>();
        let validator_key = keypairs[0].pk.compress();
        let mut heze = InteropGenesisBuilder::<E>::new()
            .build_genesis_state(&keypairs, 0, Hash256::ZERO, &spec)
            .unwrap();
        let fork_epoch = Epoch::new(2);
        let fork_slot = fork_epoch.start_slot(E::slots_per_epoch());
        let pre = heze.as_heze_mut().unwrap();
        pre.slot = fork_slot;
        for index in 0..keypairs.len() {
            pre.validator_pq_registrations
                .push(ValidatorPqRegistration {
                    validator_index: index as u64,
                    pq_data: Bytes80::repeat_byte(u8::try_from(index + 1).unwrap()),
                    target_index: index as u64,
                    sweep_threshold: 32,
                    slot: Slot::new(0),
                })
                .unwrap();
        }
        pre.pending_deposits
            .push(PendingDeposit {
                pubkey: validator_key,
                withdrawal_credentials: Hash256::ZERO,
                amount: 11,
                signature: SignatureBytes::empty(),
                slot: Slot::new(1),
            })
            .unwrap();

        let parameters = IzarUpgradeParameters {
            fork_epoch,
            fork_version: [9, 0, 0, 0],
            max_effective_balance: 8_192_000_000_000,
            unregistered_withdrawability_delay: Epoch::new(16_384),
            core_size: keypairs.len(),
            orbit_size: 0,
        };
        let pre = upgrade_heze_state(&heze, &spec, &parameters).unwrap();
        assert_eq!(pre.pending_deposits.len(), 1);

        let tagged_key = |byte| {
            let mut bytes = [0; 48];
            bytes[8..].fill(byte);
            PublicKeyBytes::deserialize(&bytes).unwrap()
        };
        let mut requests = ExecutionRequestsHeze::<E>::default();
        for (index, pubkey) in [validator_key, tagged_key(0x32)].into_iter().enumerate() {
            requests
                .deposits
                .push(DepositRequest {
                    pubkey,
                    withdrawal_credentials: Hash256::ZERO,
                    amount: 12,
                    signature: SignatureBytes::empty(),
                    index: index as u64,
                })
                .unwrap();
        }
        requests
            .validator_pq_registrations
            .push(ValidatorPqRegistrationRequest {
                source_address: Address::ZERO,
                validator_pubkey: validator_key,
                pq_data: Bytes80::repeat_byte(0x33),
                sweep_threshold: 32,
            })
            .unwrap();
        requests
            .builder_pq_registrations
            .push(BuilderPqRegistrationRequest {
                source_address: Address::ZERO,
                builder_pubkey: tagged_key(0x34),
                pq_data: Bytes40::repeat_byte(0x35),
            })
            .unwrap();
        let mut builder_credentials = Hash256::ZERO;
        builder_credentials.as_mut_slice()[0] = spec.builder_withdrawal_prefix_byte;
        requests
            .builder_deposits
            .push(BuilderDepositRequest {
                pubkey: tagged_key(0x34),
                withdrawal_credentials: builder_credentials,
                amount: 13,
                signature: SignatureBytes::empty(),
            })
            .unwrap();
        let original_root = requests.tree_hash_root();
        let carriage = ParentExecutionRequests::from(requests);

        for parent_slot in [fork_slot - 1, fork_slot - 2] {
            let mut state = pre.clone();
            state.latest_block_header.slot = parent_slot;
            state.latest_execution_payload_bid.slot = parent_slot;
            state.latest_execution_payload_bid.block_hash =
                ExecutionBlockHash::from_root(Hash256::repeat_byte(0x36));
            state.latest_execution_payload_bid.execution_requests_root = original_root;
            let bid = state.latest_execution_payload_bid.clone();
            let parent_hash = bid.block_hash;
            let payment_index = (parent_slot.as_u64() % E::slots_per_epoch()) as usize;
            let availability_index =
                (parent_slot.as_u64() % <E as EthSpec>::SlotsPerHistoricalRoot::to_u64()) as usize;
            let payment = BuilderPendingWithdrawal {
                amount: 14,
                ..BuilderPendingWithdrawal::default()
            };
            state
                .builder_pending_payments
                .get_mut(payment_index)
                .unwrap()
                .withdrawal = payment.clone();
            state.builder_pending_payments.apply_updates().unwrap();
            state
                .execution_payload_availability
                .set(availability_index, false)
                .unwrap();

            let mut missing_deposits = carriage.clone();
            missing_deposits.deposits = Default::default();
            let mut missing_validator_pq = carriage.clone();
            missing_validator_pq.validator_pq_registrations = Default::default();
            let mut missing_builder_pq = carriage.clone();
            missing_builder_pq.builder_pq_registrations = Default::default();
            for incomplete in [missing_deposits, missing_validator_pq, missing_builder_pq] {
                assert!(matches!(
                    verify_izar_parent_requests(&bid, parent_hash, &incomplete, fork_slot),
                    Err(BlockProcessingError::ExecutionRequestsRootMismatch { .. })
                ));
            }

            let empty_hash = ExecutionBlockHash::default();
            assert!(matches!(
                verify_izar_parent_requests(&bid, empty_hash, &carriage, fork_slot),
                Err(BlockProcessingError::NonEmptyParentExecutionRequests)
            ));
            let empty = verify_izar_parent_requests(
                &bid,
                empty_hash,
                &ParentExecutionRequests::default(),
                fork_slot,
            )
            .unwrap();
            let mut after_empty = state.clone();
            apply_izar_parent_effects(
                &mut after_empty,
                &empty,
                &spec,
                parameters.max_effective_balance,
            )
            .unwrap();
            assert_eq!(after_empty.tree_hash_root(), state.tree_hash_root());

            let full =
                verify_izar_parent_requests(&bid, parent_hash, &carriage, fork_slot).unwrap();
            assert!(matches!(&full, VerifiedParentRequests::Heze(parent)
                if parent.tree_hash_root() == original_root));
            let mut after_full = state.clone();
            apply_izar_parent_effects(
                &mut after_full,
                &full,
                &spec,
                parameters.max_effective_balance,
            )
            .unwrap();
            assert_eq!(after_full.pending_deposits, state.pending_deposits);
            assert_eq!(after_full.validators, state.validators);
            assert_eq!(after_full.builders.len(), 1);
            let builder = after_full.builders.get(0).unwrap();
            assert_eq!(builder.pubkey, XmssPublicKey::from([0x34; 40]));
            assert_eq!(builder.balance, 13);
            assert_eq!(
                after_full.builder_pending_withdrawals.get(0),
                Some(&payment)
            );
            assert_eq!(
                after_full.builder_pending_payments.get(payment_index),
                Some(&BuilderPendingPayment::default()),
            );
            assert!(
                after_full
                    .execution_payload_availability
                    .get(availability_index)
                    .unwrap()
            );
            assert_eq!(after_full.latest_block_hash, parent_hash);
        }
    }
}
