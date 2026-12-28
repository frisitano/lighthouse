use milhouse::ProgressiveList;
use safe_arith::SafeArith;
use types::{
    Address, BeaconState, BeaconStateError, ChainSpec, EthSpec, PendingDepositIzar, ValidatorIzar,
    ValidatorIzarData,
    consts::MAX_EFFECTIVE_BALANCE_IZAR,
    pq_verification::{VrfRoot, XmssPublicKey, legacy_deposit_pubkey, legacy_vrf_root},
};

use super::Error;

/// Apply finalized Izar deposits in queue order, carrying unused churn only if the next entry
/// exceeded it. A top-up whose key is absent cannot allocate a validator.
pub(super) fn process_pending_deposits<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let current_epoch = state.current_epoch();
    let next_epoch = state.next_epoch()?;
    let finalized_slot = state
        .finalized_checkpoint()
        .epoch
        .start_slot(E::slots_per_epoch());
    let mut available = state
        .deposit_balance_to_consume()?
        .safe_add(state.get_activation_exit_churn_limit(spec)?)?;
    let mut consumed = 0;
    let mut postponed = Vec::new();
    let mut churn_limit_reached = false;
    let pending = state.as_izar()?.pending_deposits.clone();
    for deposit in pending.iter().take(E::max_pending_deposits_per_epoch()) {
        if deposit.slot > finalized_slot {
            break;
        }

        let (key, legacy) = deposit_key(deposit)?;
        let index = state.get_izar_validator_index(&key)?;
        if let Some(index) = index {
            let validator = state.get_izar_validator(index)?;
            if validator.withdrawable_epoch < next_epoch {
                state
                    .get_balance_mut(index)?
                    .safe_add_assign(deposit.amount)?;
                consumed.safe_add_assign(1)?;
                continue;
            }
            if validator.exit_epoch < spec.far_future_epoch {
                postponed.push(deposit.clone());
                consumed.safe_add_assign(1)?;
                continue;
            }
        }

        if deposit.amount > available {
            churn_limit_reached = true;
            break;
        }
        available.safe_sub_assign(deposit.amount)?;
        if let Some(index) = index {
            state
                .get_balance_mut(index)?
                .safe_add_assign(deposit.amount)?;
        } else if !deposit.is_credential_top_up
            && deposit.withdrawal_credentials.as_slice().first()
                != Some(&spec.bls_withdrawal_prefix_byte)
        {
            let validator = validator_from_deposit(deposit, key, legacy, current_epoch, spec)?;
            let state = state.as_izar_mut()?;
            state.validators.push(validator)?;
            state.balances.push(deposit.amount)?;
            state
                .previous_epoch_participation
                .push(Default::default())?;
            state.current_epoch_participation.push(Default::default())?;
            state.inactivity_scores.push(0)?;
        }
        consumed.safe_add_assign(1)?;
    }

    let state = state.as_izar_mut()?;
    state.pending_deposits = ProgressiveList::new(
        pending
            .iter_from(consumed)?
            .cloned()
            .chain(postponed)
            .collect(),
    )?;
    state.deposit_balance_to_consume = if churn_limit_reached { available } else { 0 };
    Ok(())
}

fn deposit_key(deposit: &PendingDepositIzar) -> Result<(XmssPublicKey, bool), Error> {
    let raw = deposit.pubkey.as_slice();
    if let Some(key) = raw.strip_prefix(&[0; 8]) {
        let bytes = <[u8; 40]>::try_from(key).map_err(|_| Error::PendingDepositsLogicError)?;
        Ok((XmssPublicKey::from(bytes), false))
    } else {
        let bytes = <&[u8; 48]>::try_from(raw).map_err(|_| Error::PendingDepositsLogicError)?;
        Ok((
            legacy_deposit_pubkey(bytes, deposit.withdrawal_credentials),
            true,
        ))
    }
}

fn validator_from_deposit(
    deposit: &PendingDepositIzar,
    pubkey: XmssPublicKey,
    legacy: bool,
    current_epoch: types::Epoch,
    spec: &ChainSpec,
) -> Result<ValidatorIzar, Error> {
    let credentials = deposit.withdrawal_credentials.as_slice();
    let increment = spec.effective_balance_increment;
    let requested_threshold = if deposit.is_credential_deposit {
        deposit.sweep_threshold
    } else {
        let bytes = credentials
            .get(1..3)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
            .ok_or(Error::PendingDepositsLogicError)?;
        u64::from(u16::from_le_bytes(bytes)).safe_mul(increment)?
    };
    let max_effective_balance = if (spec.min_activation_balance..=MAX_EFFECTIVE_BALANCE_IZAR)
        .contains(&requested_threshold)
        && requested_threshold.safe_rem(increment)? == 0
    {
        requested_threshold
    } else {
        MAX_EFFECTIVE_BALANCE_IZAR
    };
    let address = credentials
        .get(12..)
        .map(Address::from_slice)
        .ok_or(BeaconStateError::IncorrectStateVariant)?;
    let (vrf_root, exit_epoch, withdrawable_epoch) = if legacy {
        let key = <&[u8; 48]>::try_from(deposit.pubkey.as_slice())
            .map_err(|_| Error::PendingDepositsLogicError)?;
        (
            legacy_vrf_root(key),
            current_epoch,
            current_epoch.safe_add(spec.min_validator_withdrawability_delay)?,
        )
    } else {
        let bytes = deposit
            .signature
            .as_slice()
            .first_chunk::<40>()
            .copied()
            .ok_or(Error::PendingDepositsLogicError)?;
        (
            VrfRoot::from(bytes),
            spec.far_future_epoch,
            spec.far_future_epoch,
        )
    };

    Ok(ValidatorIzarData {
        version: 0,
        pubkey,
        vrf_root,
        execution_address: address,
        max_effective_balance,
        effective_balance: deposit
            .amount
            .safe_sub(deposit.amount.safe_rem(increment)?)?
            .min(max_effective_balance),
        slashed: false,
        activation_eligibility_epoch: spec.far_future_epoch,
        activation_epoch: spec.far_future_epoch,
        exit_epoch,
        withdrawable_epoch,
    }
    .into())
}
