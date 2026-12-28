use crate::per_epoch_processing::Error;
use crate::per_epoch_processing::{
    JustificationAndFinalizationState, weigh_justification_and_finalization,
};
use safe_arith::SafeArith;
use types::{
    BeaconState, BeaconStateError, ChainSpec, Epoch, EthSpec,
    consts::altair::TIMELY_TARGET_FLAG_INDEX,
};

/// Process justification and finalization using the progressive balances cache.
pub fn process_justification_and_finalization<E: EthSpec>(
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<JustificationAndFinalizationState<E>, Error> {
    let justification_and_finalization_state = JustificationAndFinalizationState::new(state);
    if state.current_epoch() <= E::genesis_epoch().safe_add(1)? {
        return Ok(justification_and_finalization_state);
    }

    if state.fork_name_unchecked().izar_enabled() {
        let current_epoch = state.current_epoch();
        let increment = spec.effective_balance_increment;
        let mut core_balance = 0_u64;
        for &index in state.get_izar_attesting_set(current_epoch)?.core.iter() {
            core_balance
                .safe_add_assign(state.get_izar_validator(index as usize)?.effective_balance)?;
        }
        return weigh_justification_and_finalization(
            justification_and_finalization_state,
            core_balance.max(increment),
            core_target_balance(state, state.previous_epoch(), increment)?,
            core_target_balance(state, current_epoch, increment)?,
        );
    }

    // Load cached balances
    let progressive_balances_cache = state.progressive_balances_cache();
    let previous_target_balance =
        progressive_balances_cache.previous_epoch_target_attesting_balance()?;
    let current_target_balance =
        progressive_balances_cache.current_epoch_target_attesting_balance()?;
    let total_active_balance = state.get_total_active_balance()?;

    weigh_justification_and_finalization(
        justification_and_finalization_state,
        total_active_balance,
        previous_target_balance,
        current_target_balance,
    )
}

fn core_target_balance<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    increment: u64,
) -> Result<u64, Error> {
    let flags = if epoch == state.current_epoch() {
        state.current_epoch_participation()?
    } else {
        state.previous_epoch_participation()?
    };
    let mut balance = 0_u64;
    for &index in state.get_izar_attesting_set(epoch)?.core.iter() {
        let index = index as usize;
        let validator = state.get_izar_validator(index)?;
        if !validator.slashed
            && flags
                .get(index)
                .ok_or(BeaconStateError::ParticipationOutOfBounds(index))?
                .has_flag(TIMELY_TARGET_FLAG_INDEX)?
        {
            balance.safe_add_assign(validator.effective_balance)?;
        }
    }
    Ok(balance.max(increment))
}
