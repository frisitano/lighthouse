use ethereum_hashing::hash;
use milhouse::Vector;
use safe_arith::SafeArith;
use ssz_types::{FixedVector, ProgressiveVariableList};
use std::{cmp::Reverse, collections::HashSet};
use swap_or_not_shuffle::compute_shuffled_index;
use typenum::Unsigned;
use types::{
    AttestingSetIzar, BeaconState, BeaconStateError as Error, BeaconStateIzar, ChainSpec, Domain,
    Epoch, EthSpec, Hash256, ValidatorIzar,
};

use super::izar::IzarUpgradeParameters;

pub(super) fn initialize<E: EthSpec>(
    pre: &BeaconState<E>,
    post: &mut BeaconStateIzar<E>,
    spec: &ChainSpec,
    parameters: &IzarUpgradeParameters,
) -> Result<(), Error> {
    let epoch = post.slot.epoch(E::slots_per_epoch());
    let next_epoch = epoch.safe_add(1)?;
    let mut ranked = Vec::new();
    let seed = orbit_seed(pre, epoch, spec)?;
    for (index, validator) in post.validators.iter().enumerate() {
        if is_candidate(validator, epoch) && validator.exit_epoch == spec.far_future_epoch {
            let digest = hash_with_counter(seed, index as u64);
            let rank = u64::from_le_bytes(
                *digest
                    .as_slice()
                    .first_chunk()
                    .ok_or(Error::IncorrectStateVariant)?,
            );
            ranked.push((Reverse(validator.effective_balance), rank, index as u64));
        }
    }
    ranked.sort_unstable();
    let core: Vec<_> = ranked
        .into_iter()
        .take(parameters.core_size)
        .map(|(_, _, index)| index)
        .collect();

    let mut sets = vec![AttestingSetIzar::default(); 3];
    if epoch > E::genesis_epoch() {
        let previous = epoch.safe_sub(1)?;
        sets.get_mut(previous.as_usize().safe_rem(3)?)
            .ok_or(Error::InsufficientCommittees)?
            .epoch = previous;
    }

    let mut proposer_lookahead = Vec::new();
    let mut ptc_window = Vec::new();
    for previous_ptc in pre
        .as_heze()?
        .ptc_window
        .iter()
        .take(E::slots_per_epoch() as usize)
    {
        ptc_window.push(FixedVector::new(
            previous_ptc
                .iter()
                .copied()
                .take(E::PtcSizeIzar::to_usize())
                .collect(),
        )?);
    }

    for attesting_epoch in [epoch, next_epoch] {
        let candidates = attesting_candidates(post, attesting_epoch);
        let set = compute_attesting_set(
            pre,
            attesting_epoch,
            &core,
            &candidates,
            parameters.orbit_size,
            spec,
        )?;
        let (proposers, ptcs) = compute_epoch_lookahead(
            pre,
            post,
            &set,
            &candidates,
            spec,
            parameters.max_effective_balance,
        )?;
        proposer_lookahead.extend(proposers);
        ptc_window.extend(ptcs);
        *sets
            .get_mut(attesting_epoch.as_usize().safe_rem(3)?)
            .ok_or(Error::InsufficientCommittees)? = set;
    }
    post.attesting_sets = Vector::new(sets)?;
    post.proposer_lookahead = Vector::new(proposer_lookahead)?;
    post.ptc_window = Vector::new(ptc_window)?;
    Ok(())
}

/// Rotate the native lookahead after epoch balance and RANDAO updates.
pub(crate) fn advance<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let epoch = state
        .current_epoch()
        .safe_add(spec.min_seed_lookahead)?
        .safe_add(1)?;
    let prior = state.get_izar_attesting_set(epoch.safe_sub(1)?)?;
    let mut core = Vec::new();
    for &index in prior.core.iter() {
        if state
            .get_izar_validator(index as usize)?
            .is_active_at(epoch)
        {
            core.push(index);
        }
    }
    let candidates = attesting_candidates(state.as_izar()?, epoch);
    let mut carried = state.as_izar()?.core_entry_balance;
    if core.is_empty() || !state.is_in_inactivity_leak(state.previous_epoch(), spec)? {
        let seed = orbit_seed(state, epoch, spec)?;
        let members: HashSet<_> = core.iter().copied().collect();
        let rank = |index| -> Result<_, Error> {
            let validator = state.get_izar_validator(index as usize)?;
            let digest = hash_with_counter(seed, index);
            let tie_break = u64::from_le_bytes(
                *digest
                    .as_slice()
                    .first_chunk()
                    .ok_or(Error::IncorrectStateVariant)?,
            );
            Ok((Reverse(validator.effective_balance), tie_break, index))
        };
        let mut staying = core
            .iter()
            .copied()
            .map(rank)
            .collect::<Result<Vec<_>, _>>()?;
        staying.sort_unstable();
        let mut target = staying.clone();
        for &index in &candidates {
            let validator = state.get_izar_validator(index as usize)?;
            if !members.contains(&index) && validator.exit_epoch == spec.far_future_epoch {
                target.push(rank(index)?);
            }
        }
        target.sort_unstable();
        let core_size = spec.core_size as usize;
        target.truncate(core_size);

        let total_attesting_balance = state.compute_total_active_balance_slow(spec)?;
        let limit = total_attesting_balance
            .safe_div(spec.churn_limit_quotient_gloas)?
            .max(spec.min_per_epoch_churn_limit_electra);
        let limit = limit.safe_sub(limit.safe_rem(spec.effective_balance_increment)?)?;
        let mut budget = carried.safe_add(limit)?;
        let mut entrants = Vec::new();
        carried = 0;
        for candidate in target
            .into_iter()
            .filter(|(_, _, index)| !members.contains(index))
        {
            let mut cost = candidate.0.0;
            let displaces = staying.len().safe_add(entrants.len())? >= core_size;
            if displaces {
                let (balance, _, _) = staying.last().ok_or(Error::InsufficientValidators)?;
                cost.safe_add_assign(balance.0.safe_mul(2)?)?;
            }
            if cost > budget {
                carried = budget;
                break;
            }
            if displaces && staying.pop().is_none() {
                return Err(Error::InsufficientValidators);
            }
            budget.safe_sub_assign(cost)?;
            entrants.push(candidate);
        }
        staying.extend(entrants);
        staying.sort_unstable();
        core = staying.into_iter().map(|(_, _, index)| index).collect();
    }

    let set = compute_attesting_set(
        state,
        epoch,
        &core,
        &candidates,
        spec.orbit_size as usize,
        spec,
    )?;
    let (proposers, ptcs) = compute_epoch_lookahead(
        state,
        state.as_izar()?,
        &set,
        &candidates,
        spec,
        types::consts::MAX_EFFECTIVE_BALANCE_IZAR,
    )?;
    let post = state.as_izar_mut()?;
    let window_offset = E::slots_per_epoch() as usize;
    let lookahead = post
        .proposer_lookahead
        .iter_from(window_offset)?
        .copied()
        .chain(proposers)
        .collect();
    let ptc_window = post
        .ptc_window
        .iter_from(window_offset)?
        .cloned()
        .chain(ptcs)
        .collect();
    let set_index = epoch.as_usize().safe_rem(post.attesting_sets.len())?;
    *post
        .attesting_sets
        .get_mut(set_index)
        .ok_or(Error::InsufficientCommittees)? = set;
    post.core_entry_balance = carried;
    post.proposer_lookahead = Vector::new(lookahead)?;
    post.ptc_window = Vector::new(ptc_window)?;
    Ok(())
}

fn attesting_candidates<E: EthSpec>(state: &BeaconStateIzar<E>, epoch: Epoch) -> Vec<u64> {
    state
        .validators
        .iter()
        .enumerate()
        .filter(|(_, validator)| is_candidate(validator, epoch))
        .map(|(index, _)| index as u64)
        .collect()
}

fn compute_attesting_set<E: EthSpec>(
    state: &BeaconState<E>,
    epoch: Epoch,
    core: &[u64],
    candidates: &[u64],
    orbit_size: usize,
    spec: &ChainSpec,
) -> Result<AttestingSetIzar, Error> {
    let core_keys: HashSet<_> = core.iter().copied().collect();
    let orbit_candidates: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|index| !core_keys.contains(index))
        .collect();
    let seed = orbit_seed(state, epoch, spec)?;
    let mut orbit = Vec::new();
    for index in 0..orbit_size.min(orbit_candidates.len()) {
        orbit.push(shuffled_candidate(&orbit_candidates, index, seed, spec)?);
    }
    orbit.sort_unstable();
    Ok(AttestingSetIzar {
        epoch,
        core: ProgressiveVariableList::new(core.to_vec())?,
        orbit: ProgressiveVariableList::new(orbit)?,
        orbit_candidate_count: orbit_candidates.len() as u64,
    })
}

type EpochLookahead<E> = (Vec<u64>, Vec<FixedVector<u64, <E as EthSpec>::PtcSizeIzar>>);

fn compute_epoch_lookahead<E: EthSpec>(
    seed_state: &BeaconState<E>,
    registry_state: &BeaconStateIzar<E>,
    set: &AttestingSetIzar,
    candidates: &[u64],
    spec: &ChainSpec,
    max_effective_balance: u64,
) -> Result<EpochLookahead<E>, Error> {
    let epoch = set.epoch;
    let mut committee_candidates: Vec<_> =
        set.core.iter().chain(set.orbit.iter()).copied().collect();
    committee_candidates.sort_unstable();
    let proposer_seed = seed_state.get_seed(epoch, Domain::BeaconProposer, spec)?;
    let ptc_seed = seed_state.get_seed(epoch, Domain::PTCAttester, spec)?;
    let committee_seed = seed_state.get_seed(epoch, Domain::BeaconAttester, spec)?;
    let committee_count = E::get_committee_count_per_slot(committee_candidates.len(), spec)?;
    let slots_per_epoch = E::slots_per_epoch() as usize;
    let total_committees = committee_count.safe_mul(slots_per_epoch)?;
    let mut lookahead = Vec::with_capacity(slots_per_epoch);
    let mut ptc_window = Vec::with_capacity(slots_per_epoch);
    for slot_offset in 0..slots_per_epoch {
        let slot = epoch
            .start_slot(E::slots_per_epoch())
            .safe_add(slot_offset as u64)?;
        lookahead.extend(weighted_candidates(
            registry_state,
            candidates,
            hash_with_counter(proposer_seed, slot.as_u64()),
            1,
            true,
            spec,
            max_effective_balance,
        )?);

        let first_committee = slot_offset.safe_mul(committee_count)?;
        let next_slot_committee = first_committee.safe_add(committee_count)?;
        let first = committee_candidates
            .len()
            .safe_mul(first_committee)?
            .safe_div(total_committees)?;
        let end = committee_candidates
            .len()
            .safe_mul(next_slot_committee)?
            .safe_div(total_committees)?;
        let indices = (first..end)
            .map(|index| shuffled_candidate(&committee_candidates, index, committee_seed, spec))
            .collect::<Result<Vec<_>, _>>()?;
        let committee = weighted_candidates(
            registry_state,
            &indices,
            hash_with_counter(ptc_seed, slot.as_u64()),
            E::PtcSizeIzar::to_usize(),
            false,
            spec,
            max_effective_balance,
        )?;
        ptc_window.push(FixedVector::new(committee)?);
    }
    Ok((lookahead, ptc_window))
}

fn is_candidate(validator: &ValidatorIzar, epoch: Epoch) -> bool {
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch && !validator.slashed
}

fn shuffled_candidate(
    candidates: &[u64],
    index: usize,
    seed: Hash256,
    spec: &ChainSpec,
) -> Result<u64, Error> {
    let shuffled = compute_shuffled_index(
        index,
        candidates.len(),
        seed.as_slice(),
        spec.shuffle_round_count,
    )
    .ok_or(Error::InsufficientValidators)?;
    candidates
        .get(shuffled)
        .copied()
        .ok_or(Error::InsufficientValidators)
}

fn orbit_seed<E: EthSpec>(
    pre: &BeaconState<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<Hash256, Error> {
    const DOMAIN_ORBIT: [u8; 4] = [0x12, 0, 0, 0];
    let mixes = pre.randao_mixes();
    let index = epoch
        .as_u64()
        .safe_add(mixes.len() as u64)?
        .safe_sub(spec.min_seed_lookahead.as_u64())?
        .safe_sub(1)?
        .safe_rem(mixes.len() as u64)? as usize;
    let mix = mixes
        .get(index)
        .ok_or(Error::RandaoMixesOutOfBounds(index))?;
    let input = [
        DOMAIN_ORBIT.as_slice(),
        &epoch.as_u64().to_le_bytes(),
        mix.as_slice(),
    ]
    .concat();
    Ok(Hash256::from_slice(&hash(&input)))
}

fn hash_with_counter(seed: Hash256, counter: u64) -> Hash256 {
    let input = [seed.as_slice(), &counter.to_le_bytes()].concat();
    Hash256::from_slice(&hash(&input))
}

fn weighted_candidates<E: EthSpec>(
    state: &BeaconStateIzar<E>,
    candidates: &[u64],
    seed: Hash256,
    size: usize,
    shuffle: bool,
    spec: &ChainSpec,
    max_effective_balance: u64,
) -> Result<Vec<u64>, Error> {
    if candidates.is_empty() {
        return Err(Error::EmptyCommittee);
    }
    let mut selected = Vec::with_capacity(size);
    let mut attempt = 0_u64;
    let mut random = Hash256::ZERO;
    while selected.len() < size {
        let offset = attempt.safe_rem(16)?.safe_mul(2)? as usize;
        if offset == 0 {
            random = hash_with_counter(seed, attempt.safe_div(16)?);
        }
        let index = attempt.safe_rem(candidates.len() as u64)? as usize;
        let candidate = if shuffle {
            shuffled_candidate(candidates, index, seed, spec)?
        } else {
            *candidates.get(index).ok_or(Error::InsufficientValidators)?
        };
        let validator_index = candidate as usize;
        let validator = state
            .validators
            .get(validator_index)
            .ok_or(Error::UnknownValidator(validator_index))?;
        let random_bytes = random
            .as_slice()
            .get(offset..)
            .and_then(<[u8]>::first_chunk)
            .ok_or(Error::IncorrectStateVariant)?;
        let random_value = u64::from(u16::from_le_bytes(*random_bytes));
        if validator.effective_balance.safe_mul(u64::from(u16::MAX))?
            >= max_effective_balance.safe_mul(random_value)?
        {
            selected.push(candidate);
        }
        attempt.safe_add_assign(1)?;
    }
    Ok(selected)
}
