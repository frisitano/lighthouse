use bls::PublicKeyBytes;
use safe_arith::SafeArith;
use std::collections::{HashMap, HashSet};
use types::{
    BeaconStateError, BeaconStateHeze, BuilderIzar, BuilderIzarData, ChainSpec, EthSpec, ForkName,
    ValidatorIzar, ValidatorIzarData,
    core::Bytes40,
    pq_verification::{VrfRoot, XmssPublicKey, legacy_vrf_root, legacy_xmss_pubkey},
};

/// Convert the Heze validator registry using only registrations finalized at the boundary.
/// Finalized consolidations use a separate balance migration and do not assign an XMSS key.
pub fn upgrade_validators_to_izar<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    spec: &ChainSpec,
    max_effective_balance_izar: u64,
) -> Result<Vec<ValidatorIzar>, BeaconStateError> {
    let mut validators: Vec<_> = pre
        .validators
        .iter()
        .map(|validator| {
            let key = validator.pubkey.serialize();
            ValidatorIzar::from(ValidatorIzarData {
                version: 0,
                pubkey: legacy_xmss_pubkey(&key),
                vrf_root: legacy_vrf_root(&key),
                execution_address: validator
                    .get_execution_withdrawal_address(spec)
                    .unwrap_or_default(),
                max_effective_balance: validator.get_max_effective_balance(spec, ForkName::Heze),
                effective_balance: validator.effective_balance,
                slashed: validator.slashed,
                activation_eligibility_epoch: validator.activation_eligibility_epoch,
                activation_epoch: validator.activation_epoch,
                exit_epoch: validator.exit_epoch,
                withdrawable_epoch: validator.withdrawable_epoch,
            })
        })
        .collect();

    let finalized_slot = pre
        .finalized_checkpoint
        .epoch
        .start_slot(E::slots_per_epoch());
    for registration in pre.validator_pq_registrations.iter() {
        if registration.slot > finalized_slot
            || registration.validator_index != registration.target_index
        {
            continue;
        }
        let index = registration.validator_index as usize;
        let validator = validators
            .get_mut(index)
            .ok_or(BeaconStateError::UnknownValidator(index))?;
        let ([pubkey, vrf_root], _) = registration.pq_data.0.as_chunks::<40>() else {
            return Err(BeaconStateError::PqRegistrationOutOfBounds(index));
        };
        validator.pubkey = XmssPublicKey::from(*pubkey);
        validator.vrf_root = VrfRoot::from(*vrf_root);
        let threshold =
            u64::from(registration.sweep_threshold).safe_mul(spec.effective_balance_increment)?;
        if (spec.min_activation_balance..=max_effective_balance_izar).contains(&threshold) {
            validator.max_effective_balance = threshold;
        }
        validator.max_effective_balance = validator
            .max_effective_balance
            .max(validator.effective_balance);
    }

    Ok(validators)
}

/// Migrate the latest registration of each non-exiting builder. Builders without an eligible
/// registration retain their balance and execution address and become withdrawable at the fork.
pub fn upgrade_builders_to_izar<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    spec: &ChainSpec,
) -> Vec<BuilderIzar> {
    let epoch = pre.slot.epoch(E::slots_per_epoch());
    let registrations = eligible_builder_registrations(pre, spec);

    pre.builders
        .iter()
        .map(|builder| {
            let (pubkey, withdrawable_epoch) = match registrations.get(&builder.pubkey) {
                Some(key) => (XmssPublicKey::from(key.0), builder.withdrawable_epoch),
                None => (
                    legacy_xmss_pubkey(&builder.pubkey.serialize()),
                    builder.withdrawable_epoch.min(epoch),
                ),
            };
            BuilderIzar::from(BuilderIzarData {
                pubkey,
                version: builder.version,
                execution_address: builder.execution_address,
                balance: builder.balance,
                deposit_epoch: builder.deposit_epoch,
                withdrawable_epoch,
            })
        })
        .collect()
}

pub(super) fn eligible_builder_registrations<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    spec: &ChainSpec,
) -> HashMap<PublicKeyBytes, Bytes40> {
    let eligible_keys: HashSet<_> = pre
        .builders
        .iter()
        .filter(|builder| builder.withdrawable_epoch == spec.far_future_epoch)
        .map(|builder| builder.pubkey)
        .collect();
    pre.builder_pq_registrations
        .iter()
        .filter(|registration| eligible_keys.contains(&registration.builder_pubkey))
        .map(|registration| (registration.builder_pubkey, registration.pq_data))
        .collect()
}
