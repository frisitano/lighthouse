use std::collections::{HashMap, HashSet};
use types::{
    BeaconStateError, BeaconStateHeze, BeaconStateIzar, EthSpec, PendingDepositIzar, Slot,
    ValidatorIzar, execution::ExecutionRequestsIzar, izar_pending_pubkey,
};

/// Convert the Heze pending queue in the original order. Legacy entries for unknown BLS keys
/// remain eligible for the Izar legacy-deposit rules. Prefixed keys must have a matching validator.
pub fn migrate_pending_deposits<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    validators: &[ValidatorIzar],
) -> Result<Vec<PendingDepositIzar>, BeaconStateError> {
    if pre.validators.len() != validators.len() {
        return Err(BeaconStateError::IncorrectStateVariant);
    }
    let mut registered = HashMap::with_capacity(validators.len());
    for (legacy, migrated) in pre.validators.iter().zip(validators) {
        registered.entry(legacy.pubkey).or_insert(&migrated.pubkey);
    }
    Ok(pre
        .pending_deposits
        .iter()
        .filter_map(|deposit| {
            let key = deposit.pubkey.serialize();
            let pubkey = if let Some(migrated) = registered.get(&deposit.pubkey) {
                izar_pending_pubkey(migrated)
            } else if !key.starts_with(&[0; 8]) {
                key.into()
            } else {
                return None;
            };
            Some(PendingDepositIzar {
                pubkey,
                withdrawal_credentials: deposit.withdrawal_credentials,
                amount: deposit.amount,
                signature: deposit.signature.serialize().into(),
                slot: deposit.slot,
                ..PendingDepositIzar::default()
            })
        })
        .collect())
}

/// Queue deposits before top-ups. Eligibility comes from the current validator registry, so
/// neither an earlier pending entry nor a new deposit in the same payload qualifies a top-up.
pub fn credential_funding_entries<'a, E: EthSpec>(
    validators: impl IntoIterator<Item = &'a ValidatorIzar>,
    requests: &ExecutionRequestsIzar<E>,
    slot: Slot,
) -> Vec<PendingDepositIzar> {
    let deposits = requests.credential_deposits.iter().map(|request| {
        let mut signature = [0; 96];
        if let Some(root) = signature.get_mut(..40) {
            root.copy_from_slice(request.vrf_material.as_slice());
        }
        PendingDepositIzar {
            pubkey: izar_pending_pubkey(&request.pubkey),
            withdrawal_credentials: request.withdrawal_credentials,
            amount: request.amount,
            signature: signature.into(),
            slot,
            is_credential_deposit: true,
            sweep_threshold: request.sweep_threshold,
            ..PendingDepositIzar::default()
        }
    });

    let known_keys: HashSet<_> = validators
        .into_iter()
        .map(|validator| &validator.pubkey)
        .collect();
    let top_ups = requests
        .credential_top_ups
        .iter()
        .filter(|request| known_keys.contains(&request.pubkey))
        .map(|request| PendingDepositIzar {
            pubkey: izar_pending_pubkey(&request.pubkey),
            amount: request.amount,
            slot,
            is_credential_top_up: true,
            ..PendingDepositIzar::default()
        });
    deposits.chain(top_ups).collect()
}

/// Queue funding from an authenticated Izar parent.
pub fn apply_izar_parent_funding<E: EthSpec>(
    state: &mut BeaconStateIzar<E>,
    requests: &ExecutionRequestsIzar<E>,
) -> Result<(), BeaconStateError> {
    let entries = credential_funding_entries(state.validators.iter(), requests, state.slot);
    let mut pending = state.pending_deposits.clone();
    for entry in entries {
        pending.push(entry)?;
    }
    pending.apply_updates()?;
    state.pending_deposits = pending;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{
        Address, Epoch, Hash256, MinimalEthSpec,
        core::Bytes40,
        execution::izar_execution_requests::{DepositRequest, TopUpRequest},
        pq_verification::XmssPublicKey,
    };

    #[test]
    fn izar_funding_credits_only_registry_top_ups_in_payload_order() {
        let registered_key = XmssPublicKey::from([0x31; 40]);
        let new_key = XmssPublicKey::from([0x32; 40]);
        let validators = [ValidatorIzar::from(types::ValidatorIzarData {
            version: 0,
            pubkey: registered_key,
            vrf_root: Bytes40::ZERO,
            execution_address: Address::ZERO,
            max_effective_balance: 32_000_000_000,
            effective_balance: 32_000_000_000,
            slashed: false,
            activation_eligibility_epoch: Epoch::new(0),
            activation_epoch: Epoch::new(0),
            exit_epoch: Epoch::new(u64::MAX),
            withdrawable_epoch: Epoch::new(u64::MAX),
        })];
        let mut requests = ExecutionRequestsIzar::<MinimalEthSpec>::default();
        requests
            .credential_deposits
            .push(DepositRequest {
                pubkey: new_key,
                vrf_material: Bytes40::repeat_byte(0x42),
                withdrawal_credentials: Hash256::repeat_byte(0x33),
                sweep_threshold: 33_000_000_000,
                amount: 1,
            })
            .unwrap();
        for (pubkey, amount) in [(registered_key, 2), (new_key, 3), (registered_key, 4)] {
            requests
                .credential_top_ups
                .push(TopUpRequest { pubkey, amount })
                .unwrap();
        }
        let child_slot = Slot::new(27);
        let queue = credential_funding_entries(&validators, &requests, child_slot);
        assert_eq!(
            queue.iter().map(|entry| entry.amount).collect::<Vec<_>>(),
            vec![1, 2, 4]
        );
        assert!(queue.iter().all(|entry| entry.slot == child_slot));
        assert!(queue[0].is_credential_deposit);
        assert_eq!(queue[0].sweep_threshold, 33_000_000_000);
        assert_eq!(&queue[0].signature.as_slice()[..40], &[0x42; 40]);
        assert!(queue[1..].iter().all(|entry| entry.is_credential_top_up));
    }
}
