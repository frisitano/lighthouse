use tree_hash::TreeHash;
use types::{
    EthSpec, ExecutionBlockHash, ExecutionPayloadBid, Slot,
    execution::{ExecutionRequestsHeze, ExecutionRequestsIzar, ParentExecutionRequests},
};

use super::errors::BlockProcessingError;

pub enum VerifiedParentRequests<E: EthSpec> {
    Empty,
    Heze(ExecutionRequestsHeze<E>),
    Izar(ExecutionRequestsIzar<E>),
}

/// Authenticate the parent carriage against the typed commitment in the original bid.
/// The bid's slot selects the commitment across skipped slots.
pub fn verify_izar_parent_requests<E: EthSpec>(
    parent_bid: &ExecutionPayloadBid<E>,
    child_execution_parent: ExecutionBlockHash,
    requests: &ParentExecutionRequests<E>,
    first_izar_slot: Slot,
) -> Result<VerifiedParentRequests<E>, BlockProcessingError> {
    if parent_bid.block_hash != child_execution_parent {
        return if *requests == ParentExecutionRequests::default() {
            Ok(VerifiedParentRequests::Empty)
        } else {
            Err(BlockProcessingError::NonEmptyParentExecutionRequests)
        };
    }

    let (payload, root) = if parent_bid.slot < first_izar_slot {
        let historical = requests
            .heze_payload()
            .ok_or(BlockProcessingError::InvalidIzarParentRequestFields)?;
        let root = historical.tree_hash_root();
        (VerifiedParentRequests::Heze(historical), root)
    } else {
        let current = requests
            .izar_payload()
            .ok_or(BlockProcessingError::InvalidIzarParentRequestFields)?;
        let root = current.tree_hash_root();
        (VerifiedParentRequests::Izar(current), root)
    };
    if root != parent_bid.execution_requests_root {
        return Err(BlockProcessingError::ExecutionRequestsRootMismatch {
            expected: parent_bid.execution_requests_root,
            found: root,
        });
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::{
        Hash256, MinimalEthSpec,
        core::{Address, Bytes40, Bytes80},
        pq_registration::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest},
    };

    #[test]
    fn izar_parent_commitment_uses_the_actual_heze_bid_slot_and_both_pq_lists() {
        let mut requests = ExecutionRequestsHeze::<MinimalEthSpec>::default();
        requests
            .validator_pq_registrations
            .push(ValidatorPqRegistrationRequest {
                source_address: Address::ZERO,
                validator_pubkey: bls::PublicKeyBytes::empty(),
                pq_data: Bytes80::repeat_byte(0x31),
                sweep_threshold: 32,
            })
            .unwrap();
        requests
            .builder_pq_registrations
            .push(BuilderPqRegistrationRequest {
                source_address: Address::ZERO,
                builder_pubkey: bls::PublicKeyBytes::empty(),
                pq_data: Bytes40::repeat_byte(0x32),
            })
            .unwrap();
        let parent = ExecutionPayloadBid {
            block_hash: ExecutionBlockHash::from_root(Hash256::repeat_byte(1)),
            slot: Slot::new(14),
            execution_requests_root: requests.tree_hash_root(),
            ..ExecutionPayloadBid::default()
        };
        let izar_slot = Slot::new(16);
        let carriage = ParentExecutionRequests::from(requests);
        assert!(matches!(
            verify_izar_parent_requests(&parent, parent.block_hash, &carriage, izar_slot),
            Ok(VerifiedParentRequests::Heze(_))
        ));
        let mut without_validator_pq = carriage.clone();
        without_validator_pq.validator_pq_registrations = Default::default();
        let mut without_builder_pq = carriage.clone();
        without_builder_pq.builder_pq_registrations = Default::default();
        for omitted in [without_validator_pq, without_builder_pq] {
            assert!(matches!(
                verify_izar_parent_requests(&parent, parent.block_hash, &omitted, izar_slot),
                Err(BlockProcessingError::ExecutionRequestsRootMismatch { .. })
            ));
        }
        assert!(matches!(
            verify_izar_parent_requests(
                &parent,
                ExecutionBlockHash::default(),
                &carriage,
                izar_slot
            ),
            Err(BlockProcessingError::NonEmptyParentExecutionRequests)
        ));
        assert!(matches!(
            verify_izar_parent_requests(
                &parent,
                ExecutionBlockHash::default(),
                &ParentExecutionRequests::default(),
                izar_slot
            ),
            Ok(VerifiedParentRequests::Empty)
        ));
        let mut at_izar = parent;
        at_izar.slot = izar_slot;
        assert!(matches!(
            verify_izar_parent_requests(&at_izar, at_izar.block_hash, &carriage, izar_slot),
            Err(BlockProcessingError::InvalidIzarParentRequestFields)
        ));
        let current = ExecutionRequestsIzar::default();
        at_izar.execution_requests_root = current.tree_hash_root();
        assert!(matches!(
            verify_izar_parent_requests(
                &at_izar,
                at_izar.block_hash,
                &ParentExecutionRequests::from(current),
                izar_slot
            ),
            Ok(VerifiedParentRequests::Izar(_))
        ));
    }
}
