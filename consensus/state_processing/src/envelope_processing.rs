use crate::VerifySignatures;
use crate::per_block_processing::compute_timestamp_from_genesis;
use milhouse::ProgressiveList;
use safe_arith::ArithError;
use tree_hash::TreeHash;
use types::{
    BeaconBlockHeader, BeaconState, BeaconStateError, BeaconStateIzar, BuilderIndex, ChainSpec,
    Domain, EthSpec, ExecutionBlockHash, ExecutionPayloadBid, ExecutionPayloadGloas, Hash256,
    SignedExecutionPayloadEnvelope, SignedRoot, Slot, Withdrawal,
    consts::gloas::BUILDER_INDEX_SELF_BUILD, execution::SignedExecutionPayloadEnvelopeIzar,
    pq_verification::verify_xmss,
};

macro_rules! envelope_verify {
    ($condition: expr, $result: expr) => {
        if !$condition {
            return Err($result);
        }
    };
}

#[derive(Debug, Clone)]
pub enum EnvelopeProcessingError {
    /// Bad Signature
    BadSignature,
    BeaconStateError(BeaconStateError),
    ArithError(ArithError),
    /// Envelope doesn't match latest beacon block header
    LatestBlockHeaderMismatch {
        envelope_root: Hash256,
        block_header_root: Hash256,
    },
    /// Envelope's `parent_beacon_block_root` doesn't match the parent root of the latest
    /// block header.
    ParentBeaconBlockRootMismatch {
        envelope: Hash256,
        state: Hash256,
    },
    /// Envelope doesn't match latest beacon block slot
    SlotMismatch {
        envelope_slot: Slot,
        parent_state_slot: Slot,
    },
    /// The payload withdrawals don't match the state's payload withdrawals.
    WithdrawalsRootMismatch {
        state: Hash256,
        payload: Hash256,
    },
    // The builder index doesn't match the committed bid.
    BuilderIndexMismatch {
        committed_bid: BuilderIndex,
        envelope: BuilderIndex,
    },
    // The gas limit doesn't match the committed bid
    GasLimitMismatch {
        committed_bid: u64,
        envelope: u64,
    },
    // The block hash doesn't match the committed bid
    BlockHashMismatch {
        committed_bid: ExecutionBlockHash,
        envelope: ExecutionBlockHash,
    },
    // The parent hash doesn't match the previous execution payload
    ParentHashMismatch {
        state: ExecutionBlockHash,
        envelope: ExecutionBlockHash,
    },
    // The previous randao didn't match the payload
    PrevRandaoMismatch {
        committed_bid: Hash256,
        envelope: Hash256,
    },
    // The timestamp didn't match the payload
    TimestampMismatch {
        state: u64,
        envelope: u64,
    },
    // The execution requests root doesn't match the committed bid
    ExecutionRequestsRootMismatch {
        committed_bid: Hash256,
        envelope: Hash256,
    },
    /// The envelope was deemed invalid by the execution engine.
    ExecutionInvalid,
}

impl From<BeaconStateError> for EnvelopeProcessingError {
    fn from(e: BeaconStateError) -> Self {
        EnvelopeProcessingError::BeaconStateError(e)
    }
}

impl From<ArithError> for EnvelopeProcessingError {
    fn from(e: ArithError) -> Self {
        EnvelopeProcessingError::ArithError(e)
    }
}

/// Verifies a `SignedExecutionPayloadEnvelope` against the beacon state at `state.slot()`.
pub fn verify_execution_payload_envelope<E: EthSpec>(
    state: &BeaconState<E>,
    signed_envelope: &SignedExecutionPayloadEnvelope<E>,
    verify_signatures: VerifySignatures,
    block_state_root: Hash256,
    spec: &ChainSpec,
) -> Result<(), EnvelopeProcessingError> {
    verify_execution_payload_envelope_at_slot(
        state,
        signed_envelope,
        verify_signatures,
        block_state_root,
        state.slot(),
        spec,
    )
}

/// Verifies a `SignedExecutionPayloadEnvelope` against the beacon state, checking the envelope's
/// slot and timestamp against `slot`.
///
/// This function performs pure verification with no state mutation. The execution requests
/// from the envelope are deferred to be processed in the next block via
/// `process_parent_execution_payload`.
///
/// `block_state_root` should be the post-block state root (used to fill in the block header
/// for beacon_block_root verification). If `None`, the latest_block_header must already have
/// its state_root filled in.
pub fn verify_execution_payload_envelope_at_slot<E: EthSpec>(
    state: &BeaconState<E>,
    signed_envelope: &SignedExecutionPayloadEnvelope<E>,
    verify_signatures: VerifySignatures,
    block_state_root: Hash256,
    slot: Slot,
    spec: &ChainSpec,
) -> Result<(), EnvelopeProcessingError> {
    match (state, signed_envelope) {
        (BeaconState::Izar(state), SignedExecutionPayloadEnvelope::Izar(envelope))
            if spec.fork_name_at_slot::<E>(slot).izar_enabled() =>
        {
            envelope_verify!(
                state.slot == slot,
                EnvelopeProcessingError::SlotMismatch {
                    envelope_slot: slot,
                    parent_state_slot: state.slot,
                }
            );
            return verify_izar_execution_payload_envelope(state, envelope, block_state_root, spec);
        }
        (BeaconState::Izar(_), _) | (_, SignedExecutionPayloadEnvelope::Izar(_)) => {
            return Err(BeaconStateError::IncorrectStateVariant.into());
        }
        _ => {}
    }

    if verify_signatures.is_true() && !signed_envelope.verify_signature_with_state(state, spec)? {
        return Err(EnvelopeProcessingError::BadSignature);
    }

    let envelope = signed_envelope.message();
    let mut header = state.latest_block_header().clone();
    if header.state_root == Hash256::default() {
        header.state_root = block_state_root;
    }
    verify_envelope_contents(
        EnvelopeContents {
            payload: envelope.payload(),
            builder_index: envelope.builder_index(),
            beacon_block_root: envelope.beacon_block_root(),
            parent_beacon_block_root: envelope.parent_beacon_block_root(),
        },
        &header,
        slot,
        || {
            Ok((
                state.latest_execution_payload_bid()?,
                state.payload_expected_withdrawals()?,
                *state.latest_block_hash()?,
            ))
        },
        state.genesis_time(),
        || envelope.execution_requests().tree_hash_root(),
        spec,
    )
}

/// Verify an Izar envelope against the recomputed post-block state. The caller must separately
/// verify the execution payload against the execution engine before accepting it.
pub fn verify_izar_execution_payload_envelope<E: EthSpec>(
    state: &BeaconStateIzar<E>,
    signed_envelope: &SignedExecutionPayloadEnvelopeIzar<E>,
    block_state_root: Hash256,
    spec: &ChainSpec,
) -> Result<(), EnvelopeProcessingError> {
    let envelope = &signed_envelope.message;
    let payload = &envelope.payload;
    let slot = state.slot;
    envelope_verify!(
        state.latest_block_header.slot == slot && payload.slot_number == slot,
        EnvelopeProcessingError::SlotMismatch {
            envelope_slot: payload.slot_number,
            parent_state_slot: slot,
        }
    );
    let key = if envelope.builder_index == BUILDER_INDEX_SELF_BUILD {
        let index = state.latest_block_header.proposer_index as usize;
        &state
            .validators
            .get(index)
            .ok_or(BeaconStateError::UnknownValidator(index))?
            .pubkey
    } else {
        &state
            .builders
            .get(envelope.builder_index as usize)
            .ok_or(BeaconStateError::UnknownBuilder(envelope.builder_index))?
            .pubkey
    };
    let domain = spec.compute_domain(
        Domain::BeaconBuilder,
        state.fork.current_version,
        state.genesis_validators_root,
    );
    if !verify_xmss(
        key,
        envelope.signing_root(domain),
        &signed_envelope.signature,
    ) {
        return Err(EnvelopeProcessingError::BadSignature);
    }

    let mut header = state.latest_block_header.clone();
    header.state_root = block_state_root;
    verify_envelope_contents(
        EnvelopeContents {
            payload,
            builder_index: envelope.builder_index,
            beacon_block_root: envelope.beacon_block_root,
            parent_beacon_block_root: envelope.parent_beacon_block_root,
        },
        &header,
        slot,
        || {
            Ok((
                &state.latest_execution_payload_bid,
                &state.payload_expected_withdrawals,
                state.latest_block_hash,
            ))
        },
        state.genesis_time,
        || envelope.execution_requests.tree_hash_root(),
        spec,
    )
}

struct EnvelopeContents<'a, E: EthSpec> {
    payload: &'a ExecutionPayloadGloas<E>,
    builder_index: BuilderIndex,
    beacon_block_root: Hash256,
    parent_beacon_block_root: Hash256,
}

type PayloadState<'a, E> = (
    &'a ExecutionPayloadBid<E>,
    &'a ProgressiveList<Withdrawal>,
    ExecutionBlockHash,
);

fn verify_envelope_contents<'a, E: EthSpec>(
    envelope: EnvelopeContents<'_, E>,
    header: &BeaconBlockHeader,
    slot: Slot,
    payload_state: impl FnOnce() -> Result<PayloadState<'a, E>, BeaconStateError>,
    genesis_time: u64,
    execution_requests_root: impl FnOnce() -> Hash256,
    spec: &ChainSpec,
) -> Result<(), EnvelopeProcessingError> {
    let payload = envelope.payload;
    let latest_block_header_root = header.tree_hash_root();
    envelope_verify!(
        envelope.beacon_block_root == latest_block_header_root,
        EnvelopeProcessingError::LatestBlockHeaderMismatch {
            envelope_root: envelope.beacon_block_root,
            block_header_root: latest_block_header_root,
        }
    );
    envelope_verify!(
        envelope.parent_beacon_block_root == header.parent_root,
        EnvelopeProcessingError::ParentBeaconBlockRootMismatch {
            envelope: envelope.parent_beacon_block_root,
            state: header.parent_root,
        }
    );
    envelope_verify!(
        payload.slot_number == slot,
        EnvelopeProcessingError::SlotMismatch {
            envelope_slot: payload.slot_number,
            parent_state_slot: slot,
        }
    );

    // Verify consistency with the committed bid
    let (committed_bid, expected_withdrawals, latest_block_hash) = payload_state()?;
    envelope_verify!(
        envelope.builder_index == committed_bid.builder_index,
        EnvelopeProcessingError::BuilderIndexMismatch {
            committed_bid: committed_bid.builder_index,
            envelope: envelope.builder_index,
        }
    );
    envelope_verify!(
        committed_bid.prev_randao == payload.prev_randao,
        EnvelopeProcessingError::PrevRandaoMismatch {
            committed_bid: committed_bid.prev_randao,
            envelope: payload.prev_randao,
        }
    );

    // Verify consistency with expected withdrawals
    // NOTE: we don't bother hashing here except in case of error, because we can just compare for
    // equality directly. This equality check could be more straight-forward if the types were
    // changed to match (currently we are comparing VariableList to List). This could happen
    // coincidentally when we adopt ProgressiveList.
    envelope_verify!(
        payload.withdrawals.len() == expected_withdrawals.len()
            && payload.withdrawals.iter().eq(expected_withdrawals.iter()),
        EnvelopeProcessingError::WithdrawalsRootMismatch {
            state: expected_withdrawals.tree_hash_root(),
            payload: payload.withdrawals.tree_hash_root(),
        }
    );

    // Verify the gas limit
    envelope_verify!(
        committed_bid.gas_limit == payload.gas_limit,
        EnvelopeProcessingError::GasLimitMismatch {
            committed_bid: committed_bid.gas_limit,
            envelope: payload.gas_limit,
        }
    );

    // Verify the block hash
    envelope_verify!(
        committed_bid.block_hash == payload.block_hash,
        EnvelopeProcessingError::BlockHashMismatch {
            committed_bid: committed_bid.block_hash,
            envelope: payload.block_hash,
        }
    );

    // Verify consistency of the parent hash with respect to the previous execution payload
    envelope_verify!(
        payload.parent_hash == latest_block_hash,
        EnvelopeProcessingError::ParentHashMismatch {
            state: latest_block_hash,
            envelope: payload.parent_hash,
        }
    );

    // Verify timestamp
    let state_timestamp = compute_timestamp_from_genesis(genesis_time, slot, spec)?;
    envelope_verify!(
        payload.timestamp == state_timestamp,
        EnvelopeProcessingError::TimestampMismatch {
            state: state_timestamp,
            envelope: payload.timestamp,
        }
    );

    // Verify execution requests root matches committed bid
    let execution_requests_root = execution_requests_root();
    envelope_verify!(
        execution_requests_root == committed_bid.execution_requests_root,
        EnvelopeProcessingError::ExecutionRequestsRootMismatch {
            committed_bid: committed_bid.execution_requests_root,
            envelope: execution_requests_root,
        }
    );

    Ok(())
}

#[cfg(not(debug_assertions))]
#[cfg(test)]
mod tests {
    use super::*;
    use beacon_chain::test_utils::{BeaconChainHarness, EphemeralHarnessType};
    use fixed_bytes::FixedBytesExtended;
    use std::sync::LazyLock;
    use types::test_utils::generate_deterministic_keypairs;
    use types::{ForkName, Spec};

    type E = Spec;

    const VALIDATOR_COUNT: usize = 32;

    static KEYPAIRS: LazyLock<Vec<bls::Keypair>> =
        LazyLock::new(|| generate_deterministic_keypairs(VALIDATOR_COUNT));

    fn get_harness() -> BeaconChainHarness<EphemeralHarnessType<E>> {
        let spec = ForkName::Gloas.make_genesis_spec(E::default_spec());
        BeaconChainHarness::builder(E::default())
            .spec(spec.into())
            .keypairs(KEYPAIRS.to_vec())
            .fresh_ephemeral_store()
            .mock_execution_layer()
            .build()
    }

    #[tokio::test]
    async fn reject_envelope_with_mismatched_beacon_block_root() {
        let harness = get_harness();
        harness.advance_slot();

        let state = harness.get_current_state();
        let slot = harness.get_current_slot();
        let ((block, _blob), envelope, post_state) =
            harness.make_block_with_envelope(state, slot).await;
        let mut envelope = envelope.unwrap();

        // Manually modify the beacon_block_root to make it invalid.
        *envelope.message_mut().beacon_block_root_mut() = Hash256::zero();

        let block_state_root = block.state_root();

        // Skip the signature verification
        let result = verify_execution_payload_envelope(
            &post_state,
            &envelope,
            VerifySignatures::False,
            block_state_root,
            &harness.spec,
        );

        assert!(
            matches!(
                result,
                Err(EnvelopeProcessingError::LatestBlockHeaderMismatch { .. })
            ),
            "expected LatestBlockHeaderMismatch, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn reject_envelope_with_mismatched_parent_beacon_block_root() {
        let harness = get_harness();
        harness.advance_slot();

        let state = harness.get_current_state();
        let slot = harness.get_current_slot();
        let ((block, _blob), envelope, post_state) =
            harness.make_block_with_envelope(state, slot).await;
        let mut envelope = envelope.unwrap();

        // Manually modify the parent beacon_block_root to make it invalid.
        *envelope.message_mut().parent_beacon_block_root_mut() = Hash256::zero();

        let block_state_root = block.state_root();

        let result = verify_execution_payload_envelope(
            &post_state,
            &envelope,
            VerifySignatures::False,
            block_state_root,
            &harness.spec,
        );

        assert!(
            matches!(
                result,
                Err(EnvelopeProcessingError::ParentBeaconBlockRootMismatch { .. })
            ),
            "expected ParentBeaconBlockRootMismatch, got: {result:?}"
        );
    }
}
