use ethereum_hashing::hash;
use safe_arith::SafeArith;
use typenum::Unsigned;
use types::{
    AbstractExecPayload, BeaconBlock, BeaconState, BeaconStateError, BeaconStateIzar, ChainSpec,
    Domain, EthSpec, EthSpecId, Hash256, SignedBeaconBlockIzar, SignedRoot,
    consts::gloas::BUILDER_INDEX_SELF_BUILD,
    pq_verification::{XmssSignature, verify_vrf, verify_xmss},
};

use crate::{ConsensusContext, VerifyBlockRoot, VerifySignatures, common::slash_validator};

use super::errors::{
    BlockProcessingError, ExecutionPayloadBidInvalid, HeaderInvalid, IntoWithIndex,
};
use super::izar_parent_effects::apply_izar_parent_effects;
use super::izar_parent_requests::{VerifiedParentRequests, verify_izar_parent_requests};
use super::process_operations::{process_attestations, process_attester_slashings};
use super::verify_proposer_slashing::verify_izar_proposer_slashing;
use super::{
    apply_execution_payload_bid, process_block_header, verify_execution_payload_bid_builder,
    withdrawals,
};

#[derive(Debug)]
pub enum IzarProposalError {
    State(BeaconStateError),
    WrongSlot,
    WrongProposer,
    BadProposerSignature,
    BadRandaoReveal,
    BadBidSignature,
    Parent(BlockProcessingError),
}

/// Authenticate the Izar proposal, RANDAO reveal and execution bid, then check the historical or
/// current request commitment. This is called on the state already advanced to the proposal slot.
pub fn verify_izar_block_proposal<E: EthSpec, P: AbstractExecPayload<E>>(
    state: &BeaconStateIzar<E>,
    block: &SignedBeaconBlockIzar<E, P>,
    spec: &ChainSpec,
) -> Result<VerifiedParentRequests<E>, IzarProposalError> {
    let message = &block.message;
    let signed_bid = &message.body.signed_execution_payload_bid;
    if message.slot != state.slot || signed_bid.message.slot != state.slot {
        return Err(IzarProposalError::WrongSlot);
    }
    let lookahead_index = state
        .slot
        .as_u64()
        .safe_rem(E::slots_per_epoch())
        .map_err(|error| IzarProposalError::State(error.into()))?
        as usize;
    let proposer_index = message.proposer_index as usize;
    if state.proposer_lookahead.get(lookahead_index) != Some(&message.proposer_index) {
        return Err(IzarProposalError::WrongProposer);
    }
    let proposer = state
        .validators
        .get(proposer_index)
        .ok_or(IzarProposalError::State(
            BeaconStateError::UnknownValidator(proposer_index),
        ))?;
    let proposer_domain = spec.compute_domain(
        Domain::BeaconProposer,
        state.fork.current_version,
        state.genesis_validators_root,
    );
    if !verify_xmss(
        &proposer.pubkey,
        tree_hash::TreeHash::tree_hash_root(&types::SigningData {
            object_root: tree_hash::TreeHash::tree_hash_root(message),
            domain: proposer_domain,
        }),
        &block.signature,
    ) {
        return Err(IzarProposalError::BadProposerSignature);
    }
    if !verify_vrf(&proposer.vrf_root, state.slot, &message.body.randao_reveal) {
        return Err(IzarProposalError::BadRandaoReveal);
    }

    let bid = &signed_bid.message;
    if bid.builder_index == BUILDER_INDEX_SELF_BUILD {
        if bid.value != 0 || signed_bid.signature != XmssSignature::empty() {
            return Err(IzarProposalError::BadBidSignature);
        }
    } else {
        let builder =
            state
                .builders
                .get(bid.builder_index as usize)
                .ok_or(IzarProposalError::State(BeaconStateError::UnknownBuilder(
                    bid.builder_index,
                )))?;
        let bid_domain = spec.compute_domain(
            Domain::BeaconBuilder,
            state.fork.current_version,
            state.genesis_validators_root,
        );
        if !verify_xmss(
            &builder.pubkey,
            bid.signing_root(bid_domain),
            &signed_bid.signature,
        ) {
            return Err(IzarProposalError::BadBidSignature);
        }
    }

    verify_izar_parent_requests(
        &state.latest_execution_payload_bid,
        bid.parent_block_hash,
        &message.body.parent_execution_requests,
        state.fork.epoch.start_slot(E::slots_per_epoch()),
    )
    .map_err(IzarProposalError::Parent)
}

/// Entry point for Izar in the normal block transition. Authenticate the signed variant before
/// applying deferred execution requests or updating the state.
pub(super) fn process_izar_block<E: EthSpec, P: AbstractExecPayload<E>>(
    state: &mut BeaconState<E>,
    signed: &SignedBeaconBlockIzar<E, P>,
    verify_block_root: VerifyBlockRoot,
    context: &mut ConsensusContext<E>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    let BeaconState::Izar(pre) = state else {
        return Err(BlockProcessingError::IncorrectStateType);
    };
    let parent = verify_izar_block_proposal(pre, signed, spec).map_err(|error| match error {
        IzarProposalError::State(error) => error.into(),
        IzarProposalError::WrongSlot => BlockProcessingError::HeaderInvalid {
            reason: HeaderInvalid::StateSlotMismatch,
        },
        IzarProposalError::WrongProposer | IzarProposalError::BadProposerSignature => {
            BlockProcessingError::HeaderInvalid {
                reason: HeaderInvalid::ProposalSignatureInvalid,
            }
        }
        IzarProposalError::BadRandaoReveal => BlockProcessingError::RandaoSignatureInvalid,
        IzarProposalError::BadBidSignature => ExecutionPayloadBidInvalid::BadSignature.into(),
        IzarProposalError::Parent(error) => error,
    })?;

    let parent_slot = state.latest_block_header().slot;
    let mut post = state.clone();
    apply_izar_parent_effects(
        post.as_izar_mut()?,
        &parent,
        spec,
        crate::upgrade::izar::MAX_EFFECTIVE_BALANCE_IZAR,
    )?;
    let message = BeaconBlock::Izar(signed.message.clone());
    process_block_header(
        &mut post,
        message.temporary_block_header(),
        verify_block_root,
        context,
        spec,
    )?;
    withdrawals::gloas::process_withdrawals(&mut post, spec)?;
    let bid = &signed.message.body.signed_execution_payload_bid.message;
    if bid.builder_index != BUILDER_INDEX_SELF_BUILD {
        verify_execution_payload_bid_builder(&post, bid, spec)?;
    }
    apply_execution_payload_bid(&mut post, bid, spec)?;
    let post_izar = post.as_izar_mut()?;
    let epoch = post_izar.slot.epoch(E::slots_per_epoch());
    let mix_index = epoch
        .as_usize()
        .safe_rem(E::EpochsPerHistoricalVector::to_usize())?;
    let mix = post_izar
        .randao_mixes
        .get_mut(mix_index)
        .ok_or(BeaconStateError::RandaoMixesOutOfBounds(mix_index))?;
    let reveal = signed
        .message
        .body
        .randao_reveal
        .get(0)
        .ok_or(BlockProcessingError::RandaoSignatureInvalid)?;
    let mut preimage = [0_u8; 76];
    preimage[..32].copy_from_slice(mix.as_slice());
    preimage[32..72].copy_from_slice(reveal.as_slice());
    preimage[72..].copy_from_slice(&spec.get_domain_constant(Domain::Randao).to_le_bytes());
    *mix = Hash256::from_slice(&hash(&preimage));

    let body = &signed.message.body;
    let (attestation_limit, slashing_signature_limit, orbit_limit) = match E::spec_name() {
        EthSpecId::Minimal => (128, 64, 16),
        EthSpecId::Mainnet | EthSpecId::Gnosis => (1024, 128, 128),
    };
    let mut slashing_signatures = 0_usize;
    for slashing in body.attester_slashings.iter() {
        slashing_signatures.safe_add_assign(slashing.attestation_1.attesting_indices.len())?;
        slashing_signatures.safe_add_assign(slashing.attestation_2.attesting_indices.len())?;
    }
    if slashing_signatures > slashing_signature_limit {
        return Err(BlockProcessingError::IzarAttesterSlashingSignatureLimitExceeded);
    }
    let mut total_signatures = slashing_signatures;
    for attestation in message.body().attestations() {
        total_signatures.safe_add_assign(attestation.num_set_aggregation_bits())?;
    }
    if total_signatures > attestation_limit {
        return Err(BlockProcessingError::IzarAttestationSignatureLimitExceeded);
    }

    if !body.proposer_slashings.is_empty()
        || !body.attester_slashings.is_empty()
        || !body.attestations.is_empty()
    {
        crate::epoch_cache::initialize_epoch_cache(&mut post, spec)?;
        crate::common::update_progressive_balances_cache::initialize_progressive_balances_cache(
            &mut post, spec,
        )?;
        post.build_slashings_cache()?;
    }
    if !body.proposer_slashings.is_empty() {
        for (index, slashing) in body.proposer_slashings.iter().enumerate() {
            verify_izar_proposer_slashing(slashing, &post, spec)
                .map_err(|error| error.into_with_index(index))?;
            slash_validator(
                &mut post,
                slashing.signed_header_1.message.proposer_index as usize,
                None,
                context,
                spec,
            )?;
        }
    }

    if !body.attester_slashings.is_empty() {
        process_attester_slashings(
            &mut post,
            message.body().attester_slashings(),
            VerifySignatures::True,
            context,
            spec,
        )?;
    }

    if !body.attestations.is_empty() {
        let mut orbit_signatures = 0_usize;
        for (index, attestation) in message.body().attestations().enumerate() {
            let set = post.get_izar_attesting_set(attestation.data().target.epoch)?;
            let indexed = context
                .get_indexed_attestation(&post, attestation)
                .map_err(|error| error.into_with_index(index))?;
            let count = indexed
                .attesting_indices_iter()
                .filter(|&&index| set.orbit.iter().any(|&member| member == index))
                .count();
            orbit_signatures.safe_add_assign(count)?;
        }
        if orbit_signatures > orbit_limit {
            return Err(BlockProcessingError::IzarOrbitAttestationSignatureLimitExceeded);
        }
        process_attestations(
            &mut post,
            message.body(),
            VerifySignatures::True,
            Some(parent_slot),
            context,
            spec,
        )?;
    }

    *state = post;
    Ok(())
}
