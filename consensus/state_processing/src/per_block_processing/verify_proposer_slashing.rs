use super::errors::{BlockOperationError, ProposerSlashingInvalid as Invalid};
use super::signature_sets::{get_pubkey_from_state, proposer_slashing_signature_set};
use crate::VerifySignatures;
use types::*;

type Result<T> = std::result::Result<T, BlockOperationError<Invalid>>;

fn error(reason: Invalid) -> BlockOperationError<Invalid> {
    BlockOperationError::invalid(reason)
}

/// Indicates if a `ProposerSlashing` is valid to be included in a block in the current epoch of the given
/// state.
///
/// Returns `Ok(())` if the `ProposerSlashing` is valid, otherwise indicates the reason for invalidity.
///
/// Spec v0.12.1
pub fn verify_proposer_slashing<E: EthSpec>(
    proposer_slashing: &ProposerSlashing,
    state: &BeaconState<E>,
    verify_signatures: VerifySignatures,
    spec: &ChainSpec,
) -> Result<()> {
    let header_1 = &proposer_slashing.signed_header_1.message;
    let header_2 = &proposer_slashing.signed_header_2.message;

    verify_slashable_headers(header_1, header_2, state)?;

    if verify_signatures.is_true() {
        let (signature_set_1, signature_set_2) = proposer_slashing_signature_set(
            state,
            |i| get_pubkey_from_state(state, i),
            proposer_slashing,
            spec,
        )?;
        verify!(signature_set_1.verify(), Invalid::BadProposal1Signature);
        verify!(signature_set_2.verify(), Invalid::BadProposal2Signature);
    }

    Ok(())
}

/// Verify both Izar headers with the registry XMSS key and their proposal domain.
pub(super) fn verify_izar_proposer_slashing<E: EthSpec>(
    slashing: &ProposerSlashingIzar,
    state: &BeaconState<E>,
    spec: &ChainSpec,
) -> Result<()> {
    let first = &slashing.signed_header_1;
    let second = &slashing.signed_header_2;
    verify_slashable_headers(&first.message, &second.message, state)?;
    let pubkey = &state
        .get_izar_validator(first.message.proposer_index as usize)?
        .pubkey;
    let domain = spec.get_domain(
        first.message.slot.epoch(E::slots_per_epoch()),
        Domain::BeaconProposer,
        &state.fork(),
        state.genesis_validators_root(),
    );
    verify!(
        pq_verification::verify_xmss(pubkey, first.message.signing_root(domain), &first.signature),
        Invalid::BadProposal1Signature
    );
    verify!(
        pq_verification::verify_xmss(
            pubkey,
            second.message.signing_root(domain),
            &second.signature
        ),
        Invalid::BadProposal2Signature
    );
    Ok(())
}

fn verify_slashable_headers<E: EthSpec>(
    header_1: &BeaconBlockHeader,
    header_2: &BeaconBlockHeader,
    state: &BeaconState<E>,
) -> Result<()> {
    // Verify slots match
    verify!(
        header_1.slot == header_2.slot,
        Invalid::ProposalSlotMismatch(header_1.slot, header_2.slot)
    );

    // Verify header proposer indices match
    verify!(
        header_1.proposer_index == header_2.proposer_index,
        Invalid::ProposerIndexMismatch(header_1.proposer_index, header_2.proposer_index)
    );

    // But the headers are different
    verify!(header_1 != header_2, Invalid::ProposalsIdentical);

    // Check proposer is slashable
    let proposer = state
        .validators()
        .get(header_1.proposer_index as usize)
        .ok_or_else(|| error(Invalid::ProposerUnknown(header_1.proposer_index)))?;

    verify!(
        proposer.is_slashable_at(state.current_epoch()),
        Invalid::ProposerNotSlashable(header_1.proposer_index)
    );

    Ok(())
}
