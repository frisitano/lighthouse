use alloy_primitives::Bytes;
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz::Encode;
use ssz_derive::{Decode, Encode};
use ssz_types::{ProgressiveVariableList, VariableList};
use tree_hash_derive::TreeHash;
use typenum::{U16, U32};
use xmss::XmssPublicKey;

use super::execution_requests::{build_execution_requests_list, execution_requests_hash};
use super::{ExecutionRequestsHeze, ExecutionRequestsIzar, RequestType};
use crate::{
    BuilderDepositRequest, BuilderExitRequest, ConsolidationRequest, EthSpec, Hash256,
    WithdrawalRequest,
    core::{Address, Bytes40},
    deposit::DepositRequest as HezeDepositRequest,
    pq_registration::{BuilderPqRegistrationRequest, ValidatorPqRegistrationRequest},
};

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
pub struct VoluntaryExitRequest {
    pub pubkey: XmssPublicKey,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
pub struct SetSweepThresholdRequest {
    #[serde(with = "serde_utils::address_hex")]
    pub source_address: Address,
    pub validator_pubkey: XmssPublicKey,
    #[serde(with = "serde_utils::quoted_u64")]
    pub threshold: u64,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
pub struct DepositRequest {
    pub pubkey: XmssPublicKey,
    pub vrf_material: Bytes40,
    pub withdrawal_credentials: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    pub sweep_threshold: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub amount: u64,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
pub struct TopUpRequest {
    pub pubkey: XmssPublicKey,
    #[serde(with = "serde_utils::quoted_u64")]
    pub amount: u64,
}

/// Bounded SSZ list for the Izar deposit requests in the private fixture.
pub type DepositRequests = VariableList<DepositRequest, U32>;

/// Bounded SSZ list for the Izar top-up requests in the private fixture.
pub type TopUpRequests = VariableList<TopUpRequest, U32>;

impl<E: EthSpec> ExecutionRequestsIzar<E> {
    /// Encode the nonempty batches in ascending EIP-7685 type order. Types 0x09 and 0x0a
    /// identify funding in the private fixture.
    pub fn get_execution_requests_list(&self) -> Vec<Bytes> {
        build_execution_requests_list(vec![
            (
                RequestType::Withdrawal,
                self.withdrawals.is_empty(),
                self.withdrawals.as_ssz_bytes(),
            ),
            (
                RequestType::Consolidation,
                self.consolidations.is_empty(),
                self.consolidations.as_ssz_bytes(),
            ),
            (
                RequestType::BuilderDeposit,
                self.builder_deposits.is_empty(),
                self.builder_deposits.as_ssz_bytes(),
            ),
            (
                RequestType::BuilderExit,
                self.builder_exits.is_empty(),
                self.builder_exits.as_ssz_bytes(),
            ),
            (
                RequestType::VoluntaryExit,
                self.voluntary_exits.is_empty(),
                self.voluntary_exits.as_ssz_bytes(),
            ),
            (
                RequestType::SweepThreshold,
                self.sweep_thresholds.is_empty(),
                self.sweep_thresholds.as_ssz_bytes(),
            ),
            (
                RequestType::CredentialDeposit,
                self.credential_deposits.is_empty(),
                self.credential_deposits.as_ssz_bytes(),
            ),
            (
                RequestType::CredentialTopUp,
                self.credential_top_ups.is_empty(),
                self.credential_top_ups.as_ssz_bytes(),
            ),
        ])
    }

    pub fn requests_hash(&self) -> Hash256 {
        execution_requests_hash(&self.get_execution_requests_list())
    }
}

/// Izar beacon blocks carry the parent's requests. The historical PQ lists authenticate a
/// Heze parent's commitment without creating new PQ registrations in the Izar child.
#[derive(
    Debug, Clone, Default, PartialEq, Educe, Serialize, Deserialize, Encode, Decode, TreeHash,
)]
#[serde(bound = "E: EthSpec", deny_unknown_fields)]
#[educe(Hash(bound(E: EthSpec)))]
#[tree_hash(
    struct_behaviour = "progressive_container",
    active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1)
)]
pub struct ParentExecutionRequests<E: EthSpec> {
    pub deposits: ProgressiveVariableList<HezeDepositRequest>,
    pub withdrawals: ProgressiveVariableList<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>,
    pub consolidations:
        ProgressiveVariableList<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
    pub builder_deposits:
        ProgressiveVariableList<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>,
    pub builder_exits:
        ProgressiveVariableList<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>,
    pub validator_pq_registrations: ProgressiveVariableList<
        ValidatorPqRegistrationRequest,
        E::MaxValidatorPqRegistrationRequestsPerPayload,
    >,
    pub builder_pq_registrations: ProgressiveVariableList<
        BuilderPqRegistrationRequest,
        E::MaxBuilderPqRegistrationRequestsPerPayload,
    >,
    pub voluntary_exits: ProgressiveVariableList<VoluntaryExitRequest, U16>,
    pub sweep_thresholds: ProgressiveVariableList<SetSweepThresholdRequest, U16>,
    pub credential_deposits: DepositRequests,
    pub credential_top_ups: TopUpRequests,
}

impl<E: EthSpec> ParentExecutionRequests<E> {
    pub fn heze_payload(&self) -> Option<ExecutionRequestsHeze<E>> {
        if !self.voluntary_exits.is_empty()
            || !self.sweep_thresholds.is_empty()
            || !self.credential_deposits.is_empty()
            || !self.credential_top_ups.is_empty()
        {
            return None;
        }
        Some(ExecutionRequestsHeze {
            deposits: self.deposits.clone(),
            withdrawals: self.withdrawals.clone(),
            consolidations: self.consolidations.clone(),
            builder_deposits: self.builder_deposits.clone(),
            builder_exits: self.builder_exits.clone(),
            validator_pq_registrations: self.validator_pq_registrations.clone(),
            builder_pq_registrations: self.builder_pq_registrations.clone(),
        })
    }

    pub fn izar_payload(&self) -> Option<ExecutionRequestsIzar<E>> {
        if !self.deposits.is_empty()
            || !self.validator_pq_registrations.is_empty()
            || !self.builder_pq_registrations.is_empty()
        {
            return None;
        }
        Some(ExecutionRequestsIzar {
            withdrawals: self.withdrawals.clone(),
            consolidations: self.consolidations.clone(),
            builder_deposits: self.builder_deposits.clone(),
            builder_exits: self.builder_exits.clone(),
            voluntary_exits: self.voluntary_exits.clone(),
            sweep_thresholds: self.sweep_thresholds.clone(),
            credential_deposits: self.credential_deposits.clone(),
            credential_top_ups: self.credential_top_ups.clone(),
        })
    }
}

impl<E: EthSpec> From<ExecutionRequestsHeze<E>> for ParentExecutionRequests<E> {
    fn from(requests: ExecutionRequestsHeze<E>) -> Self {
        Self {
            deposits: requests.deposits,
            withdrawals: requests.withdrawals,
            consolidations: requests.consolidations,
            builder_deposits: requests.builder_deposits,
            builder_exits: requests.builder_exits,
            validator_pq_registrations: requests.validator_pq_registrations,
            builder_pq_registrations: requests.builder_pq_registrations,
            ..Self::default()
        }
    }
}

impl<E: EthSpec> From<ExecutionRequestsIzar<E>> for ParentExecutionRequests<E> {
    fn from(requests: ExecutionRequestsIzar<E>) -> Self {
        Self {
            withdrawals: requests.withdrawals,
            consolidations: requests.consolidations,
            builder_deposits: requests.builder_deposits,
            builder_exits: requests.builder_exits,
            voluntary_exits: requests.voluntary_exits,
            sweep_thresholds: requests.sweep_thresholds,
            credential_deposits: requests.credential_deposits,
            credential_top_ups: requests.credential_top_ups,
            ..Self::default()
        }
    }
}
