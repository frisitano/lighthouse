use std::{
    hash::{Hash, Hasher},
    ops::{Deref, DerefMut},
};

use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

use crate::{
    Address, Epoch,
    pq_verification::{VrfRoot, XmssPublicKey},
};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(deny_unknown_fields)]
#[tree_hash(
    struct_behaviour = "progressive_container",
    active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)
)]
pub struct ValidatorIzarData {
    #[serde(with = "serde_utils::quoted_u8")]
    pub version: u8,
    pub pubkey: XmssPublicKey,
    pub vrf_root: VrfRoot,
    #[serde(with = "serde_utils::address_hex")]
    pub execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    pub max_effective_balance: u64,
    #[serde(with = "serde_utils::quoted_u64")]
    pub effective_balance: u64,
    pub slashed: bool,
    pub activation_eligibility_epoch: Epoch,
    pub activation_epoch: Epoch,
    pub exit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
}

/// Native Izar registry entry with a compatibility view for common balances and epochs.
/// The view deliberately has no usable BLS key. Authentication uses the native `pubkey`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "ValidatorIzarData", into = "ValidatorIzarData")]
pub struct ValidatorIzar {
    pub pubkey: XmssPublicKey,
    pub vrf_root: VrfRoot,
    pub version: u8,
    pub execution_address: Address,
    pub max_effective_balance: u64,
    common: super::Validator,
}

impl From<ValidatorIzarData> for ValidatorIzar {
    fn from(data: ValidatorIzarData) -> Self {
        Self {
            pubkey: data.pubkey,
            vrf_root: data.vrf_root,
            version: data.version,
            execution_address: data.execution_address,
            max_effective_balance: data.max_effective_balance,
            common: super::Validator {
                pubkey: bls::PublicKeyBytes::empty(),
                withdrawal_credentials: crate::Hash256::ZERO,
                effective_balance: data.effective_balance,
                slashed: data.slashed,
                activation_eligibility_epoch: data.activation_eligibility_epoch,
                activation_epoch: data.activation_epoch,
                exit_epoch: data.exit_epoch,
                withdrawable_epoch: data.withdrawable_epoch,
            },
        }
    }
}

impl ValidatorIzar {
    pub fn withdrawal_address(&self) -> Option<Address> {
        (self.execution_address != Address::ZERO).then_some(self.execution_address)
    }

    pub fn is_fully_withdrawable_validator(&self, balance: u64, epoch: Epoch) -> bool {
        self.withdrawal_address().is_some() && self.withdrawable_epoch <= epoch && balance > 0
    }

    pub fn is_partially_withdrawable_validator(&self, balance: u64) -> bool {
        self.withdrawal_address().is_some()
            && self.effective_balance == self.max_effective_balance
            && balance > self.max_effective_balance
    }

    fn data(&self) -> ValidatorIzarData {
        ValidatorIzarData {
            pubkey: self.pubkey,
            vrf_root: self.vrf_root,
            version: self.version,
            execution_address: self.execution_address,
            max_effective_balance: self.max_effective_balance,
            effective_balance: self.effective_balance,
            slashed: self.slashed,
            activation_eligibility_epoch: self.activation_eligibility_epoch,
            activation_epoch: self.activation_epoch,
            exit_epoch: self.exit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }
}

impl From<ValidatorIzar> for ValidatorIzarData {
    fn from(entry: ValidatorIzar) -> Self {
        entry.data()
    }
}

impl Deref for ValidatorIzar {
    type Target = super::Validator;

    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

impl DerefMut for ValidatorIzar {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.common
    }
}

impl Hash for ValidatorIzar {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.data().hash(state);
    }
}

impl ssz::Encode for ValidatorIzar {
    fn is_ssz_fixed_len() -> bool {
        <ValidatorIzarData as ssz::Encode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <ValidatorIzarData as ssz::Encode>::ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        self.data().ssz_bytes_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.data().ssz_append(buf);
    }
}

impl ssz::Decode for ValidatorIzar {
    fn is_ssz_fixed_len() -> bool {
        <ValidatorIzarData as ssz::Decode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <ValidatorIzarData as ssz::Decode>::ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, ssz::DecodeError> {
        ValidatorIzarData::from_ssz_bytes(bytes).map(Self::from)
    }
}

impl tree_hash::TreeHash for ValidatorIzar {
    fn tree_hash_type() -> tree_hash::TreeHashType {
        ValidatorIzarData::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
        self.data().tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        ValidatorIzarData::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> tree_hash::Hash256 {
        self.data().tree_hash_root()
    }
}

impl PartialEq for ValidatorIzar {
    fn eq(&self, other: &Self) -> bool {
        self.data() == other.data()
    }
}

impl Eq for ValidatorIzar {}
