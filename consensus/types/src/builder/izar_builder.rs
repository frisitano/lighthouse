use std::{
    hash::{Hash, Hasher},
    ops::{Deref, DerefMut},
};

use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

use crate::{Address, Epoch, pq_verification::XmssPublicKey};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct BuilderIzarData {
    pub pubkey: XmssPublicKey,
    #[serde(with = "serde_utils::quoted_u8")]
    pub version: u8,
    #[serde(with = "serde_utils::address_hex")]
    pub execution_address: Address,
    #[serde(with = "serde_utils::quoted_u64")]
    pub balance: u64,
    pub deposit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
}

/// Native Izar registry entry with a compatibility view for common balances and epochs.
/// The view deliberately has no usable BLS key. Authentication uses the native `pubkey`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "BuilderIzarData", into = "BuilderIzarData")]
pub struct BuilderIzar {
    pub pubkey: XmssPublicKey,
    common: super::Builder,
}

impl From<BuilderIzarData> for BuilderIzar {
    fn from(data: BuilderIzarData) -> Self {
        Self {
            pubkey: data.pubkey,
            common: super::Builder {
                pubkey: bls::PublicKeyBytes::empty(),
                version: data.version,
                execution_address: data.execution_address,
                balance: data.balance,
                deposit_epoch: data.deposit_epoch,
                withdrawable_epoch: data.withdrawable_epoch,
            },
        }
    }
}

impl BuilderIzar {
    fn data(&self) -> BuilderIzarData {
        BuilderIzarData {
            pubkey: self.pubkey,
            version: self.version,
            execution_address: self.execution_address,
            balance: self.balance,
            deposit_epoch: self.deposit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }
}

impl From<BuilderIzar> for BuilderIzarData {
    fn from(entry: BuilderIzar) -> Self {
        entry.data()
    }
}

impl Deref for BuilderIzar {
    type Target = super::Builder;

    fn deref(&self) -> &Self::Target {
        &self.common
    }
}

impl DerefMut for BuilderIzar {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.common
    }
}

impl Hash for BuilderIzar {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.data().hash(state);
    }
}

impl ssz::Encode for BuilderIzar {
    fn is_ssz_fixed_len() -> bool {
        <BuilderIzarData as ssz::Encode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <BuilderIzarData as ssz::Encode>::ssz_fixed_len()
    }

    fn ssz_bytes_len(&self) -> usize {
        self.data().ssz_bytes_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.data().ssz_append(buf);
    }
}

impl ssz::Decode for BuilderIzar {
    fn is_ssz_fixed_len() -> bool {
        <BuilderIzarData as ssz::Decode>::is_ssz_fixed_len()
    }

    fn ssz_fixed_len() -> usize {
        <BuilderIzarData as ssz::Decode>::ssz_fixed_len()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, ssz::DecodeError> {
        BuilderIzarData::from_ssz_bytes(bytes).map(Self::from)
    }
}

impl tree_hash::TreeHash for BuilderIzar {
    fn tree_hash_type() -> tree_hash::TreeHashType {
        BuilderIzarData::tree_hash_type()
    }

    fn tree_hash_packed_encoding(&self) -> tree_hash::PackedEncoding {
        self.data().tree_hash_packed_encoding()
    }

    fn tree_hash_packing_factor() -> usize {
        BuilderIzarData::tree_hash_packing_factor()
    }

    fn tree_hash_root(&self) -> tree_hash::Hash256 {
        self.data().tree_hash_root()
    }
}

impl PartialEq for BuilderIzar {
    fn eq(&self, other: &Self) -> bool {
        self.data() == other.data()
    }
}

impl Eq for BuilderIzar {}
