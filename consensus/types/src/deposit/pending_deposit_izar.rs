use alloy_primitives::FixedBytes;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

use crate::{Hash256, Slot, pq_verification::XmssPublicKey};

/// Key encoding used by the Izar pending queue and the retained 48-byte request fields.
pub fn izar_pending_pubkey(key: &XmssPublicKey) -> FixedBytes<48> {
    let mut bytes = [0; 48];
    bytes[8..].copy_from_slice(key.as_bytes());
    bytes.into()
}

#[derive(
    Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode, TreeHash,
)]
#[serde(deny_unknown_fields)]
pub struct PendingDepositIzar {
    pub pubkey: FixedBytes<48>,
    pub withdrawal_credentials: Hash256,
    #[serde(with = "serde_utils::quoted_u64")]
    pub amount: u64,
    pub signature: FixedBytes<96>,
    pub slot: Slot,
    pub is_credential_deposit: bool,
    pub is_credential_top_up: bool,
    #[serde(with = "serde_utils::quoted_u64")]
    pub sweep_threshold: u64,
}
