use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use ssz_types::ProgressiveVariableList;
use tree_hash_derive::TreeHash;
use typenum::U16384;

use crate::Epoch;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(deny_unknown_fields)]
pub struct AttestingSetIzar {
    pub epoch: Epoch,
    #[serde(with = "ssz_types::serde_utils::quoted_u64_var_list")]
    pub core: ProgressiveVariableList<u64, U16384>,
    #[serde(with = "ssz_types::serde_utils::quoted_u64_var_list")]
    pub orbit: ProgressiveVariableList<u64, U16384>,
    #[serde(with = "serde_utils::quoted_u64")]
    pub orbit_candidate_count: u64,
}
