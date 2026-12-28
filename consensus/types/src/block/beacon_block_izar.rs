use crate::{EthSpec, ExecutionPayloadBid, pq_verification::XmssSignature};
use educe::Educe;
use serde::{Deserialize, Serialize};
use ssz_derive::{Decode, Encode};
use tree_hash_derive::TreeHash;

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary), arbitrary(bound = "E: EthSpec"))]
#[derive(Debug, Clone, PartialEq, Educe, Serialize, Deserialize, Encode, Decode, TreeHash)]
#[serde(bound = "E: EthSpec", deny_unknown_fields)]
#[educe(Hash(bound(E: EthSpec)))]
pub struct SignedExecutionPayloadBidIzar<E: EthSpec> {
    pub message: ExecutionPayloadBid<E>,
    pub signature: XmssSignature,
}

impl<E: EthSpec> SignedExecutionPayloadBidIzar<E> {
    pub fn empty() -> Self {
        Self { message: ExecutionPayloadBid::default(), signature: XmssSignature::empty() }
    }
}
