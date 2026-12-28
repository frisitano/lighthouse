//! Bind a trusted offline EL replay result to the payload accepted by consensus.

use alloy_primitives::Bytes;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use types::{
    EthSpec, ExecutionBlockHash, ExecutionPayloadGloas, Hash256, VersionedHash,
    execution_requests_hash,
};

use crate::{PayloadRlpError, keccak::keccak256, verify_payload_rlp};

/// Context validated by the replay driver from the pinned bundle and its genesis state.
pub struct ReplayContext<'a> {
    pub client: &'a str,
    pub revision: &'a str,
    pub execution_genesis_hash: ExecutionBlockHash,
    pub sealed_genesis_sha256: &'a str,
    pub migration_parent: ExecutionBlockHash,
    pub chain_id: u64,
}

/// Inputs derived from a verified signed envelope and bid and digest-checked manifest files.
pub struct ReplayPayload<'a, E: EthSpec> {
    pub case_id: &'a str,
    pub payload: &'a ExecutionPayloadGloas<E>,
    pub parent_beacon_block_root: Hash256,
    pub admitted_execution_parent: ExecutionBlockHash,
    pub versioned_hashes: &'a [VersionedHash],
    pub execution_requests: &'a [Bytes],
    pub block_rlp: &'a [u8],
    pub witness_json: &'a [u8],
}

#[derive(Debug)]
pub enum ReplayRecordError {
    UntrustedDigest,
    Decode(serde_json::Error),
    ContextMismatch,
    MissingRecord,
    DuplicateRecord,
    PayloadMismatch,
    Rlp(PayloadRlpError),
}

/// Output of an independent replay. File identity and the expected EL build must be supplied
/// by the caller through a trusted channel, independently of the bundle and this file.
pub struct TrustedReplayRecords(ReplayRecordSet);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecordSet {
    client: String,
    revision: String,
    execution_genesis_hash: ExecutionBlockHash,
    sealed_genesis_sha256: String,
    migration_parent: ExecutionBlockHash,
    chain_id: u64,
    records: Vec<ReplayRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayRecord {
    pub case_id: String,
    pub slot: u64,
    pub block_hash: ExecutionBlockHash,
    pub parent_hash: ExecutionBlockHash,
    pub parent_beacon_block_root: Hash256,
    pub state_root: Hash256,
    pub receipts_root: Hash256,
    pub execution_requests: Vec<Bytes>,
    pub execution_requests_hash: Hash256,
    pub block_access_list: Bytes,
    pub block_access_list_hash: Hash256,
    pub block_rlp_sha256: String,
    pub witness_json_sha256: String,
}

impl TrustedReplayRecords {
    pub fn from_pinned_json(
        bytes: &[u8],
        expected_sha256: &str,
    ) -> Result<Self, ReplayRecordError> {
        if hex::encode(Sha256::digest(bytes)) != expected_sha256 {
            return Err(ReplayRecordError::UntrustedDigest);
        }
        serde_json::from_slice(bytes)
            .map(Self)
            .map_err(ReplayRecordError::Decode)
    }

    /// Verify the selected record before admitting the EL result. This does not run an EL or
    /// establish trust in the caller-supplied digest.
    pub fn bind<E: EthSpec>(
        &self,
        context: &ReplayContext<'_>,
        input: &ReplayPayload<'_, E>,
    ) -> Result<&ReplayRecord, ReplayRecordError> {
        if self.0.client != context.client
            || self.0.revision != context.revision
            || self.0.execution_genesis_hash != context.execution_genesis_hash
            || self.0.sealed_genesis_sha256 != context.sealed_genesis_sha256
            || self.0.migration_parent != context.migration_parent
            || self.0.chain_id != context.chain_id
        {
            return Err(ReplayRecordError::ContextMismatch);
        }

        let payload = input.payload;
        let requests_hash = execution_requests_hash(input.execution_requests);
        let mut records = self.0.records.iter().filter(|record| {
            record.case_id == input.case_id && record.slot == payload.slot_number.as_u64()
        });
        let record = records.next().ok_or(ReplayRecordError::MissingRecord)?;
        if records.next().is_some() {
            return Err(ReplayRecordError::DuplicateRecord);
        }
        if record.block_hash != payload.block_hash
            || record.parent_hash != payload.parent_hash
            || record.parent_hash != input.admitted_execution_parent
            || record.parent_beacon_block_root != input.parent_beacon_block_root
            || record.state_root != payload.state_root
            || record.receipts_root != payload.receipts_root
            || record.execution_requests != input.execution_requests
            || record.execution_requests_hash != requests_hash
            || !record
                .block_access_list
                .iter()
                .eq(payload.block_access_list.iter())
            || record.block_access_list_hash != keccak256(&record.block_access_list)
            || record.block_rlp_sha256 != hex::encode(Sha256::digest(input.block_rlp))
            || record.witness_json_sha256 != hex::encode(Sha256::digest(input.witness_json))
        {
            return Err(ReplayRecordError::PayloadMismatch);
        }
        verify_payload_rlp(
            payload,
            input.parent_beacon_block_root,
            requests_hash,
            input.versioned_hashes,
            input.block_rlp,
        )
        .map_err(ReplayRecordError::Rlp)?;
        Ok(record)
    }
}
