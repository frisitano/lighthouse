//! Replay the reviewed Lighthouse v1 bundle through the ordinary consensus transition.

use beacon_chain::payload_envelope_verification::build_new_payload_request;
use clap::{Arg, ArgMatches, Command, value_parser};
use ethereum_hashing::hash_fixed;
use execution_layer::{
    NewPayloadRequest,
    offline_replay::{ReplayContext, ReplayPayload, TrustedReplayRecords},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use state_processing::{
    BlockProcessingError, BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot,
    VerifySignatures,
    envelope_processing::verify_execution_payload_envelope,
    per_block_processing,
    per_block_processing::errors::{ExecutionPayloadBidInvalid, HeaderInvalid},
    state_advance::complete_state_advance,
};
use std::{
    any::TypeId,
    collections::HashSet,
    fmt::Debug,
    fs,
    path::{Component, Path, PathBuf},
};
use tree_hash::TreeHash;
use types::{
    BeaconBlockBodyRef, BeaconState, ChainSpec, Config, EthSpec, ExecutionBlockHash,
    ExecutionPayloadBid, ForkName, ForkVersionDecode, GnosisEthSpec, Hash256, MainnetEthSpec,
    MinimalEthSpec, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Slot,
    pq_registration::ValidatorPqRegistration, pq_verification::XmssPublicKey,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileRef {
    path: PathBuf,
    pub(crate) sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    consensus_spec_revision: String,
    config: FileRef,
    genesis: FileRef,
    genesis_state_root: Hash256,
    el_context: ElContext,
    expected_migration: Migration,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElContext {
    sealed_genesis: FileRef,
    execution_genesis_hash: ExecutionBlockHash,
    chain_id: u64,
    migration_parent: ExecutionBlockHash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    heze_finalized_epoch: u64,
    surviving_keys: Vec<XmssPublicKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    slot: u64,
    signed_beacon_block_ssz: FileRef,
    #[serde(deserialize_with = "required_optional")]
    signed_execution_payload_envelope_ssz: Option<FileRef>,
    #[serde(deserialize_with = "required_optional")]
    el_replay: Option<ElReplay>,
    #[serde(default)]
    expected: Map<String, Value>,
}

fn required_optional<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ElReplay {
    case_id: String,
    block_rlp: FileRef,
    witness_json: FileRef,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedConfig {
    chain_id: u64,
    registry_deposit: GethSeal,
    registry_deposit_fixture: RethSeal,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GethSeal {
    coverage_start: u64,
    cutoff: u64,
    migration_parent: ExecutionBlockHash,
    surviving_keys: Vec<XmssPublicKey>,
}

#[derive(Deserialize)]
struct RethSeal {
    coverage_start_block: u64,
    cutoff_block: u64,
    migration_parent_hash: ExecutionBlockHash,
    surviving_keys: Vec<XmssPublicKey>,
}

#[derive(Serialize)]
pub struct Failure {
    slot: Option<u64>,
    stage: &'static str,
    message: String,
}

impl Failure {
    fn new(slot: Option<u64>, stage: &'static str, message: impl Into<String>) -> Self {
        Self {
            slot,
            stage,
            message: message.into(),
        }
    }

    fn at(slot: u64, stage: &'static str, error: impl Debug) -> Self {
        Self::new(Some(slot), stage, format!("{error:?}"))
    }
}

#[derive(Serialize)]
struct StepReport {
    slot: u64,
    fork: ForkName,
    beacon_block_root: Hash256,
    beacon_state_root: Hash256,
    parent_payload_status: &'static str,
    parent_execution_requests_carriage_root: Hash256,
    parent_execution_requests_root: Option<Hash256>,
    execution_requests_root: Option<Hash256>,
    execution_requests_hash: Option<Hash256>,
    el_block_hash: Option<ExecutionBlockHash>,
}

#[derive(Serialize)]
pub struct Report {
    schema_version: u32,
    status: &'static str,
    steps: Vec<StepReport>,
    first_error: Option<Failure>,
}

impl Report {
    pub fn succeeded(&self) -> bool {
        self.first_error.is_none()
    }
}

pub fn command() -> Command {
    Command::new("replay-paired-history")
        .about("Verify a Lighthouse v1 paired history using pinned offline EL records")
        .arg(path_arg("bundle-root"))
        .arg(path_arg("manifest"))
        .arg(path_arg("el-records"))
        .arg(required_arg("manifest-sha256"))
        .arg(required_arg("el-records-sha256"))
        .arg(required_arg("el-client"))
        .arg(required_arg("el-revision"))
}

fn required_arg(name: &'static str) -> Arg {
    Arg::new(name).long(name).required(true)
}

fn path_arg(name: &'static str) -> Arg {
    required_arg(name).value_parser(value_parser!(PathBuf))
}

pub fn run(matches: &ArgMatches) -> Report {
    let mut steps = Vec::new();
    let first_error = run_bundle(matches, &mut steps).err();
    Report {
        schema_version: 1,
        status: if first_error.is_none() { "ok" } else { "error" },
        steps,
        first_error,
    }
}

fn run_bundle(matches: &ArgMatches, reports: &mut Vec<StepReport>) -> Result<(), Failure> {
    if TypeId::of::<bls::Signature>() != TypeId::of::<bls::blst_implementations::Signature>() {
        return Err(Failure::new(
            None,
            "config",
            "requires real BLS verification",
        ));
    }
    let root = fs::canonicalize(arg::<PathBuf>(matches, "bundle-root")?)
        .map_err(|error| Failure::new(None, "manifest", error.to_string()))?;
    let manifest_bytes = read_digest(
        arg::<PathBuf>(matches, "manifest")?,
        arg::<String>(matches, "manifest-sha256")?,
    )
    .map_err(|message| Failure::new(None, "manifest", message))?;
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| Failure::new(None, "manifest", error.to_string()))?;
    if manifest.schema_version != 1
        || manifest.consensus_spec_revision.len() != 40
        || !manifest
            .consensus_spec_revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || manifest.steps.is_empty()
        || manifest
            .steps
            .windows(2)
            .any(|pair| pair[0].slot >= pair[1].slot)
    {
        return Err(Failure::new(
            None,
            "manifest",
            "invalid v1 identity or slot order",
        ));
    }

    let config = read_bundle_file(&root, &manifest.config)
        .and_then(|bytes| yaml_serde::from_slice::<Config>(&bytes).map_err(|e| e.to_string()))
        .map_err(|message| Failure::new(None, "config", message))?;
    let sealed_bytes = read_bundle_file(&root, &manifest.el_context.sealed_genesis)
        .map_err(|message| Failure::new(None, "genesis", message))?;
    let seal = serde_json::from_slice::<SealedGenesis>(&sealed_bytes)
        .map_err(|error| Failure::new(None, "genesis", error.to_string()))?
        .config;
    let el = &manifest.el_context;
    if seal.chain_id != el.chain_id
        || seal.registry_deposit.migration_parent != el.migration_parent
        || seal.registry_deposit_fixture.migration_parent_hash != el.migration_parent
        || seal.registry_deposit.coverage_start
            != seal.registry_deposit_fixture.coverage_start_block
        || seal.registry_deposit.coverage_start > seal.registry_deposit.cutoff
        || seal.registry_deposit.cutoff != seal.registry_deposit_fixture.cutoff_block
        || seal.registry_deposit.surviving_keys != manifest.expected_migration.surviving_keys
        || seal.registry_deposit_fixture.surviving_keys
            != manifest.expected_migration.surviving_keys
    {
        return Err(Failure::new(
            None,
            "genesis",
            "sealed genesis and manifest disagree",
        ));
    }

    let records_path = arg::<PathBuf>(matches, "el-records")?;
    let records = TrustedReplayRecords::from_pinned_json(
        &fs::read(records_path)
            .map_err(|error| Failure::new(None, "el_replay", error.to_string()))?,
        arg::<String>(matches, "el-records-sha256")?,
    )
    .map_err(|error| Failure::new(None, "el_replay", format!("{error:?}")))?;
    let engine = ReplayContext {
        client: arg::<String>(matches, "el-client")?,
        revision: arg::<String>(matches, "el-revision")?,
        execution_genesis_hash: el.execution_genesis_hash,
        sealed_genesis_sha256: &el.sealed_genesis.sha256,
        migration_parent: el.migration_parent,
        chain_id: el.chain_id,
    };
    let bundle = Bundle {
        root: &root,
        manifest: &manifest,
        engine,
        records,
        cutoff_block: seal.registry_deposit.cutoff,
    };

    match config.preset_base.as_str() {
        "minimal" => replay::<MinimalEthSpec>(bundle, &config, reports),
        "mainnet" => replay::<MainnetEthSpec>(bundle, &config, reports),
        "gnosis" => replay::<GnosisEthSpec>(bundle, &config, reports),
        _ => Err(Failure::new(None, "config", "unsupported preset")),
    }
}

#[derive(Deserialize)]
struct SealedGenesis {
    config: SealedConfig,
}

fn arg<'a, T: Clone + Send + Sync + 'static>(
    matches: &'a ArgMatches,
    name: &str,
) -> Result<&'a T, Failure> {
    matches
        .get_one::<T>(name)
        .ok_or_else(|| Failure::new(None, "manifest", format!("missing --{name}")))
}

struct Bundle<'a> {
    root: &'a Path,
    manifest: &'a Manifest,
    engine: ReplayContext<'a>,
    records: TrustedReplayRecords,
    cutoff_block: u64,
}

pub(crate) fn read_digest(path: &Path, sha256: &str) -> Result<Vec<u8>, String> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if hex::encode(hash_fixed(&bytes)) != sha256 {
        return Err(format!("digest mismatch for {}", path.display()));
    }
    Ok(bytes)
}

pub(crate) fn read_bundle_file(root: &Path, file: &FileRef) -> Result<Vec<u8>, String> {
    if file.path.as_os_str().is_empty()
        || !file
            .path
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(format!("invalid bundle path {}", file.path.display()));
    }
    let resolved = root
        .join(&file.path)
        .canonicalize()
        .map_err(|error| error.to_string())?;
    if !resolved.starts_with(root) || !resolved.is_file() {
        return Err(format!(
            "file is outside the bundle or is not regular: {}",
            file.path.display()
        ));
    }
    read_digest(&resolved, &file.sha256)
}

fn replay<E: EthSpec>(
    bundle: Bundle<'_>,
    config: &Config,
    reports: &mut Vec<StepReport>,
) -> Result<(), Failure> {
    let spec = ChainSpec::from_config::<E>(config)
        .ok_or_else(|| Failure::new(None, "config", "invalid chain configuration"))?;
    let izar_epoch = spec
        .izar_fork_epoch
        .filter(|epoch| *epoch != spec.far_future_epoch)
        .ok_or_else(|| Failure::new(None, "config", "Izar must be scheduled"))?;
    if spec.fork_name_at_slot::<E>(spec.genesis_slot) != ForkName::Heze
        || spec.deposit_chain_id != bundle.engine.chain_id
    {
        return Err(Failure::new(
            None,
            "config",
            "expected Heze genesis on the sealed EL chain",
        ));
    }
    let genesis = read_bundle_file(bundle.root, &bundle.manifest.genesis)
        .map_err(|message| Failure::new(None, "genesis", message))?;
    let mut state = BeaconState::<E>::from_ssz_bytes(&genesis, &spec)
        .map_err(|error| Failure::new(None, "genesis", format!("{error:?}")))?;
    let mut state_root = state
        .update_tree_hash_cache()
        .map_err(|error| Failure::new(None, "genesis", format!("{error:?}")))?;
    if state.slot() != spec.genesis_slot
        || state_root != bundle.manifest.genesis_state_root
        || state.latest_block_hash().ok().copied() != Some(bundle.engine.execution_genesis_hash)
    {
        return Err(Failure::new(
            None,
            "genesis",
            "CL genesis root or execution anchor mismatch",
        ));
    }

    let mut admitted_tip = bundle.engine.execution_genesis_hash;
    let mut admitted = HashSet::from([admitted_tip]);
    let mut cutoff_verified = false;
    for step in &bundle.manifest.steps {
        let slot = Slot::new(step.slot);
        if slot <= state.slot()
            || step.el_replay.is_some() != step.signed_execution_payload_envelope_ssz.is_some()
        {
            return Err(Failure::new(
                Some(step.slot),
                "manifest",
                "invalid slot or unpaired envelope and EL input",
            ));
        }

        let fork = spec.fork_name_at_slot::<E>(slot);
        // Capture the Heze registration records before slot advancement consumes them.
        // Epoch processing may advance finality at the boundary. Use the finalized epoch
        // carried by the actual migrated state, not the pre-advance checkpoint.
        let historical_registrations = if fork == ForkName::Izar {
            state.as_heze().ok().map(|heze| {
                heze.validator_pq_registrations
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
            })
        } else {
            None
        };
        complete_state_advance(&mut state, Some(state_root), slot, None, &spec)
            .map_err(|error| Failure::at(step.slot, "slot_transition", error))?;
        if let Some(registrations) = historical_registrations {
            verify_migration::<E>(&state, &registrations, step.slot, admitted_tip, &bundle)?;
        }

        let bytes = read_bundle_file(bundle.root, &step.signed_beacon_block_ssz)
            .map_err(|message| Failure::new(Some(step.slot), "block_decode", message))?;
        let block = SignedBeaconBlock::<E>::from_ssz_bytes(&bytes, &spec)
            .map_err(|error| Failure::at(step.slot, "block_decode", error))?;
        if block.slot() != slot || block.fork_name_unchecked() != fork {
            return Err(Failure::new(
                Some(step.slot),
                "block_decode",
                "block slot or fork mismatch",
            ));
        }

        let body = block.message().body();
        let (bid, carriage_root) = bid_and_carriage(body)
            .map_err(|message| Failure::new(Some(step.slot), "parent_requests", message))?;
        let parent_bid = state
            .latest_execution_payload_bid()
            .map_err(|error| Failure::at(step.slot, "parent_requests", error))?;
        let full_parent = bid.parent_block_hash == parent_bid.block_hash;
        if !admitted.contains(&bid.parent_block_hash) {
            return Err(Failure::new(
                Some(step.slot),
                "el_binding",
                "bid depends on an unverified execution parent",
            ));
        }
        let parent_requests_root = full_parent.then_some(parent_bid.execution_requests_root);

        let mut context = ConsensusContext::new(slot);
        per_block_processing(
            &mut state,
            &block,
            BlockSignatureStrategy::VerifyBulk,
            VerifyBlockRoot::True,
            &mut context,
            &spec,
        )
        .map_err(|error| Failure::at(step.slot, transition_stage(&error), error))?;
        state_root = state
            .update_tree_hash_cache()
            .map_err(|error| Failure::at(step.slot, "state_root", error))?;
        if state_root != block.state_root() {
            return Err(Failure::new(
                Some(step.slot),
                "state_root",
                "reconstructed post-state root differs from signed state root",
            ));
        }

        let mut report = StepReport {
            slot: step.slot,
            fork,
            beacon_block_root: block.canonical_root(),
            beacon_state_root: state_root,
            parent_payload_status: if full_parent { "full" } else { "empty" },
            parent_execution_requests_carriage_root: carriage_root,
            parent_execution_requests_root: parent_requests_root,
            execution_requests_root: None,
            execution_requests_hash: None,
            el_block_hash: None,
        };
        if let (Some(file), Some(replay)) =
            (&step.signed_execution_payload_envelope_ssz, &step.el_replay)
        {
            let bytes = read_bundle_file(bundle.root, file)
                .map_err(|message| Failure::new(Some(step.slot), "envelope_decode", message))?;
            let envelope =
                SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes_by_fork(&bytes, fork)
                    .map_err(|error| Failure::at(step.slot, "envelope_decode", error))?;
            verify_execution_payload_envelope(
                &state,
                &envelope,
                VerifySignatures::True,
                state_root,
                &spec,
            )
            .map_err(|error| Failure::at(step.slot, "envelope_verify", error))?;

            let request = build_new_payload_request(&envelope, &block)
                .map_err(|error| Failure::at(step.slot, "el_binding", error))?;
            let NewPayloadRequest::Gloas(request) = request else {
                return Err(Failure::new(
                    Some(step.slot),
                    "el_binding",
                    "wrong Engine payload request shape",
                ));
            };
            let payload = request.execution_payload;
            let requests = request.execution_requests;
            let batches = requests.get_execution_requests_list();
            let block_rlp = read_bundle_file(bundle.root, &replay.block_rlp)
                .map_err(|message| Failure::new(Some(step.slot), "el_replay", message))?;
            let witness_json = read_bundle_file(bundle.root, &replay.witness_json)
                .map_err(|message| Failure::new(Some(step.slot), "el_replay", message))?;
            if payload.parent_hash != admitted_tip {
                return Err(Failure::new(
                    Some(step.slot),
                    "el_binding",
                    "EL replay does not extend the admitted execution history",
                ));
            }
            if payload.block_number == bundle.cutoff_block {
                if cutoff_verified
                    || fork != ForkName::Izar
                    || envelope.slot().epoch(E::slots_per_epoch()) != izar_epoch
                    || payload.parent_hash != bundle.engine.migration_parent
                {
                    return Err(Failure::new(
                        Some(step.slot),
                        "el_binding",
                        "wrong execution cutoff anchor",
                    ));
                }
                cutoff_verified = true;
            } else if payload.block_number > bundle.cutoff_block && !cutoff_verified {
                return Err(Failure::new(
                    Some(step.slot),
                    "el_binding",
                    "cutoff replay missing before post-cutoff payload",
                ));
            }
            let record = bundle
                .records
                .bind(
                    &bundle.engine,
                    &ReplayPayload {
                        case_id: &replay.case_id,
                        payload,
                        parent_beacon_block_root: request.parent_beacon_block_root,
                        admitted_execution_parent: admitted_tip,
                        versioned_hashes: &request.versioned_hashes,
                        execution_requests: &batches,
                        block_rlp: &block_rlp,
                        witness_json: &witness_json,
                    },
                )
                .map_err(|error| Failure::at(step.slot, "el_binding", error))?;
            if !admitted.insert(record.block_hash) {
                return Err(Failure::new(
                    Some(step.slot),
                    "el_binding",
                    "duplicate admitted execution block",
                ));
            }
            admitted_tip = record.block_hash;
            report.execution_requests_root = Some(requests.tree_hash_root());
            report.execution_requests_hash = Some(record.execution_requests_hash);
            report.el_block_hash = Some(record.block_hash);
        }

        let actual = serde_json::to_value(&report)
            .map_err(|error| Failure::at(step.slot, "manifest", error))?;
        for (name, expected) in &step.expected {
            if actual.get(name) != Some(expected) {
                return Err(Failure::new(
                    Some(step.slot),
                    "manifest",
                    format!("expected {name} differs from replay result"),
                ));
            }
        }
        reports.push(report);
    }
    if !cutoff_verified {
        return Err(Failure::new(
            None,
            "el_binding",
            "sealed cutoff payload was never replayed",
        ));
    }
    Ok(())
}

fn bid_and_carriage<E: EthSpec>(
    body: BeaconBlockBodyRef<'_, E>,
) -> Result<(&ExecutionPayloadBid<E>, Hash256), &'static str> {
    match body {
        BeaconBlockBodyRef::Heze(body) => Ok((
            &body.signed_execution_payload_bid.message,
            body.parent_execution_requests.tree_hash_root(),
        )),
        BeaconBlockBodyRef::Izar(body) => Ok((
            &body.signed_execution_payload_bid.message,
            body.parent_execution_requests.tree_hash_root(),
        )),
        _ => Err("v1 requires a Heze or Izar signed block"),
    }
}

fn verify_migration<E: EthSpec>(
    state: &BeaconState<E>,
    registrations: &[ValidatorPqRegistration],
    slot: u64,
    admitted_tip: ExecutionBlockHash,
    bundle: &Bundle<'_>,
) -> Result<(), Failure> {
    let BeaconState::Izar(state) = state else {
        return Err(Failure::new(
            Some(slot),
            "slot_transition",
            "first Izar state was not produced",
        ));
    };
    let expected = &bundle.manifest.expected_migration;
    let finalized_epoch = state.finalized_checkpoint.epoch;
    let finalized_slot = finalized_epoch.start_slot(E::slots_per_epoch());
    let mut surviving_keys = Vec::new();
    for registration in registrations
        .iter()
        .filter(|entry| entry.slot <= finalized_slot && entry.validator_index == entry.target_index)
    {
        let key = registration
            .pq_data
            .0
            .first_chunk::<40>()
            .copied()
            .map(XmssPublicKey::from)
            .ok_or_else(|| {
                Failure::new(
                    Some(slot),
                    "slot_transition",
                    "invalid finalized XMSS key width",
                )
            })?;
        let index = usize::try_from(registration.validator_index)
            .map_err(|error| Failure::at(slot, "slot_transition", error))?;
        if state
            .validators
            .get(index)
            .map(|validator| validator.pubkey)
            != Some(key)
        {
            return Err(Failure::new(
                Some(slot),
                "slot_transition",
                "finalized XMSS key missing from migrated registry",
            ));
        }
        surviving_keys.push(key);
    }
    if finalized_epoch.as_u64() != expected.heze_finalized_epoch
        || surviving_keys != expected.surviving_keys
        || admitted_tip != bundle.engine.migration_parent
    {
        return Err(Failure::new(
            Some(slot),
            "slot_transition",
            "finalized Heze migration state or admitted EL anchor differs from the seal",
        ));
    }
    Ok(())
}

fn transition_stage(error: &BlockProcessingError) -> &'static str {
    match error {
        BlockProcessingError::BulkSignatureVerificationFailed
        | BlockProcessingError::SignatureSetError(_)
        | BlockProcessingError::RandaoSignatureInvalid
        | BlockProcessingError::HeaderInvalid {
            reason: HeaderInvalid::ProposalSignatureInvalid,
        }
        | BlockProcessingError::ExecutionPayloadBidInvalid {
            reason: ExecutionPayloadBidInvalid::BadSignature,
        } => "block_signatures",
        BlockProcessingError::ExecutionRequestsRootMismatch { .. }
        | BlockProcessingError::NonEmptyParentExecutionRequests
        | BlockProcessingError::PreForkParentPqRegistrationRequests
        | BlockProcessingError::InvalidIzarParentRequestFields => "parent_requests",
        _ => "block_transition",
    }
}
