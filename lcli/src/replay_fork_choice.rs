//! Offline replay of signed Izar branches through production fork choice.

use crate::replay_paired_history::{FileRef, read_bundle_file, read_digest};
use beacon_chain::{
    BeaconChain, BeaconForkChoiceStore, BeaconSnapshot, PayloadVerificationStatus, builder::Witness,
};
use clap::{Arg, ArgMatches, Command, ValueEnum, value_parser};
use execution_layer::{
    NewPayloadRequest,
    offline_replay::{ReplayContext, ReplayPayload, TrustedReplayRecords},
};
use fork_choice::{
    AttestationFromBlock, ExecutionVerdict, ForkChoice, ForkChoiceStore, ResetPayloadStatuses,
};
use serde::Deserialize;
use serde_json::{Value, json};
use slot_clock::TestingSlotClock;
use ssz::{Decode, Encode};
use state_processing::{
    BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot, VerifySignatures,
    envelope_processing::verify_execution_payload_envelope, per_block_processing,
    per_block_processing::verify_attestation_for_state, state_advance::complete_state_advance,
};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use store::{
    HotColdDB, ItemStore, MemoryStore, StoreConfig, database::interface::BeaconNodeBackend,
};
use types::{
    Attestation, AttestationIzar, BeaconState, ChainSpec, Config, EthSpec, ExecutionBlockHash,
    ForkName, ForkVersionDecode, GnosisEthSpec, Hash256, MainnetEthSpec, MinimalEthSpec,
    SignedBeaconBlock, SignedExecutionPayloadEnvelope, Slot,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    config: FileRef,
    anchor_block: FileRef,
    anchor_state: FileRef,
    execution: Option<ExecutionContext>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionContext {
    client: String,
    revision: String,
    execution_genesis_hash: ExecutionBlockHash,
    sealed_genesis: FileRef,
    migration_parent: ExecutionBlockHash,
    chain_id: u64,
    anchor_execution_parent: ExecutionBlockHash,
}

impl ExecutionContext {
    fn as_replay_context(&self) -> ReplayContext<'_> {
        ReplayContext {
            client: &self.client,
            revision: &self.revision,
            execution_genesis_hash: self.execution_genesis_hash,
            sealed_genesis_sha256: &self.sealed_genesis.sha256,
            migration_parent: self.migration_parent,
            chain_id: self.chain_id,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    current_slot: u64,
    event: Event,
    expected_head_root: Option<Hash256>,
    expected_payload_status: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Tick,
    Reopen,
    Block {
        block: FileRef,
        delay_millis: u64,
    },
    Attestation {
        attestation: FileRef,
    },
    Envelope {
        block_root: Hash256,
        envelope: FileRef,
        verified_el: FileRef,
        case_id: String,
        block_rlp: FileRef,
        witness_json: FileRef,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProcessMode {
    Checkpoint,
    Resume,
    Continuous,
}

pub fn command() -> Command {
    Command::new("replay-fork-choice")
        .about("Replay signed Izar fixture branches through the local fork-choice store")
        .arg(
            Arg::new("bundle-root")
                .long("bundle-root")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("manifest")
                .long("manifest")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("process-mode")
                .long("process-mode")
                .value_parser(value_parser!(ProcessMode)),
        )
        .arg(
            Arg::new("persistent-dir")
                .long("persistent-dir")
                .value_parser(value_parser!(PathBuf))
                .help("Create a fresh local database directory and verify it after reopening"),
        )
        .arg(
            Arg::new("manifest-sha256")
                .long("manifest-sha256")
                .required(true),
        )
}

pub fn run(matches: &ArgMatches) -> Result<Value, String> {
    let root = matches
        .get_one::<PathBuf>("bundle-root")
        .ok_or("missing bundle root")?
        .canonicalize()
        .map_err(debug)?;
    let path = matches
        .get_one::<PathBuf>("manifest")
        .ok_or("missing manifest path")?;
    let digest = matches
        .get_one::<String>("manifest-sha256")
        .ok_or("missing manifest digest")?;
    let manifest: Manifest = serde_json::from_slice(&read_digest(path, digest)?).map_err(debug)?;
    if manifest.schema_version != 1 || manifest.steps.is_empty() {
        return Err("invalid fork-choice manifest version or empty steps".into());
    }
    let config: Config =
        yaml_serde::from_slice(&read_bundle_file(&root, &manifest.config)?).map_err(debug)?;
    let read = |file: &FileRef| read_bundle_file(&root, file);
    let persistent = matches
        .get_one::<PathBuf>("persistent-dir")
        .map(PathBuf::as_path);
    let mode = matches.get_one::<ProcessMode>("process-mode").copied();
    if matches!(mode, Some(ProcessMode::Checkpoint | ProcessMode::Resume)) && persistent.is_none() {
        return Err("checkpoint and resume require --persistent-dir".into());
    }
    if mode.is_some()
        && manifest
            .steps
            .iter()
            .filter(|step| matches!(step.event, Event::Reopen))
            .count()
            != 1
    {
        return Err("process mode requires exactly one reopen event".into());
    }
    match config.preset_base.as_str() {
        "minimal" => replay::<MinimalEthSpec>(manifest, config, read, persistent, mode, digest),
        "mainnet" => replay::<MainnetEthSpec>(manifest, config, read, persistent, mode, digest),
        "gnosis" => replay::<GnosisEthSpec>(manifest, config, read, persistent, mode, digest),
        _ => Err("unsupported preset".into()),
    }
}

fn replay<E: EthSpec>(
    manifest: Manifest,
    config: Config,
    read: impl Fn(&FileRef) -> Result<Vec<u8>, String>,
    persistent: Option<&Path>,
    mode: Option<ProcessMode>,
    digest: &str,
) -> Result<Value, String> {
    let spec = Arc::new(ChainSpec::from_config::<E>(&config).ok_or("invalid chain configuration")?);
    let mut store_config = StoreConfig::default();
    store_config.hierarchy_config.exponents = vec![0, 7];
    let result = if let Some(path) = persistent {
        let marker = path.join("fixture-manifest.sha256");
        if mode == Some(ProcessMode::Resume) {
            if std::fs::read_to_string(&marker).map_err(debug)? != digest {
                return Err("checkpoint manifest digest mismatch".into());
            }
        } else {
            std::fs::create_dir(path).map_err(debug)?;
        }
        let reopen = || open_persistent::<E>(path, store_config.clone(), spec.clone());
        let db = reopen()?;
        let result = replay_in_store(manifest, &read, spec.clone(), db, &reopen, mode)?;
        if mode == Some(ProcessMode::Checkpoint) {
            std::fs::write(marker, digest).map_err(debug)?;
            return Ok(json!({"schema_version": 1, "steps": result.reports}));
        }
        let reopened = open_persistent::<E>(path, store_config, spec)?;
        for &(block_root, state_root) in &result.states {
            verify_stored_state(&reopened, block_root, state_root)?;
            let block = reopened
                .get_full_block(&block_root)
                .map_err(debug)?
                .ok_or("missing block after database reopen")?;
            if block.canonical_root() != block_root || block.state_root() != state_root {
                return Err("stored block mismatch after database reopen".into());
            }
        }
        for (root, bytes) in &result.envelopes {
            let stored = reopened
                .get_signed_payload_envelope(root, ForkName::Izar)
                .map_err(debug)?
                .ok_or("missing signed envelope after database reopen")?;
            if stored.as_ssz_bytes() != *bytes {
                return Err("signed envelope mismatch after database reopen".into());
            }
        }
        result
    } else {
        let db = Arc::new(
            HotColdDB::<E, MemoryStore, MemoryStore>::open_ephemeral(store_config, spec.clone())
                .map_err(debug)?,
        );
        replay_in_store(
            manifest,
            &read,
            spec,
            db,
            &|| Err("reopen requires --persistent-dir".into()),
            mode,
        )?
    };
    let mut report = json!({"schema_version": 1, "steps": result.reports});
    if persistent.is_some() {
        report["reopened_states"] = json!(result.states.len());
        report["reopened_envelopes"] = json!(result.envelopes.len());
    }
    Ok(report)
}

struct ReplayResult {
    reports: Vec<Value>,
    states: Vec<(Hash256, Hash256)>,
    envelopes: Vec<(Hash256, Vec<u8>)>,
}

fn replay_in_store<E: EthSpec, Backend: ItemStore>(
    manifest: Manifest,
    read: &impl Fn(&FileRef) -> Result<Vec<u8>, String>,
    spec: Arc<ChainSpec>,
    mut db: Arc<HotColdDB<E, Backend, Backend>>,
    reopen: &impl Fn() -> Result<Arc<HotColdDB<E, Backend, Backend>>, String>,
    mode: Option<ProcessMode>,
) -> Result<ReplayResult, String> {
    let anchor = Arc::new(
        SignedBeaconBlock::<E>::from_ssz_bytes(&read(&manifest.anchor_block)?, &spec)
            .map_err(debug)?,
    );
    let mut state =
        BeaconState::<E>::from_ssz_bytes(&read(&manifest.anchor_state)?, &spec).map_err(debug)?;
    state.build_caches(&spec).map_err(debug)?;
    let anchor_root = anchor.canonical_root();
    let state_root = state.update_tree_hash_cache().map_err(debug)?;
    let mut header = state.latest_block_header().clone();
    if header.state_root.is_zero() {
        header.state_root = state_root;
    }
    if anchor.fork_name_unchecked() != ForkName::Izar
        || state.slot() != anchor.slot()
        || state_root != anchor.state_root()
        || header.canonical_root() != anchor_root
    {
        return Err("anchor block and post-state do not match".into());
    }

    type ReplayChain<E, Backend> = Witness<TestingSlotClock, E, Backend, Backend>;
    let resume = mode == Some(ProcessMode::Resume);
    let mut fc = if resume {
        BeaconChain::<ReplayChain<E, Backend>>::load_fork_choice(
            db.clone(),
            ResetPayloadStatuses::OnlyWithInvalidPayload,
            &spec,
        )
        .map_err(debug)?
        .ok_or("missing persisted fork choice")?
    } else {
        let anchor_info = db
            .init_anchor_info(anchor.parent_root(), anchor.slot(), anchor.slot(), false)
            .map_err(debug)?;
        db.hot_db.do_atomically(vec![anchor_info]).map_err(debug)?;
        db.put_block(&anchor_root, (*anchor).clone())
            .map_err(debug)?;
        db.put_state(&state_root, &state).map_err(debug)?;
        let store = BeaconForkChoiceStore::get_forkchoice_store(
            db.clone(),
            BeaconSnapshot::new(anchor.clone(), None, anchor_root, state.clone()),
        )
        .map_err(debug)?;
        ForkChoice::from_anchor(
            store,
            anchor_root,
            &anchor,
            &state,
            Some(anchor.slot()),
            &spec,
        )
        .map_err(debug)?
    };
    let mut admitted = HashSet::new();
    if let Some(execution) = &manifest.execution {
        read(&execution.sealed_genesis)?;
        if execution.chain_id != spec.deposit_chain_id
            || execution.anchor_execution_parent != *state.latest_block_hash().map_err(debug)?
        {
            return Err("execution context does not match the trusted anchor".into());
        }
        admitted.insert(execution.anchor_execution_parent);
    }
    let mut envelopes = Vec::new();
    let mut last_tick = anchor.slot();
    let mut reports = Vec::new();
    let mut stored = vec![(anchor_root, state_root)];
    let mut steps = manifest.steps.as_slice();
    if resume {
        let index = steps
            .iter()
            .position(|step| matches!(step.event, Event::Reopen))
            .ok_or("missing restore boundary")?;
        let (prior, remaining) = steps.split_at(index);
        last_tick = fc.fc_store().get_current_slot();
        if remaining
            .first()
            .is_none_or(|step| Slot::new(step.current_slot) != last_tick)
            || !fc.contains_block(&anchor_root)
            || !fc.queued_attestations().is_empty()
        {
            return Err("restored fork choice does not match the checkpoint boundary".into());
        }
        for step in prior {
            match &step.event {
                Event::Block { block, .. } => {
                    let block = SignedBeaconBlock::<E>::from_ssz_bytes(&read(block)?, &spec)
                        .map_err(debug)?;
                    let root = block.canonical_root();
                    if !fc.contains_block(&root) {
                        return Err(format!("missing block {root} in restored fork choice"));
                    }
                    stored.push((root, block.state_root()));
                }
                Event::Envelope {
                    block_root,
                    envelope,
                    ..
                } => {
                    let bytes = read(envelope)?;
                    let restored = db
                        .get_signed_payload_envelope(block_root, ForkName::Izar)
                        .map_err(debug)?
                        .ok_or("missing checkpointed signed envelope")?;
                    if restored.as_ssz_bytes() != bytes
                        || !fc.is_payload_received(block_root)
                        || fc
                            .get_block_execution_status_assuming_full(block_root)
                            .map_err(debug)?
                            != Some(ExecutionVerdict::Valid)
                    {
                        return Err(format!(
                            "missing verified payload {block_root} in restored fork choice"
                        ));
                    }
                    admitted.insert(restored.payload().block_hash);
                    envelopes.push((*block_root, bytes));
                }
                _ => {}
            }
        }
        steps = remaining;
    }

    for step in steps {
        let tick = Slot::new(step.current_slot);
        if tick < last_tick {
            return Err("fork-choice ticks must be monotonic".into());
        }
        last_tick = tick;
        let mut restored_fork_choice = false;
        let mut checkpointed_fork_choice = false;
        match &step.event {
            Event::Tick => {}
            Event::Reopen if mode == Some(ProcessMode::Continuous) => {}
            Event::Reopen if resume => {
                restored_fork_choice = true;
            }
            Event::Reopen if mode == Some(ProcessMode::Checkpoint) => {
                fc.get_head(tick, &spec).map_err(debug)?;
                let operation = BeaconChain::<ReplayChain<E, Backend>>::persist_fork_choice_in_batch_standalone(
                    &fc, db.get_config(),
                ).map_err(debug)?;
                db.hot_db.do_atomically(vec![operation]).map_err(debug)?;
                checkpointed_fork_choice = true;
            }
            Event::Reopen => {
                let head = fc.get_head(tick, &spec).map_err(debug)?;
                let verdicts = envelopes
                    .iter()
                    .map(|(root, _)| {
                        fc.get_block_execution_status_assuming_full(root)
                            .map_err(debug)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let operation = BeaconChain::<ReplayChain<E, Backend>>::persist_fork_choice_in_batch_standalone(
                    &fc, db.get_config(),
                ).map_err(debug)?;
                db.hot_db.do_atomically(vec![operation]).map_err(debug)?;
                drop(fc);
                drop(db);
                db = reopen()?;
                fc = BeaconChain::<ReplayChain<E, Backend>>::load_fork_choice(
                    db.clone(),
                    ResetPayloadStatuses::OnlyWithInvalidPayload,
                    &spec,
                )
                .map_err(debug)?
                .ok_or("missing persisted fork choice")?;
                let restored = fc.get_head(tick, &spec).map_err(debug)?;
                if restored != head {
                    return Err(format!("persisted fork-choice head changed at tick {tick}"));
                }
                for (root, _) in &stored {
                    if !fc.contains_block(root) {
                        return Err(format!("missing block {root} in restored fork choice"));
                    }
                }
                for ((root, _), verdict) in envelopes.iter().zip(verdicts) {
                    if !fc.is_payload_received(root)
                        || fc
                            .get_block_execution_status_assuming_full(root)
                            .map_err(debug)?
                            != verdict
                    {
                        return Err(format!(
                            "payload status changed for {root} after fork-choice restore"
                        ));
                    }
                }
                restored_fork_choice = true;
            }
            Event::Block {
                block,
                delay_millis,
            } => {
                let block =
                    SignedBeaconBlock::<E>::from_ssz_bytes(&read(&block)?, &spec).map_err(debug)?;
                let parent = db
                    .get_full_block(&block.parent_root())
                    .map_err(debug)?
                    .ok_or("unknown block parent")?;
                let mut post = db
                    .get_state(&parent.state_root(), Some(parent.slot()), false)
                    .map_err(debug)?
                    .ok_or("missing parent state")?;
                complete_state_advance(
                    &mut post,
                    Some(parent.state_root()),
                    block.slot(),
                    None,
                    &spec,
                )
                .map_err(debug)?;
                per_block_processing(
                    &mut post,
                    &block,
                    BlockSignatureStrategy::VerifyBulk,
                    VerifyBlockRoot::True,
                    &mut ConsensusContext::new(block.slot()),
                    &spec,
                )
                .map_err(debug)?;
                post.build_caches(&spec).map_err(debug)?;
                let post_root = post.update_tree_hash_cache().map_err(debug)?;
                if post_root != block.state_root() {
                    return Err(format!(
                        "signed state root mismatch at slot {}",
                        block.slot()
                    ));
                }
                let root = block.canonical_root();
                fc.on_block(
                    tick,
                    block.message(),
                    root,
                    Duration::from_millis(*delay_millis),
                    &post,
                    PayloadVerificationStatus::Irrelevant,
                    &spec,
                )
                .map_err(debug)?;
                db.put_block(&root, block).map_err(debug)?;
                db.put_state(&post_root, &post).map_err(debug)?;
                verify_stored_state(&db, root, post_root)?;
                stored.push((root, post_root));
            }
            Event::Envelope {
                block_root,
                envelope,
                verified_el,
                case_id,
                block_rlp,
                witness_json,
            } => {
                let context = manifest
                    .execution
                    .as_ref()
                    .ok_or("missing execution context")?;
                let block = db
                    .get_full_block(&block_root)
                    .map_err(debug)?
                    .ok_or("unknown envelope block")?;
                let post = db
                    .get_state(&block.state_root(), Some(block.slot()), false)
                    .map_err(debug)?
                    .ok_or("missing envelope post-state")?;
                let bytes = read(&envelope)?;
                let envelope = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes_by_fork(
                    &bytes,
                    block.fork_name_unchecked(),
                )
                .map_err(debug)?;
                verify_execution_payload_envelope(
                    &post,
                    &envelope,
                    VerifySignatures::True,
                    block.state_root(),
                    &spec,
                )
                .map_err(debug)?;
                let request =
                    beacon_chain::payload_envelope_verification::build_new_payload_request(
                        &envelope, &block,
                    )
                    .map_err(debug)?;
                let NewPayloadRequest::Gloas(request) = request else {
                    return Err("envelope must use the typed Engine request".into());
                };
                let execution_parent = *post.latest_block_hash().map_err(debug)?;
                if !admitted.contains(&execution_parent) {
                    return Err("envelope execution parent has no admitted replay".into());
                }
                let records = TrustedReplayRecords::from_pinned_json(
                    &read(&verified_el)?,
                    &verified_el.sha256,
                )
                .map_err(debug)?;
                let batches = request.execution_requests.get_execution_requests_list();
                let record = records
                    .bind(
                        &context.as_replay_context(),
                        &ReplayPayload {
                            case_id: &case_id,
                            payload: request.execution_payload,
                            parent_beacon_block_root: request.parent_beacon_block_root,
                            admitted_execution_parent: execution_parent,
                            versioned_hashes: &request.versioned_hashes,
                            execution_requests: &batches,
                            block_rlp: &read(&block_rlp)?,
                            witness_json: &read(&witness_json)?,
                        },
                    )
                    .map_err(debug)?;
                fc.on_payload_envelope_received(
                    *block_root,
                    PayloadVerificationStatus::Verified,
                    record.block_hash,
                )
                .map_err(debug)?;
                let mut ops = Vec::new();
                db.payload_envelope_as_kv_store_ops(&block_root, &envelope, &mut ops);
                db.hot_db.do_atomically(ops).map_err(debug)?;
                admitted.insert(record.block_hash);
                envelopes.push((*block_root, bytes));
            }
            Event::Attestation { attestation } => {
                let attestation = Attestation::Izar(
                    AttestationIzar::<E>::from_ssz_bytes(&read(&attestation)?).map_err(debug)?,
                );
                let data = attestation.data();
                let voted = db
                    .get_full_block(&data.beacon_block_root)
                    .map_err(debug)?
                    .ok_or("unknown voted block")?;
                let mut vote_state = db
                    .get_state(&voted.state_root(), Some(voted.slot()), false)
                    .map_err(debug)?
                    .ok_or("missing voted state")?;
                complete_state_advance(
                    &mut vote_state,
                    Some(voted.state_root()),
                    data.slot,
                    None,
                    &spec,
                )
                .map_err(debug)?;
                let mut context = ConsensusContext::new(data.slot);
                let indexed = verify_attestation_for_state(
                    &vote_state,
                    attestation.to_ref(),
                    &mut context,
                    VerifySignatures::True,
                    &spec,
                )
                .map_err(debug)?;
                fc.on_attestation(tick, indexed, AttestationFromBlock::False, &spec)
                    .map_err(debug)?;
            }
        }
        let head = fc.get_head(tick, &spec).map_err(debug)?;
        if step
            .expected_head_root
            .is_some_and(|expected| expected != head.root())
        {
            return Err(format!(
                "head root mismatch at tick {tick}: {}",
                head.root()
            ));
        }
        let payload_status = format!("{:?}", head.payload_status());
        if step
            .expected_payload_status
            .as_deref()
            .is_some_and(|expected| expected != payload_status)
        {
            return Err(format!(
                "head payload status mismatch at tick {tick}: {payload_status}"
            ));
        }
        let mut report = json!({"current_slot": step.current_slot, "head_root": head.root(),
            "payload_status": payload_status});
        if restored_fork_choice {
            report["restored_fork_choice"] = json!(true);
        }
        if mode.is_some() {
            report["queued_attestations"] = json!(
                fc.queued_attestations()
                    .values()
                    .map(Vec::len)
                    .sum::<usize>()
            );
        }
        if checkpointed_fork_choice {
            report["checkpointed_fork_choice"] = json!(true);
        }
        reports.push(report);
        if checkpointed_fork_choice {
            break;
        }
    }
    Ok(ReplayResult {
        reports,
        states: stored,
        envelopes,
    })
}

fn open_persistent<E: EthSpec>(
    path: &Path,
    config: StoreConfig,
    spec: Arc<ChainSpec>,
) -> Result<Arc<HotColdDB<E, BeaconNodeBackend, BeaconNodeBackend>>, String> {
    HotColdDB::open(
        &path.join("hot"),
        &path.join("cold"),
        &path.join("blobs"),
        |_, current, target| {
            if current == target {
                Ok(())
            } else {
                Err(store::Error::MigrationError(
                    "unexpected fixture database schema".into(),
                ))
            }
        },
        config,
        spec,
    )
    .map_err(debug)
}

fn verify_stored_state<E: EthSpec, Backend: ItemStore>(
    db: &HotColdDB<E, Backend, Backend>,
    block_root: Hash256,
    state_root: Hash256,
) -> Result<(), String> {
    let (mut restored, stored_block_root) = db
        .load_hot_state(&state_root, false)
        .map_err(debug)?
        .ok_or("missing stored branch state")?;
    if stored_block_root != block_root
        || restored.update_tree_hash_cache().map_err(debug)? != state_root
    {
        return Err(format!(
            "stored branch state root mismatch at slot {}",
            restored.slot()
        ));
    }
    Ok(())
}

fn debug(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}
