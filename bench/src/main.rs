use {
    agave_feature_set::{FeatureSet, enable_pq_witness_byte_pricing},
    agave_shred_wire_format::{
        constants::{
            DATA_SHREDS_PER_FEC_BLOCK, MERKLE_PROOF_ENTRIES, SIZE_OF_DATA_PAYLOAD,
            sections_with_proof_entries,
        },
        kind::Data as DataLayout,
    },
    serde::Serialize,
    solana_cost_model::{
        block_cost_limits::{
            INSTRUCTION_DATA_BYTES_COST, MAX_BLOCK_UNITS_SIMD_0256, MAX_BLOCK_UNITS_SIMD_0286,
            SIGNATURE_COST, SIGNATURE_WITNESS_BYTE_COST, WRITE_LOCK_UNITS,
        },
        cost_model::CostModel,
        cost_tracker::{CostTracker, CostTrackerLimits},
        shred_limit::DEFAULT_MAX_DATA_SHREDS_PER_SLOT,
        transaction_cost::TransactionCost,
    },
    solana_entry::{
        entry::{Entry, next_hash},
        witness::{reconstruct_entry, split_entry_witnesses, verify_witness_bundle},
    },
    solana_fee::{
        FeeFeatures, SIGNATURE_WITNESS_BASELINE_BYTES, SignatureCounts, WITNESS_FEE_UNIT_BYTES,
        calculate_fee_details_for_tx, calculate_signature_fee, calculate_witness_fee,
    },
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::{VersionedMessage, v1},
    solana_ml_dsa_keypair::MlDsa44Keypair,
    solana_pubkey::Pubkey,
    solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
    solana_sdk_ids::system_program,
    solana_signer::Signer,
    solana_transaction::{
        sanitized::MessageHash,
        versioned::{VersionedTransaction, sanitized::SanitizedVersionedTransaction},
    },
    solana_transaction_status_client_types::UiSignature,
    solana_typed_signature::TypedSigner,
};

const LAMPORTS_PER_SIGNATURE: u64 = 5_000;
const LAMPORTS_PER_SOL: f64 = 1_000_000_000.0;
const SLOTS_PER_SECOND_200MS: f64 = 5.0;
const SECONDS_PER_DAY: f64 = 86_400.0;
const BYTES_PER_TB: f64 = 1_000_000_000_000.0;

#[derive(Serialize)]
struct ProfileMetrics {
    name: String,
    tx_version: String,
    signer_scheme: String,
    num_signers: usize,
    accepted_by_simd0742_8kb_sanitizer: bool,
    tx_wire_bytes: usize,
    message_wire_bytes: usize,
    signature_witness_wire_bytes: usize,
    excess_witness_bytes: u64,
    witness_share_pct: f64,
    cu_signature_cost: u64,
    cu_write_lock_cost: u64,
    cu_data_bytes_cost: u16,
    cu_programs_execution_cost: u64,
    cu_loaded_accounts_data_size_cost: u64,
    cu_total: u64,
    fee_lamports: u64,
    bytes_per_lamport: f64,
    subsidy_vs_ed25519_1sig: f64,
    entry_serialized_bytes_per_tx_in_batch_64: f64,
    pruned_entry_bytes_per_tx_in_batch_64: f64,
    witness_pruning_storage_reduction_pct: f64,
    witness_bundle_verified_and_reconstructed: bool,
    data_shreds_per_tx_in_batch_64: f64,
    shred_capped_tx_per_slot: u64,
    cu_limited_tx_per_slot_60m: u64,
    cu_limited_tx_per_slot_100m: u64,
    cu_used_at_shred_cap: u64,
    pct_of_60m_cu_block_at_shred_cap: f64,
    pct_of_100m_cu_block_at_shred_cap: f64,
    cost_tracker_accepted_all_shred_cap_txs_60m: bool,
    cost_tracker_accepted_all_shred_cap_txs_100m: bool,
    max_effective_tx_per_slot_60m: u64,
    max_effective_slot_bytes_mb_60m: f64,
    max_effective_shred_utilization_pct_60m: f64,
    attack_cost_sol_per_slot_60m: f64,
    attack_cost_sol_per_sec_200ms_60m: f64,
    raw_blockstore_tb_per_day_200ms_60m: f64,
    attack_cost_sol_per_tb_blockstore: f64,
    ui_signatures_json_bytes: usize,
    rpc_json_vs_witness_wire_ratio: f64,
    rpc_json_egress_tb_per_1tb_blockstore: f64,
}

#[derive(Serialize)]
struct Constants {
    lamports_per_signature: u64,
    signature_cu_cost: u64,
    signature_witness_baseline_bytes: u64,
    signature_witness_byte_cu_cost: u64,
    witness_fee_unit_bytes: u64,
    max_block_units_60m: u64,
    max_block_units_100m: u64,
    default_max_data_shreds_per_slot: u32,
    merkle_data_shred_wire_bytes: usize,
    merkle_data_shred_payload_capacity_bytes: usize,
    slot_payload_ceiling_bytes: u64,
    slot_payload_ceiling_mb: f64,
    daily_payload_ceiling_tb_200ms: f64,
    data_shreds_per_fec_block: usize,
}

#[derive(Serialize)]
struct FullBenchmarkReport {
    agave_base_commit: String,
    agave_branch: String,
    constants: Constants,
    before_fix: Vec<ProfileMetrics>,
    after_fix: Vec<ProfileMetrics>,
}

fn build_minimal_message(
    payer: Pubkey,
    extra_ro_signers: &[Pubkey],
    blockhash: Hash,
) -> v1::Message {
    let mut accounts = vec![AccountMeta::new(payer, true)];
    for s in extra_ro_signers {
        accounts.push(AccountMeta::new_readonly(*s, true));
    }
    let ix = Instruction::new_with_bytes(system_program::ID, &[0u8; 4], accounts);
    v1::Message::try_compile_with_config(
        &payer,
        &[ix],
        blockhash,
        v1::TransactionConfig::empty()
            .with_compute_unit_limit(150)
            .with_loaded_accounts_data_size_limit(32 * 1024),
    )
    .expect("compile minimal v1/v2 message")
}

fn compute_excess_witness_bytes(tx: &VersionedTransaction) -> u64 {
    tx.signatures
        .iter()
        .map(|sig| {
            let wire_len = 1usize
                .saturating_add(usize::from(!sig.public_key().is_empty()))
                .saturating_add(sig.public_key().len())
                .saturating_add(sig.signature().len()) as u64;
            wire_len.saturating_sub(SIGNATURE_WITNESS_BASELINE_BYTES)
        })
        .fold(0u64, u64::saturating_add)
}

#[allow(clippy::too_many_arguments)]
fn measure_profile(
    name: &str,
    tx_version: &str,
    signer_scheme: &str,
    tx: &VersionedTransaction,
    shred_payload_cap: usize,
    slot_payload_ceiling: u64,
    feature_set: &FeatureSet,
    fee_features: FeeFeatures,
    ed25519_1sig_bytes_per_lamport: Option<f64>,
) -> ProfileMetrics {
    let tx_wire_bytes = wincode::serialize(tx).expect("serialize tx").len();
    let msg_wire_bytes = wincode::serialize(&tx.message).expect("serialize msg").len();
    let sig_witness_bytes = tx_wire_bytes.saturating_sub(msg_wire_bytes);
    let excess_witness_bytes = compute_excess_witness_bytes(tx);
    let witness_share_pct = (sig_witness_bytes as f64 / tx_wire_bytes as f64) * 100.0;

    let rt_tx_opt = RuntimeTransaction::<SanitizedVersionedTransaction>::try_from(
        tx.clone(),
        MessageHash::Compute,
    )
    .ok();
    let accepted_by_8kb = rt_tx_opt.is_some();

    let (tx_cost, fee_lamports) = if let Some(ref rt_tx) = rt_tx_opt {
        let c = CostModel::calculate_cost(rt_tx, feature_set);
        let f = calculate_fee_details_for_tx(rt_tx, LAMPORTS_PER_SIGNATURE, 0, fee_features)
            .total_fee();
        (c, f)
    } else {
        let num_sigs = tx.signatures.len() as u64;
        let base_sig_fee = calculate_signature_fee(
            SignatureCounts {
                num_transaction_signatures: num_sigs,
                num_ed25519_signatures: 0,
                num_secp256k1_signatures: 0,
                num_secp256r1_signatures: 0,
            },
            LAMPORTS_PER_SIGNATURE,
        );
        let witness_fee = if fee_features.enable_pq_witness_byte_pricing {
            calculate_witness_fee(excess_witness_bytes, LAMPORTS_PER_SIGNATURE)
        } else {
            0
        };
        let witness_cu = if feature_set.is_active(&enable_pq_witness_byte_pricing::id()) {
            excess_witness_bytes.saturating_mul(SIGNATURE_WITNESS_BYTE_COST)
        } else {
            0
        };
        let c = TransactionCost {
            signature_cost: num_sigs * SIGNATURE_COST + witness_cu,
            write_lock_cost: WRITE_LOCK_UNITS,
            data_bytes_cost: 4u16 / (INSTRUCTION_DATA_BYTES_COST as u16),
            programs_execution_cost: 150,
            loaded_accounts_data_size_cost: 8,
            allocated_accounts_data_size: 0,
        };
        (c, base_sig_fee.saturating_add(witness_fee))
    };
    let cu_total = tx_cost.sum();

    let bytes_per_lamport = tx_wire_bytes as f64 / fee_lamports as f64;
    let baseline_bpl = ed25519_1sig_bytes_per_lamport.unwrap_or(bytes_per_lamport);
    let subsidy_vs_ed25519_1sig = bytes_per_lamport / baseline_bpl;

    // Measure actual Entry serialization AND Merkle-committed witness pruning on a 64-tx batch
    let prev_hash = Hash::default();
    let batch_64: Vec<VersionedTransaction> = vec![tx.clone(); 64];
    let entry = Entry {
        num_hashes: 1,
        hash: next_hash(&prev_hash, 1, &batch_64),
        transactions: batch_64,
    };
    let entry_bytes = wincode::serialize(&vec![entry.clone()])
        .expect("serialize entry")
        .len();
    let entry_bytes_per_tx = entry_bytes as f64 / 64.0;

    let (pruned_entry, witness_bundle) = split_entry_witnesses(&entry);
    let pruned_bytes = wincode::serialize(&vec![pruned_entry.clone()])
        .expect("serialize pruned entry")
        .len();
    let pruned_bytes_per_tx = pruned_bytes as f64 / 64.0;
    let witness_pruning_storage_reduction_pct =
        (1.0 - (pruned_bytes as f64 / entry_bytes as f64)) * 100.0;
    let bundle_ok = verify_witness_bundle(&pruned_entry, &witness_bundle)
        && reconstruct_entry(&prev_hash, &pruned_entry, &witness_bundle)
            .map(|rebuilt| rebuilt == entry)
            .unwrap_or(false);

    let data_shreds_per_tx = entry_bytes_per_tx / shred_payload_cap as f64;

    let shred_capped_tx_per_slot = (slot_payload_ceiling as f64 / entry_bytes_per_tx).floor() as u64;
    let cu_limited_tx_per_slot_60m = MAX_BLOCK_UNITS_SIMD_0256 / cu_total.max(1);
    let cu_limited_tx_per_slot_100m = MAX_BLOCK_UNITS_SIMD_0286 / cu_total.max(1);
    let cu_used_at_shred_cap = shred_capped_tx_per_slot.saturating_mul(cu_total);
    let pct_60m = (cu_used_at_shred_cap as f64 / MAX_BLOCK_UNITS_SIMD_0256 as f64) * 100.0;
    let pct_100m = (cu_used_at_shred_cap as f64 / MAX_BLOCK_UNITS_SIMD_0286 as f64) * 100.0;

    let mut tracker_60m = CostTracker::default();
    tracker_60m.set_limits(CostTrackerLimits {
        account_cost: u64::MAX,
        block_cost: MAX_BLOCK_UNITS_SIMD_0256,
        allocated_data_size: u64::MAX,
    });
    let mut tracker_100m = CostTracker::default();
    tracker_100m.set_limits(CostTrackerLimits {
        account_cost: u64::MAX,
        block_cost: MAX_BLOCK_UNITS_SIMD_0286,
        allocated_data_size: u64::MAX,
    });

    let payer_key = tx.message.static_account_keys()[0];
    let mut accepted_60m = true;
    for _ in 0..shred_capped_tx_per_slot {
        if tracker_60m
            .try_add(&tx_cost, std::iter::once(&payer_key))
            .is_err()
        {
            accepted_60m = false;
            break;
        }
    }
    let mut accepted_100m = true;
    for _ in 0..shred_capped_tx_per_slot {
        if tracker_100m
            .try_add(&tx_cost, std::iter::once(&payer_key))
            .is_err()
        {
            accepted_100m = false;
            break;
        }
    }

    let max_effective_tx_60m = shred_capped_tx_per_slot.min(cu_limited_tx_per_slot_60m);
    let effective_bytes_per_slot = max_effective_tx_60m as f64 * entry_bytes_per_tx;
    let effective_mb_per_slot = effective_bytes_per_slot / 1_000_000.0;
    let effective_shred_util_pct =
        (effective_bytes_per_slot / slot_payload_ceiling as f64) * 100.0;
    let attack_cost_sol_per_slot =
        (max_effective_tx_60m as f64 * fee_lamports as f64) / LAMPORTS_PER_SOL;
    let attack_cost_sol_per_sec = attack_cost_sol_per_slot * SLOTS_PER_SECOND_200MS;
    let raw_blockstore_tb_per_day =
        (effective_bytes_per_slot * SLOTS_PER_SECOND_200MS * SECONDS_PER_DAY) / BYTES_PER_TB;
    let attack_cost_sol_per_tb =
        attack_cost_sol_per_slot * (BYTES_PER_TB / effective_bytes_per_slot);

    let ui_sigs = UiSignature::encode_signatures(tx);
    let ui_sigs_json = serde_json::to_string(&ui_sigs).expect("serialize UiSignature JSON");
    let ui_sigs_json_bytes = ui_sigs_json.len();
    let rpc_json_vs_witness_wire_ratio = ui_sigs_json_bytes as f64 / sig_witness_bytes as f64;
    let rpc_json_egress_tb_per_1tb_blockstore = ui_sigs_json_bytes as f64 / entry_bytes_per_tx;

    ProfileMetrics {
        name: name.to_string(),
        tx_version: tx_version.to_string(),
        signer_scheme: signer_scheme.to_string(),
        num_signers: tx.signatures.len(),
        accepted_by_simd0742_8kb_sanitizer: accepted_by_8kb,
        tx_wire_bytes,
        message_wire_bytes: msg_wire_bytes,
        signature_witness_wire_bytes: sig_witness_bytes,
        excess_witness_bytes,
        witness_share_pct,
        cu_signature_cost: tx_cost.signature_cost(),
        cu_write_lock_cost: tx_cost.write_lock_cost(),
        cu_data_bytes_cost: tx_cost.data_bytes_cost(),
        cu_programs_execution_cost: tx_cost.programs_execution_cost(),
        cu_loaded_accounts_data_size_cost: tx_cost.loaded_accounts_data_size_cost(),
        cu_total,
        fee_lamports,
        bytes_per_lamport,
        subsidy_vs_ed25519_1sig,
        entry_serialized_bytes_per_tx_in_batch_64: entry_bytes_per_tx,
        pruned_entry_bytes_per_tx_in_batch_64: pruned_bytes_per_tx,
        witness_pruning_storage_reduction_pct,
        witness_bundle_verified_and_reconstructed: bundle_ok,
        data_shreds_per_tx_in_batch_64: data_shreds_per_tx,
        shred_capped_tx_per_slot,
        cu_limited_tx_per_slot_60m,
        cu_limited_tx_per_slot_100m,
        cu_used_at_shred_cap,
        pct_of_60m_cu_block_at_shred_cap: pct_60m,
        pct_of_100m_cu_block_at_shred_cap: pct_100m,
        cost_tracker_accepted_all_shred_cap_txs_60m: accepted_60m,
        cost_tracker_accepted_all_shred_cap_txs_100m: accepted_100m,
        max_effective_tx_per_slot_60m: max_effective_tx_60m,
        max_effective_slot_bytes_mb_60m: effective_mb_per_slot,
        max_effective_shred_utilization_pct_60m: effective_shred_util_pct,
        attack_cost_sol_per_slot_60m: attack_cost_sol_per_slot,
        attack_cost_sol_per_sec_200ms_60m: attack_cost_sol_per_sec,
        raw_blockstore_tb_per_day_200ms_60m: raw_blockstore_tb_per_day,
        attack_cost_sol_per_tb_blockstore: attack_cost_sol_per_tb,
        ui_signatures_json_bytes: ui_sigs_json_bytes,
        rpc_json_vs_witness_wire_ratio,
        rpc_json_egress_tb_per_1tb_blockstore,
    }
}

fn run_suite(
    txs: &[(&str, &str, &str, &VersionedTransaction)],
    shred_payload_cap: usize,
    slot_payload_ceiling: u64,
    feature_set: &FeatureSet,
    fee_features: FeeFeatures,
) -> Vec<ProfileMetrics> {
    let mut out = Vec::with_capacity(txs.len());
    let mut baseline_bpl = None;
    for (name, ver, scheme, tx) in txs {
        let m = measure_profile(
            name,
            ver,
            scheme,
            tx,
            shred_payload_cap,
            slot_payload_ceiling,
            feature_set,
            fee_features,
            baseline_bpl,
        );
        if baseline_bpl.is_none() {
            baseline_bpl = Some(m.bytes_per_lamport);
        }
        out.push(m);
    }
    out
}

fn main() {
    let sections = sections_with_proof_entries::<DataLayout>(MERKLE_PROOF_ENTRIES, false)
        .expect("32:32 merkle data shred sections");
    let shred_payload_cap = sections.body.len();
    let slot_payload_ceiling =
        u64::from(DEFAULT_MAX_DATA_SHREDS_PER_SLOT) * (shred_payload_cap as u64);

    let blockhash = Hash::new_unique();
    let ed1 = Keypair::new();
    let ed2 = Keypair::new();
    let ml1 = MlDsa44Keypair::from_seed(&[1u8; 32]);
    let ml2 = MlDsa44Keypair::from_seed(&[2u8; 32]);
    let ml3 = MlDsa44Keypair::from_seed(&[3u8; 32]);

    let tx_ed1 = VersionedTransaction::try_new(
        VersionedMessage::V1(build_minimal_message(ed1.pubkey(), &[], blockhash)),
        &[&ed1],
    )
    .expect("ed1 v1");
    let tx_ed2 = VersionedTransaction::try_new(
        VersionedMessage::V1(build_minimal_message(
            ed1.pubkey(),
            &[ed2.pubkey()],
            blockhash,
        )),
        &[&ed1, &ed2],
    )
    .expect("ed2 v1");
    let tx_ml1 = VersionedTransaction::try_new_typed(
        VersionedMessage::V2(build_minimal_message(ml1.address(), &[], blockhash)),
        &[&ml1 as &dyn TypedSigner],
    )
    .expect("ml1 v2");
    let tx_ml2 = VersionedTransaction::try_new_typed(
        VersionedMessage::V2(build_minimal_message(
            ml1.address(),
            &[ml2.address()],
            blockhash,
        )),
        &[&ml1 as &dyn TypedSigner, &ml2 as &dyn TypedSigner],
    )
    .expect("ml2 v2");
    let tx_ml3 = VersionedTransaction::try_new_typed(
        VersionedMessage::V2(build_minimal_message(
            ml1.address(),
            &[ml2.address(), ml3.address()],
            blockhash,
        )),
        &[
            &ml1 as &dyn TypedSigner,
            &ml2 as &dyn TypedSigner,
            &ml3 as &dyn TypedSigner,
        ],
    )
    .expect("ml3 v2");

    let suite = [
        ("ed25519_1sig_v1", "V1", "Ed25519", &tx_ed1),
        ("ed25519_2sig_v1", "V1", "Ed25519", &tx_ed2),
        ("mldsa44_1sig_v2", "V2", "ML-DSA-44", &tx_ml1),
        ("mldsa44_2sig_v2_8kb", "V2", "ML-DSA-44", &tx_ml2),
        ("mldsa44_3sig_v2_12kb", "V2", "ML-DSA-44", &tx_ml3),
    ];

    let mut fs_before = FeatureSet::all_enabled();
    fs_before.deactivate(&enable_pq_witness_byte_pricing::id());
    let ff_before = FeeFeatures {
        enable_pq_witness_byte_pricing: false,
    };

    let fs_after = FeatureSet::all_enabled();
    let ff_after = FeeFeatures {
        enable_pq_witness_byte_pricing: true,
    };

    let report = FullBenchmarkReport {
        agave_base_commit: "6f54b247b0a5ebcf26bf4ed6cc4bca1f69ffb5d7".to_string(),
        agave_branch: "pq-witness-separation-and-fee-fix".to_string(),
        constants: Constants {
            lamports_per_signature: LAMPORTS_PER_SIGNATURE,
            signature_cu_cost: SIGNATURE_COST,
            signature_witness_baseline_bytes: SIGNATURE_WITNESS_BASELINE_BYTES,
            signature_witness_byte_cu_cost: SIGNATURE_WITNESS_BYTE_COST,
            witness_fee_unit_bytes: WITNESS_FEE_UNIT_BYTES,
            max_block_units_60m: MAX_BLOCK_UNITS_SIMD_0256,
            max_block_units_100m: MAX_BLOCK_UNITS_SIMD_0286,
            default_max_data_shreds_per_slot: DEFAULT_MAX_DATA_SHREDS_PER_SLOT,
            merkle_data_shred_wire_bytes: SIZE_OF_DATA_PAYLOAD,
            merkle_data_shred_payload_capacity_bytes: shred_payload_cap,
            slot_payload_ceiling_bytes: slot_payload_ceiling,
            slot_payload_ceiling_mb: slot_payload_ceiling as f64 / 1_000_000.0,
            daily_payload_ceiling_tb_200ms: (slot_payload_ceiling as f64
                * SLOTS_PER_SECOND_200MS
                * SECONDS_PER_DAY)
                / BYTES_PER_TB,
            data_shreds_per_fec_block: DATA_SHREDS_PER_FEC_BLOCK,
        },
        before_fix: run_suite(&suite, shred_payload_cap, slot_payload_ceiling, &fs_before, ff_before),
        after_fix: run_suite(&suite, shred_payload_cap, slot_payload_ceiling, &fs_after, ff_after),
    };

    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
