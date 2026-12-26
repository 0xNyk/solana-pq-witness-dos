# Solana Post-Quantum (ML-DSA-44) Shred Starvation, Storage Subsidy & Prunable Witness Separation

Reproducible Rust benchmark suite, verified `apfitzge/agave` patch, and draft SIMD proving and fixing three pre-mainnet post-quantum (PQ) DoS and storage-economics vulnerabilities in Solana TxV2 (SIMD-0759 / SIMD-0742).

![Solana PQ Shred Starvation, Storage Subsidy & Witness Separation Fix](./pq-shred-starvation-chart.png)

## Key Measured Findings (`apfitzge/agave` @ `6f54b247`)

All numbers below are measured directly by compiling against `apfitzge/agave` (`pq_tx_sdk_integration`, `5.0.0-alpha.2`) crates: `solana-fee`, `solana-cost-model`, `solana-entry`, `solana-runtime-transaction`, `agave-feature-set`, `agave-shred-wire-format`, and `solana-transaction-status-client-types`.

- **Exact Merkle Data Shred Payload Capacity:** `963 bytes` per 1,203-byte 32:32 chained Merkle data shred (`DEFAULT_MAX_DATA_SHREDS_PER_SLOT = 32,768` -> **31,555,584 B = 31.56 MB/slot**, **13.63 TB/day** at 200ms slots).
- **13.10%-CU Shred Starvation Attack (Before Fix):** Just **4,138** minimal 2-signer ML-DSA-44 transactions (7,624 B wire, 1,899 CUs each) saturate all 32,768 data shreds while consuming only **13.10% of a 60M CU block** (**7.86% of a 100M CU block**) for **0.04138 SOL/slot** (0.207 SOL/sec). `CostTracker::try_add` accepts every transaction, starving 86.9% of block compute.
- **58.34x Witness Byte-per-Lamport Subsidy (Before Fix):** Flat 5,000 lamports/signature lets an attacker flood 1 TB of raw validator blockstore for **1,296.1 to 1,316.7 SOL/TB** (versus 26,613.4 to 35,103.1 SOL/TB for Ed25519).
- **2.02x JSON RPC Egress Amplification (Before Fix):** `UiSignature::MlDsa44` hex-encodes `signature` and `public_key` into 7,527 B (1-sig) / 15,053 B (2-sig) / 22,579 B (3-sig) JSON, turning 1 TB of blockstore into **1.95 to 1.98 TB** of JSON egress per RPC subscriber.

## Before vs. After Fix Comparison

| Profile | Wire Size (B) | CU / Tx (Before -> After) | Fee Lamports (Before -> After) | % of 60M CU at Shred Cap (Before -> After) | % of 100M CU at Shred Cap (Before -> After) | Shred Starvation (Before -> After) | Flood Cost SOL/TB (Before -> After) | Pruned Entry Reduction |
|---|---:|---:|---:|---:|---:|---|---:|---:|
| `ed25519_1sig_v1` | 187 | 1,179 -> 1,179 | 5,000 -> 5,000 | 330.0% -> 330.0% | 198.0% -> 198.0% | Blocked -> Blocked | 26,613.4 -> 26,613.4 | 33.8% |
| `ed25519_2sig_v1` | 284 | 1,899 -> 1,899 | 10,000 -> 10,000 | 350.6% -> 350.6% | 210.4% -> 210.4% | Blocked -> Blocked | 35,103.1 -> 35,103.1 | 44.8% |
| `mldsa44_1sig_v2` | 3,857 | 1,179 -> 15,855 | 5,000 -> 295,000 | 16.1% -> 216.1% | 9.6% -> 129.7% | **Vulnerable -> Blocked** | 1,296.1 -> **76,467.0** | **96.8%** |
| `mldsa44_2sig_v2_8kb` | 7,624 | 1,899 -> 31,251 | 10,000 -> 585,000 | 13.1% -> 215.5% | 7.9% -> 129.3% | **Vulnerable -> Blocked** | 1,311.5 -> **76,722.6** | **97.9%** |
| `mldsa44_3sig_v2_12kb` | 11,391 | 2,619 -> 46,647 | 15,000 -> 875,000 | 12.1% -> 215.4% | 7.3% -> 129.2% | **Vulnerable -> Blocked** | 1,316.7 -> **76,809.1** | **98.3%** |

## Repository Contents

- `bench/`: Standalone Rust benchmark crate (`pq-shred-starvation-bench`) linked to the patched Agave crates from [`apfitzge/agave`](https://github.com/apfitzge/agave) at `bb49249` (branch `pq-witness-separation-and-fee-fix`), fetched by Cargo as pinned git dependencies.
- `benchmark-results.json`: Complete raw before-and-after telemetry emitted by `cargo run`.
- `pq-shred-starvation-chart.png`: Dark-mode 3-panel comparison chart generated directly from `benchmark-results.json`.
- `agave-pq-witness-separation.patch`: Clean `git diff` against `apfitzge/agave` (`pq_tx_sdk_integration` @ `6f54b247`, branch `pq-witness-separation-and-fee-fix`).
- `SIMD-DRAFT-pq-witness-separation-and-byte-weighted-fees.md`: Publication-ready Solana Improvement Document draft.

## Patch Summary (`agave-pq-witness-separation.patch`)

1. **Feature Gate (`feature-set/src/lib.rs`):** Adds `enable_pq_witness_byte_pricing` + `FeatureSnapshot` wiring + unit test.
2. **Witness Byte Metadata (`runtime-transaction/src/`):** Caches `excess_signature_witness_bytes` (wire length minus 65 B Ed25519 baseline) on `CachedTransactionMeta` and exposes it on `TransactionMeta`.
3. **Cost Model Fix (`cost-model/src/block_cost_limits.rs`, `cost-model/src/cost_model.rs`):** Adds `SIGNATURE_WITNESS_BYTE_COST = 4` CUs/byte behind `enable_pq_witness_byte_pricing`, with regression tests proving shred starvation is blocked on both 60M and 100M CU blocks.
4. **Byte-Weighted Witness Fee (`fee/src/lib.rs`, `runtime/src/bank.rs`):** Adds `FeeFeatures::enable_pq_witness_byte_pricing`, `calculate_witness_fee` (billed per 64-byte Ed25519-equivalent unit), and `calculate_fee_details_for_tx`.
5. **Merkle-Committed Prunable PQ Witness Separation (`entry/src/witness.rs`, `entry/src/lib.rs`):** Implements `compute_witness_root`, `split_entry_witnesses`, `verify_witness_bundle`, and `reconstruct_entry` with full PoH + `witness_root` tamper detection tests.

## Reproducing Locally

```bash
# 1. Run all unit and regression tests across the 6 modified Agave crates (485 passed, 0 failed)
git clone --branch pq-witness-separation-and-fee-fix https://github.com/apfitzge/agave.git agave-pq
cd agave-pq && git checkout bb49249413375707a7c8d1a55e782296b3a28905
cargo test -p agave-feature-set -p solana-runtime-transaction -p solana-fee -p solana-cost-model -p solana-entry -p solana-transaction-status-client-types

# 2. Run the reproducible before/after benchmark
cd ../bench   # from the repository root
cargo run --release --quiet > ../benchmark-results.json
```

### Verified `cargo test` Results (485 Passed, 0 Failed)

| Crate | Passed | Failed |
|---|---:|---:|
| `agave-feature-set` | 311 | 0 |
| `solana-runtime-transaction` | 53 | 0 |
| `solana-entry` | 54 | 0 |
| `solana-cost-model` | 47 | 0 |
| `solana-transaction-status-client-types` | 18 | 0 |
| `solana-fee` | 2 | 0 |
| **Total** | **485** | **0** |
