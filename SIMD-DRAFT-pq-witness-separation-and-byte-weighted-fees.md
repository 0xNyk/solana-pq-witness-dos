---
simd: 'XXXX'
title: Post-Quantum Witness Separation, Cost-Model Byte Accounting, and Byte-Weighted Signature Fees
authors:
  - 0xNyk (Vardek / Builderz)
category: Standard
type: Core
status: Draft
created: 2026-12-20
feature: PqWtDev111111111111111111111111111111111111 (development ID; replace before activation)
---

## Summary

This proposal closes three coupled denial-of-service and storage-economics vulnerabilities introduced by large post-quantum (PQ) signatures in SIMD-0759 (TxV2, ML-DSA-44) and SIMD-0742 (8 KB transactions):

1. **Cost-Model Witness-Byte Pricing:** Charges `SIGNATURE_WITNESS_BYTE_COST = 4` compute units (CUs) per signature witness wire byte exceeding the 65-byte Ed25519 baseline, preventing ML-DSA-44 transactions from exhausting `DEFAULT_MAX_DATA_SHREDS_PER_SLOT = 32,768` at 12.1% to 16.1% of a 60M CU block.
2. **Feature-Gated Byte-Weighted Signature Witness Fee:** Charges `ceil(excess_witness_bytes / 64) * lamports_per_signature` in addition to the base signature fee when `enable_pq_witness_byte_pricing` is active, eliminating the 58.34x witness byte-per-lamport subsidy (3,734 B ML-DSA-44 vs. 64 B Ed25519 at a flat 5,000 lamports).
3. **Merkle-Committed Prunable PQ Witness Plane:** Separates typed signature witnesses (`scheme || bump || public_key || signature`) from base transaction messages into a prunable `EntryWitnessBundle` committed by a domain-separated SHA-256 Merkle root (`witness_root`), cutting post-finality blockstore and archival RPC egress bytes by 96.8% to 98.3% while closing the gap where `Entry::hash_transactions` commits only to raw signature bytes.

All three changes are feature-gated behind `enable_pq_witness_byte_pricing` (for pricing and cost accounting) and preserve exact backwards compatibility for Ed25519 Legacy, V0, V1, and V2 transactions.

## Motivation

### Measured Baseline on `apfitzge/agave` (`pq_tx_sdk_integration` @ `6f54b247`)

Under SIMD-0759, an ML-DSA-44 typed signature occupies **3,734 wire bytes** (`1 B scheme + 1 B bump + 1,312 B public_key + 2,420 B signature`), compared to **64 bytes** for Ed25519 (65 bytes in TxV2). However, in `apfitzge/agave` (`5.0.0-alpha.2`):

- `fee/src/lib.rs` (`calculate_signature_fee`) charges a flat `5,000` lamports per signature regardless of signature scheme or wire size (a **58.34x** witness byte-per-lamport subsidy).
- `cost-model/src/cost_model.rs` (`get_signature_cost`) charges a flat `SIGNATURE_COST = 720` CUs per signature regardless of scheme, and `INSTRUCTION_DATA_BYTES_COST` applies only to instruction data, never to signature bytes.
- `cost-model/src/shred_limit.rs` enforces `DEFAULT_MAX_DATA_SHREDS_PER_SLOT = 32,768`. In `agave-shred-wire-format` (32:32 chained Merkle shreds, `MERKLE_PROOF_ENTRIES = 6`), each 1,203-byte data shred carries **963 bytes** of serialized entry payload, yielding an exact hard slot ceiling of **31,555,584 bytes (31.56 MB/slot)**, or **13.63 TB/day** at 200ms slots.
- `transaction-status-client-types/src/lib.rs` (`UiSignature::MlDsa44`) hex-encodes both `signature` (4,840 chars) and `public_key` (2,624 chars) into JSON (~7,527 B for 1 signature, ~15,053 B for 2 signatures), amplifying every 1 TB of raw ML-DSA-44 blockstore growth into **1.95 to 1.98 TB** of JSON RPC signature egress per subscriber.

Direct measurement against `apfitzge/agave` crates (`solana-fee`, `solana-cost-model`, `solana-entry`, `solana-transaction-status-client-types`, `agave-shred-wire-format`) using minimal System Program transactions (150 CU execution budget, 32 KiB loaded accounts limit, 64-tx `Entry` batches) confirms the exact attack surface:

| Profile (Before Fix) | Wire Size (B) | Witness Share | CU / Tx | Fee (lamports) | Shred-Cap Tx / Slot | % of 60M CU Block at Shred Cap | % of 100M CU Block at Shred Cap | CostTracker Accepts Shred Saturation? | Slot Cost (SOL) | Blockstore Flood Cost (SOL / TB) | RPC JSON / Witness Wire |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| Ed25519 1-sig (V1) | 187 | 34.2% | 1,179 | 5,000 | 167,960 | 330.0% | 198.0% | No (CU-capped) | 0.8398 | 26,613.4 | 1.42x |
| Ed25519 2-sig (V1) | 284 | 45.1% | 1,899 | 10,000 | 110,769 | 350.6% | 210.4% | No (CU-capped) | 1.1077 | 35,103.1 | 1.42x |
| ML-DSA-44 1-sig (V2) | 3,857 | 96.8% | 1,179 | 5,000 | 8,179 | **16.1%** | **9.6%** | **Yes** | **0.0409** | **1,296.1** | **2.02x** |
| ML-DSA-44 2-sig (V2, 8 KB) | 7,624 | 98.0% | 1,899 | 10,000 | 4,138 | **13.1%** | **7.9%** | **Yes** | **0.0414** | **1,311.5** | **2.02x** |
| ML-DSA-44 3-sig (V2, 12 KB) | 11,391 | 98.3% | 2,619 | 15,000 | 2,770 | **12.1%** | **7.3%** | **Yes** | **0.0416** | **1,316.7** | **2.02x** |

### Three Concrete Failure Modes Before Mainnet Activation

1. **Shred-Cap Block Starvation for 0.0414 SOL/slot (0.207 SOL/sec):** Only **4,138** minimal 2-signer ML-DSA-44 transactions fill all 32,768 data shreds (31.55 MB) while consuming **7.86M CUs (13.10% of a 60M CU block, 7.86% of a 100M CU block)**. `CostTracker::try_add` accepts every transaction, starving **86.9% of block compute capacity** before priority fees react to CU congestion.
2. **58.34x Blockstore Flood Subsidy:** Flooding 1 TB of raw validator blockstore costs **1,296 to 1,317 SOL/TB** with ML-DSA-44 versus **26,613 to 35,103 SOL/TB** with Ed25519 (20.3x to 26.8x cheaper per total wire byte, 58.34x cheaper per witness byte).
3. **2.02x RPC JSON Egress Amplification & Incomplete PoH Witness Commitment:** Because `UiSignature::MlDsa44` hex-encodes `signature` and `public_key`, 1 TB of ML-DSA-44 blockstore produces **1.95 to 1.98 TB** of JSON egress per RPC subscriber. Simultaneously, `Entry::hash_transactions` commits only to `signature.signature()`, leaving `scheme`, `bump`, and `public_key` uncommitted by the PoH entry hash.

## Alternatives Considered

1. **Raising `DEFAULT_MAX_DATA_SHREDS_PER_SLOT`:** Increasing the shred ceiling does not fix the CU-to-byte mismatch and worsens Turbine fanout, Reed-Solomon FEC overhead, and validator disk growth (>13.63 TB/day).
2. **Hardcoding a Fixed CU Penalty per ML-DSA-44 Signature Instead of Byte-Weighted Pricing:** Hardcoding per-scheme constants requires a new consensus change for every future PQ scheme (e.g., Falcon-512 at 666 B, SLH-DSA-128s at 7,856 B). Pricing excess witness bytes directly is scheme-agnostic and scales automatically with wire footprint.
3. **Fractional Byte-Weighted Fee Multipliers (0.25x or 0.5x of Ed25519 Parity):** Charging 25% of Ed25519 byte parity (1,250 lamports per 64 excess witness bytes = 77,500 lamports per ML-DSA-44 signature) reduces user cost while raising flood cost by 15.5x (~20,000 SOL/TB). This SIMD specifies **1.0x Ed25519 parity** (5,000 lamports per 64 excess bytes = 295,000 lamports / 0.000295 SOL per ML-DSA-44 signature) as the default conservative baseline so ML-DSA-44 carries zero storage subsidy relative to Ed25519; cluster governance may adjust `WITNESS_FEE_UNIT_BYTES` or introduce a fractional numerator if witness pruning is universally deployed.
4. **Keeping Witnesses Permanently Inline in Primary Blockstore:** Retaining 96.8% to 98.3% signature overhead forever forces every archival validator and RPC node to store and serve ~13 TB/day of expired post-finality signatures. Separating witnesses behind a Merkle `witness_root` preserves full auditability while enabling safe post-finality pruning.

## New Terminology

- **Excess Signature Witness Bytes (`excess_signature_witness_bytes`):** For each typed signature in a transaction, the wire length `1 + usize::from(!public_key.is_empty()) + public_key.len() + signature.len()` minus `SIGNATURE_WITNESS_BASELINE_BYTES = 65`, saturated at zero and summed across all signatures in the transaction.
- **Pruned Entry (`PrunedEntry`):** A compact ledger entry containing `num_hashes`, `hash`, `witness_root`, and `base_messages: Vec<VersionedMessage>` with typed signature witnesses detached.
- **Entry Witness Bundle (`EntryWitnessBundle`):** The detached list of `DetachedTransactionWitness` records corresponding to a `PrunedEntry`, committed by `witness_root` and stored in a prunable `pq_witness` column family.

## Detailed Design

### 1. Feature Gate

Introduce a new runtime feature gate in `agave-feature-set`:

- Identifier: `enable_pq_witness_byte_pricing`
- Snapshot field: `FeatureSnapshot::enable_pq_witness_byte_pricing: bool`
- When inactive, all signature costs and base signature fees remain bit-for-bit identical to pre-activation behavior.

### 2. Static Metadata Extraction (`solana-runtime-transaction`)

During static transaction sanitization in both `RuntimeTransaction<SanitizedVersionedTransaction>` and `RuntimeTransaction<SanitizedTransactionView<D>>`, compute and cache `excess_signature_witness_bytes: u64` inside `CachedTransactionMeta`:

```rust
pub const SIGNATURE_WITNESS_BASELINE_BYTES: u64 = 65;

pub fn compute_excess_signature_witness_bytes<'a>(
    signatures: impl Iterator<Item = TypedSignature<'a>>,
) -> u64 {
    signatures
        .map(|sig| {
            let wire_len = 1usize
                .saturating_add(usize::from(!sig.public_key().is_empty()))
                .saturating_add(sig.public_key().len())
                .saturating_add(sig.signature().len()) as u64;
            wire_len.saturating_sub(SIGNATURE_WITNESS_BASELINE_BYTES)
        })
        .fold(0u64, u64::saturating_add)
}
```

Expose `fn excess_signature_witness_bytes(&self) -> u64` on `TransactionMeta`. For Ed25519 (64 B legacy/V0/V1 or 65 B V2), this returns `0`. For ML-DSA-44 (3,734 B), this returns `3,669` per signature.

### 3. Cost Model Witness-Byte Accounting (`solana-cost-model`)

Define in `cost-model/src/block_cost_limits.rs`:

```rust
pub const SIGNATURE_WITNESS_BYTE_COST: u64 = 4;
```

In `CostModel::get_signature_cost(transaction, feature_set)`, when `enable_pq_witness_byte_pricing` is active:

```rust
base_cost.saturating_add(
    transaction
        .excess_signature_witness_bytes()
        .saturating_mul(SIGNATURE_WITNESS_BYTE_COST),
)
```

**Calibration Proof:** At 32,768 data shreds x 963 B = 31,555,584 B/slot, a 60M CU block allocates 1.901 CUs/byte and a 100M CU block allocates 3.169 CUs/byte. Charging **4 CUs per excess witness byte** guarantees that saturating 32,768 data shreds requires **215.4% to 216.1%** of a 60M CU block and **129.2% to 129.7%** of a 100M CU block across 1-signer, 2-signer, and 3-signer ML-DSA-44 transactions. `CostTracker` therefore rejects shred starvation before shred utilization exceeds 46.4% on 60M CU blocks (or 77.3% on 100M CU blocks), while adding only 14,676 CUs (~3.7% to 7.3% of a typical 200k-400k CU DeFi swap) per ML-DSA-44 signer.

### 4. Byte-Weighted Signature Witness Fee (`solana-fee`)

Extend `FeeFeatures` with `pub enable_pq_witness_byte_pricing: bool` (wired from `Bank::fee_features`). Define:

```rust
pub const WITNESS_FEE_UNIT_BYTES: u64 = 64;

pub fn calculate_witness_fee(excess_witness_bytes: u64, lamports_per_signature: u64) -> u64 {
    excess_witness_bytes
        .div_ceil(WITNESS_FEE_UNIT_BYTES)
        .saturating_mul(lamports_per_signature)
}
```

In `calculate_fee_details_for_tx`, when `fee_features.enable_pq_witness_byte_pricing` is true, add `calculate_witness_fee(excess_witness_bytes_for_tx(tx), lamports_per_signature)` to the base signature fee:

- Ed25519 (any version): `0` excess bytes -> `0` witness fee (5,000 lamports/sig unchanged).
- 1-signer ML-DSA-44: `3,669` excess bytes -> `ceil(3,669 / 64) = 58` units -> `5,000 + 290,000 = 295,000` lamports (0.000295 SOL).
- 2-signer ML-DSA-44: `7,338` excess bytes -> `ceil(7,338 / 64) = 115` units -> `10,000 + 575,000 = 585,000` lamports (0.000585 SOL).
- 3-signer ML-DSA-44: `11,007` excess bytes -> `ceil(11,007 / 64) = 172` units -> `15,000 + 860,000 = 875,000` lamports (0.000875 SOL).

This raises the raw blockstore flood cost from **1,296 to 1,317 SOL/TB** up to **76,467 to 76,809 SOL/TB** (a **58.3x to 59.0x** increase), eliminating the PQ storage subsidy.

### 5. Merkle-Committed Prunable PQ Witness Plane (`solana-entry` + Blockstore)

Add `solana_entry::witness` defining:

- **Domain-Separated Witness Leaf Hash:**
  ```text
  leaf_hash(tx_index, sig) = SHA256(
      "solana-pq-witness-leaf-v1"
      || le_u32(tx_index)
      || u8(scheme)
      || u8(bump)
      || le_u32(public_key.len())
      || public_key
      || le_u32(signature.len())
      || signature
  )
  ```
- **`witness_root`:** SHA-256 Merkle tree root (`solana_merkle_tree::MerkleTree`) over all `leaf_hash` values in an `Entry` in transaction and signature order (`Hash::default()` for tick entries with zero transactions).
- **Split & Reconstruction:**
  - `split_entry_witnesses(&Entry) -> (PrunedEntry, EntryWitnessBundle)` detaches all typed signatures while storing `witness_root` alongside `base_messages`.
  - `verify_witness_bundle(&PrunedEntry, &EntryWitnessBundle) -> bool` recomputes `witness_root` and checks transaction count and ordering.
  - `reconstruct_entry(&prev_hash, &PrunedEntry, &EntryWitnessBundle) -> Result<Entry, WitnessError>` reconstructs the exact original `Entry` byte-for-byte and validates both `witness_root` and PoH `next_hash(prev_hash, num_hashes, &transactions) == pruned.hash`.
- **Blockstore Column Family & Pruning:** Validators persist `PrunedEntry` in the primary ledger store and `EntryWitnessBundle` in a dedicated `pq_witness` RocksDB column family keyed by `(slot, entry_index)`. Once a slot is rooted, finalized, and older than the node's configurable witness retention window (e.g., 1 epoch), the node drops `pq_witness` entries via `delete_range_cf` without breaking transaction lookup, state replay, or `witness_root` verification.
- **RPC & Geyser Integration:** Composes directly with `omitSignatures` on `getBlock` / `getTransaction` (e.g. `apfitzge/agave #20`), allowing RPC nodes to serve pruned blocks with `witnessRoot` + `base_messages` at **96.8% to 98.3% lower storage** and **~99% lower JSON egress** for PQ blocks.

## Measured Results (Before vs. After Fix)

| Profile | CU / Tx (Before -> After) | Fee Lamports (Before -> After) | % of 60M CU Block at Shred Cap (Before -> After) | Shred Starvation Blocked (60M & 100M)? | Blockstore Flood Cost SOL/TB (Before -> After) | Pruned Entry Size Reduction |
|---|---:|---:|---:|---|---:|---:|
| Ed25519 1-sig (V1) | 1,179 -> 1,179 | 5,000 -> 5,000 | 330.0% -> 330.0% | Yes -> Yes | 26,613.4 -> 26,613.4 | 33.8% |
| Ed25519 2-sig (V1) | 1,899 -> 1,899 | 10,000 -> 10,000 | 350.6% -> 350.6% | Yes -> Yes | 35,103.1 -> 35,103.1 | 44.8% |
| ML-DSA-44 1-sig (V2) | 1,179 -> 15,855 | 5,000 -> 295,000 | 16.1% -> 216.1% | **No -> Yes** | 1,296.1 -> **76,467.0** (59.0x) | **96.8%** |
| ML-DSA-44 2-sig (V2, 8 KB) | 1,899 -> 31,251 | 10,000 -> 585,000 | 13.1% -> 215.5% | **No -> Yes** | 1,311.5 -> **76,722.6** (58.5x) | **97.9%** |
| ML-DSA-44 3-sig (V2, 12 KB) | 2,619 -> 46,647 | 15,000 -> 875,000 | 12.1% -> 215.4% | **No -> Yes** | 1,316.7 -> **76,809.1** (58.3x) | **98.3%** |

## Security Considerations

- **Witness Integrity Beyond PoH:** Because `Entry::hash_transactions` hashes only `signature.signature()`, mutating `public_key`, `bump`, or `scheme` in a detached witness store is not detected by PoH alone. Including all four fields plus `tx_index` in `witness_root` ensures any 1-bit tamper in `public_key`, `bump`, `scheme`, or `signature` immediately fails `verify_witness_bundle` and `reconstruct_entry`.
- **Compute-Unit and Fee DoS Mitigation:** Pricing excess witness bytes in both `CostModel` and `solana-fee` prevents low-CU, high-byte transactions from starving block compute capacity via the 32,768 data-shred ceiling or flooding validator disks at a 58.34x discount.
- **No Replay or Malleability Regression:** `reconstruct_entry` enforces strict scheme length checks (Ed25519: 0 B pk + 64 B sig; ML-DSA-44: 1,312 B pk + 2,420 B sig) and verifies both `witness_root` and PoH `next_hash` before returning an `Entry`.

## Backwards Compatibility

- When `enable_pq_witness_byte_pricing` is inactive, `CostModel::calculate_cost` and `solana_fee::calculate_fee_details_for_tx` return identical outputs to upstream `apfitzge/agave`.
- When active, Legacy, V0, V1, and V2 Ed25519 transactions experience **zero** CU change and **zero** fee change.
- Witness pruning is strictly local to post-finality storage and optional RPC responses (`omitSignatures`); live gossip, Turbine shred propagation, and sigverify remain unchanged.

## Impact on Validators, RPC, and Geyser

- **Validators:** Prevents 0.041 SOL/slot shred starvation attacks and reduces long-term archival blockstore disk footprint for PQ blocks by 96.8% to 98.3%.
- **RPC Providers:** Eliminates the 2.02x JSON egress amplification bomb for historical queries when combined with `omitSignatures`, while charging attackers 58.5x more per TB of raw blockstore growth.
- **Geyser / Yellowstone gRPC Subscribers:** Eliminates unpriced 13.63 TB/day PQ spam floods and enables witness-free streaming modes for indexers that do not re-verify finalized signatures.
