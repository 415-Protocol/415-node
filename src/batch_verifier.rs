use crate::engine::{SettlementEngine, MIN_TX_FEE};
use crate::types::SignedEnvelope;
use pqcrypto_dilithium::dilithium2::{self, verify_detached_signature};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::HashSet;
use std::time::Instant;

pub const MAX_BATCH_SIZE: usize = 512;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FoldedBatchReceipt {
    pub batch_size: usize,
    pub folded_root: String,
    pub total_fees: u64,
    pub verify_micros: u128,
    pub raw_bytes: usize,
    pub folded_bytes: usize,
}

pub fn verify_and_fold_batch(envelopes: &[SignedEnvelope]) -> Result<FoldedBatchReceipt, String> {
    if envelopes.is_empty() {
        return Err("Empty batch".into());
    }
    if envelopes.len() > MAX_BATCH_SIZE {
        return Err(format!("Batch size {} exceeds max {}", envelopes.len(), MAX_BATCH_SIZE));
    }
    let start = Instant::now();
    let mut folder = Keccak256::new();
    folder.update(b"415-STAGE3-FOLD-V1");
    let mut total_fees: u64 = 0;
    let mut raw_bytes: usize = 0;
    let mut seen_digests = HashSet::with_capacity(envelopes.len());

    for (idx, env) in envelopes.iter().enumerate() {
        if env.tx.fee < MIN_TX_FEE {
            return Err(format!("Tx {} below MIN_TX_FEE", idx));
        }
        let pk_bytes = hex::decode(&env.public_key_hex).map_err(|_| format!("Tx {} bad pk hex", idx))?;
        let sig_bytes = hex::decode(&env.signature_hex).map_err(|_| format!("Tx {} bad sig hex", idx))?;
        let pk = dilithium2::PublicKey::from_bytes(&pk_bytes).map_err(|_| format!("Tx {} bad ML-DSA-44 pk", idx))?;
        let sig = dilithium2::DetachedSignature::from_bytes(&sig_bytes).map_err(|_| format!("Tx {} bad ML-DSA-44 sig", idx))?;

        let derived = SettlementEngine::derive_address(&pk_bytes);
        if derived != env.tx.sender.to_lowercase() {
            return Err(format!("Tx {} sender mismatch", idx));
        }
        let digest = env.tx.hash();
        if !seen_digests.insert(digest) {
            return Err(format!("Tx {} duplicate transaction in batch", idx));
        }
        verify_detached_signature(&sig, &digest, &pk).map_err(|_| format!("Tx {} invalid ML-DSA-44 sig", idx))?;

        raw_bytes += pk_bytes.len() + sig_bytes.len() + 64;
        total_fees = total_fees.checked_add(env.tx.fee).ok_or("Fee overflow")?;
        folder.update(digest);
        folder.update(pk_bytes);
    }

    let folded_root = format!("0x{}", hex::encode(folder.finalize()));
    Ok(FoldedBatchReceipt {
        batch_size: envelopes.len(),
        folded_root,
        total_fees,
        verify_micros: start.elapsed().as_micros(),
        raw_bytes,
        folded_bytes: 96, // Constant-size folded commitment + metadata
    })
}
