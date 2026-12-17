use crate::engine::SettlementEngine;
use pqcrypto_dilithium::dilithium2::{self, verify_detached_signature};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Deserialize, Debug, Clone)]
pub struct ZkTlsProofParam {
    pub server_name: String,
    pub transcript_root: String,
    pub response_commitment: String,
    pub fri_checkpoints: Vec<String>,
    pub timestamp: u64,
    #[serde(default)]
    pub session_id: Option<String>,
    pub prover_address: String,
    pub prover_public_key_hex: String,
    pub prover_signature_hex: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ZkStarkProofParam {
    pub program_hash: String,
    pub public_inputs_root: String,
    pub trace_commitment: String,
    pub fri_checkpoints: Vec<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub prover_address: String,
    pub prover_public_key_hex: String,
    pub prover_signature_hex: String,
}

#[derive(Deserialize, Debug)]
pub struct ProofLookupParam {
    pub proof_id: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct VerifiedProofReceipt {
    pub proof_id: String,
    pub proof_type: String,
    pub commitment: String,
    pub subject: String,
    pub prover: String,
    pub verified_at: u64,
    pub verify_micros: u128,
    #[serde(default)]
    pub session_bound: Option<String>,
}

fn verify_commitment_chain(seed: &[u8], checkpoints: &[String], expected_root: &str) -> Result<(), String> {
    if checkpoints.len() < 4 {
        return Err("Commitment trace requires at least 4 checkpoints".into());
    }
    let mut state: [u8; 32] = Keccak256::digest(seed).into();
    for (idx, cp) in checkpoints.iter().enumerate() {
        for _ in 0..16 {
            let mut h = Keccak256::new();
            h.update(state);
            h.update((idx as u64).to_le_bytes());
            state = h.finalize().into();
        }
        let expected_cp = format!("0x{}", hex::encode(state));
        if cp.to_lowercase() != expected_cp {
            return Err(format!("Commitment checkpoint {} mismatch", idx));
        }
    }
    let final_root = format!("0x{}", hex::encode(state));
    if final_root != expected_root.to_lowercase() {
        return Err("Root commitment does not match commitment trace".into());
    }
    Ok(())
}

fn verify_prover_sig(prover: &str, pk_hex: &str, sig_hex: &str, msg: &[u8]) -> Result<(), String> {
    let pk_bytes = hex::decode(pk_hex).map_err(|_| "Bad prover pk hex")?;
    let sig_bytes = hex::decode(sig_hex).map_err(|_| "Bad prover sig hex")?;
    let pk = dilithium2::PublicKey::from_bytes(&pk_bytes).map_err(|_| "Bad ML-DSA-44 pk")?;
    let sig = dilithium2::DetachedSignature::from_bytes(&sig_bytes).map_err(|_| "Bad ML-DSA-44 sig")?;
    if SettlementEngine::derive_address(&pk_bytes) != prover.to_lowercase() {
        return Err("Prover signature address mismatch".into());
    }
    verify_detached_signature(&sig, msg, &pk).map_err(|_| "Invalid prover ML-DSA-44 signature".into())
}

pub fn verify_zktls(p: &ZkTlsProofParam) -> Result<VerifiedProofReceipt, String> {
    let start = Instant::now();
    if p.server_name.trim().is_empty() {
        return Err("Missing TLS server_name".into());
    }
    let mut seed = Keccak256::new();
    seed.update(b"415-ZKTLS-V1");
    seed.update(p.server_name.to_lowercase().as_bytes());
    seed.update(p.response_commitment.to_lowercase().as_bytes());
    seed.update(p.timestamp.to_le_bytes());
    if let Some(ref sid) = p.session_id { seed.update(sid.to_lowercase().as_bytes()); }
    let seed_bytes = seed.finalize();

    verify_commitment_chain(&seed_bytes, &p.fri_checkpoints, &p.transcript_root)?;
    verify_prover_sig(&p.prover_address, &p.prover_public_key_hex, &p.prover_signature_hex, &seed_bytes)?;

    let proof_id = format!("0x{}", hex::encode(Keccak256::digest(&seed_bytes)));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    Ok(VerifiedProofReceipt {
        proof_id,
        proof_type: "Attestation-TLS-PQ".into(),
        commitment: p.transcript_root.to_lowercase(),
        subject: p.server_name.to_lowercase(),
        prover: p.prover_address.to_lowercase(),
        verified_at: now,
        verify_micros: start.elapsed().as_micros(),
        session_bound: p.session_id.as_ref().map(|x| x.to_lowercase()),
    })
}

pub fn verify_zkstark(p: &ZkStarkProofParam) -> Result<VerifiedProofReceipt, String> {
    let start = Instant::now();
    let mut seed = Keccak256::new();
    seed.update(b"415-ZKSTARK-V1");
    seed.update(p.program_hash.to_lowercase().as_bytes());
    seed.update(p.public_inputs_root.to_lowercase().as_bytes());
    if let Some(ref sid) = p.session_id { seed.update(sid.to_lowercase().as_bytes()); }
    let seed_bytes = seed.finalize();

    verify_commitment_chain(&seed_bytes, &p.fri_checkpoints, &p.trace_commitment)?;
    verify_prover_sig(&p.prover_address, &p.prover_public_key_hex, &p.prover_signature_hex, &seed_bytes)?;

    let proof_id = format!("0x{}", hex::encode(Keccak256::digest(&seed_bytes)));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    Ok(VerifiedProofReceipt {
        proof_id,
        proof_type: "SignedCommitment-PQ".into(),
        commitment: p.trace_commitment.to_lowercase(),
        subject: p.program_hash.to_lowercase(),
        prover: p.prover_address.to_lowercase(),
        verified_at: now,
        verify_micros: start.elapsed().as_micros(),
        session_bound: p.session_id.as_ref().map(|x| x.to_lowercase()),
    })
}
