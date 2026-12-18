//! Sequencer identity and block signatures.
//!
//! The primary signs every block it produces; followers pin the sequencer's public key and refuse
//! any block whose signature does not verify. The signed digest commits to the block hash (which
//! commits to parent, state root, txs root, proposer, timestamp and faucet mint) and a chain tag.

use crate::wallet_rpc::write_new_private;
use pqcrypto_dilithium::dilithium2::{self, detached_sign, keypair, verify_detached_signature};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as PkTrait, SecretKey as SkTrait};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::{fs, path::Path};

pub const CHAIN_TAG: &str = "415-pq-l1";

#[derive(Serialize, Deserialize, Clone)]
pub struct SequencerKey {
    pub address: String,
    pub public_key_hex: String,
    pub secret_key_hex: String,
}

pub fn block_digest(block_hash: &str) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"415-BLOCK-SIG-V1");
    h.update(CHAIN_TAG.as_bytes());
    h.update(block_hash.as_bytes());
    h.finalize().into()
}

pub fn sign_block(sk_bytes: &[u8], block_hash: &str) -> Result<String, String> {
    let sk = dilithium2::SecretKey::from_bytes(sk_bytes).map_err(|_| "Invalid sequencer secret key")?;
    Ok(hex::encode(detached_sign(&block_digest(block_hash), &sk).as_bytes()))
}

pub fn verify_block(pk_bytes: &[u8], block_hash: &str, sig_hex: &str) -> Result<(), String> {
    if sig_hex.len() != dilithium2::signature_bytes() * 2 { return Err("Bad block signature length".into()); }
    let sig_bytes = hex::decode(sig_hex).map_err(|_| "Bad block signature hex")?;
    let sig = dilithium2::DetachedSignature::from_bytes(&sig_bytes).map_err(|_| "Bad block signature")?;
    let pk = dilithium2::PublicKey::from_bytes(pk_bytes).map_err(|_| "Bad trusted proposer key")?;
    verify_detached_signature(&sig, &block_digest(block_hash), &pk).map_err(|_| "Invalid proposer signature".to_string())
}

fn read_key(path: &str) -> Result<SequencerKey, String> {
    let data = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    // Never regenerate on a parse error: that would silently change the chain's identity.
    serde_json::from_str(&data).map_err(|e| format!("{path} is unreadable ({e}); refusing to overwrite it"))
}

/// Loads the sequencer key, or creates it (mode 0600, never overwriting) on first run.
pub fn load_or_create(path: &str) -> Result<SequencerKey, String> {
    if Path::new(path).exists() { return read_key(path); }
    let (pk, sk) = keypair();
    let k = SequencerKey {
        address: format!("0x{}", hex::encode(&Keccak256::digest(pk.as_bytes())[12..])),
        public_key_hex: hex::encode(pk.as_bytes()),
        secret_key_hex: hex::encode(sk.as_bytes()),
    };
    let json = serde_json::to_string_pretty(&k).map_err(|e| e.to_string())?;
    match write_new_private(Path::new(path), &json) {
        Ok(()) => Ok(k),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_key(path),
        Err(e) => Err(format!("cannot create {path}: {e}")),
    }
}

/// Writes the non-secret half so operators can hand it to followers (`--trusted-proposer`).
pub fn write_public(path: &str, k: &SequencerKey) -> Result<(), String> {
    let v = serde_json::json!({ "address": k.address, "public_key_hex": k.public_key_hex });
    fs::write(path, serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// `arg` is either a JSON file containing `public_key_hex` or the raw public key as hex.
pub fn parse_trusted_proposer(arg: &str) -> Result<Vec<u8>, String> {
    let hex_str = if Path::new(arg).is_file() {
        let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(arg).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        v["public_key_hex"].as_str().ok_or("file has no public_key_hex")?.to_string()
    } else {
        arg.trim().to_string()
    };
    if hex_str.len() != dilithium2::public_key_bytes() * 2 { return Err("trusted proposer key has the wrong length".into()); }
    hex::decode(&hex_str).map_err(|_| "trusted proposer key is not valid hex".into())
}
