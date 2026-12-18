use crate::engine::SettlementEngine;
use pqcrypto_dilithium::dilithium2::{self, verify_detached_signature};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SessionGrant {
    pub owner: String,
    pub session_address: String,
    pub spend_cap: u64,
    pub allowed_recipients: Vec<String>,
    pub expires_at: u64,
    pub nonce: u64,
    #[serde(default)]
    pub require_proof: bool,
    #[serde(default)]
    pub allow_any_recipient: bool,
}

impl SessionGrant {
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Keccak256::new();
        h.update(b"415-SESSION-GRANT-V1");
        h.update(self.owner.to_lowercase().as_bytes());
        h.update(self.session_address.to_lowercase().as_bytes());
        h.update(self.spend_cap.to_le_bytes());
        h.update((self.allowed_recipients.len() as u64).to_le_bytes());
        for r in &self.allowed_recipients {
            let r = r.to_lowercase();
            h.update((r.len() as u64).to_le_bytes()); // length-prefixed: no boundary ambiguity
            h.update(r.as_bytes());
        }
        h.update(self.expires_at.to_le_bytes());
        h.update(self.nonce.to_le_bytes());
        h.update([u8::from(self.require_proof)]);
        h.update([u8::from(self.allow_any_recipient)]); // was unsigned: could be flipped after signing
        h.finalize().into()
    }
}

#[derive(Deserialize, Debug)]
pub struct RegisterSessionParam {
    pub grant: SessionGrant,
    pub owner_public_key_hex: String,
    pub owner_signature_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ActiveSession {
    pub session_id: String,
    pub owner: String,
    pub session_address: String,
    pub spend_cap: u64,
    pub spent: u64,
    #[serde(default)]
    pub spend_nonce: u64,
    #[serde(default)]
    pub revoked: bool,
    pub allowed_recipients: Vec<String>,
    pub expires_at: u64,
    #[serde(default)]
    pub require_proof: bool,
    #[serde(default)]
    pub allow_any_recipient: bool,
}

impl ActiveSession {
    pub fn verify_registration(p: &RegisterSessionParam, now_ts: u64) -> Result<Self, String> {
        if p.grant.spend_cap == 0 {
            return Err("Spend cap must be > 0".into());
        }
        if p.grant.expires_at <= now_ts {
            return Err("Session expiration must be in the future".into());
        }
        if !p.grant.session_address.starts_with("0x") || p.grant.session_address.len() != 42 {
            return Err("Invalid session_address format".into());
        }
        let pk_bytes = hex::decode(&p.owner_public_key_hex).map_err(|_| "Bad owner pk hex")?;
        let sig_bytes = hex::decode(&p.owner_signature_hex).map_err(|_| "Bad owner sig hex")?;
        let pk = dilithium2::PublicKey::from_bytes(&pk_bytes).map_err(|_| "Bad ML-DSA-44 pk")?;
        let sig = dilithium2::DetachedSignature::from_bytes(&sig_bytes).map_err(|_| "Bad ML-DSA-44 sig")?;

        let derived_owner = SettlementEngine::derive_address(&pk_bytes);
        if derived_owner != p.grant.owner.to_lowercase() {
            return Err("Owner signature address mismatch".into());
        }
        let digest = p.grant.hash();
        verify_detached_signature(&sig, &digest, &pk).map_err(|_| "Invalid owner ML-DSA-44 signature")?;

        let session_id = format!("0x{}", hex::encode(&digest[..16]));
        Ok(Self {
            session_id,
            owner: p.grant.owner.to_lowercase(),
            session_address: p.grant.session_address.to_lowercase(),
            spend_cap: p.grant.spend_cap,
            spent: 0,
            spend_nonce: 0,
            revoked: false,
            allow_any_recipient: p.grant.allow_any_recipient,
            allowed_recipients: p.grant.allowed_recipients.iter().map(|r| r.to_lowercase()).collect(),
            expires_at: p.grant.expires_at,
            require_proof: p.grant.require_proof,
        })
    }

    pub fn authorize_spend(&mut self, recipient: &str, total_cost: u64, now_ts: u64) -> Result<(), String> {
        if now_ts > self.expires_at {
            return Err("Agent session key expired".into());
        }
        let target = recipient.to_lowercase();
        if !self.allow_any_recipient && !self.allowed_recipients.contains(&target) {
            return Err(format!("Recipient {} not in session allowlist", target));
        }
        let next_spent = self.spent.checked_add(total_cost).ok_or("Session spend overflow")?;
        if next_spent > self.spend_cap {
            return Err(format!("Exceeds session spend cap ({} > {})", next_spent, self.spend_cap));
        }
        self.spent = next_spent;
        Ok(())
    }
}

#[derive(Deserialize, Debug)]
pub struct SessionLookupParam {
    pub session_id: String,
}

#[derive(Deserialize, Debug)]
pub struct AgentTxParam {
    pub session_id: String,
    pub recipient: String,
    pub amount: u64,
    pub fee: u64,
    pub agent_public_key_hex: String,
    pub agent_signature_hex: String,
    #[serde(default)]
    pub proof_id: Option<String>,
    #[serde(default)]
    pub spend_nonce: u64,
}

