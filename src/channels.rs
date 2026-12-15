use pqcrypto_dilithium::dilithium2::{self, verify_detached_signature};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum StableAsset {
    USDC,
    EURC,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PaymentChannel {
    pub channel_id: String,
    pub asset: StableAsset,
    pub payer: String,
    pub payee: String,
    pub deposit: u64,
    pub spent: u64,
    pub seq: u64,
    pub expires_at: u64,
    pub settled: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ChannelVoucher {
    pub channel_id: String,
    pub cumulative_spent: u64,
    pub seq: u64,
    pub payer_pk_hex: String,
    pub signature_hex: String,
}

impl PaymentChannel {
    pub fn derive_id(payer: &str, payee: &str, asset: &StableAsset, nonce: u64) -> String {
        let mut h = Keccak256::new();
        h.update(payer.as_bytes());
        h.update(payee.as_bytes());
        h.update(format!("{:?}", asset).as_bytes());
        h.update(nonce.to_le_bytes());
        format!("0x{}", hex::encode(h.finalize()))
    }

    pub fn voucher_digest(chain_id: &str, channel_id: &str, cumulative_spent: u64, seq: u64) -> [u8; 32] {
        let mut h = Keccak256::new();
        h.update(b"415-STAGE3-CHANNEL-V1");
        h.update(chain_id.as_bytes());
        h.update(channel_id.as_bytes());
        h.update(cumulative_spent.to_le_bytes());
        h.update(seq.to_le_bytes());
        h.finalize().into()
    }

    pub fn verify_voucher(&self, v: &ChannelVoucher, derived_payer: &str, chain_id: &str, now_ts: u64) -> Result<(), String> {
        if self.settled { return Err("Channel already settled".into()); }
        if v.channel_id != self.channel_id { return Err("Channel ID mismatch".into()); }
        if now_ts > self.expires_at { return Err("Channel expired".into()); }
        if derived_payer.to_lowercase() != self.payer.to_lowercase() { return Err("Signer is not channel payer".into()); }
        if v.seq <= self.seq { return Err("Stale voucher sequence".into()); }
        if v.cumulative_spent < self.spent { return Err("Voucher cumulative_spent cannot decrease".into()); }
        if v.cumulative_spent > self.deposit { return Err("Voucher exceeds channel deposit".into()); }
        let pk_bytes = hex::decode(&v.payer_pk_hex).map_err(|_| "Invalid pk hex")?;
        let sig_bytes = hex::decode(&v.signature_hex).map_err(|_| "Invalid sig hex")?;
        let pk = dilithium2::PublicKey::from_bytes(&pk_bytes).map_err(|_| "Invalid ML-DSA-44 pk")?;
        let sig = dilithium2::DetachedSignature::from_bytes(&sig_bytes).map_err(|_| "Invalid ML-DSA-44 sig")?;
        let digest = Self::voucher_digest(chain_id, &self.channel_id, v.cumulative_spent, v.seq);
        verify_detached_signature(&sig, &digest, &pk).map_err(|_| "Invalid ML-DSA-44 voucher signature".into())
    }
}
