use crate::types::{BrowserSendParam, SettlementTx, SignedEnvelope};
use pqcrypto_dilithium::dilithium2::{detached_sign, keypair, PublicKey, SecretKey};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as PkTrait, SecretKey as SkTrait};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::{fs, path::Path};

const WALLET_FILE: &str = "wallet.json";

#[derive(Serialize, Deserialize)]
pub struct WalletFile {
    pub address: String,
    pub public_key_hex: String,
    pub secret_key_hex: String,
}

pub fn load_or_create() -> WalletFile {
    if Path::new(WALLET_FILE).exists() {
        if let Ok(data) = fs::read_to_string(WALLET_FILE) {
            if let Ok(w) = serde_json::from_str(&data) { return w; }
        }
    }
    let (pk, sk) = keypair();
    let address = format!("0x{}", hex::encode(&Keccak256::digest(pk.as_bytes())[12..]));
    let w = WalletFile {
        address,
        public_key_hex: hex::encode(pk.as_bytes()),
        secret_key_hex: hex::encode(sk.as_bytes()),
    };
    let _ = fs::write(WALLET_FILE, serde_json::to_string_pretty(&w).unwrap());
    w
}

pub fn sign_tx(param: &BrowserSendParam, nonce: u64) -> Result<SignedEnvelope, String> {
    let w = load_or_create();
    let tx = SettlementTx {
        sender: w.address,
        recipient: param.recipient.clone(),
        amount: param.amount,
        fee: param.fee,
        nonce,
    };
    let sk_bytes = hex::decode(&w.secret_key_hex).map_err(|_| "Bad wallet SK hex")?;
    let pk_bytes = hex::decode(&w.public_key_hex).map_err(|_| "Bad wallet PK hex")?;
    let sk = SecretKey::from_bytes(&sk_bytes).map_err(|_| "Invalid Dilithium2 SK")?;
    let _pk = PublicKey::from_bytes(&pk_bytes).map_err(|_| "Invalid Dilithium2 PK")?;
    let sig = detached_sign(&tx.hash(), &sk);

    Ok(SignedEnvelope {
        tx,
        public_key_hex: w.public_key_hex,
        signature_hex: hex::encode(sig.as_bytes()),
    })
}
