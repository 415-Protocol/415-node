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

fn read_wallet() -> Result<WalletFile, String> {
    let data = fs::read_to_string(WALLET_FILE).map_err(|e| format!("cannot read {WALLET_FILE}: {e}"))?;
    // Never regenerate on a parse error: that would silently destroy the existing key.
    serde_json::from_str(&data).map_err(|e| format!("{WALLET_FILE} is unreadable ({e}); refusing to overwrite it"))
}

pub(crate) fn write_new_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true); // fails if it already exists: never clobber a key
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let mut f = opts.open(path)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()
}

pub fn load_or_create() -> Result<WalletFile, String> {
    if Path::new(WALLET_FILE).exists() { return read_wallet(); }
    let (pk, sk) = keypair();
    let address = format!("0x{}", hex::encode(&Keccak256::digest(pk.as_bytes())[12..]));
    let w = WalletFile {
        address,
        public_key_hex: hex::encode(pk.as_bytes()),
        secret_key_hex: hex::encode(sk.as_bytes()),
    };
    let json = serde_json::to_string_pretty(&w).map_err(|e| e.to_string())?;
    match write_new_private(Path::new(WALLET_FILE), &json) {
        Ok(()) => Ok(w),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_wallet(), // lost a creation race
        Err(e) => Err(format!("cannot create {WALLET_FILE}: {e}")),
    }
}

pub fn sign_tx(param: &BrowserSendParam, nonce: u64) -> Result<SignedEnvelope, String> {
    let w = load_or_create()?;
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
