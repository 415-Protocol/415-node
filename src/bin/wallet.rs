use pqcrypto_dilithium::dilithium2::{detached_sign, keypair, PublicKey, SecretKey};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as PkTrait, SecretKey as SkTrait};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::{env, fs, path::Path};

const WALLET_FILE: &str = "wallet.json";

#[derive(Serialize, Deserialize)]
struct WalletFile {
    address: String,
    public_key_hex: String,
    secret_key_hex: String,
}

#[derive(Serialize, Deserialize)]
struct SettlementTx {
    sender: String,
    recipient: String,
    amount: u64,
    fee: u64,
    nonce: u64,
}

fn load_or_create_wallet() -> WalletFile {
    if Path::new(WALLET_FILE).exists() {
        return serde_json::from_str(&fs::read_to_string(WALLET_FILE).unwrap()).unwrap();
    }
    let (pk, sk) = keypair();
    let address = format!("0x{}", hex::encode(&Keccak256::digest(pk.as_bytes())[12..]));
    let w = WalletFile {
        address,
        public_key_hex: hex::encode(pk.as_bytes()),
        secret_key_hex: hex::encode(sk.as_bytes()),
    };
    fs::write(WALLET_FILE, serde_json::to_string_pretty(&w).unwrap()).unwrap();
    w
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<String> = env::args().collect();
    let mut rpc_url = "http://127.0.0.1:8545".to_string();
    if let Some(pos) = args.iter().position(|a| a == "--rpc") {
        rpc_url = args.remove(pos + 1);
        args.remove(pos);
    }

    let wallet = load_or_create_wallet();
    let client = reqwest::Client::new();

    match args.get(1).map(|s| s.as_str()) {
        Some("address") => println!("Address: {}", wallet.address),
        Some("keygen") => {
            let (pk, sk) = keypair();
            let address = format!("0x{}", hex::encode(&Keccak256::digest(pk.as_bytes())[12..]));
            println!("{}", json!({
                "address": address,
                "public_key_hex": hex::encode(pk.as_bytes()),
                "secret_key_hex": hex::encode(sk.as_bytes()),
            }));
        }
        Some("sign-digest") => {
            let sk_hex = args.get(2).expect("Usage: wallet sign-digest <secret_key_hex> <digest_hex>");
            let msg_hex = args.get(3).expect("Usage: wallet sign-digest <secret_key_hex> <digest_hex>");
            let sk = SecretKey::from_bytes(&hex::decode(sk_hex)?).expect("Invalid secret key hex");
            let msg = hex::decode(msg_hex.trim_start_matches("0x"))?;
            let sig = detached_sign(&msg, &sk);
            println!("{}", hex::encode(sig.as_bytes()));
        }
        Some("faucet") => {
            let res: Value = client.post(&rpc_url).json(&json!({ "method": "faucet", "params": { "address": wallet.address } })).send().await?.json().await?;
            println!("{}", res);
        }
        Some("balance") => {
            let target = args.get(2).unwrap_or(&wallet.address);
            let res: Value = client.post(&rpc_url).json(&json!({ "method": "getBalance", "params": { "address": target } })).send().await?.json().await?;
            println!("{}", res);
        }
        Some("send") => {
            let recipient = args.get(2).expect("Usage: wallet [--rpc URL] send <recipient> <amount> [fee]");
            let amount: u64 = args.get(3).expect("Missing amount").parse()?;
            let fee: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(100);

            let nonce_res: Value = client.post(&rpc_url).json(&json!({ "method": "getNonce", "params": { "address": wallet.address } })).send().await?.json().await?;
            let next_nonce = nonce_res["nonce"].as_u64().unwrap_or(0) + 1;

            let tx = SettlementTx { sender: wallet.address.clone(), recipient: recipient.clone(), amount, fee, nonce: next_nonce };
            let tx_hash: [u8; 32] = Keccak256::digest(&serde_json::to_vec(&tx)?).into();
            let sk = SecretKey::from_bytes(&hex::decode(&wallet.secret_key_hex)?).unwrap();
            let _pk = PublicKey::from_bytes(&hex::decode(&wallet.public_key_hex)?).unwrap();
            let sig = detached_sign(&tx_hash, &sk);

            let res: Value = client.post(&rpc_url).json(&json!({
                "method": "sendTx",
                "params": {
                    "tx": tx,
                    "public_key_hex": wallet.public_key_hex,
                    "signature_hex": hex::encode(sig.as_bytes())
                }
            })).send().await?.json().await?;
            println!("{}", res);
        }
        _ => println!("Usage: wallet [--rpc URL] <address|faucet|balance|send>"),
    }
    Ok(())
}
