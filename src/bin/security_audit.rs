use pqcrypto_dilithium::dilithium2::{detached_sign, keypair};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

const RPC: &str = "http://127.0.0.1:8545";

#[derive(Serialize, Deserialize, Clone)]
struct SettlementTx {
    sender: String,
    recipient: String,
    amount: u64,
    fee: u64,
    nonce: u64,
}

fn addr_from_pk(pk: &[u8]) -> String {
    format!("0x{}", hex::encode(&Keccak256::digest(pk)[12..]))
}

fn solve_wall(seed_hex: &str, iters: u64) -> String {
    let mut state: [u8; 32] = hex::decode(seed_hex.trim_start_matches("0x")).unwrap().try_into().unwrap();
    let seg = iters / 16;
    let mut out = Vec::with_capacity(16);
    for step in 0..iters {
        let mut h = Keccak256::new();
        h.update(state);
        h.update(step.to_be_bytes());
        state = h.finalize().into();
        if (step + 1) % seg == 0 { out.push(format!("0x{}", hex::encode(state))); }
    }
    out.join(",")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let (pk_a, sk_a) = keypair();
    let (pk_b, sk_b) = keypair();
    let alice = addr_from_pk(pk_a.as_bytes());
    let bob = addr_from_pk(pk_b.as_bytes());

    // Fund Alice via faucet
    client.post(RPC).json(&json!({ "method": "faucet", "params": { "address": alice } })).send().await?;

    // Build valid baseline tx
    let valid_tx = SettlementTx { sender: alice.clone(), recipient: bob.clone(), amount: 500, fee: 100, nonce: 1 };
    let hash: [u8; 32] = Keccak256::digest(&serde_json::to_vec(&valid_tx)?).into();
    let sig_a = detached_sign(&hash, &sk_a);

    // 1. Payload Tampering Attack (change amount 500 -> 999999 after signing)
    let mut tampered = valid_tx.clone();
    tampered.amount = 999_999;
    let r1: Value = client.post(RPC).json(&json!({
        "method": "sendTx",
        "params": { "tx": tampered, "public_key_hex": hex::encode(pk_a.as_bytes()), "signature_hex": hex::encode(sig_a.as_bytes()) }
    })).send().await?.json().await?;
    println!("[1. TAMPERED AMOUNT]  -> {}", r1);

    // 2. Sender Spoofing Attack (Bob signs a tx claiming Alice is the sender)
    let sig_b = detached_sign(&hash, &sk_b);
    let r2: Value = client.post(RPC).json(&json!({
        "method": "sendTx",
        "params": { "tx": valid_tx, "public_key_hex": hex::encode(pk_b.as_bytes()), "signature_hex": hex::encode(sig_b.as_bytes()) }
    })).send().await?.json().await?;
    println!("[2. SENDER SPOOFING]  -> {}", r2);

    // 3. u64 Overflow Attack (amount = u64::MAX)
    let overflow_tx = SettlementTx { sender: alice.clone(), recipient: bob.clone(), amount: u64::MAX, fee: 100, nonce: 1 };
    let o_hash: [u8; 32] = Keccak256::digest(&serde_json::to_vec(&overflow_tx)?).into();
    let o_sig = detached_sign(&o_hash, &sk_a);
    let r3: Value = client.post(RPC).json(&json!({
        "method": "sendTx",
        "params": { "tx": overflow_tx, "public_key_hex": hex::encode(pk_a.as_bytes()), "signature_hex": hex::encode(o_sig.as_bytes()) }
    })).send().await?.json().await?;
    println!("[3. U64 OVERFLOW]     -> {}", r3);

    // 4. Legitimate Settlement + Replay Attack
    let payload_4a = json!({
        "method": "sendTx",
        "params": { "tx": valid_tx, "public_key_hex": hex::encode(pk_a.as_bytes()), "signature_hex": hex::encode(sig_a.as_bytes()) }
    });
    let mut r4_ok: Value = client.post(RPC).json(&payload_4a).send().await?.json().await?;
    if r4_ok["code"] == "WALL415_CHALLENGE" {
        let proof = solve_wall(r4_ok["wall415"]["seed"].as_str().unwrap(), r4_ok["wall415"]["iterations"].as_u64().unwrap());
        r4_ok = client.post(RPC).header("x-wall415-proof", proof).json(&payload_4a).send().await?.json().await?;
    }
    let r4_replay: Value = client.post(RPC).json(&json!({
        "method": "sendTx",
        "params": { "tx": valid_tx, "public_key_hex": hex::encode(pk_a.as_bytes()), "signature_hex": hex::encode(sig_a.as_bytes()) }
    })).send().await?.json().await?;
    println!("[4A. VALID TX]        -> {}", r4_ok);
    println!("[4B. REPLAY ATTACK]   -> {}", r4_replay);

    Ok(())
}
