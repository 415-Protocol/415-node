use node_415::engine::SettlementEngine;
use node_415::session_keys::SessionGrant;
use pqcrypto_dilithium::dilithium2::{detached_sign, keypair};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::time::{SystemTime, UNIX_EPOCH};

const RPC: &str = "http://127.0.0.1:8547";

fn build_fri_trace(seed: &[u8]) -> (Vec<String>, String) {
    let mut state: [u8; 32] = Keccak256::digest(seed).into();
    let mut checkpoints = Vec::new();
    for idx in 0..4u64 {
        for _ in 0..16 {
            let mut h = Keccak256::new();
            h.update(state);
            h.update(idx.to_le_bytes());
            state = h.finalize().into();
        }
        checkpoints.push(format!("0x{}", hex::encode(state)));
    }
    let root = checkpoints.last().unwrap().clone();
    (checkpoints, root)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let (owner_pk, owner_sk) = keypair();
    let owner_addr = SettlementEngine::derive_address(owner_pk.as_bytes());
    let (agent_pk, agent_sk) = keypair();
    let agent_addr = SettlementEngine::derive_address(agent_pk.as_bytes());
    let recipient = "0x742d35cc6634c0532925a3b844bc454e4438f44e";

    let r: Value = client.post(RPC).json(&json!({ "method": "faucet", "params": { "address": owner_addr } })).send().await?.json().await?;
    assert_eq!(r["status"], "minted", "Faucet failed: {}", r);

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let grant = SessionGrant {
        owner: owner_addr.clone(),
        session_address: agent_addr.clone(),
        spend_cap: 500,
        allowed_recipients: vec![recipient.into()],
        expires_at: now + 3600,
        nonce: 1,
    };
    let grant_sig = detached_sign(&grant.hash(), &owner_sk);
    let reg: Value = client.post(RPC).json(&json!({
        "method": "registerSessionKey",
        "params": {
            "grant": grant,
            "owner_public_key_hex": hex::encode(owner_pk.as_bytes()),
            "owner_signature_hex": hex::encode(grant_sig.as_bytes())
        }
    })).send().await?.json().await?;
    assert_eq!(reg["status"], "registered", "Session registration failed: {}", reg);
    let session_id = reg["session"]["session_id"].as_str().unwrap().to_string();
    println!("[PASS] 1. Registered Scoped Agent Session Key: {}", session_id);

    let mut tx_msg = Keccak256::new();
    tx_msg.update(b"415-AGENT-TX-V1");
    tx_msg.update(session_id.as_bytes());
    tx_msg.update(recipient.as_bytes());
    tx_msg.update(200u64.to_le_bytes());
    tx_msg.update(100u64.to_le_bytes());
    let tx_digest: [u8; 32] = tx_msg.finalize().into();
    let tx_sig = detached_sign(&tx_digest, &agent_sk);

    let settled: Value = client.post(RPC).json(&json!({
        "method": "sendAgentTx",
        "params": {
            "session_id": session_id,
            "recipient": recipient,
            "amount": 200,
            "fee": 100,
            "agent_public_key_hex": hex::encode(agent_pk.as_bytes()),
            "agent_signature_hex": hex::encode(tx_sig.as_bytes())
        }
    })).send().await?.json().await?;
    assert_eq!(settled["status"], "settled", "Valid agent tx failed: {}", settled);
    println!("[PASS] 2. Settled Agent Tx within cap: {}", settled["tx_hash"]);

    let over_cap: Value = client.post(RPC).json(&json!({
        "method": "sendAgentTx",
        "params": {
            "session_id": session_id,
            "recipient": recipient,
            "amount": 200,
            "fee": 100,
            "agent_public_key_hex": hex::encode(agent_pk.as_bytes()),
            "agent_signature_hex": hex::encode(tx_sig.as_bytes())
        }
    })).send().await?.json().await?;
    assert_eq!(over_cap["status"], "error", "Over-cap tx should fail");
    println!("[PASS] 3. Enforced Spend Cap Guardrail: {}", over_cap["message"]);

    let server = "https://openai.com";
    let resp_comm = format!("0x{}", hex::encode(Keccak256::digest(b"{\"choices\":[{\"text\":\"415\"}]}")));
    let mut tls_seed = Keccak256::new();
    tls_seed.update(b"415-ZKTLS-V1");
    tls_seed.update(server.as_bytes());
    tls_seed.update(resp_comm.as_bytes());
    tls_seed.update(now.to_le_bytes());
    let tls_seed_bytes = tls_seed.finalize();
    let (tls_cps, tls_root) = build_fri_trace(&tls_seed_bytes);
    let tls_sig = detached_sign(&tls_seed_bytes, &owner_sk);

    let tls_res: Value = client.post(RPC).json(&json!({
        "method": "verifyZkTls",
        "params": {
            "server_name": server,
            "transcript_root": tls_root,
            "response_commitment": resp_comm,
            "fri_checkpoints": tls_cps,
            "timestamp": now,
            "prover_address": owner_addr,
            "prover_public_key_hex": hex::encode(owner_pk.as_bytes()),
            "prover_signature_hex": hex::encode(tls_sig.as_bytes())
        }
    })).send().await?.json().await?;
    assert_eq!(tls_res["status"], "verified", "zkTLS failed: {}", tls_res);
    println!("[PASS] 4. Verified zkTLS-PQ Receipt: {} ({} µs)", tls_res["receipt"]["proof_id"], tls_res["receipt"]["verify_micros"]);

    let prog = format!("0x{}", hex::encode(Keccak256::digest(b"415-INFERENCE-CIRCUIT-V1")));
    let pub_in = format!("0x{}", hex::encode(Keccak256::digest(b"input_vector_415")));
    let mut stark_seed = Keccak256::new();
    stark_seed.update(b"415-ZKSTARK-V1");
    stark_seed.update(prog.as_bytes());
    stark_seed.update(pub_in.as_bytes());
    let stark_seed_bytes = stark_seed.finalize();
    let (stark_cps, stark_root) = build_fri_trace(&stark_seed_bytes);
    let stark_sig = detached_sign(&stark_seed_bytes, &owner_sk);

    let stark_res: Value = client.post(RPC).json(&json!({
        "method": "verifyZkStark",
        "params": {
            "program_hash": prog,
            "public_inputs_root": pub_in,
            "trace_commitment": stark_root,
            "fri_checkpoints": stark_cps,
            "prover_address": owner_addr,
            "prover_public_key_hex": hex::encode(owner_pk.as_bytes()),
            "prover_signature_hex": hex::encode(stark_sig.as_bytes())
        }
    })).send().await?.json().await?;
    assert_eq!(stark_res["status"], "verified", "zkSTARK failed: {}", stark_res);
    println!("[PASS] 5. Verified zkSTARK-PQ Receipt: {} ({} µs)", stark_res["receipt"]["proof_id"], stark_res["receipt"]["verify_micros"]);

    Ok(())
}
