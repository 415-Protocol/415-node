use node_415::engine::SettlementEngine;
use node_415::session_keys::SessionGrant;
use pqcrypto_dilithium::dilithium2::{detached_sign, keypair};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_RPC: &str = "https://xianllwyd-415-node.hf.space/rpc";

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
    let rpc = std::env::var("RPC_URL").unwrap_or_else(|_| DEFAULT_RPC.to_string());
    let client = reqwest::Client::new();
    let (owner_pk, owner_sk) = if let Ok(raw) = std::fs::read_to_string("wallet.json") {
        let w: Value = serde_json::from_str(&raw)?;
        let pk_bytes = hex::decode(w["public_key_hex"].as_str().unwrap())?;
        let sk_bytes = hex::decode(w["secret_key_hex"].as_str().unwrap())?;
        (
            pqcrypto_traits::sign::PublicKey::from_bytes(&pk_bytes)?,
            pqcrypto_traits::sign::SecretKey::from_bytes(&sk_bytes)?,
        )
    } else {
        keypair()
    };
    let (agent_pk, agent_sk) = keypair();
    let owner_addr = SettlementEngine::derive_address(owner_pk.as_bytes());
    let agent_addr = SettlementEngine::derive_address(agent_pk.as_bytes());
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    println!("=== 415 STAGE 3 AUDIT & BENCHMARK ({}) ===", rpc);

    let bal_res: Value = client.post(&rpc).json(&json!({"method":"getBalance","params":{"address": owner_addr}})).send().await?.json().await?;
    let cur_bal = bal_res["balance"].as_u64().unwrap_or(0);
    if cur_bal < 500 {
        let f_res: Value = client.post(&rpc).json(&json!({"method":"faucet","params":{"address": owner_addr}})).send().await?.json().await?;
        println!("1. Faucet ({}): {}", owner_addr, f_res);
        std::thread::sleep(std::time::Duration::from_secs(4));
    } else {
        println!("1. Funded Wallet ({}): balance={}", owner_addr, cur_bal);
    }

    let server = "https://openai.com";
    let resp_comm = format!("0x{}", hex::encode(Keccak256::digest(b"{\"model\":\"gpt-5\",\"status\":\"ok\"}")));
    let mut tls_seed = Keccak256::new();
    tls_seed.update(b"415-ZKTLS-V1");
    tls_seed.update(server.as_bytes());
    tls_seed.update(resp_comm.as_bytes());
    tls_seed.update(now.to_le_bytes());
    let tls_seed_bytes = tls_seed.finalize();
    let (tls_cps, transcript_root) = build_fri_trace(&tls_seed_bytes);
    let tls_sig = detached_sign(&tls_seed_bytes, &owner_sk);

    let tls_res: Value = client.post(&rpc).json(&json!({
        "method": "verifyZkTls",
        "params": {
            "server_name": server,
            "transcript_root": transcript_root,
            "response_commitment": resp_comm,
            "fri_checkpoints": tls_cps,
            "timestamp": now,
            "prover_address": owner_addr,
            "prover_public_key_hex": hex::encode(owner_pk.as_bytes()),
            "prover_signature_hex": hex::encode(tls_sig.as_bytes())
        }
    })).send().await?.json().await?;
    println!("2. verifyZkTls Receipt: {}", tls_res);

    let prog_hash = format!("0x{}", hex::encode(Keccak256::digest(b"415-agent-inference-circuit-v1")));
    let pub_in = format!("0x{}", hex::encode(Keccak256::digest(b"input_batch_415")));
    let mut stark_seed = Keccak256::new();
    stark_seed.update(b"415-ZKSTARK-V1");
    stark_seed.update(prog_hash.as_bytes());
    stark_seed.update(pub_in.as_bytes());
    let stark_seed_bytes = stark_seed.finalize();
    let (stark_cps, trace_comm) = build_fri_trace(&stark_seed_bytes);
    let stark_sig = detached_sign(&stark_seed_bytes, &owner_sk);

    let stark_res: Value = client.post(&rpc).json(&json!({
        "method": "verifyZkStark",
        "params": {
            "program_hash": prog_hash,
            "public_inputs_root": pub_in,
            "trace_commitment": trace_comm,
            "fri_checkpoints": stark_cps,
            "prover_address": owner_addr,
            "prover_public_key_hex": hex::encode(owner_pk.as_bytes()),
            "prover_signature_hex": hex::encode(stark_sig.as_bytes())
        }
    })).send().await?.json().await?;
    println!("3. verifyZkStark Receipt: {}", stark_res);

    let recipient = "0x742d35cc6634c0532925a3b844bc454e4438f44e".to_string();
    let grant = SessionGrant {
        owner: owner_addr.clone(),
        session_address: agent_addr.clone(),
        spend_cap: 150,
        allowed_recipients: vec![recipient.clone()],
        expires_at: now + 3600,
        nonce: 1,
        require_proof: true,
        allow_any_recipient: false,
    };
    let grant_sig = detached_sign(&grant.hash(), &owner_sk);
    let sess_res: Value = client.post(&rpc).json(&json!({
        "method": "registerSessionKey",
        "params": {
            "grant": grant,
            "owner_public_key_hex": hex::encode(owner_pk.as_bytes()),
            "owner_signature_hex": hex::encode(grant_sig.as_bytes())
        }
    })).send().await?.json().await?;
    println!("4. registerSessionKey: {}", sess_res);

    if let Some(sid) = sess_res["session"]["session_id"].as_str() {
        let amount: u64 = 10;
        let fee: u64 = 100;
        let mut tx_msg = Keccak256::new();
        tx_msg.update(b"415-AGENT-TX-V1");
        tx_msg.update(sid.as_bytes());
        tx_msg.update(recipient.as_bytes());
        tx_msg.update(amount.to_le_bytes());
        tx_msg.update(fee.to_le_bytes());
        tx_msg.update(0u64.to_le_bytes());
        let tls_pid = tls_res["receipt"]["proof_id"].as_str().unwrap_or("").to_lowercase();
        if !tls_pid.is_empty() { tx_msg.update(tls_pid.as_bytes()); }
        let tx_digest: [u8; 32] = tx_msg.finalize().into();
        let agent_sig = detached_sign(&tx_digest, &agent_sk);

        let tx_res: Value = client.post(&rpc).json(&json!({
            "method": "sendAgentTx",
            "params": {
                "session_id": sid,
                "recipient": recipient,
                "amount": amount,
                "fee": fee,
                "agent_public_key_hex": hex::encode(agent_pk.as_bytes()),
                "agent_signature_hex": hex::encode(agent_sig.as_bytes()),
                "proof_id": if tls_pid.is_empty() { Value::Null } else { json!(tls_pid) }
            }
        })).send().await?.json().await?;
        println!("5. sendAgentTx: {}", tx_res);
    }

    Ok(())
}
