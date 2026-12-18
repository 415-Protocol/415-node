mod session_keys;
mod zk_verifier;
use crate::session_keys::ActiveSession;
use crate::zk_verifier::{verify_zkstark, verify_zktls};
mod staking;
mod batch_verifier;
mod channels;
mod engine;
mod storage;
mod types;
mod wall415;
mod wallet_rpc;
mod sequencer;

use axum::{extract::{ConnectInfo, State}, http::HeaderMap, routing::post, Json, Router};
use tower_http::cors::CorsLayer;
use engine::SettlementEngine;
use wall415::Wall415;
use serde_json::{json, Value};
use std::{env, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Mutex, time::interval};
use types::{Block, RpcRequest};

#[derive(Clone)]
struct AppState {
    engine: Arc<Mutex<SettlementEngine>>,
    wall: Arc<Mutex<Wall415>>,
    db: String,
    peer: Option<String>,
    dev_mode: bool,
    http: reqwest::Client,
}

fn get_arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

async fn handle_rpc(State(st): State<AppState>, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<RpcRequest>) -> Json<Value> {
    let client_ip = if addr.ip().is_loopback() || match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.is_private(),
        std::net::IpAddr::V6(v6) => v6.is_unique_local(),
    } {
        headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| addr.ip().to_string())
    } else {
        addr.ip().to_string()
    };
    let proof_header = headers.get("x-wall415-proof").and_then(|v| v.to_str().ok());
    match req {
        RpcRequest::SendTx(env) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, &env.tx.sender, proof_header) {
                return Json(challenge);
            }
            if let Some(peer_url) = &st.peer {
                // 1. Validate Dilithium2 signature & fee locally on follower before relaying
                let valid = {
                    let mut guard = st.engine.lock().await;
                    let res = guard.submit_tx(&env);
                    guard.mempool.clear();
                    res
                };
                if let Err(e) = valid {
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &env.tx.sender, &e);
                    return Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }));
                }
                // 2. Relay verified transaction to primary validator
                println!("[GOSSIP] Verified & relaying tx from {} -> {}", env.tx.sender, peer_url);
                match st.http.post(peer_url).json(&json!({ "method": "sendTx", "params": env })).send().await {
                    Ok(r) => match r.json::<Value>().await {
                        Ok(mut val) => {
                            val["relayed_by_peer"] = json!(true);
                            Json(val)
                        }
                        Err(e) => Json(json!({ "status": "error", "message": e.to_string() })),
                    },
                    Err(e) => Json(json!({ "status": "error", "message": format!("Relay failed: {}", e) })),
                }
            } else {
                let mut guard = st.engine.lock().await;
                match guard.submit_tx(&env) {
                    Ok(h) => {
                        println!("[MEMPOOL] Queued {} (pending: {})", h, guard.mempool.len());
                        Json(json!({ "status": "queued", "tx_hash": h, "fee": env.tx.fee, "pending": guard.mempool.len() }))
                    }
                    Err(e) => {
                        let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &env.tx.sender, &e);
                        Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                    }
                }
            }
        }
        RpcRequest::GetBalance(p) => {
            let guard = st.engine.lock().await;
            let bal = guard.accounts.get(&p.address.to_lowercase()).map(|a| a.balance).unwrap_or(0);
            Json(json!({ "status": "ok", "address": p.address, "balance": bal }))
        }
        RpcRequest::GetNonce(p) => {
            if let Some(peer_url) = &st.peer {
                if let Ok(r) = st.http.post(peer_url).json(&json!({ "method": "getNonce", "params": { "address": p.address } })).send().await {
                    if let Ok(val) = r.json::<Value>().await { return Json(val); }
                }
            }
            let guard = st.engine.lock().await;
            Json(json!({ "status": "ok", "address": p.address, "nonce": guard.effective_nonce(&p.address) }))
        }
        RpcRequest::GetBlock(p) => {
            let guard = st.engine.lock().await;
            match guard.blocks.get(p.number as usize) {
                Some(b) => Json(json!({ "status": "ok", "block": b })),
                None => Json(json!({ "status": "error", "message": "Block not found" })),
            }
        }
        RpcRequest::GetWalletAddress => {
            let w = match wallet_rpc::load_or_create() { Ok(w) => w, Err(e) => return Json(json!({ "status": "error", "message": e })) };
            Json(json!({ "status": "ok", "address": w.address }))
        }
        RpcRequest::RunStage3Demo => {
            if !st.dev_mode {
                return Json(json!({ "status": "error", "message": "Demo disabled (start node with --dev)" }));
            }
            use std::collections::HashMap;
            use std::sync::OnceLock;
            use std::time::{SystemTime, UNIX_EPOCH};

            static DEMO_COOLDOWN: OnceLock<std::sync::Mutex<HashMap<String, u64>>> = OnceLock::new();
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            {
                let map_mutex = DEMO_COOLDOWN.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
                let mut map = map_mutex.lock().unwrap();
                map.retain(|_, ts| now.saturating_sub(*ts) < 60);
                if let Some(&last_ip) = map.get(&client_ip) {
                    let elapsed = now.saturating_sub(last_ip);
                    if elapsed < 5 {
                        return Json(json!({
                            "status": "error",
                            "message": format!("Cooldown active: please wait {}s before running the demo again", 5 - elapsed)
                        }));
                    }
                }
                if let Some(&last_global) = map.get("__global__") {
                    let elapsed = now.saturating_sub(last_global);
                    if elapsed < 2 {
                        return Json(json!({
                            "status": "error",
                            "message": format!("Node busy: please retry in {}s", 2 - elapsed)
                        }));
                    }
                }
                map.insert(client_ip.clone(), now);
                map.insert("__global__".to_string(), now);
            }

            use pqcrypto_dilithium::dilithium2::{detached_sign, keypair, SecretKey};
            use pqcrypto_traits::sign::{DetachedSignature, PublicKey as PkTrait, SecretKey as SkTrait};
            use sha3::{Digest, Keccak256};
            let w = match wallet_rpc::load_or_create() { Ok(w) => w, Err(e) => return Json(json!({ "status": "error", "message": e })) };
            let owner_sk = match hex::decode(&w.secret_key_hex).ok().and_then(|b| SecretKey::from_bytes(&b).ok()) {
                Some(sk) => sk,
                None => return Json(json!({ "status": "error", "message": "Invalid node wallet key" })),
            };
            let (agent_pk, agent_sk) = keypair();
            let agent_addr = SettlementEngine::derive_address(agent_pk.as_bytes());
            let recipient = "0x742d35cc6634c0532925a3b844bc454e4438f44e".to_string();

            // 1. Mint zkTLS-PQ web proof
            let server_name = "https://openai.com".to_string();
            let response_commitment = format!("0x{}", hex::encode(Keccak256::digest(b"{\"verified_intent\":true,\"units\":10}")));
            let mut seed = Keccak256::new();
            seed.update(b"415-ZKTLS-V1");
            seed.update(server_name.to_lowercase().as_bytes());
            seed.update(response_commitment.to_lowercase().as_bytes());
            seed.update(now.to_le_bytes());
            let seed_bytes = seed.finalize();

            let mut state: [u8; 32] = Keccak256::digest(&seed_bytes).into();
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
            let transcript_root = checkpoints.last().unwrap().clone();
            let prover_sig = detached_sign(&seed_bytes, &owner_sk);

            let receipt = match verify_zktls(&crate::zk_verifier::ZkTlsProofParam {
                server_name,
                transcript_root,
                response_commitment,
                fri_checkpoints: checkpoints,
                timestamp: now,
                session_id: None,
                prover_address: w.address.clone(),
                prover_public_key_hex: w.public_key_hex.clone(),
                prover_signature_hex: hex::encode(prover_sig.as_bytes()),
            }) {
                Ok(r) => r,
                Err(e) => return Json(json!({ "status": "error", "message": e })),
            };
            let proof_id = receipt.proof_id.clone();

            // 2. Register proof-gated session key
            let grant = crate::session_keys::SessionGrant {
                owner: w.address.clone(),
                session_address: agent_addr.clone(),
                spend_cap: 200,
                allowed_recipients: vec![recipient.clone()],
                expires_at: now + 300, // short-lived so repeated demo runs stay under the per-owner session cap
                nonce: now,
                require_proof: true,
        allow_any_recipient: false,
            };
            let grant_sig = detached_sign(&grant.hash(), &owner_sk);
            let session = match ActiveSession::verify_registration(&crate::session_keys::RegisterSessionParam {
                grant,
                owner_public_key_hex: w.public_key_hex.clone(),
                owner_signature_hex: hex::encode(grant_sig.as_bytes()),
            }, now) {
                Ok(s) => s,
                Err(e) => return Json(json!({ "status": "error", "message": e })),
            };
            let session_id = session.session_id.clone();

            let mut guard = st.engine.lock().await;
            if guard.accounts.get(&w.address).map(|a| a.balance).unwrap_or(0) < 500 {
                guard.mint_faucet(&w.address, 1000); // goes into a block, so followers replay it
            }
            guard.verified_proofs.entry(proof_id.clone()).or_insert_with(|| receipt.clone());
            if let Err(e) = guard.register_session(session, now) {
                return Json(json!({ "status": "error", "message": e }));
            }

            // 3. Verify unproven spend is rejected
            let mut bad_msg = Keccak256::new();
            bad_msg.update(b"415-AGENT-TX-V1");
            bad_msg.update(session_id.as_bytes());
            bad_msg.update(recipient.to_lowercase().as_bytes());
            bad_msg.update(10u64.to_le_bytes());
            bad_msg.update(100u64.to_le_bytes());
            bad_msg.update(0u64.to_le_bytes());
            let bad_digest: [u8; 32] = bad_msg.finalize().into();
            let bad_sig = detached_sign(&bad_digest, &agent_sk);
            let blocked_reason = guard.execute_agent_tx(&crate::session_keys::AgentTxParam {
                session_id: session_id.clone(),
                recipient: recipient.clone(),
                amount: 10,
                fee: 100,
                agent_public_key_hex: hex::encode(agent_pk.as_bytes()),
                agent_signature_hex: hex::encode(bad_sig.as_bytes()),
                proof_id: None,
                spend_nonce: 0,
            }, now).err().unwrap_or_default();

            // 4. Settle atomic proof-gated payout
            let mut ok_msg = Keccak256::new();
            ok_msg.update(b"415-AGENT-TX-V1");
            ok_msg.update(session_id.as_bytes());
            ok_msg.update(recipient.to_lowercase().as_bytes());
            ok_msg.update(10u64.to_le_bytes());
            ok_msg.update(100u64.to_le_bytes());
            ok_msg.update(0u64.to_le_bytes());
            ok_msg.update(proof_id.to_lowercase().as_bytes());
            let ok_digest: [u8; 32] = ok_msg.finalize().into();
            let ok_sig = detached_sign(&ok_digest, &agent_sk);
            let tx_hash = match guard.execute_agent_tx(&crate::session_keys::AgentTxParam {
                session_id: session_id.clone(),
                recipient: recipient.clone(),
                amount: 10,
                fee: 100,
                agent_public_key_hex: hex::encode(agent_pk.as_bytes()),
                agent_signature_hex: hex::encode(ok_sig.as_bytes()),
                proof_id: Some(proof_id.clone()),
                spend_nonce: 0,
            }, now) {
                Ok(h) => h,
                Err(e) => return Json(json!({ "status": "error", "message": e })),
            };
            let _ = storage::save_state(&guard, &st.db);
            Json(json!({
                "status": "settled",
                "proof": receipt,
                "session_id": session_id,
                "agent": agent_addr,
                "recipient": recipient,
                "amount": 10,
                "fee": 100,
                "blocked_reason": blocked_reason,
                "tx_hash": tx_hash
            }))
        }
        RpcRequest::WalletSend(param) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, "rpc:walletSend", proof_header) {
                return Json(challenge);
            }
            if !st.dev_mode { return Json(json!({ "status": "error", "message": "Remote wallet signing disabled (start node with --dev)" })); }
            let w = match wallet_rpc::load_or_create() { Ok(w) => w, Err(e) => return Json(json!({ "status": "error", "message": e })) };
            let next_nonce = if let Some(peer_url) = &st.peer {
                match st.http.post(peer_url).json(&json!({ "method": "getNonce", "params": { "address": w.address } })).send().await {
                    Ok(r) => r.json::<Value>().await.ok().and_then(|v| v["nonce"].as_u64()).unwrap_or(0) + 1,
                    Err(_) => 1,
                }
            } else {
                st.engine.lock().await.effective_nonce(&w.address) + 1
            };
            let env = match wallet_rpc::sign_tx(&param, next_nonce) {
                Ok(e) => e,
                Err(e) => return Json(json!({ "status": "error", "message": e })),
            };
            if let Some(peer_url) = &st.peer {
                match st.http.post(peer_url).json(&json!({ "method": "sendTx", "params": env })).send().await {
                    Ok(r) => return Json(r.json::<Value>().await.unwrap_or(json!({ "status": "error" }))),
                    Err(e) => return Json(json!({ "status": "error", "message": e.to_string() })),
                }
            }
            let mut guard = st.engine.lock().await;
            match guard.submit_tx(&env) {
                Ok(h) => Json(json!({ "status": "queued", "tx_hash": h, "nonce": next_nonce })),
                Err(e) => Json(json!({ "status": "error", "message": e })),
            }
        }
        RpcRequest::GetTx(p) => {
            let target = p.hash.to_lowercase();
            let guard = st.engine.lock().await;
            if let Some(rec) = guard.agent_txs.get(&target) {
                return Json(json!({ "status": "ok", "tx_type": "agent_settlement", "settlement": rec }));
            }
            for b in &guard.blocks {
                for env in &b.transactions {
                    let h = format!("0x{}", hex::encode(env.tx.hash()));
                    if h == target {
                        return Json(json!({ "status": "ok", "block_number": b.header.number, "block_hash": b.block_hash, "envelope": env }));
                    }
                }
            }
            Json(json!({ "status": "error", "message": "Transaction hash not found" }))
        }
        RpcRequest::GetAccounts => {
            let guard = st.engine.lock().await;
            let mut list: Vec<Value> = guard.accounts.iter().map(|(addr, acc)| {
                json!({ "address": addr, "balance": acc.balance, "nonce": acc.nonce })
            }).collect();
            list.sort_by(|a, b| b["balance"].as_u64().cmp(&a["balance"].as_u64()));
            Json(json!({ "status": "ok", "accounts": list }))
        }
        RpcRequest::GetChainInfo => {
            let guard = st.engine.lock().await;
            let tip = guard.blocks.last().unwrap();
            Json(json!({
                "status": "ok",
                "chain_id": "415-pq-l1",
                "crypto_scheme": "ML-DSA-44 (Dilithium2)",
                "height": tip.header.number,
                "latest_block_hash": tip.block_hash,
                "latest_state_root": tip.header.state_root,
                "pending_txs": guard.mempool.len(),
                "account_count": guard.accounts.len()
            }))
        }
        RpcRequest::OpenChannel(p) => {
            if !st.dev_mode { return Json(json!({ "status": "error", "message": "Unsigned openChannel disabled on public testnet (requires --dev)" })); }
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, &p.payer, proof_header) {
                return Json(challenge);
            }
            let mut guard = st.engine.lock().await;
            match guard.open_channel(&p.payer.to_lowercase(), &p.payee.to_lowercase(), p.asset, p.deposit, p.ttl_secs) {
                Ok(ch) => {
                    let _ = storage::save_state(&guard, &st.db);
                    Json(json!({ "status": "opened", "channel": ch }))
                }
                Err(e) => Json(json!({ "status": "error", "message": e })),
            }
        }
        RpcRequest::SettleChannel(v) => {
            let mut guard = st.engine.lock().await;
            match guard.settle_channel(&v) {
                Ok(ch) => {
                    let _ = storage::save_state(&guard, &st.db);
                    Json(json!({ "status": "settled", "channel": ch }))
                }
                Err(e) => {
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &v.channel_id, &e);
                    Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                }
            }
        }
        RpcRequest::GetChannel(p) => {
            let guard = st.engine.lock().await;
            match guard.channels.get(&p.channel_id) {
                Some(ch) => Json(json!({ "status": "ok", "channel": ch })),
                None => Json(json!({ "status": "error", "message": "Channel not found" })),
            }
        }
        RpcRequest::SubmitBatch(envs) => {
            match batch_verifier::verify_and_fold_batch(&envs) {
                Ok(receipt) => {
                    let mut guard = st.engine.lock().await;
                    let mut queued = 0usize;
                    for env in &envs {
                        if guard.submit_tx(env).is_ok() { queued += 1; }
                    }
                    Json(json!({ "status": "folded", "queued": queued, "receipt": receipt }))
                }
                Err(e) => {
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, "rpc:submitBatch", &e);
                    Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                }
            }
        }
        RpcRequest::Stake(p) => {
            if !st.dev_mode { return Json(json!({ "status": "error", "message": "Unsigned stake disabled on public testnet (requires --dev)" })); }
            let mut g = st.engine.lock().await;
            match g.stake_validator(&p.address.to_lowercase(), p.amount) {
                Ok(tot) => { let _ = storage::save_state(&g, &st.db); Json(json!({ "status": "staked", "staked": tot })) }
                Err(e) => Json(json!({ "status": "error", "message": e })),
            }
        }
        RpcRequest::Unstake(p) => {
            if !st.dev_mode { return Json(json!({ "status": "error", "message": "Unsigned unstake disabled on public testnet (requires --dev)" })); }
            let mut g = st.engine.lock().await;
            match g.unstake_validator(&p.address.to_lowercase(), p.amount) {
                Ok(rem) => { let _ = storage::save_state(&g, &st.db); Json(json!({ "status": "unstaked", "remaining": rem })) }
                Err(e) => Json(json!({ "status": "error", "message": e })),
            }
        }
        RpcRequest::RegisterSessionKey(p) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, &p.grant.owner, proof_header) {
                return Json(challenge);
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            match ActiveSession::verify_registration(&p, now) {
                Ok(sess) => {
                    let mut g = st.engine.lock().await;
                    // register_session rejects replays/duplicates and never evicts live sessions.
                    match g.register_session(sess, now) {
                        Ok(sess) => {
                            let _ = storage::save_state(&g, &st.db);
                            Json(json!({ "status": "registered", "session": sess }))
                        }
                        Err(e) => Json(json!({ "status": "error", "message": e })),
                    }
                }
                Err(e) => {
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &p.grant.owner, &e);
                    Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                }
            }
        }
        RpcRequest::SendAgentTx(p) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, &p.session_id, proof_header) {
                return Json(challenge);
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let mut g = st.engine.lock().await;
            match g.execute_agent_tx(&p, now) {
                Ok(tx_hash) => {
                    let _ = storage::save_state(&g, &st.db);
                    Json(json!({ "status": "settled", "tx_hash": tx_hash }))
                }
                Err(e) => {
                    drop(g);
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &p.session_id, &e);
                    Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                }
            }
        }
        RpcRequest::GetSessionKey(p) => {
            let g = st.engine.lock().await;
            match g.sessions.get(&p.session_id) {
                Some(s) => Json(json!({ "status": "ok", "session": s })),
                None => Json(json!({ "status": "error", "message": "Session key not found" })),
            }
        }
        RpcRequest::VerifyZkTls(p) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, &p.prover_address, proof_header) {
                return Json(challenge);
            }
            match verify_zktls(&p) {
                Ok(receipt) => {
                    let mut g = st.engine.lock().await;
                    g.verified_proofs.insert(receipt.proof_id.clone(), receipt.clone());
                    let _ = storage::save_state(&g, &st.db);
                    Json(json!({ "status": "verified", "receipt": receipt }))
                }
                Err(e) => {
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &p.prover_address, &e);
                    Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                }
            }
        }
        RpcRequest::VerifyZkStark(p) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, &p.prover_address, proof_header) {
                return Json(challenge);
            }
            match verify_zkstark(&p) {
                Ok(receipt) => {
                    let mut g = st.engine.lock().await;
                    g.verified_proofs.insert(receipt.proof_id.clone(), receipt.clone());
                    let _ = storage::save_state(&g, &st.db);
                    Json(json!({ "status": "verified", "receipt": receipt }))
                }
                Err(e) => {
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &p.prover_address, &e);
                    Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                }
            }
        }
        RpcRequest::GetProof(p) => {
            let g = st.engine.lock().await;
            match g.verified_proofs.get(&p.proof_id) {
                Some(r) => Json(json!({ "status": "ok", "receipt": r })),
                None => Json(json!({ "status": "error", "message": "Proof not found" })),
            }
        }
        RpcRequest::GetStakingInfo => Json(json!({ "status": "ok", "staking": st.engine.lock().await.staking })),
        RpcRequest::GetWallStatus => {
            Json(st.wall.lock().await.telemetry())
        }
        RpcRequest::Faucet(p) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, &p.address, proof_header) {
                return Json(challenge);
            }
            if !st.dev_mode { return Json(json!({ "status": "error", "message": "Faucet disabled (start node with --dev)" })); }
            if let Some(peer_url) = &st.peer {
                if let Ok(r) = st.http.post(peer_url).json(&json!({ "method": "faucet", "params": { "address": p.address } })).send().await {
                    if let Ok(val) = r.json::<Value>().await { return Json(val); }
                }
            }
            let mut guard = st.engine.lock().await;
            let b = guard.mint_faucet(&p.address, 1_000_000);
            let _ = storage::save_state(&guard, &st.db);
            Json(json!({ "status": "minted", "block": b.header.number }))
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let port = get_arg(&args, "--port").unwrap_or_else(|| "8545".into());
    let db = get_arg(&args, "--db").unwrap_or_else(|| "chain_data.json".into());
    let peer = get_arg(&args, "--peer");
    let dev_mode = args.iter().any(|a| a == "--dev");
    let validator = get_arg(&args, "--validator").unwrap_or_else(|| "0x1111111111111111111111111111111111111415".into());

    // A db file that exists but cannot be parsed must stop the node, never trigger a fresh genesis.
    let mut engine = match storage::load_or_init(&db) {
        Ok(Some(e)) => e,
        Ok(None) => SettlementEngine::new(),
        Err(e) => { eprintln!("FATAL: {e}"); std::process::exit(1); }
    };
    engine.allow_remote_faucet = dev_mode;
    engine.allow_unsigned_blocks = dev_mode;
    if peer.is_some() {
        // Follower: only blocks signed by the pinned sequencer key are applied.
        match get_arg(&args, "--trusted-proposer") {
            Some(v) => match sequencer::parse_trusted_proposer(&v) {
                Ok(pk) => engine.trusted_proposer_pk = Some(pk),
                Err(e) => { eprintln!("FATAL: --trusted-proposer: {e}"); std::process::exit(1); }
            },
            None if dev_mode => eprintln!("WARNING: follower has no --trusted-proposer; accepting unsigned blocks because of --dev"),
            None => {
                eprintln!("FATAL: follower nodes require --trusted-proposer <sequencer pub.json | public key hex> (or --dev)");
                std::process::exit(1);
            }
        }
    } else {
        // Primary: sign every block with the sequencer key (kept next to the db so it persists with it).
        let seq_path = get_arg(&args, "--sequencer-key").unwrap_or_else(|| format!("{}.sequencer.json", db));
        match sequencer::load_or_create(&seq_path) {
            Ok(k) => match hex::decode(&k.secret_key_hex) {
                Ok(sk) => {
                    engine.set_block_signer(sk);
                    engine.sign_unsigned_blocks();
                    let pub_path = format!("{}.pub.json", seq_path);
                    if let Err(e) = sequencer::write_public(&pub_path, &k) { eprintln!("WARNING: could not write {pub_path}: {e}"); }
                    println!("Sequencer {} | give followers: --trusted-proposer {}", k.address, pub_path);
                }
                Err(_) => { eprintln!("FATAL: {seq_path} has an invalid secret_key_hex"); std::process::exit(1); }
            },
            Err(e) => { eprintln!("FATAL: {e}"); std::process::exit(1); }
        }
    }
    if engine.blocks.is_empty() && peer.is_none() {
        engine.init_genesis();
        storage::save_state(&engine, &db)?;
    }

    let shared = Arc::new(Mutex::new(engine));
    let bg_engine = Arc::clone(&shared);
    let bg_db = db.clone();

    if let Some(peer_url) = peer.clone() {
        println!("Follower node on :{} syncing & gossiping with {}", port, peer_url);
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            let mut ticker = interval(Duration::from_millis(250));
            loop {
                ticker.tick().await;
                let next_num = bg_engine.lock().await.blocks.len() as u64;
                if let Ok(resp) = client.post(&peer_url).json(&json!({ "method": "getBlock", "params": { "number": next_num } })).send().await {
                    if let Ok(val) = resp.json::<Value>().await {
                        if val["status"] == "ok" {
                            if let Ok(block) = serde_json::from_value::<Block>(val["block"].clone()) {
                                let mut guard = bg_engine.lock().await;
                                match guard.apply_remote_block(block) {
                                    Ok(_) => {
                                        let _ = storage::save_state(&guard, &bg_db);
                                        println!("[SYNCED] Block #{} | State Root: {}", next_num, guard.blocks.last().unwrap().header.state_root);
                                    }
                                    Err(e) => eprintln!("[SYNC ERROR] Block #{}: {}", next_num, e),
                                }
                            }
                        }
                    }
                }
            }
        });
    } else {
        println!("Primary validator on :{} | Rewards -> {}", port, validator);
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_millis(350));
            loop {
                ticker.tick().await;
                let mut guard = bg_engine.lock().await;
                if let Some((b, fees)) = guard.seal_block(&validator) {
                    let _ = storage::save_state(&guard, &bg_db);
                    println!("[BLOCK #{}] Sealed {} txs | Validator Fees: +{} | Root: {}", b.header.number, b.transactions.len(), fees, b.header.state_root);
                }
            }
        });
    }

    let wall = Arc::new(Mutex::new(Wall415::load_or_new(&format!("{}.wall415.json", db))));
    let state = AppState { engine: shared, wall, db, peer, dev_mode, http: reqwest::Client::new() };
    let app = Router::new().route("/", post(handle_rpc)).route("/rpc", post(handle_rpc)).layer(CorsLayer::permissive()).with_state(state);
    axum::serve(TcpListener::bind(format!("0.0.0.0:{}", port)).await?, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
