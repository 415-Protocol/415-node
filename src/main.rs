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
            let w = wallet_rpc::load_or_create();
            Json(json!({ "status": "ok", "address": w.address }))
        }
        RpcRequest::WalletSend(param) => {
            if let Err(challenge) = st.wall.lock().await.check_dual_access(&client_ip, "rpc:walletSend", proof_header) {
                return Json(challenge);
            }
            if !st.dev_mode { return Json(json!({ "status": "error", "message": "Remote wallet signing disabled (start node with --dev)" })); }
            let w = wallet_rpc::load_or_create();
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
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            match ActiveSession::verify_registration(&p, now) {
                Ok(sess) => {
                    let mut g = st.engine.lock().await;
                    let sid = sess.session_id.clone();
                    g.sessions.insert(sid, sess.clone());
                    let _ = storage::save_state(&g, &st.db);
                    Json(json!({ "status": "registered", "session": sess }))
                }
                Err(e) => {
                    let strikes = st.wall.lock().await.record_dual_strike(&client_ip, &p.grant.owner, &e);
                    Json(json!({ "status": "error", "message": e, "wall415_strikes": strikes }))
                }
            }
        }
        RpcRequest::SendAgentTx(p) => {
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

    let mut engine = storage::load_or_init(&db).unwrap_or_else(SettlementEngine::new);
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
            let mut ticker = interval(Duration::from_secs(2));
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
            let mut ticker = interval(Duration::from_secs(3));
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
    let app = Router::new().route("/", post(handle_rpc)).layer(CorsLayer::permissive()).with_state(state);
    axum::serve(TcpListener::bind(format!("127.0.0.1:{}", port)).await?, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
