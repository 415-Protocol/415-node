use node_415::engine::{AccountState, SettlementEngine};
use node_415::session_keys::{ActiveSession, AgentTxParam, RegisterSessionParam, SessionGrant};
use node_415::zk_verifier::{verify_zktls, VerifiedProofReceipt, ZkTlsProofParam};
use pqcrypto_dilithium::dilithium2::{detached_sign, keypair, PublicKey, SecretKey};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as PkTrait};
use sha3::{Digest, Keccak256};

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

fn mint_verified_zktls(
    prover_pk: &PublicKey,
    prover_sk: &SecretKey,
    server: &str,
    ts: u64,
) -> VerifiedProofReceipt {
    let prover_addr = SettlementEngine::derive_address(prover_pk.as_bytes());
    let resp_comm = format!(
        "0x{}",
        hex::encode(Keccak256::digest(b"{\"verified_intent\":true}"))
    );
    let mut seed = Keccak256::new();
    seed.update(b"415-ZKTLS-V1");
    seed.update(server.to_lowercase().as_bytes());
    seed.update(resp_comm.to_lowercase().as_bytes());
    seed.update(ts.to_le_bytes());
    let seed_bytes = seed.finalize();

    let (checkpoints, root) = build_fri_trace(&seed_bytes);
    let sig = detached_sign(&seed_bytes, prover_sk);

    let param = ZkTlsProofParam {
        server_name: server.to_string(),
        transcript_root: root,
        response_commitment: resp_comm,
        fri_checkpoints: checkpoints,
        timestamp: ts,
        prover_address: prover_addr,
        prover_public_key_hex: hex::encode(prover_pk.as_bytes()),
        prover_signature_hex: hex::encode(sig.as_bytes()),
    };
    verify_zktls(&param).expect("valid zkTLS proof should verify")
}

fn sign_agent_tx(
    session_id: &str,
    recipient: &str,
    amount: u64,
    fee: u64,
    proof_id: Option<String>,
    agent_pk: &PublicKey,
    agent_sk: &SecretKey,
) -> AgentTxParam {
    let mut msg = Keccak256::new();
    msg.update(b"415-AGENT-TX-V1");
    msg.update(session_id.as_bytes());
    msg.update(recipient.to_lowercase().as_bytes());
    msg.update(amount.to_le_bytes());
    msg.update(fee.to_le_bytes());
    if let Some(ref pid) = proof_id {
        msg.update(pid.to_lowercase().as_bytes());
    }
    let digest: [u8; 32] = msg.finalize().into();
    let sig = detached_sign(&digest, agent_sk);

    AgentTxParam {
        session_id: session_id.to_string(),
        recipient: recipient.to_string(),
        amount,
        fee,
        agent_public_key_hex: hex::encode(agent_pk.as_bytes()),
        agent_signature_hex: hex::encode(sig.as_bytes()),
        proof_id,
    }
}

fn setup_proof_gated_engine() -> (
    SettlementEngine,
    (PublicKey, SecretKey),
    (PublicKey, SecretKey),
    String,
    String,
    u64,
) {
    let mut engine = SettlementEngine::new();
    let (owner_pk, owner_sk) = keypair();
    let (agent_pk, agent_sk) = keypair();
    let owner_addr = SettlementEngine::derive_address(owner_pk.as_bytes());
    let agent_addr = SettlementEngine::derive_address(agent_pk.as_bytes());
    let recipient = "0x742d35cc6634c0532925a3b844bc454e4438f44e".to_string();
    let now = 1_800_000_000u64;

    engine.accounts.insert(
        owner_addr.clone(),
        AccountState {
            balance: 10_000,
            nonce: 0,
        },
    );

    let grant = SessionGrant {
        owner: owner_addr,
        session_address: agent_addr,
        spend_cap: 1_000,
        allowed_recipients: vec![recipient.clone()],
        expires_at: now + 3600,
        nonce: 1,
        require_proof: true,
    };
    let grant_sig = detached_sign(&grant.hash(), &owner_sk);
    let reg_param = RegisterSessionParam {
        grant,
        owner_public_key_hex: hex::encode(owner_pk.as_bytes()),
        owner_signature_hex: hex::encode(grant_sig.as_bytes()),
    };
    let session = ActiveSession::verify_registration(&reg_param, now)
        .expect("session registration should succeed");
    let session_id = session.session_id.clone();
    engine.sessions.insert(session_id.clone(), session);

    (
        engine,
        (owner_pk, owner_sk),
        (agent_pk, agent_sk),
        session_id,
        recipient,
        now,
    )
}

#[test]
fn rejects_missing_proof_id_when_require_proof_enabled() {
    let (mut engine, _owner, (agent_pk, agent_sk), session_id, recipient, now) =
        setup_proof_gated_engine();

    let tx = sign_agent_tx(&session_id, &recipient, 50, 100, None, &agent_pk, &agent_sk);
    let err = engine.execute_agent_tx(&tx, now).unwrap_err();
    assert_eq!(err, "Proof-gated session requires proof_id");
}

#[test]
fn rejects_unverified_proof_id() {
    let (mut engine, _owner, (agent_pk, agent_sk), session_id, recipient, now) =
        setup_proof_gated_engine();

    let fake_proof_id = format!("0x{}", "ab".repeat(32));
    let tx = sign_agent_tx(
        &session_id,
        &recipient,
        50,
        100,
        Some(fake_proof_id),
        &agent_pk,
        &agent_sk,
    );
    let err = engine.execute_agent_tx(&tx, now).unwrap_err();
    assert_eq!(err, "Referenced ZK proof_id not verified on-chain");
}

#[test]
fn rejects_proof_from_unauthorized_third_party_prover() {
    let (mut engine, _owner, (agent_pk, agent_sk), session_id, recipient, now) =
        setup_proof_gated_engine();

    let (attacker_pk, attacker_sk) = keypair();
    let receipt = mint_verified_zktls(&attacker_pk, &attacker_sk, "https://example.com", now);
    let pid = receipt.proof_id.clone();
    engine.verified_proofs.insert(pid.clone(), receipt);

    let tx = sign_agent_tx(
        &session_id,
        &recipient,
        50,
        100,
        Some(pid),
        &agent_pk,
        &agent_sk,
    );
    let err = engine.execute_agent_tx(&tx, now).unwrap_err();
    assert_eq!(err, "ZK proof prover does not match session owner or agent");
}

#[test]
fn settles_valid_proof_gated_tx_and_blocks_proof_replay() {
    let (mut engine, (owner_pk, owner_sk), (agent_pk, agent_sk), session_id, recipient, now) =
        setup_proof_gated_engine();

    let receipt = mint_verified_zktls(&owner_pk, &owner_sk, "https://openai.com", now);
    let pid = receipt.proof_id.clone();
    engine.verified_proofs.insert(pid.clone(), receipt);

    // 1. Valid proof-gated settlement succeeds and indexes agent_txs
    let tx1 = sign_agent_tx(
        &session_id,
        &recipient,
        50,
        100,
        Some(pid.clone()),
        &agent_pk,
        &agent_sk,
    );
    let tx_hash = engine
        .execute_agent_tx(&tx1, now)
        .expect("valid proof-gated agent tx must settle");

    assert_eq!(engine.accounts.get(&recipient).unwrap().balance, 50);
    let indexed = engine
        .agent_txs
        .get(&tx_hash)
        .expect("settled agent tx must be indexed for getTx");
    assert_eq!(indexed.proof_id.as_deref(), Some(pid.as_str()));
    assert_eq!(indexed.amount, 50);

    // 2. Replaying the exact same proof_id on a second settlement is blocked
    let tx2 = sign_agent_tx(
        &session_id,
        &recipient,
        50,
        100,
        Some(pid),
        &agent_pk,
        &agent_sk,
    );
    let replay_err = engine.execute_agent_tx(&tx2, now).unwrap_err();
    assert_eq!(replay_err, "ZK proof_id already consumed for settlement");
}
