use node_415::engine::{SettlementEngine, MIN_TX_FEE};
use node_415::session_keys::{ActiveSession, AgentTxParam};
use node_415::types::{Block, SettlementTx, SignedEnvelope};
use pqcrypto_dilithium::dilithium2::{detached_sign, keypair};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use sha3::{Digest, Keccak256};

struct Acct { pk: pqcrypto_dilithium::dilithium2::PublicKey, sk: pqcrypto_dilithium::dilithium2::SecretKey, addr: String }
fn acct() -> Acct { let (pk, sk) = keypair(); let addr = SettlementEngine::derive_address(pk.as_bytes()); Acct { pk, sk, addr } }
const X: &str = "0x742d35cc6634c0532925a3b844bc454e4438f44e";

fn engine_with(a: &Acct, bal: u64) -> SettlementEngine {
    let mut e = SettlementEngine::new(); e.init_genesis(); e.mint_faucet(&a.addr, bal); e
}
fn env(a: &Acct, amount: u64, fee: u64, nonce: u64) -> SignedEnvelope {
    let tx = SettlementTx { sender: a.addr.clone(), recipient: X.into(), amount, fee, nonce };
    let sig = detached_sign(&tx.hash(), &a.sk);
    SignedEnvelope { tx, public_key_hex: hex::encode(a.pk.as_bytes()), signature_hex: hex::encode(sig.as_bytes()) }
}
fn session(owner: &Acct, agent: &Acct, id: &str) -> ActiveSession {
    ActiveSession { session_id: id.into(), owner: owner.addr.clone(), session_address: agent.addr.clone(), spend_cap: u64::MAX, spent: 0,
        spend_nonce: 0, revoked: false, allowed_recipients: vec![], expires_at: u64::MAX, require_proof: false, allow_any_recipient: true }
}
fn agent_tx(agent: &Acct, sid: &str, amount: u64, fee: u64, nonce: u64) -> AgentTxParam {
    let mut m = Keccak256::new();
    m.update(b"415-AGENT-TX-V1"); m.update(sid.as_bytes()); m.update(X.as_bytes());
    m.update(amount.to_le_bytes()); m.update(fee.to_le_bytes()); m.update(nonce.to_le_bytes());
    let d: [u8; 32] = m.finalize().into();
    let sig = detached_sign(&d, &agent.sk);
    AgentTxParam { session_id: sid.into(), recipient: X.into(), amount, fee, spend_nonce: nonce,
        agent_public_key_hex: hex::encode(agent.pk.as_bytes()), agent_signature_hex: hex::encode(sig.as_bytes()), proof_id: None }
}

#[test]
fn mempool_then_agent_tx_cannot_double_spend() {
    let (a, ag) = (acct(), acct());
    let mut e = engine_with(&a, 1000);
    e.sessions.insert("0xs1".into(), session(&a, &ag, "0xs1"));
    e.submit_tx(&env(&a, 800, 100, 1)).unwrap();                       // reserves 900
    let r = e.execute_agent_tx(&agent_tx(&ag, "0xs1", 800, 100, 0), 1); // would spend the same 900
    assert!(r.is_err(), "agent tx must respect mempool reservation, got {:?}", r);
    e.seal_block("0x1111111111111111111111111111111111111415");
    assert_eq!(e.accounts[&a.addr].balance, 100);                       // no wrap-around
}

#[test]
fn seal_drops_txs_that_became_unaffordable() {
    let a = acct();
    let mut e = engine_with(&a, 1000);
    e.mempool.push(env(&a, 800, 100, 1));
    e.accounts.get_mut(&a.addr).unwrap().balance = 50;                  // balance changed after submit
    assert!(e.seal_block("0x1111111111111111111111111111111111111415").is_none());
    assert_eq!(e.accounts[&a.addr].balance, 50);
}

#[test]
fn session_replay_is_rejected_and_spent_not_reset() {
    let (a, ag) = (acct(), acct());
    let mut e = engine_with(&a, 10_000);
    let s = session(&a, &ag, "0xs1");
    e.register_session(s.clone(), 1).unwrap();
    e.execute_agent_tx(&agent_tx(&ag, "0xs1", 10, MIN_TX_FEE, 0), 1).unwrap();
    assert!(e.register_session(s, 1).is_err());                          // replay of the same signed grant
    assert_eq!(e.sessions["0xs1"].spend_nonce, 1);
    assert!(e.sessions["0xs1"].spent > 0);
}

#[test]
fn remote_block_apply_is_atomic_and_faucet_gated() {
    let a = acct();
    let mut f = SettlementEngine::new();
    let mut p = SettlementEngine::new(); p.init_genesis();
    f.apply_remote_block(p.blocks[0].clone()).unwrap();
    let zero = format!("0x{}", "0".repeat(64)); let zaddr = format!("0x{}", "0".repeat(40));
    let bad = Block::new(1, p.blocks[0].block_hash.clone(), "0xdeadbeef".into(), zero.clone(), zaddr.clone(), vec![], Some((a.addr.clone(), 500)));
    assert!(f.apply_remote_block(bad.clone()).is_err());                 // faucet rejected on non-dev node
    f.allow_remote_faucet = true;
    assert!(f.apply_remote_block(bad).is_err());                         // state root mismatch -> rolled back
    assert!(f.accounts.get(&a.addr).is_none(), "partial mutation leaked");
    let mut tampered = Block::new(1, p.blocks[0].block_hash.clone(), "0x00".into(), zero, zaddr, vec![], None);
    tampered.block_hash = "0xabc".into();
    assert!(f.apply_remote_block(tampered).is_err());
}

#[test]
fn unsigned_flag_now_changes_grant_hash() {
    use node_415::session_keys::SessionGrant;
    let mk = |any| SessionGrant { owner: "0xa".into(), session_address: "0xb".into(), spend_cap: 1, allowed_recipients: vec![], expires_at: 9, nonce: 1, require_proof: false, allow_any_recipient: any };
    assert_ne!(mk(true).hash(), mk(false).hash());
}

#[test]
fn storage_refuses_to_reset_on_corrupt_file() {
    let path = std::env::temp_dir().join(format!("chain-{}.json", std::process::id()));
    let ps = path.to_str().unwrap();
    std::fs::write(ps, b"{ not json").unwrap();
    assert!(node_415::storage::load_or_init(ps).is_err());
    assert_eq!(std::fs::read(ps).unwrap(), b"{ not json");          // original untouched
    std::fs::remove_file(ps).unwrap();
    assert!(node_415::storage::load_or_init(ps).unwrap().is_none());
    let mut e = SettlementEngine::new(); e.init_genesis();
    node_415::storage::save_state(&e, ps).unwrap();
    assert_eq!(node_415::storage::load_or_init(ps).unwrap().unwrap().blocks.len(), 1);
    std::fs::remove_file(ps).unwrap();
}
