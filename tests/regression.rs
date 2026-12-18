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
    f.allow_unsigned_blocks = true; // this test is about atomicity, not authentication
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

// ---------------- signed blocks ----------------
use node_415::engine::AgentSettlementRecord;
use node_415::sequencer;

fn primary(sk: &pqcrypto_dilithium::dilithium2::SecretKey) -> SettlementEngine {
    use pqcrypto_traits::sign::SecretKey;
    let mut p = SettlementEngine::new();
    p.set_block_signer(sk.as_bytes().to_vec());
    p.init_genesis();
    p
}
fn follower(pk: &pqcrypto_dilithium::dilithium2::PublicKey) -> SettlementEngine {
    let mut f = SettlementEngine::new();
    f.trusted_proposer_pk = Some(pk.as_bytes().to_vec());
    f.allow_remote_faucet = true;
    f
}

#[test]
fn follower_accepts_only_blocks_signed_by_the_pinned_sequencer() {
    let ((spk, ssk), (opk, osk)) = (keypair(), keypair());
    let a = acct();
    let mut p = primary(&ssk);
    p.mint_faucet(&a.addr, 1000);
    let mut f = follower(&spk);
    for b in p.blocks.clone() { f.apply_remote_block(b).unwrap(); }
    assert_eq!(f.accounts[&a.addr].balance, 1000);

    // next block, three ways to break it
    let good = p.mint_faucet(&a.addr, 5);
    let mut stripped = good.clone(); stripped.proposer_signature = None;
    assert!(f.apply_remote_block(stripped).is_err());
    let mut forged = good.clone();
    use pqcrypto_traits::sign::SecretKey;
    forged.proposer_signature = Some(sequencer::sign_block(osk.as_bytes(), &forged.block_hash).unwrap());
    assert!(f.apply_remote_block(forged).is_err());
    let mut bad_sig = good.clone();
    let mut sig = bad_sig.proposer_signature.clone().unwrap(); sig.replace_range(0..2, if &sig[0..2] == "00" { "01" } else { "00" });
    bad_sig.proposer_signature = Some(sig);
    assert!(f.apply_remote_block(bad_sig).is_err());
    assert_eq!(f.blocks.len(), 2);                       // nothing advanced
    f.apply_remote_block(good).unwrap();                 // the genuine block still applies
    assert_eq!(f.accounts[&a.addr].balance, 1005);

    // wrong pinned key rejects even the genesis block
    let mut wrong = follower(&opk);
    assert!(wrong.apply_remote_block(p.blocks[0].clone()).is_err());
    // no pinned key on a non-dev node: refuse everything
    let mut none = SettlementEngine::new();
    assert!(none.apply_remote_block(p.blocks[0].clone()).is_err());
}

#[test]
fn forged_agent_settlement_block_is_rejected() {
    let ((spk, ssk), (_opk, osk)) = (keypair(), keypair());
    let victim = acct();
    let mut p = primary(&ssk);
    p.mint_faucet(&victim.addr, 10_000);
    let mut f = follower(&spk);
    for b in p.blocks.clone() { f.apply_remote_block(b).unwrap(); }
    let before = f.accounts[&victim.addr].balance;

    let rec = AgentSettlementRecord { tx_hash: "0xaa".into(), session_id: "0xs".into(), owner: victim.addr.clone(), agent: "0xbb".into(),
        recipient: X.into(), amount: 9_000, fee: MIN_TX_FEE, proof_id: None, settled_at: 1 };
    let prev = f.blocks.last().unwrap();
    let mut forged = Block::new_with_settlements(prev.header.number + 1, prev.block_hash.clone(), "0x00".into(), rec.tx_hash.clone(),
        "0xattacker".into(), vec![], None, vec![rec]);
    assert!(f.apply_remote_block(forged.clone()).is_err());          // unsigned
    use pqcrypto_traits::sign::SecretKey;
    forged.proposer_signature = Some(sequencer::sign_block(osk.as_bytes(), &forged.block_hash).unwrap());
    assert!(f.apply_remote_block(forged).is_err());                  // signed by the wrong key
    assert_eq!(f.accounts[&victim.addr].balance, before);            // victim untouched
}

#[test]
fn primary_resigns_legacy_blocks_on_startup() {
    use pqcrypto_traits::sign::SecretKey;
    let (spk, ssk) = keypair();
    let a = acct();
    let mut legacy = SettlementEngine::new();                         // no signer: produces unsigned blocks
    legacy.init_genesis(); legacy.mint_faucet(&a.addr, 7);
    assert!(legacy.blocks.iter().all(|b| b.proposer_signature.is_none()));
    legacy.set_block_signer(ssk.as_bytes().to_vec());
    legacy.sign_unsigned_blocks();
    let mut f = follower(&spk);
    for b in legacy.blocks.clone() { f.apply_remote_block(b).unwrap(); }
    assert_eq!(f.accounts[&a.addr].balance, 7);
}

#[test]
fn dev_follower_without_pinned_key_accepts_unsigned_blocks() {
    let mut p = SettlementEngine::new(); p.init_genesis();
    let mut f = SettlementEngine::new(); f.allow_unsigned_blocks = true;
    f.apply_remote_block(p.blocks[0].clone()).unwrap();
}

#[test]
fn sequencer_key_file_is_never_overwritten() {
    let path = std::env::temp_dir().join(format!("seq-{}.json", std::process::id()));
    let ps = path.to_str().unwrap();
    let _ = std::fs::remove_file(ps);
    let k1 = sequencer::load_or_create(ps).unwrap();
    assert_eq!(sequencer::load_or_create(ps).unwrap().public_key_hex, k1.public_key_hex);
    std::fs::write(ps, b"garbage").unwrap();
    assert!(sequencer::load_or_create(ps).is_err());
    assert_eq!(std::fs::read(ps).unwrap(), b"garbage");
    assert!(sequencer::parse_trusted_proposer(&k1.public_key_hex).is_ok());
    assert!(sequencer::parse_trusted_proposer("abcd").is_err());
    std::fs::remove_file(ps).unwrap();
}
