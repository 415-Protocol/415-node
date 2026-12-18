use crate::session_keys::{ActiveSession, AgentTxParam};
use crate::zk_verifier::VerifiedProofReceipt;
use crate::staking::{StakingPool, PQC_RND_TREASURY};
use crate::channels::{ChannelVoucher, PaymentChannel, StableAsset};
use crate::types::{Block, SignedEnvelope};
use pqcrypto_dilithium::dilithium2::{self, verify_detached_signature};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::HashMap;

pub const MIN_TX_FEE: u64 = 100;
pub const MAX_SESSIONS: usize = 4096;
pub const MAX_SESSIONS_PER_OWNER: usize = 32;
pub const MIN_CHANNEL_TTL_SECS: u64 = 60;
pub const MAX_CHANNEL_TTL_SECS: u64 = 30 * 24 * 3600;
pub const AGENT_FEE_SINK: &str = "0x1111111111111111111111111111111111111415";

/// (sink share, treasury share) of an agent-tx fee. u128 math: `fee * 70` overflows u64 for large fees.
pub fn split_agent_fee(fee: u64) -> (u64, u64) {
    ((u128::from(fee) * 70 / 100) as u64, (u128::from(fee) * 10 / 100) as u64)
}

fn is_addr(a: &str) -> bool {
    a.len() == 42 && a.starts_with("0x") && a[2..].chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct AccountState {
    pub balance: u64,
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSettlementRecord {
    pub tx_hash: String,
    pub session_id: String,
    pub owner: String,
    pub agent: String,
    pub recipient: String,
    pub amount: u64,
    pub fee: u64,
    pub proof_id: Option<String>,
    pub settled_at: u64,
}

#[derive(Serialize, Deserialize)]
pub struct SettlementEngine {
    pub accounts: HashMap<String, AccountState>,
    pub blocks: Vec<Block>,
    #[serde(default)]
    pub channels: HashMap<String, PaymentChannel>,
    #[serde(default)]
    pub staking: StakingPool,
    #[serde(default)]
    pub sessions: HashMap<String, ActiveSession>,
    #[serde(default)]
    pub verified_proofs: HashMap<String, VerifiedProofReceipt>,
    #[serde(default)]
    pub consumed_proofs: std::collections::HashSet<String>,
    #[serde(default)]
    pub agent_txs: HashMap<String, AgentSettlementRecord>,
    #[serde(skip)]
    pub mempool: Vec<SignedEnvelope>,
    /// Followers accept `faucet_mint` blocks only when this is set (dev/testnet). Never set in production.
    #[serde(skip)]
    pub allow_remote_faucet: bool,
    /// Follower: the sequencer public key (raw ML-DSA bytes) every remote block must be signed by.
    #[serde(skip)]
    pub trusted_proposer_pk: Option<Vec<u8>>,
    /// Dev/test only: accept remote blocks when no trusted proposer key is pinned.
    #[serde(skip)]
    pub allow_unsigned_blocks: bool,
    /// Primary: secret key used to sign every block this node produces.
    #[serde(skip)]
    block_signer: Option<Vec<u8>>,
}

impl SettlementEngine {
    pub fn new() -> Self {
        Self { accounts: HashMap::new(), blocks: Vec::new(), channels: HashMap::new(), staking: StakingPool::default(), sessions: HashMap::new(), verified_proofs: HashMap::new(),
            consumed_proofs: std::collections::HashSet::new(), agent_txs: HashMap::new(), mempool: Vec::new(), allow_remote_faucet: false, trusted_proposer_pk: None, allow_unsigned_blocks: false, block_signer: None }
    }

    pub fn derive_address(pk_bytes: &[u8]) -> String {
        format!("0x{}", hex::encode(&Keccak256::digest(pk_bytes)[12..]))
    }

    pub fn set_block_signer(&mut self, sk_bytes: Vec<u8>) { self.block_signer = Some(sk_bytes); }

    /// Signs `block` with the sequencer key when one is configured (primary only).
    fn finalize_block(&self, mut block: Block) -> Block {
        if let Some(sk) = &self.block_signer {
            block.proposer_signature = crate::sequencer::sign_block(sk, &block.block_hash).ok();
        }
        block
    }

    /// Startup migration: sign any block that predates signing (needs the signer to be set).
    pub fn sign_unsigned_blocks(&mut self) {
        let Some(sk) = self.block_signer.clone() else { return };
        for b in self.blocks.iter_mut().filter(|b| b.proposer_signature.is_none()) {
            b.proposer_signature = crate::sequencer::sign_block(&sk, &b.block_hash).ok();
        }
    }

    /// Sum of amount+fee already promised by this address in the mempool.
    pub fn pending_spent(&self, addr: &str) -> u64 {
        let a = addr.to_lowercase();
        self.mempool.iter().filter(|e| e.tx.sender.to_lowercase() == a)
            .fold(0u64, |acc, e| acc.saturating_add(e.tx.amount.saturating_add(e.tx.fee)))
    }

    /// Balance minus mempool reservations. Every immediate debit path must check THIS, not `balance`.
    pub fn spendable(&self, addr: &str) -> u64 {
        let bal = self.accounts.get(&addr.to_lowercase()).map(|a| a.balance).unwrap_or(0);
        bal.saturating_sub(self.pending_spent(addr))
    }

    /// Single entry point for session registration (replay-safe, bounded).
    pub fn register_session(&mut self, sess: ActiveSession, now: u64) -> Result<ActiveSession, String> {
        // Expired sessions cannot be re-registered: verify_registration rejects expired grants.
        self.sessions.retain(|_, v| v.expires_at > now);
        if self.sessions.contains_key(&sess.session_id) {
            return Err("Session already registered (replayed grant rejected)".into());
        }
        let owner = sess.owner.to_lowercase();
        if self.spendable(&owner) < MIN_TX_FEE {
            return Err("Session owner must hold a funded account".into());
        }
        if self.sessions.len() >= MAX_SESSIONS { return Err("Session table full".into()); }
        let owned = self.sessions.values().filter(|v| v.owner.to_lowercase() == owner).count();
        if owned >= MAX_SESSIONS_PER_OWNER { return Err("Too many active sessions for this owner".into()); }
        self.sessions.insert(sess.session_id.clone(), sess.clone());
        Ok(sess)
    }

    pub fn compute_state_root(&self) -> String {
        let mut entries: Vec<_> = self.accounts.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let mut hasher = Keccak256::new();
        for (addr, st) in entries {
            hasher.update(addr.as_bytes());
            hasher.update(st.balance.to_le_bytes());
            hasher.update(st.nonce.to_le_bytes());
        }
        format!("0x{}", hex::encode(hasher.finalize()))
    }

    pub fn init_genesis(&mut self) {
        let zero = format!("0x{}", "0".repeat(64));
        let zero_addr = format!("0x{}", "0".repeat(40));
        let genesis = self.finalize_block(Block::new(0, zero.clone(), self.compute_state_root(), zero, zero_addr, vec![], None));
        self.blocks.push(genesis);
    }

    pub fn effective_nonce(&self, addr: &str) -> u64 {
        let key = addr.to_lowercase();
        let confirmed = self.accounts.get(&key).map(|a| a.nonce).unwrap_or(0);
        let pending = self.mempool.iter().filter(|e| e.tx.sender.to_lowercase() == key).count() as u64;
        confirmed + pending
    }

    fn verify_envelope(&self, env: &SignedEnvelope, expected_nonce: u64, pending_spent: u64) -> Result<[u8; 32], String> {
        if env.tx.fee < MIN_TX_FEE {
            return Err(format!("Fee too low: minimum is {}, got {}", MIN_TX_FEE, env.tx.fee));
        }
        let recip = env.tx.recipient.trim();
        if recip.len() != 42 || !recip.starts_with("0x") || !recip[2..].chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Invalid recipient address: must be 0x followed by 40 hex characters".into());
        }
        let pk_bytes = hex::decode(&env.public_key_hex).map_err(|_| "Invalid PK hex")?;
        let sig_bytes = hex::decode(&env.signature_hex).map_err(|_| "Invalid Sig hex")?;
        let pk: dilithium2::PublicKey = PublicKey::from_bytes(&pk_bytes).map_err(|_| "Bad PK")?;
        let sig: dilithium2::DetachedSignature = DetachedSignature::from_bytes(&sig_bytes).map_err(|_| "Bad Sig")?;

        if Self::derive_address(pk.as_bytes()) != env.tx.sender.to_lowercase() { return Err("Sender mismatch".into()); }
        let tx_hash = env.tx.hash();
        verify_detached_signature(&sig, &tx_hash, &pk).map_err(|_| "Invalid PQ signature")?;

        let st = self.accounts.get(&env.tx.sender.to_lowercase()).ok_or("Unknown sender")?;
        if env.tx.nonce != expected_nonce { return Err(format!("Bad nonce: expected {}, got {}", expected_nonce, env.tx.nonce)); }
        let total_cost = env.tx.amount.checked_add(env.tx.fee).ok_or("Overflow")?;
        if st.balance < pending_spent.saturating_add(total_cost) { return Err("Insufficient balance for amount + fee".into()); }
        Ok(tx_hash)
    }

    pub fn submit_tx(&mut self, env: &SignedEnvelope) -> Result<String, String> {
        let sender = env.tx.sender.to_lowercase();
        let expected_nonce = self.effective_nonce(&sender) + 1;
        let pending_spent: u64 = self.mempool.iter()
            .filter(|e| e.tx.sender.to_lowercase() == sender)
            .map(|e| e.tx.amount.saturating_add(e.tx.fee))
            .sum();
        let tx_hash = self.verify_envelope(env, expected_nonce, pending_spent)?;
        self.mempool.push(env.clone());
        Ok(format!("0x{}", hex::encode(tx_hash)))
    }

    pub fn seal_block(&mut self, proposer: &str) -> Option<(Block, u64)> {
        if self.mempool.is_empty() { return None; }
        let (prev_num, prev_hash) = { let p = self.blocks.last()?; (p.header.number, p.block_hash.clone()) };
        let candidates: Vec<SignedEnvelope> = self.mempool.drain(..).collect();
        let mut batch: Vec<SignedEnvelope> = Vec::with_capacity(candidates.len());
        let mut tx_hasher = Keccak256::new();
        let mut total_fees = 0u64;

        for env in candidates {
            // Re-validate against CURRENT state: other paths (agent txs, channels, staking) may have
            // spent the balance since submit_tx. Invalid txs are dropped, never applied.
            let sender = env.tx.sender.to_lowercase();
            let recipient = env.tx.recipient.trim().to_lowercase();
            let Some(cost) = env.tx.amount.checked_add(env.tx.fee) else { continue };
            let Some(acc) = self.accounts.get(&sender) else { continue };
            if acc.balance < cost || acc.nonce.checked_add(1) != Some(env.tx.nonce) { continue; }
            let new_sender_bal = acc.balance - cost;
            let recip_bal = if recipient == sender { new_sender_bal } else { self.accounts.get(&recipient).map(|a| a.balance).unwrap_or(0) };
            if recip_bal.checked_add(env.tx.amount).is_none() { continue; }
            let Some(new_total_fees) = total_fees.checked_add(env.tx.fee) else { continue };

            let s = self.accounts.get_mut(&sender).expect("checked above");
            s.balance = new_sender_bal;
            s.nonce += 1;
            self.accounts.entry(recipient).or_default().balance += env.tx.amount;
            total_fees = new_total_fees;
            tx_hasher.update(env.tx.hash());
            batch.push(env);
        }
        if batch.is_empty() { return None; }

        let prop_key = proposer.to_lowercase();
        if total_fees > 0 {
            let (staker_share, _burn, rnd) = self.staking.distribute_fees(total_fees);
            self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += rnd;
            if self.staking.total_staked == 0 {
                self.accounts.entry(prop_key.clone()).or_default().balance += staker_share;
            }
        }

        let txs_root = format!("0x{}", hex::encode(tx_hasher.finalize()));
        let block = self.finalize_block(Block::new(prev_num + 1, prev_hash, self.compute_state_root(), txs_root, prop_key, batch, None));
        self.blocks.push(block.clone());
        Some((block, total_fees))
    }

    pub fn mint_faucet(&mut self, addr: &str, amount: u64) -> Block {
        let key = addr.to_lowercase();
        self.accounts.entry(key.clone()).or_default().balance += amount;
        let prev = self.blocks.last().unwrap();
        let zero = format!("0x{}", "0".repeat(64));
        let zero_addr = format!("0x{}", "0".repeat(40));
        let block = self.finalize_block(Block::new(prev.header.number + 1, prev.block_hash.clone(), self.compute_state_root(), zero, zero_addr, vec![], Some((key, amount))));
        self.blocks.push(block.clone());
        block
    }

    /// Stateless integrity checks on a peer-supplied block.
    fn check_block_integrity(&self, block: &Block) -> Result<(), String> {
        let header_json = serde_json::to_vec(&block.header).map_err(|e| e.to_string())?;
        let expected = format!("0x{}", hex::encode(Keccak256::digest(&header_json)));
        if expected != block.block_hash { return Err("Block hash does not match header".into()); }
        // Authenticate the block: only the pinned sequencer may produce blocks a follower accepts.
        match (&self.trusted_proposer_pk, &block.proposer_signature) {
            (Some(pk), Some(sig)) => crate::sequencer::verify_block(pk, &block.block_hash, sig)?,
            (Some(_), None) => return Err("Block is unsigned but a trusted proposer key is pinned".into()),
            (None, _) if self.allow_unsigned_blocks => {}
            (None, _) => return Err("No trusted proposer key configured; refusing unauthenticated blocks".into()),
        }
        if block.header.faucet_mint.is_some() && !self.allow_remote_faucet {
            return Err("Remote faucet_mint rejected (not a dev/testnet node)".into());
        }
        let zero = format!("0x{}", "0".repeat(64));
        let expected_root = match (block.transactions.is_empty(), block.agent_settlements.len()) {
            (true, 0) => zero,
            (false, 0) => {
                let mut h = Keccak256::new();
                for env in &block.transactions { h.update(env.tx.hash()); }
                format!("0x{}", hex::encode(h.finalize()))
            }
            (true, 1) => block.agent_settlements[0].tx_hash.clone(),
            _ => return Err("Unsupported block shape (mixed or multiple settlements)".into()),
        };
        if block.header.txs_root != expected_root { return Err("txs_root mismatch".into()); }
        Ok(())
    }

    /// Atomic: either the whole block applies and state matches the header, or nothing changes.
    pub fn apply_remote_block(&mut self, block: Block) -> Result<(), String> {
        self.check_block_integrity(&block)?;
        let snapshot = (self.accounts.clone(), self.staking.clone(), self.agent_txs.clone());
        let result = self.apply_remote_block_inner(block);
        if result.is_err() {
            self.accounts = snapshot.0;
            self.staking = snapshot.1;
            self.agent_txs = snapshot.2;
        }
        result
    }

    fn apply_remote_block_inner(&mut self, block: Block) -> Result<(), String> {
        if block.header.number == 0 {
            if !self.blocks.is_empty() { return Err("Genesis already exists".into()); }
            if block.header.state_root != self.compute_state_root() { return Err("Genesis state root mismatch".into()); }
            self.blocks.push(block);
            return Ok(());
        }
        let prev = self.blocks.last().ok_or("Missing genesis")?;
        if block.header.number != prev.header.number + 1 { return Err("Out-of-order block".into()); }
        if block.header.parent_hash != prev.block_hash { return Err("Parent hash mismatch".into()); }

        if let Some((addr, amt)) = &block.header.faucet_mint {
            self.accounts.entry(addr.to_lowercase()).or_default().balance += amt;
        }
        let mut total_fees = 0u64;
        for env in &block.transactions {
            let sender = env.tx.sender.to_lowercase();
            let cur_nonce = self.accounts.get(&sender).map(|a| a.nonce).unwrap_or(0);
            self.verify_envelope(env, cur_nonce + 1, 0)?;
            let s = self.accounts.get_mut(&sender).unwrap();
            s.balance -= env.tx.amount + env.tx.fee;
            s.nonce += 1;
            self.accounts.entry(env.tx.recipient.trim().to_lowercase()).or_default().balance += env.tx.amount;
            total_fees = total_fees.checked_add(env.tx.fee).ok_or("Fee overflow")?;
        }
        if total_fees > 0 {
            let (staker_share, _burn, rnd) = self.staking.distribute_fees(total_fees);
            self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += rnd;
            if self.staking.total_staked == 0 {
                self.accounts.entry(block.header.proposer.to_lowercase()).or_default().balance += staker_share;
            }
        }
        for rec in &block.agent_settlements {
            if self.agent_txs.contains_key(&rec.tx_hash) { return Err("Duplicate agent settlement".into()); }
            if rec.fee < MIN_TX_FEE || !is_addr(&rec.recipient) { return Err("Invalid agent settlement".into()); }
            let total_cost = rec.amount.checked_add(rec.fee).ok_or("Agent settlement overflow")?;
            let owner_acc = self.accounts.get_mut(&rec.owner.to_lowercase()).ok_or("Agent owner account missing")?;
            if owner_acc.balance < total_cost {
                return Err("Insufficient owner balance during remote block sync".into());
            }
            owner_acc.balance -= total_cost;
            self.accounts.entry(rec.recipient.to_lowercase()).or_default().balance += rec.amount;
            let (sink, rnd) = split_agent_fee(rec.fee);
            self.accounts.entry(AGENT_FEE_SINK.into()).or_default().balance += sink;
            self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += rnd;
            self.agent_txs.insert(rec.tx_hash.clone(), rec.clone());
        }
        if self.compute_state_root() != block.header.state_root {
            return Err("State root verification failed!".into());
        }
        self.blocks.push(block);
        Ok(())
    }

    pub fn open_channel(&mut self, payer: &str, payee: &str, asset: StableAsset, deposit: u64, ttl_secs: u64) -> Result<PaymentChannel, String> {
        if deposit == 0 { return Err("Deposit must be > 0".into()); }
        if !is_addr(payer) || !is_addr(payee) { return Err("Invalid payer/payee address".into()); }
        if !(MIN_CHANNEL_TTL_SECS..=MAX_CHANNEL_TTL_SECS).contains(&ttl_secs) { return Err("ttl_secs out of range".into()); }
        let (payer, payee) = (&payer.to_lowercase(), &payee.to_lowercase());
        let spendable = self.spendable(payer);
        let acc = self.accounts.get_mut(payer).ok_or("Payer not found")?;
        if spendable < deposit { return Err("Insufficient balance for channel deposit".into()); }
        acc.balance -= deposit;
        let nonce = acc.nonce;
        acc.nonce += 1;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let channel_id = PaymentChannel::derive_id(payer, payee, &asset, nonce);
        let ch = PaymentChannel { channel_id: channel_id.clone(), asset, payer: payer.into(), payee: payee.into(), deposit, spent: 0, seq: 0, expires_at: now.saturating_add(ttl_secs), settled: false };
        self.channels.insert(channel_id, ch.clone());
        Ok(ch)
    }

    pub fn settle_channel(&mut self, voucher: &ChannelVoucher) -> Result<PaymentChannel, String> {
        let pk_bytes = hex::decode(&voucher.payer_pk_hex).map_err(|_| "Invalid pk hex")?;
        let derived = Self::derive_address(&pk_bytes);
        let ch = self.channels.get_mut(&voucher.channel_id).ok_or("Channel not found")?;
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        ch.verify_voucher(voucher, &derived, "415-pq-l1", now_ts)?;
        ch.spent = voucher.cumulative_spent;
        ch.seq = voucher.seq;
        ch.settled = true;
        let refund = ch.deposit - ch.spent;
        let (payer, payee, spent) = (ch.payer.clone(), ch.payee.clone(), ch.spent);
        let res = ch.clone();
        self.accounts.entry(payee).or_default().balance += spent;
        self.accounts.entry(payer).or_default().balance += refund;
        Ok(res)
    }

    pub fn stake_validator(&mut self, addr: &str, amount: u64) -> Result<u64, String> {
        let addr = addr.to_lowercase();
        let addr = addr.as_str();
        if self.spendable(addr) < amount { return Err("Insufficient balance to stake".into()); }
        let new_stake = self.staking.stake(addr, amount)?;
        self.accounts.get_mut(addr).ok_or("Staker account missing")?.balance -= amount;
        Ok(new_stake)
    }

    pub fn unstake_validator(&mut self, addr: &str, amount: u64) -> Result<u64, String> {
        let addr = addr.to_lowercase();
        let rem = self.staking.unstake(&addr, amount)?;
        self.accounts.entry(addr).or_default().balance += amount;
        Ok(rem)
    }

    pub fn execute_agent_tx(&mut self, p: &AgentTxParam, now_ts: u64) -> Result<String, String> {
        if p.fee < MIN_TX_FEE {
            return Err(format!("Fee too low: minimum is {}, got {}", MIN_TX_FEE, p.fee));
        }
        if !is_addr(&p.recipient) {
            return Err("Invalid recipient address: must be 0x followed by 40 hex characters".into());
        }
        let pk_bytes = hex::decode(&p.agent_public_key_hex).map_err(|_| "Bad agent pk hex")?;
        let sig_bytes = hex::decode(&p.agent_signature_hex).map_err(|_| "Bad agent sig hex")?;
        let pk = dilithium2::PublicKey::from_bytes(&pk_bytes).map_err(|_| "Bad ML-DSA-44 agent pk")?;
        let sig = dilithium2::DetachedSignature::from_bytes(&sig_bytes).map_err(|_| "Bad ML-DSA-44 agent sig")?;

        let sess = self.sessions.get_mut(&p.session_id).ok_or("Session key not found")?;
        if sess.revoked { return Err("Session key revoked".into()); }
        if p.spend_nonce != sess.spend_nonce { return Err(format!("Invalid session spend_nonce: expected {}, got {}", sess.spend_nonce, p.spend_nonce)); }
        if Self::derive_address(&pk_bytes) != sess.session_address {
            return Err("Agent public key does not match session_address".into());
        }
        let mut msg = Keccak256::new();
        msg.update(b"415-AGENT-TX-V1");
        msg.update(p.session_id.as_bytes());
        msg.update(p.recipient.to_lowercase().as_bytes());
        msg.update(p.amount.to_le_bytes());
        msg.update(p.fee.to_le_bytes());
        msg.update(p.spend_nonce.to_le_bytes());
        if let Some(ref pid) = p.proof_id {
            msg.update(pid.to_lowercase().as_bytes());
        }
        let digest: [u8; 32] = msg.finalize().into();
        verify_detached_signature(&sig, &digest, &pk).map_err(|_| "Invalid agent ML-DSA-44 signature")?;

        let require_proof = sess.require_proof;
        let owner = sess.owner.clone();
        let agent_addr = sess.session_address.clone();
        let mut proof_to_consume: Option<String> = None;
        if require_proof || p.proof_id.is_some() {
            let pid = p.proof_id.as_ref().ok_or("Proof-gated session requires proof_id")?.to_lowercase();
            if self.consumed_proofs.contains(&pid) {
                return Err("ZK proof_id already consumed for settlement".into());
            }
            let receipt = self.verified_proofs.get(&pid).ok_or("Referenced ZK proof_id not verified on-chain")?;
            let prover = receipt.prover.to_lowercase();
            if prover != owner && prover != agent_addr {
                return Err("ZK proof prover does not match session owner or agent".into());
            }
            if let Some(bound) = &receipt.session_bound {
                if bound.to_lowercase() != p.session_id.to_lowercase() {
                    return Err("ZK proof is bound to a different session".into());
                }
            }
            proof_to_consume = Some(pid); // consumed only after every check below passes
        }

        let total_cost = p.amount.checked_add(p.fee).ok_or("Amount + fee overflow")?;
        let sess = self.sessions.get_mut(&p.session_id).ok_or("Session key not found")?;
        let owner_bal = {
            let bal = self.accounts.get(&owner).map(|a| a.balance).unwrap_or(0);
            bal.saturating_sub(self.mempool.iter().filter(|e| e.tx.sender.to_lowercase() == owner)
                .fold(0u64, |acc, e| acc.saturating_add(e.tx.amount.saturating_add(e.tx.fee))))
        };
        if owner_bal < total_cost {
            return Err("Insufficient owner balance".into());
        }
        sess.authorize_spend(&p.recipient, total_cost, now_ts)?;
        sess.spend_nonce = sess.spend_nonce.saturating_add(1);
        if let Some(pid) = proof_to_consume { self.consumed_proofs.insert(pid); }
        self.accounts.get_mut(&owner).ok_or("Owner account missing")?.balance -= total_cost;
        self.accounts.entry(p.recipient.to_lowercase()).or_default().balance += p.amount;
        let (sink, rnd) = split_agent_fee(p.fee);
        self.accounts.entry(AGENT_FEE_SINK.into()).or_default().balance += sink;
        self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += rnd;
        let tx_hash = format!("0x{}", hex::encode(digest));
        let record = AgentSettlementRecord {
            tx_hash: tx_hash.clone(),
            session_id: p.session_id.clone(),
            owner: owner.clone(),
            agent: agent_addr,
            recipient: p.recipient.to_lowercase(),
            amount: p.amount,
            fee: p.fee,
            proof_id: p.proof_id.as_ref().map(|x| x.to_lowercase()),
            settled_at: now_ts,
        };
        self.agent_txs.insert(tx_hash.clone(), record.clone());
        if let Some(prev) = self.blocks.last().cloned() {
            let block = self.finalize_block(Block::new_with_settlements(
                prev.header.number + 1,
                prev.block_hash,
                self.compute_state_root(),
                tx_hash.clone(),
                owner,
                vec![],
                None,
                vec![record],
            ));
            self.blocks.push(block);
        }
        Ok(tx_hash)
    }

}
