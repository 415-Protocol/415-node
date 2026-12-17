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
}

impl SettlementEngine {
    pub fn new() -> Self {
        Self { accounts: HashMap::new(), blocks: Vec::new(), channels: HashMap::new(), staking: StakingPool::default(), sessions: HashMap::new(), verified_proofs: HashMap::new(),
            consumed_proofs: std::collections::HashSet::new(), agent_txs: HashMap::new(), mempool: Vec::new() }
    }

    pub fn derive_address(pk_bytes: &[u8]) -> String {
        format!("0x{}", hex::encode(&Keccak256::digest(pk_bytes)[12..]))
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
        self.blocks.push(Block::new(0, zero.clone(), self.compute_state_root(), zero, zero_addr, vec![], None));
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
        let batch: Vec<SignedEnvelope> = self.mempool.drain(..).collect();
        let mut tx_hasher = Keccak256::new();
        let mut total_fees = 0u64;

        for env in &batch {
            let s = self.accounts.get_mut(&env.tx.sender.to_lowercase()).unwrap();
            s.balance -= env.tx.amount + env.tx.fee;
            s.nonce += 1;
            self.accounts.entry(env.tx.recipient.to_lowercase()).or_default().balance += env.tx.amount;
            total_fees += env.tx.fee;
            tx_hasher.update(env.tx.hash());
        }

        let prop_key = proposer.to_lowercase();
        if total_fees > 0 {
            let (staker_share, _burn, rnd) = self.staking.distribute_fees(total_fees);
            self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += rnd;
            if self.staking.total_staked == 0 {
                self.accounts.entry(prop_key.clone()).or_default().balance += staker_share;
            }
        }

        let prev = self.blocks.last().unwrap();
        let txs_root = format!("0x{}", hex::encode(tx_hasher.finalize()));
        let block = Block::new(prev.header.number + 1, prev.block_hash.clone(), self.compute_state_root(), txs_root, prop_key, batch, None);
        self.blocks.push(block.clone());
        Some((block, total_fees))
    }

    pub fn mint_faucet(&mut self, addr: &str, amount: u64) -> Block {
        let key = addr.to_lowercase();
        self.accounts.entry(key.clone()).or_default().balance += amount;
        let prev = self.blocks.last().unwrap();
        let zero = format!("0x{}", "0".repeat(64));
        let zero_addr = format!("0x{}", "0".repeat(40));
        let block = Block::new(prev.header.number + 1, prev.block_hash.clone(), self.compute_state_root(), zero, zero_addr, vec![], Some((key, amount)));
        self.blocks.push(block.clone());
        block
    }

    pub fn apply_remote_block(&mut self, block: Block) -> Result<(), String> {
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
            self.accounts.entry(env.tx.recipient.to_lowercase()).or_default().balance += env.tx.amount;
            total_fees += env.tx.fee;
        }
        if total_fees > 0 {
            let (staker_share, _burn, rnd) = self.staking.distribute_fees(total_fees);
            self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += rnd;
            if self.staking.total_staked == 0 {
                self.accounts.entry(block.header.proposer.to_lowercase()).or_default().balance += staker_share;
            }
        }
        for rec in &block.agent_settlements {
            let total_cost = rec.amount.checked_add(rec.fee).ok_or("Agent settlement overflow")?;
            let owner_acc = self.accounts.get_mut(&rec.owner.to_lowercase()).ok_or("Agent owner account missing")?;
            if owner_acc.balance < total_cost {
                return Err("Insufficient owner balance during remote block sync".into());
            }
            owner_acc.balance -= total_cost;
            self.accounts.entry(rec.recipient.to_lowercase()).or_default().balance += rec.amount;
            self.accounts.entry("0x1111111111111111111111111111111111111415".into()).or_default().balance += (rec.fee * 70) / 100;
            self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += (rec.fee * 10) / 100;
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
        let acc = self.accounts.get_mut(payer).ok_or("Payer not found")?;
        if acc.balance < deposit { return Err("Insufficient balance for channel deposit".into()); }
        acc.balance -= deposit;
        let nonce = acc.nonce;
        acc.nonce += 1;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let channel_id = PaymentChannel::derive_id(payer, payee, &asset, nonce);
        let ch = PaymentChannel { channel_id: channel_id.clone(), asset, payer: payer.into(), payee: payee.into(), deposit, spent: 0, seq: 0, expires_at: now + ttl_secs, settled: false };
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
        let bal = self.accounts.get(addr).map(|a| a.balance).unwrap_or(0);
        if bal < amount { return Err("Insufficient balance to stake".into()); }
        let new_stake = self.staking.stake(addr, amount)?;
        self.accounts.get_mut(addr).unwrap().balance -= amount;
        Ok(new_stake)
    }

    pub fn unstake_validator(&mut self, addr: &str, amount: u64) -> Result<u64, String> {
        let rem = self.staking.unstake(addr, amount)?;
        self.accounts.entry(addr.into()).or_default().balance += amount;
        Ok(rem)
    }

    pub fn execute_agent_tx(&mut self, p: &AgentTxParam, now_ts: u64) -> Result<String, String> {
        if p.fee < MIN_TX_FEE {
            return Err(format!("Fee too low: minimum is {}, got {}", MIN_TX_FEE, p.fee));
        }
        if !p.recipient.starts_with("0x") || p.recipient.len() != 42 {
            return Err("Invalid recipient address".into());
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
            self.consumed_proofs.insert(pid);
        }

        let total_cost = p.amount.checked_add(p.fee).ok_or("Amount + fee overflow")?;
        let sess = self.sessions.get_mut(&p.session_id).ok_or("Session key not found")?;
        let owner_bal = self.accounts.get(&owner).map(|a| a.balance).unwrap_or(0);
        if owner_bal < total_cost {
            return Err("Insufficient owner balance".into());
        }
        sess.authorize_spend(&p.recipient, total_cost, now_ts)?;
        sess.spend_nonce = sess.spend_nonce.saturating_add(1);
        self.accounts.get_mut(&owner).unwrap().balance -= total_cost;
        self.accounts.entry(p.recipient.to_lowercase()).or_default().balance += p.amount;
        self.accounts.entry("0x1111111111111111111111111111111111111415".into()).or_default().balance += (p.fee * 70) / 100;
        self.accounts.entry(PQC_RND_TREASURY.into()).or_default().balance += (p.fee * 10) / 100;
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
            let block = Block::new_with_settlements(
                prev.header.number + 1,
                prev.block_hash,
                self.compute_state_root(),
                tx_hash.clone(),
                owner,
                vec![],
                None,
                vec![record],
            );
            self.blocks.push(block);
        }
        Ok(tx_hash)
    }

}
