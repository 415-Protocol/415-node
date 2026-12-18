use crate::session_keys::{AgentTxParam, RegisterSessionParam, SessionLookupParam};
use crate::zk_verifier::{ProofLookupParam, ZkStarkProofParam, ZkTlsProofParam};
use crate::channels::{ChannelVoucher, StableAsset};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SettlementTx {
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
}

impl SettlementTx {
    pub fn hash(&self) -> [u8; 32] {
        let bytes = serde_json::to_vec(self).unwrap();
        Keccak256::digest(&bytes).into()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SignedEnvelope {
    pub tx: SettlementTx,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockHeader {
    pub number: u64,
    pub parent_hash: String,
    pub state_root: String,
    pub txs_root: String,
    pub proposer: String,
    pub timestamp: u64,
    pub faucet_mint: Option<(String, u64)>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Block {
    pub header: BlockHeader,
    pub block_hash: String,
    pub transactions: Vec<SignedEnvelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_settlements: Vec<crate::engine::AgentSettlementRecord>,
    /// Sequencer's ML-DSA signature over `block_hash` (see `sequencer::block_digest`).
    /// Not part of the hashed header, so legacy blocks and hashes are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposer_signature: Option<String>,
}

impl Block {
    pub fn new(
        number: u64,
        parent_hash: String,
        state_root: String,
        txs_root: String,
        proposer: String,
        transactions: Vec<SignedEnvelope>,
        faucet_mint: Option<(String, u64)>,
    ) -> Self {
        Self::new_with_settlements(number, parent_hash, state_root, txs_root, proposer, transactions, faucet_mint, vec![])
    }

    pub fn new_with_settlements(
        number: u64,
        parent_hash: String,
        state_root: String,
        txs_root: String,
        proposer: String,
        transactions: Vec<SignedEnvelope>,
        faucet_mint: Option<(String, u64)>,
        agent_settlements: Vec<crate::engine::AgentSettlementRecord>,
    ) -> Self {
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let header = BlockHeader { number, parent_hash, state_root, txs_root, proposer, timestamp, faucet_mint };
        let hash = Keccak256::digest(&serde_json::to_vec(&header).unwrap());
        Self { header, block_hash: format!("0x{}", hex::encode(hash)), transactions, agent_settlements, proposer_signature: None }
    }
}

#[derive(Deserialize, Debug)]
pub struct AddressParam { pub address: String }

#[derive(Deserialize, Debug)]
pub struct BlockParam { pub number: u64 }

#[derive(Deserialize, Debug)]
#[serde(tag = "method", content = "params")]
pub enum RpcRequest {
    #[serde(rename = "sendTx")]
    SendTx(SignedEnvelope),
    #[serde(rename = "getBalance")]
    GetBalance(AddressParam),
    #[serde(rename = "getNonce")]
    GetNonce(AddressParam),
    #[serde(rename = "getBlock")]
    GetBlock(BlockParam),
    #[serde(rename = "faucet")]
    Faucet(AddressParam),
    #[serde(rename = "getChainInfo")]
    GetChainInfo,
    #[serde(rename = "getAccounts")]
    GetAccounts,
    #[serde(rename = "getTx")]
    GetTx(HashParam),
    #[serde(rename = "getWalletAddress")]
    GetWalletAddress,
    #[serde(rename = "runStage3Demo")]
    RunStage3Demo,
    #[serde(rename = "walletSend")]
    WalletSend(BrowserSendParam),
    #[serde(rename = "getWallStatus")]
    GetWallStatus,
    #[serde(rename = "openChannel")]
    OpenChannel(OpenChannelParam),
    #[serde(rename = "settleChannel")]
    SettleChannel(ChannelVoucher),
    #[serde(rename = "getChannel")]
    GetChannel(ChannelIdParam),
    #[serde(rename = "submitBatch")]
    SubmitBatch(Vec<SignedEnvelope>),
    #[serde(rename = "stake")]
    Stake(StakeParam),
    #[serde(rename = "unstake")]
    Unstake(StakeParam),
    #[serde(rename = "getStakingInfo")]
    GetStakingInfo,
    #[serde(rename = "registerSessionKey")]
    RegisterSessionKey(RegisterSessionParam),
    #[serde(rename = "sendAgentTx")]
    SendAgentTx(AgentTxParam),
    #[serde(rename = "getSessionKey")]
    GetSessionKey(SessionLookupParam),
    #[serde(rename = "verifyZkTls")]
    VerifyZkTls(ZkTlsProofParam),
    #[serde(rename = "verifyZkStark")]
    VerifyZkStark(ZkStarkProofParam),
    #[serde(rename = "getProof")]
    GetProof(ProofLookupParam),
}

#[derive(Deserialize, Debug)]
pub struct BrowserSendParam {
    pub recipient: String,
    pub amount: u64,
    pub fee: u64,
}

#[derive(Deserialize, Debug)]
pub struct HashParam {
    pub hash: String,
}

#[derive(Deserialize, Debug)]
pub struct OpenChannelParam {
    pub payer: String,
    pub payee: String,
    pub asset: StableAsset,
    pub deposit: u64,
    pub ttl_secs: u64,
}

#[derive(Deserialize, Debug)]
pub struct ChannelIdParam {
    pub channel_id: String,
}

#[derive(Deserialize, Debug)]
pub struct StakeParam { pub address: String, pub amount: u64 }
