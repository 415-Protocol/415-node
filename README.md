---
title: 415 Node
emoji: 🌖
colorFrom: indigo
colorTo: red
sdk: gradio
sdk_version: 5.23.0
python_version: "3.12"
app_file: app.py
pinned: false
---

# 415-node: Post-Quantum L1 Verification & Settlement Engine

A post-quantum Layer-1 blockchain node, CLI wallet, adversarial security suite, and web block explorer built in Rust using NIST **ML-DSA-44 (CRYSTALS-Dilithium2)** signatures and deterministic **Keccak256** state commitments.


## 5-Minute AI Agent Quickstart
Run `python3 examples/verifiable_agent_demo.py` to mint test tokens, verify a `zkTLS-PQ` receipt, register a capped `ML-DSA-44` session key, and settle a proof-gated agent transfer.

## Architecture Overview
- **Post-Quantum Cryptography (`pqcrypto-dilithium`):** Verifies 2,420-byte ML-DSA-44 detached signatures and 1,312-byte public keys on every transaction. Addresses are derived via the last 20 bytes of `Keccak256(public_key)`.
- **Deterministic State Commitments (`src/engine.rs`):** Computes a sorted `Keccak256` state root over all `(address, balance, nonce)` tuples on every sealed block.
- **Mempool & Fee Economics:** Enforces `MIN_TX_FEE = 100` at mempool admission to prevent post-quantum signature spam, batches valid transactions into sub-400ms active blocks (3-second idle heartbeat), and credits collected fees to the block proposer.
- **Multi-Node Sync & Gossip (`src/main.rs`):** Supports primary block producers and follower nodes (`--peer`) that independently re-verify every synced block's signatures and state root while relaying incoming transactions upstream.
- **Atomic Persistence (`src/storage.rs`):** Writes block history and account states atomically via `.tmp` rename to prevent state corruption on restart.

## Quick Start

### 1. Run Primary Validator Node (`:8545`)
```bash
cargo run --bin node-415 -- --port 8545 --db chain_data.json --dev
```

### 2. Run Follower Sync & Gossip Node (`:8546`)
```bash
cargo run --bin node-415 -- --port 8546 --db follower_data.json --peer http://127.0.0.1:8545 --dev
```

**Block authentication.** The primary signs every block with its sequencer key (default `<db>.sequencer.json`, created with mode `0600` on first run) and writes the public half to `<db>.sequencer.json.pub.json`. A follower outside `--dev` must pin that key and rejects any block that is unsigned or signed by another key:

```bash
cargo run --release --bin node-415 -- --port 8546 --db follower_data.json \
  --peer https://primary.example/rpc --trusted-proposer ./chain_data.json.sequencer.json.pub.json
```

Back up the sequencer key file: losing it changes the chain's identity for every pinned follower. Serve `--peer` over TLS.

### 3. CLI Wallet Commands (`src/bin/wallet.rs`)
```bash
cargo run --bin wallet -- address
cargo run --bin wallet -- faucet
cargo run --bin wallet -- send 0x742d35cc6634c0532925a3b844bc454e4438f44e 25000 150
cargo run --bin wallet -- --rpc http://127.0.0.1:8546 balance
```

### 4. Run Adversarial Security Audit (`src/bin/security_audit.rs`)
Tests payload tampering, sender spoofing, `u64` integer overflow, and nonce replay attacks:
```bash
cargo run --bin security_audit
cargo run --bin adversarial_suite
```

### 5. Web Block Explorer (`explorer.html`)
Open the hosted explorer at https://415-protocol.github.io/415-node/explorer.html (or open `explorer.html` locally) to inspect live block heights, Keccak256 state roots, account balances, and full ML-DSA-44 signature hex payloads.

## JSON-RPC API (`POST /`)

| Method | Params | Description |
| :--- | :--- | :--- |
| `getChainInfo` | *none* | Returns chain ID, crypto scheme, block height, state root, and mempool count |
| `getAccounts` | *none* | Returns all active accounts sorted by balance |
| `getBlock` | `{"number": u64}` | Returns block header, hash, and signed transaction envelopes |
| `getBalance` | `{"address": "0x..."}` | Returns account balance |
| `getNonce` | `{"address": "0x..."}` | Returns effective nonce (confirmed + pending mempool) |
| `sendTx` | `SignedEnvelope` | Validates Dilithium2 signature, fee, and nonce, then queues or gossips tx |
| `faucet` | `{"address": "0x..."}` | *(Requires `--dev`)* Mints `1,000,000` devnet tokens |


| `getTx` | `{"hash": "0x..."}` | Looks up a confirmed L1 transaction or proof-gated `agent_settlement` receipt by its 32-byte Keccak256 hash |

## 415 Protocol Ecosystem
- **Stage 1 MVA (EVM Intent & zkTLS Contracts):** https://github.com/415-Protocol/intent-settlement-mva
- **Stage 3 L1 Node (Post-Quantum Rust Engine):** https://github.com/415-Protocol/415-node
- **415-Q1 Live Block Explorer:** https://415-protocol.github.io/415-node/explorer.html
- **Portal & Whitepaper:** https://415-protocol.github.io/
- **X (Twitter):** https://x.com/415protocol

## Stage 3 Protocol Modules (v0.4.0-stage3)

### 1. Post-Quantum ZK Proofs & Scoped AI Agent Sessions
* **Post-Quantum Attestation Verifier (Attestation-TLS-PQ & SignedCommitment-PQ) (`src/zk_verifier.rs`):** Verifies ML-DSA-44 signed sequential Keccak256 trace commitments with optional session binding (Stage 3 attestation rail prior to full hash-based STARK integration) (`148 µs` zkTLS-PQ / `159 µs` zkSTARK-PQ on live testnet).
* **Proof-Gated Agent Session Keys (`src/session_keys.rs`):** Enables human owners to delegate ML-DSA-44 sub-keys with strict `spend_cap`, `allowed_recipients`, `expires_at`, and optional `require_proof` guardrails—requiring a single-use, prover-authenticated `proof_id` (`zkTLS-PQ` or `zkSTARK-PQ`) bound to the session owner or agent before funds settle.
* **Verifiable Autonomous Agent Demo (`examples/verifiable_agent_demo.py`):** Zero-dependency Python 3 workflow demonstrating `verifyZkTls` -> `registerSessionKey(require_proof=True)` -> unproven spend rejection -> atomic proof-gated `sendAgentTx` -> `getTx` receipt verification (`python3 examples/verifiable_agent_demo.py`).
* **Live Stage 3 Audit Suite (`src/bin/stage3_audit.rs`):** `cargo run --release --bin stage3_audit`

| JSON-RPC Method | Params | Description |
| :--- | :--- | :--- |
| `verifyZkTls` | `ZkTlsProofParam` | Verifies an ML-DSA-44 + FRI zkTLS web proof and stores an on-chain receipt |
| `verifyZkStark` | `ZkStarkProofParam` | Verifies an ML-DSA-44 + FRI zkSTARK execution proof and stores an on-chain receipt |
| `getProof` | `{"proof_id": "0x..."}` | Retrieves a verified `zkTLS-PQ` or `zkSTARK-PQ` receipt with latency telemetry |
| `registerSessionKey` | `RegisterSessionParam` | Registers an owner-signed scoped AI agent session key on-chain |
| `sendAgentTx` | `AgentTxParam` | Executes an agent-signed transfer enforced against session spend cap, allowlist, and optional `proof_id` nullification |
| `getSessionKey` | `{"session_id": "0x..."}` | Inspects active session key guardrails (`require_proof`), spend usage, and expiration |
| `runStage3Demo` | *none* | Executes an interactive end-to-end `zkTLS-PQ` + proof-gated agent settlement demo (powers the `Run Live Proof-Gated Demo` button in `explorer.html`) |

### 2. Core Stage 3 Settlement & SDK Rails

| Module | File | JSON-RPC Methods | Purpose |
| :--- | :--- | :--- | :--- |
| **USDC/EURC Streaming Channels** | `src/channels.rs` | `openChannel`, `settleChannel`, `getChannel` | Off-chain ML-DSA-44 signed micropayment vouchers settled on-chain |
| **ML-DSA-44 Batch Proof Folding** | `src/batch_verifier.rs` | `submitBatch` | Compresses multi-kilobyte Dilithium2 signature batches into 96-byte commitments |
| **Validator Staking & Burn Loop** | `src/staking.rs` | `stake`, `unstake`, `getStakingInfo` | Enforces 70% staker rewards, 20% permanent AIZ burn, and 10% PQC R&D treasury |
| **AI Agent Python SDK** | `sdk/agent_415.py` | `Agent415Client` | Zero-dependency Python 3 client for autonomous AI agents |

## Live Public Testnet (Stage 3 L1 — Multi-Node)

- **Chain ID:** `415-pq-l1`
- **Signature Rail:** ML-DSA-44 (Dilithium2) + Keccak256 State Commitments
- **Primary Validator RPC:** https://xianllwyd-415-node.hf.space/rpc
- **Follower Sync & Gossip RPC:** https://xianllwyd-415-node-follower.hf.space/rpc
- **Live Block Explorer (with Auto Failover):** https://415-protocol.github.io/415-node/explorer.html

### 3. Model Context Protocol (MCP) Server for AI Agents (`sdk/mcp_server_415.py`)

Connect Claude Desktop, Cursor, or any MCP client to both live testnet nodes with automatic Primary -> Follower failover:

```json
{
  "mcpServers": {
    "415-protocol": {
      "command": "python3",
      "args": ["/path/to/415-node/sdk/mcp_server_415.py"],
      "env": { "RPC_415": "https://xianllwyd-415-node.hf.space/rpc,https://xianllwyd-415-node-follower.hf.space/rpc" }
    }
  }
}
```

#### Exposed MCP Tools (`sdk/mcp_server_415.py`)
- `get_chain_info` — Fetches live chain telemetry, block height, and state root.
- `get_balance` — Queries an account's token balance by `0x` address.
- `get_proof` — Retrieves a verified `zkTLS-PQ` or `zkSTARK-PQ` proof receipt.
- `get_session_key` — Inspects delegated agent session guardrails and spending caps.
- `get_tx` — Looks up a confirmed transaction or proof-gated settlement hash.
- `run_stage3_demo` — Executes an end-to-end proof-gated agent transfer on testnet.
