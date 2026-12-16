# 415 (AIZ) Technical Whitepaper
**A Post-Quantum, Intent-Centric, ZK-Native Settlement Layer for Autonomous AI Agents and Micropayments**
*(Version 1.0 | Chain ID: `415-pq-l1` | Max Supply: `41,500,000 AIZ` | Target Finality: `<400ms` BFT)*

---

## 1. Abstract & Executive Summary
Legacy Layer-1 blockchains were architected around human-initiated transactions, volatile native gas tokens, elliptic-curve cryptography (`secp256k1` / EdDSA), and redundant on-chain re-execution. As autonomous AI agents, real-world devices, and background software services become primary economic actors, classical networks fail due to high latency, unpredictable fees, state bloat, and impending quantum computing vulnerabilities.

**415 (AIZ)** is a sovereign Layer-1 blockchain built from the ground up as a **post-quantum cryptographic verification and settlement engine**. Rather than forcing validators to re-execute heavy computation, 415 shifts execution off-chain and competes on **Proofs Verified Per Second**—unifying NIST-standardized **ML-DSA-44 (Dilithium2)** signatures, hash-based **zkSTARK** and **zkTLS** verifiers, protocol-native intents, and scoped smart-account guardrails.

---

## 2. Core Modular Architecture
1. **Execution & Proof Verification Layer:** Validators never re-execute heavy smart contract logic or AI inference. Applications execute off-chain and submit succinct hash-based **zkSTARK** proofs (transparent, zero trusted setup, quantum-resistant) and **zkTLS** proofs verifying Web2 HTTPS API responses without exposing API keys or private user payloads.
2. **Protocol-Native Intents & Streaming Channels:** Users and AI agents sign outcome-driven intents fulfilled by competing solvers, while native state channels settle thousands of sub-cent per-call charges off-chain and finalize net balances on-chain via a single recursive proof.
3. **Post-Quantum Smart Accounts & Scoped Session Keys:** Every address is a programmable smart account supporting **ML-DSA-44** signature verification and **scoped agent session keys** with strict spending caps, endpoint allowlists, and expiration rules.
4. **Wall-415 Sequential Keccak256 Shield:** Embedded directly into `node-415` RPC and mempool ingress, **Wall-415** tracks invalid signatures, malformed envelopes, and Sybil floods per canonical IP, enforcing an exponential sequential Keccak256 proof-of-work gate (`416 -> 832` iterations across 16 verifiable checkpoints) with single-use proof invalidation.

---

## 3. Tokenomics & Fee-to-Value Loop (`41,500,000 AIZ`)
Mirroring the protocol code (`415 x 100,000`), **AIZ** enforces a strict, non-inflationary hard cap of **41,500,000 AIZ**:
* **70%** of transaction fees go to active block validators, provers, and solvers.
* **20%** is permanently burned (`AIZ` deflationary sink).
* **10%** funds the Post-Quantum R&D & Protocol Treasury.

| Allocation Category | Share | Amount (AIZ) | Release Logic |
| :--- | :---: | :---: | :--- |
| **Validator & Prover Security Rewards** | 35% | 14,525,000 | Emitted over 10 years via programmatic decay |
| **Ecosystem, Grants & Builders** | 25% | 10,375,000 | 10% at TGE; 90% vested linearly over 48 months |
| **Core Contributors & R&D** | 20% | 8,300,000 | 12-month cliff + 36-month linear vesting |
| **Protocol Treasury & Liquidity** | 12% | 4,980,000 | 20% at TGE; 80% locked over 36 months |
| **Early Strategic Backers & Seed** | 8% | 3,320,000 | 12-month cliff + 24-month linear vesting |

---

## 4. Live Public Testnet & Running a Peer Node
* **Chain ID:** `415-pq-l1`
* **Public HTTPS RPC:** `https://xianllwyd-415-node.hf.space/rpc`
* **Live Block Explorer:** `https://415-protocol.github.io/415-node/explorer.html`

To spin up a local follower node synced to the live testnet:
```bash
cp genesis.json chain_data.json
./target/release/node-415 --port 8546 --db chain_data.json --peer https://xianllwyd-415-node.hf.space/rpc
```

---

## 5. Stage 3: Post-Quantum ZK Verification & Autonomous Agent Rails (`v0.4.0-stage3`)
Stage 3 extends the `415-pq-l1` execution engine beyond human-signed transfers into an **autonomous, verifiable machine economy** secured end-to-end against quantum adversaries:

### 5.1 Transparent Post-Quantum ZK Proof Receipts (`zkTLS-PQ` & `zkSTARK-PQ`)
Unlike elliptic-curve SNARKs (Groth16, Plonk) vulnerable to Shor's algorithm, `415-node` verifies hash-only **FRI (Fast Reed-Solomon Interactive Oracle Proof of Proximity)** commitment chains bound to **NIST ML-DSA-44** prover signatures (`src/zk_verifier.rs`):
* **`zkTLS-PQ` (`verifyZkTls`):** Cryptographically attests to off-chain HTTPS API responses (e.g., AI inference outputs, oracle feeds, or web data) without exposing private session credentials, storing an immutable receipt (`proof_id`) on-chain.
* **`zkSTARK-PQ` (`verifyZkStark`):** Verifies deterministic off-chain computation traces against public program and input roots using quantum-resistant Keccak256 FRI checkpoints.
* **Live Testnet Verification Latency (`415-pq-l1`):**
  * `zkTLS-PQ` on-chain verification: **148 µs** (`0.148 ms`)
  * `zkSTARK-PQ` on-chain verification: **159 µs** (`0.159 ms`)

### 5.2 Scoped AI Agent Session Keys (`src/session_keys.rs`)
To allow autonomous AI agents to pay for API calls, compute, and streaming channels without holding unrestricted custody of a user's primary ML-DSA-44 root key, `415-node` enforces protocol-level **Session Grants**:
1. **Owner Authorization (`registerSessionKey`):** A root wallet signs a deterministic `SessionGrant` authorizing a temporary ML-DSA-44 `session_address` with a strict **`spend_cap`**, **`allowed_recipients`** allowlist, and **`expires_at`** Unix timestamp.
2. **Protocol-Enforced Guardrails (`sendAgentTx`):** Every agent-signed transaction is verified against the session's ML-DSA-44 public key, cumulative spend ceiling, recipient allowlist, and expiration before debiting the owner's balance.
3. **Zero-Dependency Agent SDK (`sdk/agent_415.py`):** Autonomous agents interact with `415-pq-l1` directly via Python 3 (`verify_zktls`, `verify_zkstark`, `register_session_key`, `send_agent_tx`, `get_proof`, and `get_session_key`).

---

## 6. Competitive Landscape & Architectural Differentiation
While existing AI-oriented Layer-1 networks focus either on heavy on-chain model execution or permissioned corporate payment rails, **415 (AIZ)** is purpose-built as an **open, post-quantum verification and intent settlement layer**:

| Architectural Dimension | 415 Protocol (`415-pq-l1`) | Ritual (EVM++) | Arc |
| :--- | :--- | :--- | :--- |
| **Core Design Thesis** | **Off-chain compute + <400ms ZK/zkTLS verification** & intent settlement | **On-chain AI model invocation** & EVM++ compute scheduling | **Permissioned agent payment rails** & corporate policy limits |
| **Cryptographic Baseline** | **Genesis NIST PQC (`ML-DSA-44`)** + hash-only FRI `zkSTARK`/`zkTLS` | Classical ECDSA + modular AI execution hooks | Classical signatures + permissioned validator oversight |
| **Agent Custody & Guardrails** | **Native PQ Smart Accounts** with `spend_cap`, allowlists & **proof-gated (`require_proof`)** sessions | Scheduled contract tasks & model hooks | Operator-managed spending boundaries & whitelists |
| **Gas & Micropayment UX** | **Multi-stablecoin gas (`USDC`/`EURC`)** + off-chain streaming channels | Compute-priced gas for on-chain model steps | Predictable payment settlement rails |
| **Anti-Exploit Defense** | **Wall-415** dual IP+sender strike engine & sequential Keccak256 tarpits | Standard EVM gas metering | Validator permissioning & access controls |

* **Versus Ritual:** Instead of bloating L1 block space with heavy AI inference, 415 lets models run on any off-chain GPU cluster at native speed and settles succinct, quantum-safe `zkSTARK-PQ` / `zkTLS-PQ` receipts in `<400ms`.
* **Versus Arc:** Instead of relying on a permissioned validator set, 415 delivers open, censorship-resistant settlement where every agent spend can be cryptographically gated by a single-use `zkTLS-PQ` web proof.

---

## 7. Security & Post-Quantum Threat Model
1. **End-to-End Quantum Resistance:** All account keys, delegated agent session keys, and ZK prover attestations use NIST-standardized lattice signatures (**ML-DSA-44**) paired with hash-only **Keccak256** state commitments and FRI proofs—eliminating elliptic-curve attack surfaces (`secp256k1` / BN254) vulnerable to Shor's algorithm.
2. **Canonical Stablecoin Bridge Security (`USDC`/`EURC`):** To prevent cross-chain bridges from becoming a classical ECDSA multisig bottleneck, canonical `USDC`/`EURC` inflows on mainnet are verified via **ZK light-client proofs** of source-chain burn/lock events combined with a post-quantum threshold guardian committee (`ML-DSA` / `SLH-DSA`) and rate-limited epoch circuit breakers.
3. **Wall-415 Asymmetric DoS Mitigation & False-Positive Safeguards:** `Wall-415` isolates cryptographic/malformed signature floods (`ML-DSA-44` verification failures, replay attempts, and unverified proof spam) from benign business-logic rejections (such as an agent hitting a `spend_cap`), ensuring legitimate high-frequency agents settle in `<400ms` without false throttling.

---

## 8. Reproducible Stage 3 Testnet Benchmarks (`415-pq-l1`)
All Stage 3 verification claims are reproducible directly against the open-source Rust engine (`cargo run --release --bin stage3_audit` and `python3 examples/verifiable_agent_demo.py`):

| Benchmark Metric | Measured Value (`415-pq-l1`) | Notes |
| :--- | :---: | :--- |
| **`zkTLS-PQ` Receipt Verification (`verifyZkTls`)** | **135 – 148 µs** | On-chain ML-DSA-44 + FRI hash commitment check |
| **`zkSTARK-PQ` Receipt Verification (`verifyZkStark`)** | **143 – 159 µs** | Deterministic off-chain execution trace verification |
| **Active Block Sealing Interval (`src/main.rs`)** | **350 ms (`<400ms`)** | Fast-path block sealing with 3s idle heartbeat |
| **ML-DSA-44 Signature / Public Key Footprint** | **2,420 B / 1,312 B** | Compressed via `src/batch_verifier.rs` into 96 B commitments |
