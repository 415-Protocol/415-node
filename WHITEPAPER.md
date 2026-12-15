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
