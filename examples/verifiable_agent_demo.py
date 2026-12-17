#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT_DIR, "sdk"))

from agent_415 import Agent415Client, _keccak256

RPC_URL = os.environ.get("RPC_415", "https://xianllwyd-415-node" + ".hf.space/rpc")
WALLET_BIN = os.path.join(ROOT_DIR, "target", "release", "wallet")
WALLET_JSON = os.path.join(ROOT_DIR, "wallet.json")
RECIPIENT = "0x742d35cc6634c0532925a3b844bc454e4438f44e"


def pq_keygen() -> dict:
    out = subprocess.check_output([WALLET_BIN, "keygen"], cwd=ROOT_DIR, text=True)
    return json.loads(out)


def pq_sign_digest(secret_key_hex: str, digest_bytes: bytes) -> str:
    out = subprocess.check_output(
        [WALLET_BIN, "sign-digest", secret_key_hex, digest_bytes.hex()],
        cwd=ROOT_DIR,
        text=True,
    )
    return out.strip()


def load_or_create_owner() -> dict:
    if os.path.exists(WALLET_JSON):
        with open(WALLET_JSON, "r", encoding="utf-8") as f:
            return json.load(f)
    w = pq_keygen()
    with open(WALLET_JSON, "w", encoding="utf-8") as f:
        json.dump(w, f, indent=2)
    return w


def main():
    client = Agent415Client(RPC_URL)
    owner = load_or_create_owner()
    agent = pq_keygen()
    now = int(time.time())

    print(f"=== 415 VERIFIABLE AI AGENT DEMO ({RPC_URL}) ===")
    bal = client.balance(owner["address"]).get("balance", 0)
    if bal < 1000:
        client.faucet(owner["address"])
        time.sleep(0.5)
        bal = client.balance(owner["address"]).get("balance", 0)
    print(f"1. Owner Wallet: {owner['address']} (balance={bal})")
    print(f"   Agent Sub-Key: {agent['address']}")

    server_name = "https://openai.com"
    response_commitment = "0x" + _keccak256(b'{"status":"approved","payout_units":25}').hex()
    zktls_seed = client.zktls_seed(server_name, response_commitment, now)
    checkpoints, transcript_root = client.build_fri_trace(zktls_seed)
    prover_sig = pq_sign_digest(owner["secret_key_hex"], zktls_seed)

    proof_res = client.verify_zktls(
        server_name=server_name,
        transcript_root=transcript_root,
        response_commitment=response_commitment,
        fri_checkpoints=checkpoints,
        timestamp=now,
        prover_address=owner["address"],
        prover_public_key_hex=owner["public_key_hex"],
        prover_signature_hex=prover_sig,
    )
    assert proof_res.get("status") == "verified", f"zkTLS proof failed: {proof_res}"
    receipt = proof_res["receipt"]
    proof_id = receipt["proof_id"]
    print(f"2. zkTLS-PQ Verified ({receipt['verify_micros']} µs): proof_id={proof_id}")

    grant = {
        "owner": owner["address"],
        "session_address": agent["address"],
        "spend_cap": 200,
        "allowed_recipients": [RECIPIENT],
        "expires_at": now + 3600,
        "nonce": now,
        "require_proof": True,
    }
    grant_digest = client.session_grant_digest(grant)
    owner_sig = pq_sign_digest(owner["secret_key_hex"], grant_digest)

    sess_res = client.register_session_key(
        owner=grant["owner"],
        session_address=grant["session_address"],
        spend_cap=grant["spend_cap"],
        allowed_recipients=grant["allowed_recipients"],
        expires_at=grant["expires_at"],
        nonce=grant["nonce"],
        owner_public_key_hex=owner["public_key_hex"],
        owner_signature_hex=owner_sig,
        require_proof=True,
    )
    assert sess_res.get("status") == "registered", f"Session registration failed: {sess_res}"
    session_id = sess_res["session"]["session_id"]
    print(f"3. Proof-Gated Session Registered: session_id={session_id} (require_proof=True)")

    unproven_digest = client.agent_tx_digest(session_id, RECIPIENT, 25, 100, proof_id=None)
    unproven_sig = pq_sign_digest(agent["secret_key_hex"], unproven_digest)
    blocked_res = client.send_agent_tx(
        session_id=session_id,
        recipient=RECIPIENT,
        amount=25,
        fee=100,
        agent_public_key_hex=agent["public_key_hex"],
        agent_signature_hex=unproven_sig,
        proof_id=None,
    )
    print(f"4. Unproven Spend Blocked: {blocked_res.get('message')}")

    gated_digest = client.agent_tx_digest(session_id, RECIPIENT, 25, 100, proof_id=proof_id)
    gated_sig = pq_sign_digest(agent["secret_key_hex"], gated_digest)
    settle_res = client.send_agent_tx(
        session_id=session_id,
        recipient=RECIPIENT,
        amount=25,
        fee=100,
        agent_public_key_hex=agent["public_key_hex"],
        agent_signature_hex=gated_sig,
        proof_id=proof_id,
    )
    assert settle_res.get("status") == "settled", f"Proof-gated settlement failed: {settle_res}"
    tx_hash = settle_res["tx_hash"]
    print(f"5. Atomic Proof-Gated Settlement: tx_hash={tx_hash}")

    tx_info = client.get_tx(tx_hash)
    print(f"6. Indexed getTx Receipt: {json.dumps(tx_info)}")


if __name__ == "__main__":
    main()
