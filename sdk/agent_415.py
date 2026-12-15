import hashlib
import json
import time
import urllib.request


def _keccak256(data: bytes) -> bytes:
    """Compute Keccak-256 (Ethereum/415 standard, distinct from NIST SHA3-256)."""
    try:
        from Crypto.Hash import keccak
        k = keccak.new(digest_bits=256)
        k.update(data)
        return k.digest()
    except ImportError:
        try:
            import sha3
            return sha3.keccak_256(data).digest()
        except ImportError as exc:
            raise RuntimeError(
                "Keccak256 library required for digest helpers. Install via: pip install pycryptodome"
            ) from exc


class Agent415Client:
    def __init__(self, rpc_url="http://127.0.0.1:8545"):
        self.rpc_url = rpc_url

    def call(self, method, params=None, headers=None):
        payload = {"method": method}
        if params is not None:
            payload["params"] = params
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(
            self.rpc_url,
            data=json.dumps(payload).encode(),
            headers=hdrs,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())

    # ---------------------------------------------------------
    # Digest & FRI Trace Helpers (Matches Rust Stage 3 Engine)
    # ---------------------------------------------------------

    @staticmethod
    def channel_voucher_digest(channel_id, cumulative_spent, seq, chain_id="415-pq-l1"):
        h = hashlib.sha3_256()
        h.update(b"415-STAGE3-CHANNEL-V1")
        h.update(chain_id.encode())
        h.update(channel_id.encode())
        h.update(int(cumulative_spent).to_bytes(8, "little"))
        h.update(int(seq).to_bytes(8, "little"))
        return h.digest()

    @staticmethod
    def build_fri_trace(seed_bytes: bytes, steps: int = 4):
        """Generate FRI checkpoints and final root matching src/zk_verifier.rs."""
        if steps < 4:
            raise ValueError("FRI trace requires at least 4 checkpoints")
        state = _keccak256(seed_bytes)
        checkpoints = []
        for idx in range(steps):
            for _ in range(16):
                state = _keccak256(state + idx.to_bytes(8, "little"))
            checkpoints.append("0x" + state.hex())
        return checkpoints, "0x" + state.hex()

    @staticmethod
    def zktls_seed(server_name: str, response_commitment: str, timestamp: int) -> bytes:
        """Exact message bytes signed by ML-DSA-44 prover for verifyZkTls."""
        payload = (
            b"415-ZKTLS-V1"
            + server_name.lower().encode()
            + response_commitment.lower().encode()
            + int(timestamp).to_bytes(8, "little")
        )
        return _keccak256(payload)

    @staticmethod
    def zkstark_seed(program_hash: str, public_inputs_root: str) -> bytes:
        """Exact message bytes signed by ML-DSA-44 prover for verifyZkStark."""
        payload = (
            b"415-ZKSTARK-V1"
            + program_hash.lower().encode()
            + public_inputs_root.lower().encode()
        )
        return _keccak256(payload)

    @staticmethod
    def session_grant_digest(grant: dict) -> bytes:
        """Exact 32-byte digest signed by ML-DSA-44 owner for registerSessionKey."""
        buf = bytearray(b"415-SESSION-GRANT-V1")
        buf.extend(grant["owner"].lower().encode())
        buf.extend(grant["session_address"].lower().encode())
        buf.extend(int(grant["spend_cap"]).to_bytes(8, "little"))
        for recipient in grant.get("allowed_recipients", []):
            buf.extend(recipient.lower().encode())
        buf.extend(int(grant["expires_at"]).to_bytes(8, "little"))
        buf.extend(int(grant["nonce"]).to_bytes(8, "little"))
        return _keccak256(bytes(buf))

    # ---------------------------------------------------------
    # Core Chain, Staking & Payment Channel RPCs
    # ---------------------------------------------------------

    def chain_info(self):
        return self.call("getChainInfo")

    def faucet(self, address):
        return self.call("faucet", {"address": address})

    def balance(self, address):
        return self.call("getBalance", {"address": address})

    def stake(self, address, amount):
        return self.call("stake", {"address": address, "amount": amount})

    def staking_info(self):
        return self.call("getStakingInfo")

    def wall_status(self):
        return self.call("getWallStatus")

    def open_channel(self, payer, payee, asset="USDC", deposit=1000, ttl_secs=3600):
        return self.call(
            "openChannel",
            {
                "payer": payer,
                "payee": payee,
                "asset": asset,
                "deposit": deposit,
                "ttl_secs": ttl_secs,
            },
        )

    def settle_channel(self, voucher):
        return self.call("settleChannel", voucher)

    def submit_batch(self, envelopes):
        return self.call("submitBatch", envelopes)

    # ---------------------------------------------------------
    # Stage 3 Post-Quantum ZK Verification & Session Keys
    # ---------------------------------------------------------

    def verify_zktls(
        self,
        server_name: str,
        transcript_root: str,
        response_commitment: str,
        fri_checkpoints: list,
        timestamp: int,
        prover_address: str,
        prover_public_key_hex: str,
        prover_signature_hex: str,
    ):
        return self.call(
            "verifyZkTls",
            {
                "server_name": server_name,
                "transcript_root": transcript_root,
                "response_commitment": response_commitment,
                "fri_checkpoints": fri_checkpoints,
                "timestamp": int(timestamp),
                "prover_address": prover_address,
                "prover_public_key_hex": prover_public_key_hex,
                "prover_signature_hex": prover_signature_hex,
            },
        )

    def verify_zkstark(
        self,
        program_hash: str,
        public_inputs_root: str,
        trace_commitment: str,
        fri_checkpoints: list,
        prover_address: str,
        prover_public_key_hex: str,
        prover_signature_hex: str,
    ):
        return self.call(
            "verifyZkStark",
            {
                "program_hash": program_hash,
                "public_inputs_root": public_inputs_root,
                "trace_commitment": trace_commitment,
                "fri_checkpoints": fri_checkpoints,
                "prover_address": prover_address,
                "prover_public_key_hex": prover_public_key_hex,
                "prover_signature_hex": prover_signature_hex,
            },
        )

    def get_proof(self, proof_id: str):
        return self.call("getProof", {"proof_id": proof_id})

    def register_session_key(
        self,
        owner: str,
        session_address: str,
        spend_cap: int,
        allowed_recipients: list,
        expires_at: int,
        nonce: int,
        owner_public_key_hex: str,
        owner_signature_hex: str,
        require_proof: bool = False,
    ):
        grant = {
            "owner": owner,
            "session_address": session_address,
            "spend_cap": int(spend_cap),
            "allowed_recipients": allowed_recipients,
            "expires_at": int(expires_at),
            "nonce": int(nonce),
            "require_proof": bool(require_proof),
        }
        return self.call(
            "registerSessionKey",
            {
                "grant": grant,
                "owner_public_key_hex": owner_public_key_hex,
                "owner_signature_hex": owner_signature_hex,
            },
        )

    def get_session_key(self, session_id: str):
        return self.call("getSessionKey", {"session_id": session_id})

    def send_agent_tx(
        self,
        session_id: str,
        recipient: str,
        amount: int,
        fee: int,
        agent_public_key_hex: str,
        agent_signature_hex: str,
        proof_id: str = None,
    ):
        return self.call(
            "sendAgentTx",
            {
                "session_id": session_id,
                "recipient": recipient,
                "amount": int(amount),
                "fee": int(fee),
                "agent_public_key_hex": agent_public_key_hex,
                "agent_signature_hex": agent_signature_hex,
                **({"proof_id": proof_id} if proof_id else {}),
            },
        )


if __name__ == "__main__":
    client = Agent415Client()
    print("Chain:", client.chain_info())
    print("Staking:", client.staking_info())
    print("Wall-415:", client.wall_status())
