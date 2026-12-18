import hashlib
import json
import time
import urllib.request


def _pure_python_keccak256(data: bytes) -> bytes:
    RC = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    R = (
        (0, 36, 3, 41, 18),
        (1, 44, 10, 45, 2),
        (62, 6, 43, 15, 61),
        (28, 55, 25, 21, 56),
        (27, 20, 39, 8, 14),
    )
    M64 = (1 << 64) - 1
    rot = lambda x, n: ((x << n) | (x >> (64 - n))) & M64
    rate = 136
    padded = bytearray(data) + b"\x01"
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    S = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            w = int.from_bytes(padded[off + i * 8 : off + (i + 1) * 8], "little")
            S[i % 5][i // 5] ^= w
        for rc in RC:
            C = [S[x][0] ^ S[x][1] ^ S[x][2] ^ S[x][3] ^ S[x][4] for x in range(5)]
            D = [C[(x - 1) % 5] ^ rot(C[(x + 1) % 5], 1) for x in range(5)]
            S = [[S[x][y] ^ D[x] for y in range(5)] for x in range(5)]
            B = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    B[y][(2 * x + 3 * y) % 5] = rot(S[x][y], R[x][y])
            for x in range(5):
                for y in range(5):
                    S[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y])
            S[0][0] ^= rc
    out = bytearray()
    for i in range(4):
        out.extend(S[i % 5][i // 5].to_bytes(8, "little"))
    return bytes(out)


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
        except ImportError:
            return _pure_python_keccak256(data)


PRIMARY_RPC_URL = "https://xianllwyd-415-node.hf.space/rpc"
FOLLOWER_RPC_URL = "https://xianllwyd-415-node-follower.hf.space/rpc"
DEFAULT_RPC_URLS = [PRIMARY_RPC_URL, FOLLOWER_RPC_URL]


class Agent415Client:
    def __init__(self, rpc_url=None, rpc_urls=None, timeout=10):
        import os
        if rpc_urls is not None:
            urls = list(rpc_urls)
        elif rpc_url is not None:
            urls = [rpc_url] if isinstance(rpc_url, str) else list(rpc_url)
        else:
            env_rpc = os.environ.get("RPC_415", "").strip()
            urls = [u.strip() for u in env_rpc.split(",") if u.strip()] if env_rpc else list(DEFAULT_RPC_URLS)
        self.rpc_urls = urls
        self.rpc_url = urls[0]
        self.active_rpc = urls[0]
        self.timeout = timeout

    def call(self, method, params=None, headers=None):
        payload = {"method": method}
        if params is not None and (not isinstance(params, dict) or len(params) > 0):
            payload["params"] = params
        hdrs = {"Content-Type": "application/json", "User-Agent": "agent-415-sdk/0.4.0"}
        if headers:
            hdrs.update(headers)
        body_bytes = json.dumps(payload).encode()

        last_err = None
        for url in self.rpc_urls:
            try:
                req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode())
                    self.active_rpc = url
                    self.rpc_url = url
                    return data
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"All 415 RPC endpoints failed ({self.rpc_urls}): {last_err}")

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
        recipients = grant.get("allowed_recipients", [])
        buf.extend(len(recipients).to_bytes(8, "little"))
        for recipient in recipients:
            r = recipient.lower().encode()
            buf.extend(len(r).to_bytes(8, "little"))
            buf.extend(r)
        buf.extend(int(grant["expires_at"]).to_bytes(8, "little"))
        buf.extend(int(grant["nonce"]).to_bytes(8, "little"))
        buf.append(1 if grant.get("require_proof", False) else 0)
        buf.append(1 if grant.get("allow_any_recipient", False) else 0)
        return _keccak256(bytes(buf))

    @staticmethod
    def agent_tx_digest(
        session_id: str,
        recipient: str,
        amount: int,
        fee: int,
        proof_id: str = None,
        spend_nonce: int = 0,
    ) -> bytes:
        """Exact 32-byte digest signed by ML-DSA-44 agent key for sendAgentTx."""
        buf = bytearray(b"415-AGENT-TX-V1")
        buf.extend(session_id.encode())
        buf.extend(recipient.lower().encode())
        buf.extend(int(amount).to_bytes(8, "little"))
        buf.extend(int(fee).to_bytes(8, "little"))
        buf.extend(int(spend_nonce).to_bytes(8, "little"))
        if proof_id:
            buf.extend(proof_id.lower().encode())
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
        allow_any_recipient: bool = False,
    ):
        grant = {
            "owner": owner,
            "session_address": session_address,
            "spend_cap": int(spend_cap),
            "allowed_recipients": allowed_recipients,
            "expires_at": int(expires_at),
            "nonce": int(nonce),
            "require_proof": bool(require_proof),
            "allow_any_recipient": bool(allow_any_recipient),
        }
        try:
            return self.call(
                "registerSessionKey",
                {
                    "grant": grant,
                    "owner_public_key_hex": owner_public_key_hex,
                    "owner_signature_hex": owner_signature_hex,
                },
            )
        except Exception as e:
            if "already registered" in str(e).lower():
                session_id = "0x" + self.session_grant_digest(grant)[:16].hex()
                return self.get_session_key(session_id)
            raise

    def get_tx(self, tx_hash: str):
        return self.call("getTx", {"hash": tx_hash})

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
        spend_nonce: int = 0,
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
            "spend_nonce": spend_nonce,
                **({"proof_id": proof_id} if proof_id else {}),
            },
        )


if __name__ == "__main__":
    client = Agent415Client()
    print("Chain:", client.chain_info())
    print("Staking:", client.staking_info())
    print("Wall-415:", client.wall_status())
