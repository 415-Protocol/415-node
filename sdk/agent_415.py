import json, urllib.request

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
        req = urllib.request.Request(self.rpc_url, data=json.dumps(payload).encode(), headers=hdrs, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode())

    @staticmethod
    def channel_voucher_digest(channel_id, cumulative_spent, seq, chain_id="415-pq-l1"):
        import hashlib
        h = hashlib.sha3_256()
        h.update(b"415-STAGE3-CHANNEL-V1")
        h.update(chain_id.encode())
        h.update(channel_id.encode())
        h.update(int(cumulative_spent).to_bytes(8, "little"))
        h.update(int(seq).to_bytes(8, "little"))
        return h.digest()

    def chain_info(self): return self.call("getChainInfo")
    def faucet(self, address): return self.call("faucet", {"address": address})
    def balance(self, address): return self.call("getBalance", {"address": address})
    def stake(self, address, amount): return self.call("stake", {"address": address, "amount": amount})
    def staking_info(self): return self.call("getStakingInfo")
    def wall_status(self): return self.call("getWallStatus")
    def open_channel(self, payer, payee, asset="USDC", deposit=1000, ttl_secs=3600):
        return self.call("openChannel", {"payer": payer, "payee": payee, "asset": asset, "deposit": deposit, "ttl_secs": ttl_secs})
    def settle_channel(self, voucher): return self.call("settleChannel", voucher)
    def submit_batch(self, envelopes): return self.call("submitBatch", envelopes)

if __name__ == "__main__":
    client = Agent415Client()
    print("Chain:", client.chain_info())
    print("Staking:", client.staking_info())
    print("Wall-415:", client.wall_status())
