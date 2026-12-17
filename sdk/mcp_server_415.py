#!/usr/bin/env python3
import json
import os
import subprocess
import sys

PRIMARY_RPC_URL = "https://xianllwyd-415-node.hf.space/rpc"
FOLLOWER_RPC_URL = "https://xianllwyd-415-node-follower.hf.space/rpc"
_env_rpcs = os.environ.get("RPC_415", "").strip()
RPC_URLS = [u.strip() for u in _env_rpcs.split(",") if u.strip()] if _env_rpcs else [PRIMARY_RPC_URL, FOLLOWER_RPC_URL]

TOOLS = [
    {
        "name": "get_chain_info",
        "description": "Fetch live chain telemetry, block height, and state root from 415-pq-l1.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_balance",
        "description": "Query the AIZ/stablecoin balance of a post-quantum 0x address.",
        "inputSchema": {
            "type": "object",
            "properties": {"address": {"type": "string"}},
            "required": ["address"],
        },
    },
    {
        "name": "get_proof",
        "description": "Inspect a verified zkTLS-PQ or zkSTARK-PQ proof receipt by proof_id.",
        "inputSchema": {
            "type": "object",
            "properties": {"proof_id": {"type": "string"}},
            "required": ["proof_id"],
        },
    },
    {
        "name": "get_session_key",
        "description": "Inspect active session key guardrails, spend cap, and require_proof status.",
        "inputSchema": {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
        },
    },
    {
        "name": "get_tx",
        "description": "Look up a confirmed L1 transaction or proof-gated agent settlement receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {"hash": {"type": "string"}},
            "required": ["hash"],
        },
    },
    {
        "name": "run_stage3_demo",
        "description": "Execute an end-to-end zkTLS-PQ + proof-gated AI agent settlement on testnet.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

RPC_MAP = {
    "get_chain_info": "getChainInfo",
    "get_balance": "getBalance",
    "get_proof": "getProof",
    "get_session_key": "getSessionKey",
    "get_tx": "getTx",
    "run_stage3_demo": "runStage3Demo",
}

def call_rpc(method, params=None):
    body = {"method": method}
    if params and (not isinstance(params, dict) or len(params) > 0):
        body["params"] = params
    payload = json.dumps(body)
    last_err = None
    for url in RPC_URLS:
        cmd = [
            "curl", "-sS", "--fail-with-body",
            "--retry", "2", "--retry-delay", "2", "--retry-all-errors",
            "--max-time", "12",
            "-X", "POST", url,
            "-H", "Content-Type: application/json",
            "-d", payload,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            if isinstance(data, dict):
                data["_served_by"] = url
            return data
        last_err = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
    raise RuntimeError(f"All 415 RPC endpoints failed ({RPC_URLS}): {last_err}")

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        req_id = msg.get("id")
        method = msg.get("method")

        if method == "initialize":
            res = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "415-protocol-mcp", "version": "0.4.0"},
            }
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            params = msg.get("params", {})
            tool_name = params.get("name")
            args = params.get("arguments", {})
            rpc_method = RPC_MAP.get(tool_name)
            if not rpc_method:
                res = {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}]}
            else:
                try:
                    rpc_out = call_rpc(rpc_method, args)
                    res = {"content": [{"type": "text", "text": json.dumps(rpc_out, indent=2)}]}
                except Exception as exc:
                    res = {"isError": True, "content": [{"type": "text", "text": str(exc)}]}
        elif req_id is None:
            continue
        else:
            res = {}

        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": res}) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()
