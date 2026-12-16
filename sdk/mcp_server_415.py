#!/usr/bin/env python3
import json
import os
import sys
import time
import urllib.error
import urllib.request

RPC_URL = os.environ.get("RPC_415", "https://xianllwyd-415-node.hf.space/rpc")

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
    body = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params:
        body["params"] = params
    payload = json.dumps(body).encode("utf-8")
    for attempt in range(4):
        try:
            req = urllib.request.Request(
                RPC_URL, data=payload, headers={"Content-Type": "application/json", "User-Agent": "415-mcp-client/0.4.0"}
            )
            with urllib.request.urlopen(req, timeout=25) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (502, 503, 504) and attempt < 3:
                time.sleep(4)
                continue
            raise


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
