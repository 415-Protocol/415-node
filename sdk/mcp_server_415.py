import sys
import json
import urllib.request

RPC_URL = "https://xianllwyd-415-node.hf.space/rpc"

TOOLS = [
    {
        "name": "get_chain_info",
        "description": "Get live 415-pq-l1 chain height, state root, signature rail, and mempool count.",
        "inputSchema": {"type": "object", "properties": {}}
    },
    {
        "name": "get_balance",
        "description": "Check the AIZ balance of a post-quantum 0x address on 415-pq-l1.",
        "inputSchema": {
            "type": "object",
            "properties": {"address": {"type": "string", "description": "0x-prefixed 20-byte address"}},
            "required": ["address"]
        }
    },
    {
        "name": "run_stage3_demo",
        "description": "Run an end-to-end zkTLS-PQ proof verification and proof-gated AI agent settlement on 415-pq-l1.",
        "inputSchema": {"type": "object", "properties": {}}
    }
]

METHOD_MAP = {
    "get_chain_info": "getChainInfo",
    "get_balance": "getBalance",
    "run_stage3_demo": "runStage3Demo"
}

def call_rpc(method, params=None):
    payload = json.dumps({"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}).encode()
    req = urllib.request.Request(RPC_URL, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        msg_id = msg.get("id")
        method = msg.get("method")

        if method == "initialize":
            res = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp-server-415", "version": "0.4.0"}
            }
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            tool_name = msg["params"]["name"]
            args = msg["params"].get("arguments", {})
            rpc_method = METHOD_MAP.get(tool_name)
            if not rpc_method:
                res = {"content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}], "isError": True}
            else:
                rpc_out = call_rpc(rpc_method, args)
                res = {"content": [{"type": "text", "text": json.dumps(rpc_out, indent=2)}]}
        else:
            if msg_id is None:
                continue
            res = {}

        if msg_id is not None:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": res}) + "\n")
            sys.stdout.flush()

if __name__ == "__main__":
    main()
