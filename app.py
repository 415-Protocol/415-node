import json, os, subprocess, time, urllib.request
from fastapi import Request, Response
import gradio as gr
import spaces

DB_PATH = "/tmp/chain_data.json"
GENESIS_ADDR = "0x742d35cc6634c0532925a3b844bc454e4438f44e"

if not os.path.exists(DB_PATH):
    with open(DB_PATH, "w") as f:
        json.dump({
            "accounts": {
                GENESIS_ADDR: {
                    "balance": 10000000,
                    "nonce": 0,
                    "public_key": None
                },
                "0xf2d018be866ee38fec76804b6ffbe0be5c5f8cbb": {
                    "balance": 5000000,
                    "nonce": 0,
                    "public_key": None
                }
            },
            "blocks": [],
            "transactions": {}
        }, f)

subprocess.Popen(["./node-415", "--port", "8545", "--db", DB_PATH])
time.sleep(1)

@spaces.GPU
def ping_node(msg="getChainInfo"):
    return "415-pq-l1 online"

demo = gr.Interface(fn=ping_node, inputs="text", outputs="text", title="415-Protocol Post-Quantum L1 RPC")

if __name__ == "__main__":
    demo.launch(server_name="0.0.0.0", server_port=7860, ssr_mode=False, prevent_thread_lock=True)

    @demo.app.options("/rpc")
    async def options_rpc():
        return Response(status_code=204, headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-Wall415-Proof",
        })

    @demo.app.post("/rpc")
    async def post_rpc(request: Request):
        body = await request.body()
        fwd_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "127.0.0.1").split(",")[0].strip()
        hdrs = {"Content-Type": "application/json", "X-Real-IP": fwd_ip}
        if "x-wall415-proof" in request.headers:
            hdrs["X-Wall415-Proof"] = request.headers["x-wall415-proof"]
        req = urllib.request.Request("http://127.0.0.1:8545", data=body, headers=hdrs, method="POST")
        with urllib.request.urlopen(req, timeout=15) as resp:
            return Response(
                content=resp.read(),
                status_code=resp.status,
                media_type="application/json",
                headers={"Access-Control-Allow-Origin": "*"},
            )

    while True:
        time.sleep(3600)
