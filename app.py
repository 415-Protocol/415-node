import hashlib, json, os, subprocess, threading, time, urllib.request
from fastapi import Request, Response
import gradio as gr
from huggingface_hub import HfApi, hf_hub_download
import spaces

DB_PATH = "/tmp/chain_data.json"
REPO_ID = "XianLlwyd/415-chain-state"
HF_TOKEN = os.environ.get("HF_TOKEN")

GENESIS_STATE = {
    "accounts": {
        "0x742d35cc6634c0532925a3b844bc454e4438f44e": {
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
}

restored = False
if HF_TOKEN:
    try:
        cached = hf_hub_download(repo_id=REPO_ID, filename="chain_data.json", repo_type="dataset", token=HF_TOKEN)
        with open(cached, "rb") as src, open(DB_PATH, "wb") as dst:
            dst.write(src.read())
        restored = True
        print("[STATE SYNC] Restored chain_data.json from Hugging Face Dataset.")
    except Exception as e:
        print(f"[STATE SYNC] No remote snapshot found yet ({e}), initializing genesis.")

if not restored and not os.path.exists(DB_PATH):
    with open(DB_PATH, "w") as f:
        json.dump(GENESIS_STATE, f)

def backup_loop():
    if not HF_TOKEN:
        return
    api = HfApi(token=HF_TOKEN)
    last_hash = ""
    while True:
        time.sleep(30)
        try:
            if os.path.exists(DB_PATH):
                with open(DB_PATH, "rb") as f:
                    data = f.read()
                h = hashlib.sha256(data).hexdigest()
                if h != last_hash:
                    api.upload_file(
                        path_or_fileobj=DB_PATH,
                        path_in_repo="chain_data.json",
                        repo_id=REPO_ID,
                        repo_type="dataset",
                        commit_message="chore: sync 415-pq-l1 chain snapshot"
                    )
                    last_hash = h
                    print(f"[STATE SYNC] Backed up chain_data.json ({h[:12]})")
        except Exception as e:
            print(f"[STATE SYNC] Backup error: {e}")

threading.Thread(target=backup_loop, daemon=True).start()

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
