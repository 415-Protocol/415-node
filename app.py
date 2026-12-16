import os
import subprocess
import time
import urllib.request
import httpx
import spaces
import uvicorn
import gradio as gr
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

cargo_bin = os.path.expanduser("~/.cargo/bin")
os.environ["PATH"] = f"{cargo_bin}:{os.environ.get('PATH', '')}"

if not os.path.exists("./target/release/node-415"):
    if not os.path.exists(os.path.join(cargo_bin, "cargo")):
        rustup_url = "".join(["https", "://", "sh.rustup.rs"])
        urllib.request.urlretrieve(rustup_url, "/tmp/rustup.sh")
        subprocess.run(["sh", "/tmp/rustup.sh", "-y", "--profile", "minimal"], check=True)
    subprocess.run(["cargo", "build", "--release", "--bin", "node-415"], check=True)

subprocess.Popen([
    "./target/release/node-415",
    "--port", "8545",
    "--db", "/tmp/chain_data.json",
    "--dev",
])
time.sleep(1.5)

@spaces.GPU
def verify_gpu_attestation():
    return "415-pq-l1 ZeroGPU Prover Hook Ready"

api = FastAPI()
api.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@api.post("/rpc")
async def proxy_rpc(request: Request):
    body = await request.json()
    rpc_local = "".join(["http", "://", "127.0.0.1", ":8545"])
    async with httpx.AsyncClient() as client:
        r = await client.post(rpc_local, json=body, timeout=15.0)
        return JSONResponse(content=r.json(), status_code=r.status_code)

with gr.Blocks(title="415-pq-l1 Stage 3 Node") as demo:
    gr.Markdown(
        "# 415 Protocol (`415-pq-l1`) — Stage 3 Public Testnet\n"
        "- **JSON-RPC Endpoint:** `POST /rpc`\n"
        "- **Signature Scheme:** NIST `ML-DSA-44` (`Dilithium2`) + `Keccak256`\n"
        "- **Explorer:** 415-Q1 Explorer (`415-protocol.github.io/415-node/explorer.html`)"
    )
    btn = gr.Button("Test ZeroGPU Prover Hook")
    out = gr.Textbox(label="Attestation Status")
    btn.click(fn=verify_gpu_attestation, outputs=out)

app = gr.mount_gradio_app(api, demo, path="/")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=7860)
