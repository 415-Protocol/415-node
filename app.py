import subprocess, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import spaces

@spaces.GPU
def _zerogpu_health():
    return True

subprocess.Popen(["./node-415", "--port", "8545", "--db", "/tmp/chain_data.json"])
time.sleep(1)

class Proxy(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Wall415-Proof")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        fwd_ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
        hdrs = {"Content-Type": "application/json", "X-Real-IP": fwd_ip}
        if "X-Wall415-Proof" in self.headers:
            hdrs["X-Wall415-Proof"] = self.headers["X-Wall415-Proof"]
        req = urllib.request.Request("http://127.0.0.1:8545", data=body, headers=hdrs, method="POST")
        with urllib.request.urlopen(req, timeout=15) as resp:
            out = resp.read()
            self.send_response(resp.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(out)

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(b'{"status":"ok","service":"415-node-rpc","chain_id":"415-pq-l1"}')

ThreadingHTTPServer(("0.0.0.0", 7860), Proxy).serve_forever()
