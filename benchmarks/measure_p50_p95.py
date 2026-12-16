import json
import statistics
import time
import urllib.error
import urllib.request

RPC_URL = "".join(["https", "://", "xianllwyd-415-node.hf.space", "/rpc"])
RUNS = 25

def rpc_call(method, params=None):
    body_obj = {"method": method}
    if params is not None:
        body_obj["params"] = params
    payload = json.dumps(body_obj).encode("utf-8")
    req = urllib.request.Request(
        RPC_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "415-Benchmark/1.0"},
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_text = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code} from {RPC_URL}: {err_text}") from e
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return body, elapsed_ms

def percentile(data, pct):
    ordered = sorted(data)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]

if __name__ == "__main__":
    print(f"Benchmarking {RPC_URL} over {RUNS} requests...")
    # Warm up node (handles ZeroGPU cold-start wake)
    info, warm_ms = rpc_call("getChainInfo")
    print(f"Warmup complete in {warm_ms:.2f} ms | Chain: {info.get('chain_id')} | Height: {info.get('height')}")

    latencies_ms = []
    for _ in range(RUNS):
        _, ms = rpc_call("getChainInfo")
        latencies_ms.append(ms)

    print(f"Count: {len(latencies_ms)} requests")
    print(f"Min:   {min(latencies_ms):.2f} ms")
    print(f"P50:   {percentile(latencies_ms, 50):.2f} ms")
    print(f"P95:   {percentile(latencies_ms, 95):.2f} ms")
    print(f"P99:   {percentile(latencies_ms, 99):.2f} ms")
    print(f"Mean:  {statistics.mean(latencies_ms):.2f} ms")
