# Stage 3 Live Benchmark (`415-pq-l1`)
- **Date:** 2026-12-16 | **RPC:** Hugging Face ZeroGPU (`350ms` block timer)
- **zkTLS-PQ Verification:** `144 µs` | **zkSTARK-PQ Verification:** `140 µs`
- **Session Key & Settlement:** Scoped `ML-DSA-44` sub-key (`require_proof: true`) settled cleanly

## End-to-End HTTPS RPC Telemetry (`measure_p50_p95.py`, 25 requests)
- **Warmup RTT:** `926.71 ms`
- **Min / P50 (Median) RTT:** `974.11 ms` / `1,065.01 ms`
- **P95 / P99 RTT:** `1,394.12 ms` / `1,487.39 ms`
- **Mean RTT:** `1,095.91 ms`
- *Note: End-to-end RTT includes cross-Pacific HTTPS transit + Hugging Face proxy overhead; internal validator block sealing runs at `350 ms` (`<400ms`) with `140–144 µs` on-chain proof verification.*
