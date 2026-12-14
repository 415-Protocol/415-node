use reqwest::Client;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

async fn post_with_proof(client: &Client, rpc: &str, body: Value, proof: Option<&str>) -> (u16, String) {
    let mut req = client.post(rpc).json(&body);
    if let Some(p) = proof {
        req = req.header("x-wall415-proof", p);
    }
    let resp = req.send().await.expect("RPC unreachable");
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    (status, text)
}

fn solve_wall415(seed_hex: &str, total_iters: u64) -> String {
    let clean = seed_hex.strip_prefix("0x").unwrap_or(seed_hex);
    let seed_bytes = hex::decode(clean).expect("valid seed hex");
    let mut state = [0u8; 32];
    state.copy_from_slice(&seed_bytes);

    let seg_len = total_iters / 16;
    let mut checkpoints = Vec::with_capacity(16);

    for step in 0..total_iters {
        let mut h = Keccak256::new();
        h.update(state);
        h.update(step.to_be_bytes());
        state = h.finalize().into();

        if (step + 1) % seg_len == 0 {
            checkpoints.push(format!("0x{}", hex::encode(state)));
        }
    }
    checkpoints.join(",")
}

#[tokio::main]
async fn main() {
    let rpc = "http://127.0.0.1:8545";
    let client = Client::new();

    println!("=== 415-NODE ADVERSARIAL AUDIT (MATH + BEHAVIORAL + WALL-415) ===");

    // 1. Dust Fee Spam (Strike #1)
    let (_s1, b1) = post_with_proof(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000001", "recipient": "0x0000000000000000000000000000000000000002", "amount": 10, "fee": 1, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    }), None).await;
    assert!(b1.contains("Fee too low"), "Expected Fee too low, got: {}", b1);
    println!("[PASS] 1. Sub-minimum fee rejected (Strike #1): {}", b1);

    // 2. Human Typo / Truncated Recipient Address (Strike #2)
    let (_s2, b2) = post_with_proof(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000002", "recipient": "0x742d35cc", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    }), None).await;
    assert!(b2.contains("Invalid recipient address"), "Expected Invalid recipient address, got: {}", b2);
    println!("[PASS] 2. Truncated recipient blocked (Strike #2): {}", b2);

    // 3. Oversized / Malformed ML-DSA-44 Signature Buffer with a 3rd Sybil Sender (Strike #3)
    let (_s3, b3) = post_with_proof(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000003", "recipient": "0x0000000000000000000000000000000000000002", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "aa".repeat(5000)
        }
    }), None).await;
    assert!(b3.contains("Bad Sig"), "Expected Bad Sig, got: {}", b3);
    println!("[PASS] 3. Oversized ML-DSA-44 buffer rejected (Strike #3): {}", b3);

    // 4. Sybil Sender Rotation Bypass Check (4th brand-new sender from same IP must hit WALL415_CHALLENGE)
    let (_s4, b4) = post_with_proof(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000004", "recipient": "0x0000000000000000000000000000000000000002", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    }), None).await;
    let v4: Value = serde_json::from_str(&b4).unwrap();
    assert_eq!(v4["code"], "WALL415_CHALLENGE", "Sybil sender rotation bypassed Wall-415: {}", b4);
    let initial_iters = v4["wall415"]["iterations"].as_u64().unwrap();
    println!("[PASS] 4. Sybil sender rotation blocked by IP-bound Wall-415 ({} iters)", initial_iters);

    // 5. Bogus Wall-415 Proof Escalates Sequential Difficulty (x2)
    let bogus_csv = vec![format!("0x{}", "11".repeat(32)); 16].join(",");
    let (_s5, b5) = post_with_proof(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000004", "recipient": "0x0000000000000000000000000000000000000002", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    }), Some(&bogus_csv)).await;
    let v5: Value = serde_json::from_str(&b5).unwrap();
    assert_eq!(v5["code"], "WALL415_REJECTED", "Expected WALL415_REJECTED, got: {}", b5);
    let escalated_iters = v5["wall415"]["iterations"].as_u64().unwrap();
    let seed_hex = v5["wall415"]["seed"].as_str().unwrap().to_string();
    assert_eq!(escalated_iters, initial_iters * 2, "Difficulty failed to double!");
    println!("[PASS] 5. Bogus proof rejected & difficulty doubled ({} -> {} iters)", initial_iters, escalated_iters);

    // 6. Valid Sequential Keccak256 Checkpoint Solution Unlocks Gate Once
    let valid_proof = solve_wall415(&seed_hex, escalated_iters);
    let (_s6, b6) = post_with_proof(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000004", "recipient": "0x0000000000000000000000000000000000000002", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    }), Some(&valid_proof)).await;
    assert!(b6.contains("Sender mismatch"), "Valid Wall-415 proof failed to reach inner tx check: {}", b6);
    println!("[PASS] 6. Valid 16-checkpoint Keccak256 proof verified & passed Wall-415 gate");

    // 7. Single-Use Proof Replay Attack Must Fail Immediately
    let (_s7, b7) = post_with_proof(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000004", "recipient": "0x0000000000000000000000000000000000000002", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    }), Some(&valid_proof)).await;
    assert!(b7.contains("WALL415_REJECTED"), "Replayed Wall-415 proof was accepted twice: {}", b7);
    println!("[PASS] 7. Single-use Wall-415 proof replay blocked immediately");

    // 8. Mixed-Case Address Canonicalization
    let (s8, b8) = post_with_proof(&client, rpc, json!({
        "method": "getBalance",
        "params": { "address": "0x742D35CC6634C0532925A3B844BC454E4438F44E" }
    }), None).await;
    assert!(s8 == 200 && b8.contains("\"ok\""), "Mixed-case address lookup failed: {}", b8);
    println!("[PASS] 8. Mixed-case address canonicalized cleanly");

    // 9. Unknown 32-Byte Tx Hash Lookup
    let (_s9, b9) = post_with_proof(&client, rpc, json!({
        "method": "getTx",
        "params": { "hash": format!("0x{}", "00".repeat(32)) }
    }), None).await;
    assert!(b9.contains("Transaction hash not found"), "Expected not found, got: {}", b9);
    println!("[PASS] 9. Unknown 32-byte tx hash handled safely");

    // 10. 5 MB JSON Payload Bomb
    let (s10, _b10) = post_with_proof(&client, rpc, json!({
        "method": "getBalance",
        "params": { "address": "0x".to_string() + &"f".repeat(5_000_000) }
    }), None).await;
    assert!(s10 == 413 || s10 >= 400, "Node accepted a 5MB payload!");
    println!("[PASS] 10. 5 MB JSON payload bomb blocked at HTTP layer (HTTP {})", s10);

    println!("=== ALL 10 HARDENED ADVERSARIAL CHECKS PASSED ===");
}
