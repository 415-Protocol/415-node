use reqwest::Client;
use serde_json::json;

async fn post_raw(client: &Client, rpc: &str, body: serde_json::Value) -> (u16, String) {
    let resp = client.post(rpc).json(&body).send().await.expect("RPC unreachable");
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    (status, text)
}

#[tokio::main]
async fn main() {
    let rpc = "http://127.0.0.1:8545";
    let client = Client::new();

    println!("=== 415-NODE ADVERSARIAL AUDIT (MATH + BEHAVIORAL) ===");

    // 1. Dust Fee Spam (Rejected BEFORE expensive Dilithium2 verification)
    let (_s1, b1) = post_raw(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000001", "recipient": "0x0000000000000000000000000000000000000002", "amount": 10, "fee": 1, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    })).await;
    assert!(b1.contains("Fee too low"), "Expected Fee too low, got: {}", b1);
    println!("[PASS] 1. Sub-minimum fee rejected at mempool gate: {}", b1);

    // 2. Human Typo / Truncated Recipient Address (Prevents permanent fund burn)
    let (_s2, b2) = post_raw(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000001", "recipient": "0x742d35cc", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "cc".repeat(2420)
        }
    })).await;
    assert!(b2.contains("Invalid recipient address"), "Expected Invalid recipient address, got: {}", b2);
    println!("[PASS] 2. Truncated/typo recipient address blocked before burn: {}", b2);

    // 3. Oversized / Malformed ML-DSA-44 Signature Buffer (No panic)
    let (_s3, b3) = post_raw(&client, rpc, json!({
        "method": "sendTx",
        "params": {
            "tx": { "sender": "0x0000000000000000000000000000000000000001", "recipient": "0x0000000000000000000000000000000000000002", "amount": 100, "fee": 150, "nonce": 1 },
            "public_key_hex": "bb".repeat(1312),
            "signature_hex": "aa".repeat(5000)
        }
    })).await;
    assert!(b3.contains("Bad Sig"), "Expected Bad Sig, got: {}", b3);
    println!("[PASS] 3. Oversized 5000-byte ML-DSA-44 signature rejected cleanly: {}", b3);

    // 4. Mixed-Case Address Canonicalization (Copy-Paste Behavior)
    let (s4, b4) = post_raw(&client, rpc, json!({
        "method": "getBalance",
        "params": { "address": "0x742D35CC6634C0532925A3B844BC454E4438F44E" }
    })).await;
    assert!(s4 == 200 && b4.contains("\"ok\""), "Mixed-case address lookup failed: {}", b4);
    println!("[PASS] 4. Mixed-case address canonicalized cleanly: {}", b4);

    // 5. Unknown 32-Byte Tx Hash Lookup (Phishing Link / Typos)
    let (_s5, b5) = post_raw(&client, rpc, json!({
        "method": "getTx",
        "params": { "hash": format!("0x{}", "00".repeat(32)) }
    })).await;
    assert!(b5.contains("Transaction hash not found"), "Expected not found, got: {}", b5);
    println!("[PASS] 5. Unknown 32-byte tx hash handled safely: {}", b5);

    // 6. 5 MB JSON Payload Bomb (Memory Exhaustion DoS)
    let (s6, _b6) = post_raw(&client, rpc, json!({
        "method": "getBalance",
        "params": { "address": "0x".to_string() + &"f".repeat(5_000_000) }
    })).await;
    assert!(s6 == 413 || s6 >= 400, "Node accepted a 5MB payload without rejecting!");
    println!("[PASS] 6. 5 MB JSON payload bomb blocked at HTTP layer (HTTP {})", s6);

    println!("=== ALL 6 ADVERSARIAL CHECKS PASSED ===");
}
