use node_415::batch_verifier::verify_and_fold_batch;
use node_415::engine::SettlementEngine;
use node_415::types::{SettlementTx, SignedEnvelope};
use pqcrypto_dilithium::dilithium2::{detached_sign, keypair};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};

#[test]
fn test_ml_dsa_batch_proof_folding() {
    let (pk, sk) = keypair();
    let sender = SettlementEngine::derive_address(pk.as_bytes());
    let mut batch = Vec::new();
    for nonce in 1..=12u64 {
        let tx = SettlementTx { sender: sender.clone(), recipient: "0x0000000000000000000000000000000000000415".into(), amount: 500, fee: 150, nonce };
        let sig = detached_sign(&tx.hash(), &sk);
        batch.push(SignedEnvelope { tx, public_key_hex: hex::encode(pk.as_bytes()), signature_hex: hex::encode(sig.as_bytes()) });
    }
    let receipt = verify_and_fold_batch(&batch).unwrap();
    assert_eq!(receipt.batch_size, 12);
    assert_eq!(receipt.total_fees, 1800);
    assert_eq!(receipt.folded_bytes, 96);
    assert!(receipt.raw_bytes > 45_000);
}
