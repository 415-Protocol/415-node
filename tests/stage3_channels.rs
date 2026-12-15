use node_415::channels::{ChannelVoucher, PaymentChannel, StableAsset};
use node_415::engine::SettlementEngine;
use pqcrypto_dilithium::dilithium2::{detached_sign, keypair};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};

#[test]
fn test_usdc_eurc_streaming_channel_lifecycle() {
    let mut engine = SettlementEngine::new();
    let (pk, sk) = keypair();
    let payer = SettlementEngine::derive_address(pk.as_bytes());
    let payee = "0x0000000000000000000000000000000000000415".to_string();

    engine.accounts.entry(payer.clone()).or_default().balance = 10_000;

    let ch = engine.open_channel(&payer, &payee, StableAsset::USDC, 2_500, 3600).unwrap();
    assert_eq!(engine.accounts[&payer].balance, 7_500);

    let digest = PaymentChannel::voucher_digest("415-pq-l1", &ch.channel_id, 900, 5);
    let sig = detached_sign(&digest, &sk);
    let voucher = ChannelVoucher {
        channel_id: ch.channel_id.clone(),
        cumulative_spent: 900,
        seq: 5,
        payer_pk_hex: hex::encode(pk.as_bytes()),
        signature_hex: hex::encode(sig.as_bytes()),
    };

    let settled = engine.settle_channel(&voucher).unwrap();
    assert!(settled.settled);
    assert_eq!(engine.accounts[&payee].balance, 900);
    assert_eq!(engine.accounts[&payer].balance, 9_100);
    assert!(engine.settle_channel(&voucher).is_err());
}
