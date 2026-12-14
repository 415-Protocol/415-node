use node_415::engine::SettlementEngine;

#[test]
fn test_validator_staking_and_fee_burn_loop() {
    let mut engine = SettlementEngine::new();
    let v1 = "0x1111111111111111111111111111111111111111";
    let v2 = "0x2222222222222222222222222222222222222222";
    engine.accounts.entry(v1.into()).or_default().balance = 50_000;
    engine.accounts.entry(v2.into()).or_default().balance = 50_000;

    // Stake 30,000 (75%) and 10,000 (25%)
    assert_eq!(engine.stake_validator(v1, 30_000).unwrap(), 30_000);
    assert_eq!(engine.stake_validator(v2, 10_000).unwrap(), 10_000);
    assert_eq!(engine.staking.total_staked, 40_000);

    // Distribute 1,000 in fees -> 700 stakers (525 to v1, 175 to v2), 200 burned, 100 R&D
    let (staker_share, burn, rnd) = engine.staking.distribute_fees(1_000);
    assert_eq!((staker_share, burn, rnd), (700, 200, 100));
    assert_eq!(engine.staking.rewards[v1], 525);
    assert_eq!(engine.staking.rewards[v2], 175);
    assert_eq!(engine.staking.total_burned, 200);

    // Unstake v2 completely and verify balance refund
    assert_eq!(engine.unstake_validator(v2, 10_000).unwrap(), 0);
    assert_eq!(engine.accounts[v2].balance, 50_000);
}
