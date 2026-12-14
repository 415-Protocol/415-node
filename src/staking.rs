use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MIN_VALIDATOR_STAKE: u64 = 10_000;
pub const PQC_RND_TREASURY: &str = "0x0000000000000000000000000000000000000415";

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct StakingPool {
    pub validators: HashMap<String, u64>,
    pub rewards: HashMap<String, u64>,
    pub total_staked: u64,
    pub total_burned: u64,
    pub rnd_treasury_accrued: u64,
}

impl StakingPool {
    pub fn stake(&mut self, addr: &str, amount: u64) -> Result<u64, String> {
        let cur = self.validators.get(addr).copied().unwrap_or(0);
        if cur + amount < MIN_VALIDATOR_STAKE {
            return Err(format!("Minimum validator stake is {}", MIN_VALIDATOR_STAKE));
        }
        *self.validators.entry(addr.into()).or_insert(0) += amount;
        self.total_staked += amount;
        Ok(self.validators[addr])
    }

    pub fn unstake(&mut self, addr: &str, amount: u64) -> Result<u64, String> {
        let cur = self.validators.get(addr).copied().unwrap_or(0);
        if amount == 0 || amount > cur {
            return Err("Insufficient staked balance".into());
        }
        let rem = cur - amount;
        if rem > 0 && rem < MIN_VALIDATOR_STAKE {
            return Err("Remaining stake must be 0 or >= MIN_VALIDATOR_STAKE".into());
        }
        if rem == 0 { self.validators.remove(addr); } else { self.validators.insert(addr.into(), rem); }
        self.total_staked -= amount;
        Ok(rem)
    }

    pub fn distribute_fees(&mut self, total_fees: u64) -> (u64, u64, u64) {
        let burn = total_fees * 20 / 100;
        let rnd = total_fees * 10 / 100;
        let staker_share = total_fees - burn - rnd; // 70%
        self.total_burned += burn;
        self.rnd_treasury_accrued += rnd;
        if self.total_staked > 0 {
            for (v, &staked) in &self.validators {
                let share = ((staker_share as u128 * staked as u128) / self.total_staked as u128) as u64;
                *self.rewards.entry(v.clone()).or_insert(0) += share;
            }
        }
        (staker_share, burn, rnd)
    }
}
