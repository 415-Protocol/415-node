use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_TRACKED_KEYS: usize = 4096;
const STRIKE_DECAY_SECS: u64 = 600;
const BASE_WALL_ITERATIONS: u64 = 415;
const CHECKPOINT_SEGMENTS: u64 = 16;
const MAX_SHIFT: u32 = 40;
const STRIKE_GRACE_THRESHOLD: u32 = 6;
const SURGE_MAX: u64 = 12;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StrikeRecord {
    pub strikes: u32,
    pub last_strike_ts: u64,
    pub last_reason: String,
    pub blocked_attempts: u64,
    pub proof_nonce: u64,
}

#[derive(Serialize, Deserialize)]
pub struct Wall415 {
    #[serde(default)] surge_ts: VecDeque<u64>,
    #[serde(skip)] path: String,
    records: HashMap<String, StrikeRecord>,
    lru_order: VecDeque<String>,
    pub total_strikes_issued: u64,
    pub total_requests_blocked: u64,
    pub total_proofs_verified: u64,
}

impl Wall415 {
    pub fn load_or_new(p: &str) -> Self {
        if let Ok(s) = fs::read_to_string(p) { if let Ok(mut v) = serde_json::from_str::<Self>(&s) { v.path = p.into(); return v; } }
        Self { surge_ts: VecDeque::new(), path: p.into(),
            records: HashMap::with_capacity(256),
            lru_order: VecDeque::with_capacity(MAX_TRACKED_KEYS),
            total_strikes_issued: 0,
            total_requests_blocked: 0,
            total_proofs_verified: 0,
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn normalize_key(raw: &str) -> String {
        raw.trim().to_lowercase()
    }

    fn touch_lru(&mut self, key: &str) {
        if let Some(pos) = self.lru_order.iter().position(|k| k == key) {
            self.lru_order.remove(pos);
        }
        self.lru_order.push_back(key.to_string());
        while self.lru_order.len() > MAX_TRACKED_KEYS {
            if let Some(evicted) = self.lru_order.pop_front() {
                self.records.remove(&evicted);
            }
        }
    }

    pub fn record_strike(&mut self, raw_key: &str, reason: &str) -> u32 {
        let key = Self::normalize_key(raw_key);
        let now = Self::now_secs();
        self.total_strikes_issued += 1;
        self.surge_ts.retain(|&t| now.saturating_sub(t) <= 60);
        self.surge_ts.push_back(now);

        let strikes = {
            let entry = self.records.entry(key.clone()).or_insert(StrikeRecord {
                strikes: 0,
                last_strike_ts: now,
                last_reason: String::new(),
                blocked_attempts: 0,
                proof_nonce: 0,
            });

            if now > entry.last_strike_ts {
                let decayed = ((now - entry.last_strike_ts) / STRIKE_DECAY_SECS) as u32;
                entry.strikes = entry.strikes.saturating_sub(decayed);
            }

            entry.strikes = entry.strikes.saturating_add(1);
            entry.last_strike_ts = now;
            entry.last_reason = reason.to_string();
            entry.strikes
        };

        self.touch_lru(&key);
        if self.total_strikes_issued % 10 == 0 && !self.path.is_empty() {
            let tmp = format!("{}.tmp", self.path);
            if fs::write(&tmp, serde_json::to_string(self).unwrap_or_default()).is_ok() {
                let _ = fs::rename(&tmp, &self.path);
            }
        }
        strikes
    }

    pub fn record_dual_strike(&mut self, client_ip: &str, entity: &str, reason: &str) -> u32 {
        let ip_key = format!("ip:{}", client_ip);
        let s_ip = self.record_strike(&ip_key, reason);
        let s_ent = self.record_strike(entity, reason);
        s_ip.max(s_ent)
    }

    pub fn required_iterations(&mut self, raw_key: &str) -> u64 {
        let key = Self::normalize_key(raw_key);
        let now = Self::now_secs();
        let Some(rec) = self.records.get_mut(&key) else {
            return 0;
        };

        if now > rec.last_strike_ts {
            let decayed = ((now - rec.last_strike_ts) / STRIKE_DECAY_SECS) as u32;
            rec.strikes = rec.strikes.saturating_sub(decayed);
        }

        if rec.strikes < STRIKE_GRACE_THRESHOLD {
            return 0;
        }

        let shift = (rec.strikes - STRIKE_GRACE_THRESHOLD).min(MAX_SHIFT);
        let raw_iters = BASE_WALL_ITERATIONS.saturating_mul(1u64 << shift);
        ((raw_iters + CHECKPOINT_SEGMENTS - 1) / CHECKPOINT_SEGMENTS) * CHECKPOINT_SEGMENTS
    }

    pub fn challenge_seed(&self, raw_key: &str) -> [u8; 32] {
        let key = Self::normalize_key(raw_key);
        let epoch_bucket = Self::now_secs() / 300;
        let nonce = self.records.get(&key).map(|r| r.proof_nonce).unwrap_or(0);
        let mut h = Keccak256::new();
        h.update(b"WALL415-REQUEST-SHIELD:");
        h.update(key.as_bytes());
        h.update(epoch_bucket.to_be_bytes());
        h.update(nonce.to_be_bytes());
        h.finalize().into()
    }

    /// Dual-key check: enforces the stricter of `ip:<client_ip>` or `entity` (sender/method).
    /// Consumes `proof_nonce` upon valid proof so proofs are strictly single-use.
    pub fn check_dual_access(
        &mut self,
        client_ip: &str,
        entity: &str,
        proof_header: Option<&str>,
    ) -> Result<(), Value> {
        let ip_key = format!("ip:{}", Self::normalize_key(client_ip));
        let ent_key = Self::normalize_key(entity);

        let iters_ip = self.required_iterations(&ip_key);
        let iters_ent = self.required_iterations(&ent_key);

        let surge = self.surge_ts.len() as u64 >= SURGE_MAX;
        let (active_key, mut iters) = if iters_ip >= iters_ent {
            (ip_key, iters_ip)
        } else {
            (ent_key.clone(), iters_ent)
        };

        if iters == 0 && surge { iters = 416; }
        if iters == 0 { return Ok(()); }

        let ent_hash: [u8; 32] = Keccak256::digest(ent_key.as_bytes()).into();
        let seed = self.challenge_seed_for_request(&active_key, &ent_hash);
        let seed_hex = format!("0x{}", hex::encode(seed));

        let Some(header_val) = proof_header else {
            self.increment_blocked(&active_key);
            return Err(json!({
                "status": "error",
                "code": "WALL415_CHALLENGE",
                "message": format!("Wall-415 rate limiter active: submit {} sequential Keccak256 iterations across 16 checkpoints in x-wall415-proof", iters),
                "wall415": {
                    "target": active_key,
                    "seed": seed_hex,
                    "iterations": iters,
                    "checkpoints": CHECKPOINT_SEGMENTS
                }
            }));
        };

        if Self::verify_checkpoints(seed, iters, header_val) {
            self.total_proofs_verified = self.total_proofs_verified.saturating_add(1);
            if let Some(rec) = self.records.get_mut(&active_key) {
                rec.proof_nonce = rec.proof_nonce.saturating_add(1);
            }
            Ok(())
        } else {
            let new_strikes = self.record_strike(&active_key, "Invalid Wall-415 sequential proof");
            self.increment_blocked(&active_key);
            let next_iters = self.required_iterations(&active_key);
            let ent_hash: [u8; 32] = Keccak256::digest(ent_key.as_bytes()).into();
            let next_seed = format!("0x{}", hex::encode(self.challenge_seed_for_request(&active_key, &ent_hash)));
            Err(json!({
                "status": "error",
                "code": "WALL415_REJECTED",
                "message": "Invalid Wall-415 sequential Keccak256 proof; difficulty escalated",
                "strikes": new_strikes,
                "wall415": {
                    "target": active_key,
                    "seed": next_seed,
                    "iterations": next_iters,
                    "checkpoints": CHECKPOINT_SEGMENTS
                }
            }))
        }
    }

    fn increment_blocked(&mut self, raw_key: &str) {
        let key = Self::normalize_key(raw_key);
        self.total_requests_blocked = self.total_requests_blocked.saturating_add(1);
        if let Some(rec) = self.records.get_mut(&key) {
            rec.blocked_attempts = rec.blocked_attempts.saturating_add(1);
        }
    }

    pub fn verify_checkpoints(seed: [u8; 32], total_iters: u64, proof_csv: &str) -> bool {
        let parts: Vec<&str> = proof_csv.split(',').map(|s| s.trim()).collect();
        if parts.len() != CHECKPOINT_SEGMENTS as usize {
            return false;
        }

        let mut checkpoints = [[0u8; 32]; CHECKPOINT_SEGMENTS as usize];
        for (i, part) in parts.iter().enumerate() {
            let clean = part.strip_prefix("0x").unwrap_or(part);
            let Ok(bytes) = hex::decode(clean) else {
                return false;
            };
            if bytes.len() != 32 {
                return false;
            }
            checkpoints[i].copy_from_slice(&bytes);
        }

        let seg_idx = (checkpoints[(CHECKPOINT_SEGMENTS - 1) as usize][0] as usize)
            % (CHECKPOINT_SEGMENTS as usize);
        let seg_len = total_iters / CHECKPOINT_SEGMENTS;
        let start_step = (seg_idx as u64) * seg_len;
        let mut state = if seg_idx == 0 {
            seed
        } else {
            checkpoints[seg_idx - 1]
        };

        for step in start_step..(start_step + seg_len) {
            let mut h = Keccak256::new();
            h.update(state);
            h.update(step.to_be_bytes());
            state = h.finalize().into();
        }

        state == checkpoints[seg_idx]
    }

    pub fn telemetry(&self) -> Value {
        let active_threats: Vec<Value> = self
            .records
            .iter()
            .filter(|(_, r)| r.strikes > 0)
            .take(25)
            .map(|(k, r)| {
                json!({
                    "entity": k,
                    "strikes": r.strikes,
                    "blocked_attempts": r.blocked_attempts,
                    "proof_nonce": r.proof_nonce,
                    "last_reason": r.last_reason
                })
            })
            .collect();

        json!({
            "status": "ok",
            "shield": "WALL-415 (Adaptive Request-Bound Sequential Keccak256 Rate Limiter)",
            "tracked_entities": self.records.len(),
            "max_tracked_capacity": MAX_TRACKED_KEYS,
            "total_strikes_issued": self.total_strikes_issued,
            "total_requests_blocked": self.total_requests_blocked,
            "total_proofs_verified": self.total_proofs_verified,
            "active_threats": active_threats
        })
    }
}

impl Wall415 {
    pub fn challenge_seed_for_request(&self, raw_key: &str, request_hash: &[u8; 32]) -> [u8; 32] {
        let base = self.challenge_seed(raw_key);
        let mut h = Keccak256::new();
        h.update(base);
        h.update(request_hash);
        h.finalize().into()
    }

    #[allow(dead_code)]
    pub fn verify_request_bound_checkpoints(
        &self,
        raw_key: &str,
        request_hash: &[u8; 32],
        total_iters: u64,
        proof_csv: &str,
    ) -> bool {
        let bound_seed = self.challenge_seed_for_request(raw_key, request_hash);
        Self::verify_checkpoints(bound_seed, total_iters, proof_csv)
    }
}
