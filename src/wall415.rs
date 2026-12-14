use serde::Serialize;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_TRACKED_KEYS: usize = 4096;
const STRIKE_DECAY_SECS: u64 = 600;
const BASE_WALL_ITERATIONS: u64 = 415;
const CHECKPOINT_SEGMENTS: u64 = 16;

#[derive(Clone, Debug, Serialize)]
pub struct StrikeRecord {
    pub strikes: u32,
    pub last_strike_ts: u64,
    pub last_reason: String,
    pub blocked_attempts: u64,
}

pub struct Wall415 {
    records: HashMap<String, StrikeRecord>,
    lru_order: VecDeque<String>,
    pub total_strikes_issued: u64,
    pub total_requests_blocked: u64,
    pub total_proofs_verified: u64,
}

impl Wall415 {
    pub fn new() -> Self {
        Self {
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
        self.total_strikes_issued = self.total_strikes_issued.saturating_add(1);

        let strikes = {
            let entry = self.records.entry(key.clone()).or_insert(StrikeRecord {
                strikes: 0,
                last_strike_ts: now,
                last_reason: String::new(),
                blocked_attempts: 0,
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
        strikes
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

        if rec.strikes < 3 {
            return 0;
        }

        let shift = (rec.strikes - 3).min(45);
        let raw_iters = BASE_WALL_ITERATIONS.saturating_mul(1u64 << shift);
        // Round up to a multiple of CHECKPOINT_SEGMENTS (16)
        ((raw_iters + CHECKPOINT_SEGMENTS - 1) / CHECKPOINT_SEGMENTS) * CHECKPOINT_SEGMENTS
    }

    pub fn challenge_seed(raw_key: &str) -> [u8; 32] {
        let key = Self::normalize_key(raw_key);
        let epoch_bucket = Self::now_secs() / 300; // 5-minute deterministic challenge window
        let mut h = Keccak256::new();
        h.update(b"WALL415-LIGHTYEAR-SHIELD:");
        h.update(key.as_bytes());
        h.update(epoch_bucket.to_be_bytes());
        h.finalize().into()
    }

    /// Evaluates whether a request may pass or must solve a sequential Keccak256 tarpit.
    /// `proof_header` format: 16 comma-separated 64-char hex checkpoints.
    pub fn check_access(&mut self, raw_key: &str, proof_header: Option<&str>) -> Result<(), Value> {
        let iters = self.required_iterations(raw_key);
        if iters == 0 {
            return Ok(());
        }

        let seed = Self::challenge_seed(raw_key);
        let seed_hex = format!("0x{}", hex::encode(seed));

        let Some(header_val) = proof_header else {
            self.increment_blocked(raw_key);
            return Err(json!({
                "status": "error",
                "code": "WALL415_CHALLENGE",
                "message": format!("415 Light-Year Wall active: submit {} sequential Keccak256 iterations across 16 checkpoints in x-wall415-proof", iters),
                "wall415": {
                    "seed": seed_hex,
                    "iterations": iters,
                    "checkpoints": CHECKPOINT_SEGMENTS
                }
            }));
        };

        if Self::verify_checkpoints(seed, iters, header_val) {
            self.total_proofs_verified = self.total_proofs_verified.saturating_add(1);
            Ok(())
        } else {
            let new_strikes = self.record_strike(raw_key, "Invalid Wall-415 sequential proof");
            self.increment_blocked(raw_key);
            Err(json!({
                "status": "error",
                "code": "WALL415_REJECTED",
                "message": "Invalid Wall-415 sequential Keccak256 proof; difficulty escalated",
                "strikes": new_strikes,
                "wall415": {
                    "seed": seed_hex,
                    "iterations": self.required_iterations(raw_key),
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

        // Pick 1 pseudo-random segment from the final checkpoint hash (16x asymmetric verification)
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

    /// Helper used by legitimate SDKs/tests to compute the 16 sequential checkpoints.
    #[allow(dead_code)]
    pub fn solve_checkpoints(seed: [u8; 32], total_iters: u64) -> String {
        let seg_len = total_iters / CHECKPOINT_SEGMENTS;
        let mut state = seed;
        let mut out = Vec::with_capacity(CHECKPOINT_SEGMENTS as usize);

        for step in 0..total_iters {
            let mut h = Keccak256::new();
            h.update(state);
            h.update(step.to_be_bytes());
            state = h.finalize().into();

            if (step + 1) % seg_len == 0 {
                out.push(format!("0x{}", hex::encode(state)));
            }
        }
        out.join(",")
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
                    "last_reason": r.last_reason
                })
            })
            .collect();

        json!({
            "status": "ok",
            "shield": "WALL-415 (415 Light-Year Quantum + Sequential Keccak256 Defense)",
            "tracked_entities": self.records.len(),
            "max_tracked_capacity": MAX_TRACKED_KEYS,
            "total_strikes_issued": self.total_strikes_issued,
            "total_requests_blocked": self.total_requests_blocked,
            "total_proofs_verified": self.total_proofs_verified,
            "active_threats": active_threats
        })
    }
}
