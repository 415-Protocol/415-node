use crate::engine::SettlementEngine;
use std::{fs, path::Path};

pub fn load_or_init(db_path: &str) -> Option<SettlementEngine> {
    if !Path::new(db_path).exists() { return None; }
    serde_json::from_str(&fs::read_to_string(db_path).ok()?).ok()
}

pub fn save_state(engine: &SettlementEngine, db_path: &str) -> Result<(), String> {
    let json = serde_json::to_string_pretty(engine).map_err(|e| e.to_string())?;
    let tmp = format!("{}.tmp", db_path);
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, db_path).map_err(|e| e.to_string())
}
