use crate::engine::SettlementEngine;
use std::{fs::{self, File}, io::Write, path::Path};

/// `Ok(None)`: no db file yet (fresh node). `Err`: the file exists but cannot be read or parsed;
/// the caller MUST abort. Re-initialising here would overwrite the real chain with a new genesis.
pub fn load_or_init(db_path: &str) -> Result<Option<SettlementEngine>, String> {
    let p = Path::new(db_path);
    if !p.exists() { return Ok(None); }
    let raw = fs::read_to_string(p).map_err(|e| format!("cannot read {db_path}: {e}"))?;
    match serde_json::from_str(&raw) {
        Ok(engine) => Ok(Some(engine)),
        Err(e) => {
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let bak = format!("{db_path}.corrupt-{ts}");
            let _ = fs::copy(p, &bak);
            Err(format!("cannot parse {db_path} (copy kept at {bak}): {e}"))
        }
    }
}

/// Crash-safe snapshot: write temp file, fsync it, rename over the target, fsync the directory.
pub fn save_state(engine: &SettlementEngine, db_path: &str) -> Result<(), String> {
    let json = serde_json::to_vec(engine).map_err(|e| e.to_string())?;
    let tmp = format!("{db_path}.tmp");
    let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
    f.write_all(&json).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    fs::rename(&tmp, db_path).map_err(|e| e.to_string())?;
    let dir = Path::new(db_path).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if let Ok(d) = File::open(dir) { let _ = d.sync_all(); }
    Ok(())
}
