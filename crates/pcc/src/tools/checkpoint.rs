use crate::policy::Policy;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone)]
struct FileSnapshot {
    path: PathBuf,
    existed: bool,
    bytes: Vec<u8>,
    sha256: String,
}

#[derive(Clone)]
struct CheckpointEntry {
    id: String,
    label: String,
    created_at: String,
    files: Vec<FileSnapshot>,
}

pub struct CheckpointManager {
    entries: Mutex<HashMap<String, CheckpointEntry>>,
    order: Mutex<Vec<String>>,
}

const MAX_CHECKPOINTS: usize = 32;
const MAX_SNAPSHOT_BYTES_PER_FILE: u64 = 16 * 1024 * 1024;

impl CheckpointManager {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            order: Mutex::new(Vec::new()),
        }
    }

    pub fn create(&self, label: &str, raw_paths: &[PathBuf], policy: &Policy) -> Result<Value, String> {
        let mut seen = std::collections::HashSet::new();
        let mut snapshots = Vec::new();
        for p in raw_paths {
            let norm = policy.check_path(p, false)?;
            if !seen.insert(norm.clone()) {
                continue;
            }
            if norm.exists() && norm.is_file() {
                let meta = fs::metadata(&norm).map_err(|e| format!("stat {}: {}", norm.display(), e))?;
                if meta.len() > MAX_SNAPSHOT_BYTES_PER_FILE {
                    return Err(format!(
                        "File {} ({} bytes) exceeds 16 MiB checkpoint limit",
                        norm.display(),
                        meta.len()
                    ));
                }
                let bytes = fs::read(&norm).map_err(|e| format!("read {}: {}", norm.display(), e))?;
                let sha = format!("{:x}", Sha256::digest(&bytes));
                snapshots.push(FileSnapshot {
                    path: norm,
                    existed: true,
                    bytes,
                    sha256: sha,
                });
            } else if !norm.exists() {
                snapshots.push(FileSnapshot {
                    path: norm,
                    existed: false,
                    bytes: Vec::new(),
                    sha256: String::new(),
                });
            }
        }

        let id = format!("cp-{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let created_at = chrono::Utc::now().to_rfc3339();
        let file_count = snapshots.len();
        let total_bytes: usize = snapshots.iter().map(|s| s.bytes.len()).sum();

        let entry = CheckpointEntry {
            id: id.clone(),
            label: label.to_string(),
            created_at: created_at.clone(),
            files: snapshots,
        };

        let mut map = self.entries.lock().unwrap();
        let mut order = self.order.lock().unwrap();
        map.insert(id.clone(), entry);
        order.push(id.clone());
        while order.len() > MAX_CHECKPOINTS {
            let oldest = order.remove(0);
            map.remove(&oldest);
        }

        Ok(json!({
            "ok": true,
            "checkpointId": id,
            "label": label,
            "createdAt": created_at,
            "fileCount": file_count,
            "snapshotBytes": total_bytes
        }))
    }

    pub fn restore(&self, id: &str, policy: &Policy) -> Result<Value, String> {
        let entry = {
            let map = self.entries.lock().unwrap();
            map.get(id)
                .cloned()
                .ok_or_else(|| format!("Checkpoint not found: {}", id))?
        };
        let mut restored = Vec::new();
        let mut removed = Vec::new();
        for snap in &entry.files {
            let target = policy.check_path(&snap.path, true)?;
            if snap.existed {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&target, &snap.bytes)
                    .map_err(|e| format!("restore {}: {}", target.display(), e))?;
                restored.push(target.display().to_string());
            } else if target.exists() {
                let _ = fs::remove_file(&target);
                removed.push(target.display().to_string());
            }
        }
        Ok(json!({
            "ok": true,
            "checkpointId": entry.id,
            "label": entry.label,
            "restoredCount": restored.len(),
            "removedCount": removed.len(),
            "restored": restored,
            "removed": removed
        }))
    }

    pub fn list(&self) -> Value {
        let map = self.entries.lock().unwrap();
        let order = self.order.lock().unwrap();
        let items: Vec<Value> = order
            .iter()
            .rev()
            .filter_map(|id| map.get(id))
            .map(|e| {
                json!({
                    "checkpointId": e.id,
                    "label": e.label,
                    "createdAt": e.created_at,
                    "fileCount": e.files.len(),
                    "files": e.files.iter().map(|f| json!({
                        "path": f.path.display().to_string(),
                        "existed": f.existed,
                        "bytes": f.bytes.len(),
                        "sha256": f.sha256
                    })).collect::<Vec<_>>()
                })
            })
            .collect();
        json!({ "count": items.len(), "checkpoints": items })
    }

    pub fn delete(&self, id: &str) -> Result<Value, String> {
        let mut map = self.entries.lock().unwrap();
        let mut order = self.order.lock().unwrap();
        if map.remove(id).is_none() {
            return Err(format!("Checkpoint not found: {}", id));
        }
        order.retain(|x| x != id);
        Ok(json!({ "ok": true, "deleted": id }))
    }

    pub fn clear(&self) -> Value {
        let mut map = self.entries.lock().unwrap();
        let mut order = self.order.lock().unwrap();
        let n = map.len();
        map.clear();
        order.clear();
        json!({ "ok": true, "cleared": n })
    }
}

pub fn collect_mutated_paths(calls: &[(usize, String, Value)], cwd: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let resolve = |raw: &str| -> PathBuf {
        let trimmed = raw.trim();
        if trimmed == "~" {
            return crate::config::home_dir();
        }
        if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
            return crate::config::home_dir().join(rest);
        }
        let pb = PathBuf::from(trimmed);
        if pb.is_absolute() { pb } else { cwd.join(pb) }
    };

    for (_idx, tool, args) in calls {
        match tool.as_str() {
            "turbo_write_file" | "turbo_patch_data" => {
                if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                    paths.push(resolve(p));
                }
            }
            "turbo_edit" => {
                if let Some(arr) = args.get("edits").and_then(|v| v.as_array()) {
                    for e in arr {
                        if let Some(p) = e.get("path").and_then(|v| v.as_str()) {
                            paths.push(resolve(p));
                        }
                    }
                }
            }
            "turbo_fs" => {
                for key in ["path", "dest", "source", "destination"] {
                    if let Some(p) = args.get(key).and_then(|v| v.as_str()) {
                        paths.push(resolve(p));
                    }
                }
            }
            _ => {}
        }
    }
    paths
}
