use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const DEFAULT_RELAY: &str = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HISTORY_MAX_MEM: usize = 500;
pub const HISTORY_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCreds {
    #[serde(rename = "deviceId")]
    pub device_id: String,
    pub token: String,
    #[serde(default)]
    pub relay: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub ts: String,
    pub tool: String,
    #[serde(default)]
    pub lane: String,
    pub ok: bool,
    pub ms: u64,
    #[serde(default)]
    pub brief: String,
}

pub fn home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(p) = std::env::var("USERPROFILE") {
            return PathBuf::from(p);
        }
    }
    if let Ok(p) = std::env::var("HOME") {
        return PathBuf::from(p);
    }
    PathBuf::from(".")
}

pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(app) = std::env::var("APPDATA") {
            return PathBuf::from(app).join("PrivateDesktopMCP");
        }
    }
    home_dir().join(".config").join("PrivateDesktopMCP")
}

pub fn device_config_path() -> PathBuf {
    config_dir().join("device.json")
}

pub fn history_file_path() -> PathBuf {
    config_dir().join("tool-history.jsonl")
}

pub fn load_creds() -> Option<DeviceCreds> {
    let raw = fs::read_to_string(device_config_path()).ok()?;
    let creds: DeviceCreds = serde_json::from_str(&raw).ok()?;
    if creds.device_id.is_empty() || creds.token.is_empty() {
        return None;
    }
    Some(creds)
}

pub fn save_creds(creds: &DeviceCreds) -> std::io::Result<()> {
    let dir = config_dir();
    fs::create_dir_all(&dir)?;
    let path = device_config_path();
    let tmp = dir.join(format!("device.json.{}.tmp", std::process::id()));
    let body = serde_json::to_string_pretty(creds)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.trim().is_empty() {
            return h.trim().to_string();
        }
    }
    if let Ok(h) = std::env::var("COMPUTERNAME") {
        if !h.trim().is_empty() {
            return h.trim().to_string();
        }
    }
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        if !h.trim().is_empty() {
            return h.trim().to_string();
        }
    }
    "Desktop".to_string()
}

pub fn username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "user".to_string())
}

pub fn platform_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "win32"
    } else {
        std::env::consts::OS
    }
}

pub fn arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Stable, privacy-preserving hardware fingerprint (SHA-256 prefix) for idempotent pairing dedup.
pub fn machine_id() -> String {
    static MID: OnceLock<String> = OnceLock::new();
    MID.get_or_init(|| {
        let mut raw = String::new();
        #[cfg(target_os = "linux")]
        {
            for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
                if let Ok(s) = fs::read_to_string(p) {
                    let t = s.trim();
                    if !t.is_empty() {
                        raw = t.to_string();
                        break;
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = std::process::Command::new("ioreg")
                .args(["-rd1", "-c", "IOPlatformExpertDevice"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if line.contains("IOPlatformUUID") {
                        if let Some(v) = line.split('"').nth(3) {
                            raw = v.trim().to_string();
                            break;
                        }
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            if let Ok(out) = std::process::Command::new("reg")
                .args([
                    "query",
                    r"HKLM\SOFTWARE\Microsoft\Cryptography",
                    "/v",
                    "MachineGuid",
                ])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if line.contains("MachineGuid") {
                        if let Some(v) = line.split_whitespace().last() {
                            raw = v.trim().to_string();
                            break;
                        }
                    }
                }
            }
        }
        if raw.is_empty() {
            raw = format!("{}:{}:{}:{}", hostname(), username(), platform_name(), arch_name());
        }
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        format!("m-{}", &digest[..16])
    })
    .clone()
}

pub struct HistoryStore {
    path: PathBuf,
    entries: Mutex<VecDeque<HistoryEntry>>,
}

impl HistoryStore {
    pub fn open(path: PathBuf) -> Self {
        let mut entries = VecDeque::with_capacity(HISTORY_MAX_MEM);
        if let Ok(raw) = fs::read_to_string(&path) {
            let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
            let start = lines.len().saturating_sub(HISTORY_MAX_MEM);
            for line in &lines[start..] {
                if let Ok(entry) = serde_json::from_str::<HistoryEntry>(line) {
                    entries.push_back(entry);
                }
            }
        }
        Self {
            path,
            entries: Mutex::new(entries),
        }
    }

    pub fn record(&self, entry: HistoryEntry) {
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= HISTORY_MAX_MEM {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.append_disk(&entry);
    }

    fn append_disk(&self, entry: &HistoryEntry) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() >= HISTORY_MAX_FILE_BYTES {
                let bak = PathBuf::from(format!("{}.1", self.path.display()));
                let _ = fs::remove_file(&bak);
                let _ = fs::rename(&self.path, &bak);
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        if let Ok(line) = serde_json::to_string(entry) {
            writeln!(f, "{}", line)?;
        }
        Ok(())
    }

    pub fn recent(&self, limit: usize) -> Vec<HistoryEntry> {
        let cap = limit.clamp(1, HISTORY_MAX_MEM);
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        let len = guard.len();
        guard.iter().skip(len.saturating_sub(cap)).cloned().collect()
    }

    pub fn file_path(&self) -> &Path {
        &self.path
    }
}
