use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const WRITE_TOOLS: &[&str] = &[
    "turbo_write_file",
    "turbo_edit",
    "turbo_fs",
    "turbo_exec",
    "turbo_job",
    "turbo_annotate",
    "turbo_patch_data",
    "turbo_gui",
];

#[derive(Debug, Clone)]
pub struct Policy {
    pub readonly: bool,
    pub dlp: bool,
    pub allow_dirs: Vec<PathBuf>,
    pub protected_dirs: Vec<PathBuf>,
    pub extra_secrets: Vec<String>,
}

impl Policy {
    pub fn new(readonly: bool, dlp: bool, allow_dirs: Vec<PathBuf>, protected_dirs: Vec<PathBuf>) -> Self {
        Self {
            readonly,
            dlp,
            allow_dirs: allow_dirs.into_iter().map(normalize_path).collect(),
            protected_dirs: protected_dirs.into_iter().map(normalize_path).collect(),
            extra_secrets: Vec::new(),
        }
    }

    pub fn with_secret(mut self, secret: String) -> Self {
        if secret.len() >= 12 {
            self.extra_secrets.push(secret);
        }
        self
    }

    pub fn check_tool(&self, tool_name: &str) -> Result<(), String> {
        if self.readonly && WRITE_TOOLS.contains(&tool_name) {
            return Err(format!("Blocked by local policy: device is in READONLY mode (tool: {})", tool_name));
        }
        Ok(())
    }

    pub fn check_path(&self, raw_path: &Path, is_write: bool) -> Result<PathBuf, String> {
        let norm = normalize_path(raw_path.to_path_buf());
        for pdir in &self.protected_dirs {
            if norm.starts_with(pdir) {
                let fname = norm.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fname != "index.json" {
                    return Err(format!("Blocked by local policy: protected config path ({})", norm.display()));
                }
            }
        }
        if !self.allow_dirs.is_empty() {
            let allowed = self.allow_dirs.iter().any(|d| norm.starts_with(d));
            if !allowed {
                return Err(format!(
                    "Blocked by local policy: path {} is outside --allow-dir roots",
                    norm.display()
                ));
            }
        }
        if is_write && self.readonly {
            return Err("Blocked by local policy: write denied in READONLY mode".to_string());
        }
        Ok(norm)
    }

    pub fn redact(&self, text: &str) -> String {
        if !self.dlp || text.is_empty() {
            return text.to_string();
        }
        let mut out = text.to_string();
        for s in &self.extra_secrets {
            if !s.is_empty() && out.contains(s) {
                out = out.replace(s, "[REDACTED_SECRET]");
            }
        }
        for (re, repl) in secret_patterns() {
            out = re.replace_all(&out, *repl).into_owned();
        }
        out
    }
}

pub fn normalize_path(p: PathBuf) -> PathBuf {
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
    };
    fs_canonical_or_clean(&abs)
}

fn fs_canonical_or_clean(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in p.components() {
        use std::path::Component;
        match comp {
            Component::Prefix(pref) => stack.push(pref.as_os_str().to_os_string()),
            Component::RootDir => stack.push(comp.as_os_str().to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.len() > 1 {
                    stack.pop();
                }
            }
            Component::Normal(seg) => stack.push(seg.to_os_string()),
        }
    }
    stack.into_iter().collect()
}

fn secret_patterns() -> &'static Vec<(Regex, &'static str)> {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            (Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap(), "[REDACTED_PRIVATE_KEY]"),
            (Regex::new(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b").unwrap(), "[REDACTED_GITHUB_TOKEN]"),
            (Regex::new(r"\bsk-[A-Za-z0-9_-]{24,}\b").unwrap(), "[REDACTED_API_KEY]"),
            (Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(), "[REDACTED_AWS_KEY]"),
            (Regex::new(r"(?i)(Bearer\s+)[a-f0-9]{64}\b").unwrap(), "${1}[REDACTED_TOKEN]"),
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_blocks_protected_dirs() {
        let p = Policy::new(false, true, vec![], vec![PathBuf::from("/tmp/pcc-secret-cfg")])
            .with_secret("super_secret_device_token_123456".to_string());
        assert!(p.check_path(Path::new("/tmp/pcc-secret-cfg/device.json"), false).is_err());
        assert!(p.check_path(Path::new("/tmp/pcc-secret-cfg/index.json"), false).is_ok());
        let cleaned = p.redact("tok=super_secret_device_token_123456 key=AKIAIOSFODNN7EXAMPLE");
        assert!(!cleaned.contains("super_secret_device_token_123456"));
        assert!(!cleaned.contains("AKIAIOSFODNN7EXAMPLE"));
    }
}
