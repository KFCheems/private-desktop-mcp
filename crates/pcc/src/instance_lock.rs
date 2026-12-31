use crate::config::config_dir;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

/// Cross-platform single-instance lock keyed by normalized relay URL.
/// Prevents duplicate `pcc up` processes from piling up on the same relay.
pub struct InstanceLock {
    path: PathBuf,
}

impl InstanceLock {
    pub fn acquire(relay_url: &str) -> Result<Self, String> {
        let dir = config_dir();
        let _ = fs::create_dir_all(&dir);
        let key = relay_lock_key(relay_url);
        let path = dir.join(format!("pcc-up-{}.lock", key));
        Self::acquire_at(path, relay_url)
    }

    pub fn acquire_at(path: PathBuf, relay_url: &str) -> Result<Self, String> {
        if let Ok(existing) = fs::read_to_string(&path) {
            if let Ok(pid) = existing.trim().parse::<u32>() {
                if pid != std::process::id() && is_pid_alive(pid) {
                    return Err(format!(
                        "Another `pcc up` instance (PID {}) is already connected to {}. Stop it first or pass --allow-multi to override.",
                        pid, relay_url
                    ));
                }
            }
        }
        let pid_str = std::process::id().to_string();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&path, &pid_str)
            .map_err(|e| format!("Failed creating instance lock {}: {}", path.display(), e))?;
        Ok(Self { path })
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if let Ok(existing) = fs::read_to_string(&self.path) {
            if existing.trim() == std::process::id().to_string() {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

pub fn relay_lock_key(relay_url: &str) -> String {
    let normalized = relay_url.trim().trim_end_matches('/').to_lowercase();
    let digest = format!("{:x}", Sha256::digest(normalized.as_bytes()));
    digest[..12].to_string()
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // kill(pid, 0) returns 0 if process exists and we can signal it, or -1 with EPERM if owned by another user.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM))
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
}

#[cfg(not(any(unix, windows)))]
fn is_pid_alive(_pid: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_key_normalizes_trailing_slash_and_case() {
        assert_eq!(
            relay_lock_key("HTTPS://Example.COM/"),
            relay_lock_key("https://example.com")
        );
    }

    #[test]
    fn acquire_and_drop_lock_cleanly() {
        let path = std::env::temp_dir().join(format!("pcc-lock-test-{}.lock", std::process::id()));
        let _ = fs::remove_file(&path);
        {
            let _lock = InstanceLock::acquire_at(path.clone(), "https://example.com").unwrap();
            assert!(path.exists());
            assert_eq!(
                fs::read_to_string(&path).unwrap().trim(),
                std::process::id().to_string()
            );
        }
        assert!(!path.exists());
    }

    #[test]
    fn detects_stale_pid_and_overwrites() {
        let path = std::env::temp_dir().join(format!("pcc-lock-stale-{}.lock", std::process::id()));
        let _ = fs::write(&path, "99999999");
        let lock = InstanceLock::acquire_at(path.clone(), "https://example.com");
        assert!(lock.is_ok());
        drop(lock);
        assert!(!path.exists());
    }
}
