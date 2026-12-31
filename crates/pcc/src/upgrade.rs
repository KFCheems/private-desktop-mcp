use crate::config::{arch_name, platform_name, PKG_VERSION};
use sha2::{Digest, Sha256};
use std::fs;
use std::time::Duration;

const REPO: &str = "KFCheems/private-desktop-mcp";

pub fn cleanup_old_binaries() {
    let Ok(current_exe) = std::env::current_exe() else { return; };
    let Some(parent) = current_exe.parent() else { return; };
    let Ok(rd) = fs::read_dir(parent) else { return; };
    let current_name = current_exe.file_name().and_then(|n| n.to_str()).unwrap_or("");
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == current_name {
            continue;
        }
        let is_stale_old = (name.starts_with("pcc") && name.ends_with(".old"))
            || (name.starts_with(".pcc-upgrade-") && name.ends_with(".tmp"));
        if is_stale_old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub fn expected_asset_name() -> Result<String, String> {
    let os = platform_name();
    let arch = arch_name();
    match (os, arch) {
        ("linux", "x64") => Ok("pcc-linux-x64".to_string()),
        ("linux", "arm64") => Ok("pcc-linux-arm64".to_string()),
        ("darwin", "arm64") => Ok("pcc-darwin-arm64".to_string()),
        ("win32", "x64") => Ok("pcc-windows-x64.exe".to_string()),
        _ => Err(format!("Unsupported platform for prebuilt binary: {}/{}", os, arch)),
    }
}

fn direct_release_urls(tag: Option<&str>, asset_name: &str) -> (String, String, String) {
    match tag {
        Some(t) => (
            t.to_string(),
            format!("https://github.com/{}/releases/download/{}/{}", REPO, t, asset_name),
            format!("https://github.com/{}/releases/download/{}/{}.sha256", REPO, t, asset_name),
        ),
        None => (
            "latest".to_string(),
            format!("https://github.com/{}/releases/latest/download/{}", REPO, asset_name),
            format!("https://github.com/{}/releases/latest/download/{}.sha256", REPO, asset_name),
        ),
    }
}

async fn resolve_release_urls(
    client: &reqwest::Client,
    target_tag: Option<&str>,
    asset_name: &str,
) -> (String, String, Option<String>) {
    // When an explicit tag is given, skip GitHub REST API entirely to avoid anonymous 403 rate limits.
    if let Some(tag) = target_tag {
        let (label, bin, sha) = direct_release_urls(Some(tag), asset_name);
        return (label, bin, Some(sha));
    }

    let api_url = format!("https://api.github.com/repos/{}/releases/latest", REPO);
    eprintln!("🔍 Checking GitHub Releases ({})...", api_url);
    let mut req = client.get(&api_url);
    if let Ok(tok) = std::env::var("GITHUB_TOKEN").or_else(|_| std::env::var("GH_TOKEN")) {
        let t = tok.trim();
        if !t.is_empty() {
            req = req.bearer_auth(t);
        }
    }

    if let Ok(resp) = req.send().await {
        if resp.status().is_success() {
            if let Ok(rel) = resp.json::<serde_json::Value>().await {
                if let (Some(tag), Some(assets)) = (rel["tag_name"].as_str(), rel["assets"].as_array()) {
                    if let Some(bin_url) = assets
                        .iter()
                        .find(|a| a["name"].as_str() == Some(asset_name))
                        .and_then(|a| a["browser_download_url"].as_str())
                    {
                        let sha_name = format!("{}.sha256", asset_name);
                        let sha_url = assets
                            .iter()
                            .find(|a| a["name"].as_str() == Some(sha_name.as_str()))
                            .and_then(|a| a["browser_download_url"].as_str())
                            .map(|s| s.to_string());
                        return (tag.to_string(), bin_url.to_string(), sha_url);
                    }
                }
            }
        } else {
            eprintln!(
                "⚠️ GitHub API returned HTTP {}; falling back to direct release redirect URL.",
                resp.status()
            );
        }
    } else {
        eprintln!("⚠️ GitHub API unreachable; falling back to direct release redirect URL.");
    }

    let (label, bin, sha) = direct_release_urls(None, asset_name);
    (label, bin, Some(sha))
}

pub async fn run_upgrade(target_tag: Option<&str>) -> Result<(), String> {
    let asset_name = expected_asset_name()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(format!("pcc/{}", PKG_VERSION))
        .build()
        .map_err(|e| e.to_string())?;

    let (tag, bin_url, sha_url) = resolve_release_urls(&client, target_tag, &asset_name).await;

    eprintln!("⬇️  Downloading {} ({})...", asset_name, tag);
    let bytes = client
        .get(&bin_url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {}", e))?
        .error_for_status()
        .map_err(|e| format!("Download HTTP error: {}", e))?
        .bytes()
        .await
        .map_err(|e| e.to_string())?;

    let actual_sha = format!("{:x}", Sha256::digest(&bytes));
    if let Some(surl) = sha_url {
        if let Ok(resp) = client.get(&surl).send().await {
            if resp.status().is_success() {
                if let Ok(expected_raw) = resp.text().await {
                    let expected_sha = expected_raw.split_whitespace().next().unwrap_or("").trim();
                    if !expected_sha.is_empty() && !expected_sha.eq_ignore_ascii_case(&actual_sha) {
                        return Err(format!(
                            "SHA-256 mismatch! expected={}, actual={}",
                            expected_sha, actual_sha
                        ));
                    }
                    eprintln!("🔒 SHA-256 verified ({})", &actual_sha[..16]);
                }
            }
        }
    }

    let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let parent = current_exe.parent().ok_or("Cannot determine executable directory")?;
    let tmp_path = parent.join(format!(".pcc-upgrade-{}.tmp", std::process::id()));
    fs::write(&tmp_path, &bytes).map_err(|e| format!("Failed writing temp binary: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        fs::rename(&tmp_path, &current_exe)
            .map_err(|e| format!("Failed replacing {}: {}", current_exe.display(), e))?;
    }

    #[cfg(windows)]
    {
        let stem = current_exe
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("pcc.exe");
        let backup = parent.join(format!("{}.{}.old", stem, std::process::id()));
        let _ = fs::remove_file(&backup);
        fs::rename(&current_exe, &backup)
            .map_err(|e| format!("Failed moving running exe: {}", e))?;
        if let Err(e) = fs::rename(&tmp_path, &current_exe) {
            let _ = fs::rename(&backup, &current_exe);
            return Err(format!("Failed installing new exe: {}", e));
        }
        cleanup_old_binaries();
    }

    eprintln!("✅ Upgraded pcc → {} at {}", tag, current_exe.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_urls_match_expected_format() {
        let (label, bin, sha) = direct_release_urls(Some("v3.2.0"), "pcc-linux-x64");
        assert_eq!(label, "v3.2.0");
        assert!(bin.ends_with("/releases/download/v3.2.0/pcc-linux-x64"));
        assert!(sha.ends_with("/releases/download/v3.2.0/pcc-linux-x64.sha256"));

        let (label2, bin2, sha2) = direct_release_urls(None, "pcc-windows-x64.exe");
        assert_eq!(label2, "latest");
        assert!(bin2.ends_with("/releases/latest/download/pcc-windows-x64.exe"));
        assert!(sha2.ends_with("/releases/latest/download/pcc-windows-x64.exe.sha256"));
    }
}
