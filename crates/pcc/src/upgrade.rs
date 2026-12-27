use crate::config::{arch_name, platform_name, PKG_VERSION};
use sha2::{Digest, Sha256};
use std::fs;
use std::time::Duration;

const REPO: &str = "KFCheems/private-desktop-mcp";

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

pub async fn run_upgrade(target_tag: Option<&str>) -> Result<(), String> {
    let asset_name = expected_asset_name()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(format!("pcc/{}", PKG_VERSION))
        .build()
        .map_err(|e| e.to_string())?;

    let api_url = match target_tag {
        Some(tag) => format!("https://api.github.com/repos/{}/releases/tags/{}", REPO, tag),
        None => format!("https://api.github.com/repos/{}/releases/latest", REPO),
    };

    eprintln!("🔍 Checking GitHub Releases ({})...", api_url);
    let rel: serde_json::Value = client
        .get(&api_url)
        .send()
        .await
        .map_err(|e| format!("Failed querying GitHub Releases: {}", e))?
        .error_for_status()
        .map_err(|e| format!("GitHub Releases HTTP error: {}", e))?
        .json()
        .await
        .map_err(|e| e.to_string())?;

    let tag = rel["tag_name"].as_str().unwrap_or("unknown");
    let assets = rel["assets"].as_array().ok_or("No assets found in release")?;

    let bin_url = assets
        .iter()
        .find(|a| a["name"].as_str() == Some(asset_name.as_str()))
        .and_then(|a| a["browser_download_url"].as_str())
        .ok_or_else(|| format!("Asset '{}' not found in release {}", asset_name, tag))?;

    let sha_name = format!("{}.sha256", asset_name);
    let sha_url = assets
        .iter()
        .find(|a| a["name"].as_str() == Some(sha_name.as_str()))
        .and_then(|a| a["browser_download_url"].as_str());

    eprintln!("⬇️  Downloading {} ({})...", asset_name, tag);
    let bytes = client
        .get(bin_url)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .bytes()
        .await
        .map_err(|e| e.to_string())?;

    let actual_sha = format!("{:x}", Sha256::digest(&bytes));
    if let Some(surl) = sha_url {
        let expected_raw = client
            .get(surl)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .text()
            .await
            .map_err(|e| e.to_string())?;
        let expected_sha = expected_raw.split_whitespace().next().unwrap_or("").trim();
        if !expected_sha.is_empty() && !expected_sha.eq_ignore_ascii_case(&actual_sha) {
            return Err(format!(
                "SHA-256 mismatch! expected={}, actual={}",
                expected_sha, actual_sha
            ));
        }
        eprintln!("🔒 SHA-256 verified ({})", &actual_sha[..16]);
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
        let backup = current_exe.with_extension("exe.old");
        let _ = fs::remove_file(&backup);
        fs::rename(&current_exe, &backup)
            .map_err(|e| format!("Failed moving running exe: {}", e))?;
        fs::rename(&tmp_path, &current_exe)
            .map_err(|e| format!("Failed installing new exe: {}", e))?;
    }

    eprintln!("✅ Upgraded pcc → {} at {}", tag, current_exe.display());
    Ok(())
}
