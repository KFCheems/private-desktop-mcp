mod bridge;
mod config;
mod doc_reader;
mod e2ee;
mod fuzzy_diff;
#[cfg(feature = "local-hub")]
mod hub;
#[cfg(feature = "local-hub")]
mod hub_ops;
#[cfg(feature = "local-hub")]
mod hub_script;
mod index;
mod instance_lock;
mod p2p;
mod policy;
mod protocol;
mod pty;
mod tools;
mod upgrade;
mod ws_client;

use bridge::LocalBridge;
use clap::{Parser, Subcommand};
use config::{
    config_dir, device_config_path, history_file_path, hostname, load_creds, DEFAULT_RELAY,
    HistoryStore, PKG_VERSION,
};
use index::WorkspaceIndex;
use policy::Policy;
use std::path::PathBuf;
use std::sync::Arc;
use tools::ToolEngine;
use ws_client::{pair_device, run_relay_loop, RelayConfig};

#[derive(Parser, Debug)]
#[command(name = "pcc", version = PKG_VERSION, about = "Pure-Rust Private Desktop MCP Turbo agent")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Cloudflare relay base URL
    #[arg(long, global = true, env = "PCC_RELAY_URL", default_value = DEFAULT_RELAY)]
    relay: String,

    /// Session identifier for concurrent connections
    #[arg(long, global = true, env = "PCC_SESSION_ID")]
    session: Option<String>,

    /// Override device display name
    #[arg(long, global = true)]
    name: Option<String>,

    /// Working directory root
    #[arg(long, global = true, alias = "workspace", env = "PCC_WORKSPACE_DIR")]
    cwd: Option<PathBuf>,

    /// Lock device in read-only mode
    #[arg(long, global = true, env = "PCC_READONLY")]
    readonly: bool,

    /// Disable DLP secret redaction
    #[arg(long, global = true)]
    no_dlp: bool,

    /// Restrict file access to specific directory roots (repeatable)
    #[arg(long = "allow-dir", global = true)]
    allow_dirs: Vec<PathBuf>,

    /// Output structured JSON events
    #[arg(long, global = true)]
    json: bool,

    /// Enable X25519 + AES-256-GCM end-to-end encryption
    #[arg(long, global = true, env = "PCC_E2EE")]
    e2ee: bool,

    /// Allow multiple `pcc up` instances against the same relay URL
    #[arg(long, global = true)]
    allow_multi: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Connect to Cloudflare relay and serve local Turbo tools (default)
    Up,
    /// Pair this device with your Cloudflare relay
    Pair,
    /// Print local config & environment status
    Status,
    /// Run quick local diagnostics (config, ripgrep, PTY)
    Doctor,
    /// Self-update pcc binary from GitHub Releases (with SHA-256 verification)
    Upgrade {
        /// Optional release tag (e.g. v3.0.0); defaults to latest
        #[arg(long)]
        tag: Option<String>,
    },
    /// [LEGACY/DEPRECATED] Optional local Tailnet/LAN MCP Hub (Cloudflare Worker relay is recommended)
    #[cfg(feature = "local-hub")]
    Hub {
        /// Listen address (e.g. 0.0.0.0:8788 or 127.0.0.1:8788)
        #[arg(long, default_value = "0.0.0.0:8788")]
        bind: String,
        /// Optional Bearer token required on /mcp
        #[arg(long, env = "PCC_HUB_TOKEN")]
        token: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    upgrade::cleanup_old_binaries();
    let cli = Cli::parse();
    let cmd = cli.command.unwrap_or(Commands::Up);
    let device_name = cli.name.unwrap_or_else(hostname);

    match cmd {
        Commands::Status => {
            let creds = load_creds();
            let out = serde_json::json!({
                "version": PKG_VERSION,
                "engine": "pcc-rust-v2",
                "configPath": device_config_path().display().to_string(),
                "paired": creds.is_some(),
                "machineId": config::machine_id(),
                "deviceId": creds.as_ref().map(|c| c.device_id.as_str()).unwrap_or(""),
                "relay": creds.as_ref().and_then(|c| c.relay.as_deref()).unwrap_or(&cli.relay),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        Commands::Doctor => {
            let rg_ok = std::process::Command::new("rg").arg("--version").output().is_ok();
            let git_ok = std::process::Command::new("git").arg("--version").output().is_ok();
            let pdftotext_ok = std::process::Command::new("pdftotext").arg("-v").output().is_ok();
            let paired = load_creds().is_some();
            let current_exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            let mut path_hits: Vec<String> = Vec::new();
            let mut legacy_shims: Vec<String> = Vec::new();
            if let Ok(path_var) = std::env::var("PATH") {
                let sep = if cfg!(windows) { ';' } else { ':' };
                let candidates: &[&str] = if cfg!(windows) {
                    &["pcc.exe", "pcc.ps1", "pcc.cmd", "pcc"]
                } else {
                    &["pcc"]
                };
                for dir in path_var.split(sep).filter(|d| !d.trim().is_empty()) {
                    for name in candidates {
                        let p = std::path::Path::new(dir).join(name);
                        if p.is_file() {
                            let ps = p.display().to_string();
                            if !path_hits.contains(&ps) {
                                path_hits.push(ps.clone());
                            }
                            if let Ok(content) = std::fs::read_to_string(&p) {
                                if content.contains("@juexibobi/private-desktop-mcp")
                                    || (content.contains("cli.mjs") && content.contains("node"))
                                {
                                    if !legacy_shims.contains(&ps) {
                                        legacy_shims.push(ps);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            println!(
                "PCC Pure-Rust Doctor v{}\n  Binary:    {}\n  Paired:    {}\n  ripgrep:   {}\n  git:       {}\n  pdftotext: {}\n  POSIX PTY: {}\n  PATH hits: {}",
                PKG_VERSION,
                current_exe,
                if paired { "OK" } else { "NOT PAIRED (run `pcc pair`)" },
                if rg_ok { "OK" } else { "missing (native Rust fallback active)" },
                if git_ok { "OK" } else { "missing" },
                if pdftotext_ok { "OK" } else { "missing (pure-Rust fallback active)" },
                if cfg!(unix) { "native libc FFI" } else { "pipe fallback" },
                if path_hits.is_empty() { "none".to_string() } else { path_hits.len().to_string() }
            );
            for hit in &path_hits {
                println!("    - {}", hit);
            }
            if !legacy_shims.is_empty() {
                println!("  ⚠️ Legacy Node.js v1.x shims detected:");
                for s in &legacy_shims {
                    println!("    - {}", s);
                }
                println!("    Fix: npm uninstall -g @juexibobi/private-desktop-mcp (and update any custom pcc.ps1/pcc.cmd)");
            } else if path_hits.len() > 1 {
                println!("  ⚠️ Multiple `pcc` entries found in PATH; keep one canonical binary directory.");
            }
        }
        Commands::Pair => {
            if let Err(e) = pair_device(&cli.relay, &device_name).await {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Upgrade { tag } => {
            if let Err(e) = upgrade::run_upgrade(tag.as_deref()).await {
                eprintln!("Upgrade failed: {}", e);
                std::process::exit(1);
            }
        }
        #[cfg(feature = "local-hub")]
        Commands::Hub { bind, token } => {
            if let Err(e) = hub::run_local_hub(&bind, token).await {
                eprintln!("Hub failed: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Up => {
            let creds = match load_creds() {
                Some(c) => c,
                None => match pair_device(&cli.relay, &device_name).await {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Pairing failed: {}", e);
                        std::process::exit(1);
                    }
                },
            };

            let relay_url = if cli.relay != DEFAULT_RELAY {
                cli.relay.clone()
            } else {
                creds.relay.clone().unwrap_or_else(|| cli.relay.clone())
            };

            let _instance_lock = if !cli.allow_multi {
                match instance_lock::InstanceLock::acquire(&relay_url) {
                    Ok(lock) => Some(lock),
                    Err(e) => {
                        eprintln!("⚠️ {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                None
            };

            let cwd = cli
                .cwd
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let session_id = cli
                .session
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()[..6].to_string());

            let policy = Policy::new(
                cli.readonly,
                !cli.no_dlp,
                cli.allow_dirs,
                vec![config_dir()],
            )
            .with_secret(creds.token.clone());

            let index = Arc::new(WorkspaceIndex::new(cwd.clone()));
            let idx_clone = index.clone();
            let idx_stats = tokio::task::spawn_blocking(move || idx_clone.build(50_000, 60_000))
                .await
                .unwrap_or_default();
            let watching = index.start_watcher();
            eprintln!(
                "⚡ Workspace indexed in {}ms ({} files, {} symbols, {} trigrams, watcher={})",
                idx_stats.elapsed_ms, idx_stats.files, idx_stats.symbols, idx_stats.trigrams, watching
            );

            let e2ee_kp = if cli.e2ee {
                match e2ee::load_or_create_keypair(&config_dir().join("e2ee-v2.json")) {
                    Ok(kp) => {
                        eprintln!("🔐 E2EE enabled: {}", kp.public_key);
                        Some(kp)
                    }
                    Err(e) => {
                        eprintln!("⚠️ Failed loading E2EE keypair: {}", e);
                        None
                    }
                }
            } else {
                None
            };

            let history = Arc::new(HistoryStore::open(history_file_path()));
            let engine = Arc::new(ToolEngine::new(cwd, policy, index, history));
            let bridge = Arc::new(LocalBridge::new(engine, cli.json, e2ee_kp));

            let relay_cfg = RelayConfig {
                relay_url,
                session_id,
                device_name,
                readonly: cli.readonly,
                json_mode: cli.json,
            };

            if let Err(e) = run_relay_loop(creds, relay_cfg, bridge).await {
                eprintln!("Fatal relay error: {}", e);
                std::process::exit(1);
            }
        }
    }
}
