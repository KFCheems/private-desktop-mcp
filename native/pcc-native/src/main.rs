use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", ".next", ".nuxt", ".venv", "venv", "__pycache__", "target", ".cache",
    "dist", "build", "vendor", "coverage", ".turbo", ".gradle", ".idea",
];

const HOME_NOISE_DIRS: &[&str] = &[
    "google-cloud-sdk", "Android", "android-sdk", "Library", "Downloads", "Pictures", "Music",
    "Videos", "Movies", "Applications", "snap", "flatpak", "go", "VirtualBox VMs", "Parallels",
    "Dropbox", "OneDrive", "iCloud", "anaconda3", "miniconda3", "miniconda", "mambaforge", "sdk",
    "Steam", "Backups", "Nutstore Files", "ObsidianVault", "Public", "Templates",
    "文档", "下载", "图片", "视频", "音乐",
];

const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "pdf", "zip", "gz", "tar", "7z", "rar",
    "exe", "dll", "so", "dylib", "wasm", "bin", "mp3", "mp4", "mov", "avi", "woff", "woff2",
    "ttf", "xlsx", "xls", "docx", "pptx", "sqlite", "db",
];

const CODE_EXTS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "rs", "py", "go", "java", "kt", "c", "h", "cpp", "hpp",
    "cs", "rb", "php", "swift", "sh", "bash", "zsh", "sql", "json", "toml", "yaml", "yml", "md",
];

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn is_binary_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| BINARY_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn is_code_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| CODE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

struct IgnoreRule {
    pattern: String,
    dir_only: bool,
    has_slash: bool,
}

fn load_ignore_rules(root: &Path) -> Vec<IgnoreRule> {
    let mut rules = Vec::new();
    for fname in &[".pccignore", ".gitignore"] {
        let Ok(content) = fs::read_to_string(root.join(fname)) else { continue; };
        for raw in content.lines() {
            let mut line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            let dir_only = line.ends_with('/');
            if dir_only {
                line = line.trim_end_matches('/');
            }
            line = line.trim_start_matches("./").trim_start_matches('/');
            if line.is_empty() {
                continue;
            }
            let has_slash = line.contains('/');
            rules.push(IgnoreRule {
                pattern: line.to_string(),
                dir_only,
                has_slash,
            });
        }
    }
    rules
}

fn is_ignored(name: &str, rel: &str, is_dir: bool, rules: &[IgnoreRule]) -> bool {
    for r in rules {
        if r.dir_only && !is_dir {
            continue;
        }
        if r.has_slash {
            if glob_match(&r.pattern, rel) {
                return true;
            }
        } else if glob_match(&r.pattern, name) || glob_match(&r.pattern, rel) {
            return true;
        }
    }
    false
}

fn is_home_dir(root: &Path) -> bool {
    let home_str = env::var("HOME").or_else(|_| env::var("USERPROFILE")).unwrap_or_default();
    if home_str.is_empty() {
        return false;
    }
    let home = PathBuf::from(home_str);
    match (fs::canonicalize(root), fs::canonicalize(&home)) {
        (Ok(a), Ok(b)) => a == b,
        _ => root == home,
    }
}

fn collect_files(root: &Path, max_files: usize, include_hidden: bool) -> (Vec<(String, u64)>, bool) {
    let mut files = Vec::new();
    let mut truncated = false;
    let rules = load_ignore_rules(root);
    let skip_home_noise = is_home_dir(root);
    let mut stack = vec![(root.to_path_buf(), String::new(), true)];

    while let Some((dir, rel_prefix, is_top)) = stack.pop() {
        if files.len() >= max_files {
            truncated = true;
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut subdirs = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let full = entry.path();
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel_prefix, name)
            };
            if ft.is_dir() {
                if SKIP_DIRS.contains(&name.as_str())
                    || (skip_home_noise && is_top && HOME_NOISE_DIRS.contains(&name.as_str()))
                    || is_ignored(&name, &rel, true, &rules)
                {
                    continue;
                }
                subdirs.push((full, rel, false));
            } else if ft.is_file() {
                if is_ignored(&name, &rel, false, &rules) {
                    continue;
                }
                if files.len() >= max_files {
                    truncated = true;
                    break;
                }
                let size = if is_code_ext(Path::new(&name)) {
                    entry.metadata().map(|m| m.len()).unwrap_or(0)
                } else {
                    0
                };
                files.push((rel, size));
            }
        }
        subdirs.reverse();
        stack.extend(subdirs);
    }
    (files, truncated)
}

#[derive(Clone)]
struct SymbolHit {
    file: String,
    line: usize,
    kind: &'static str,
    name: String,
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn extract_ident(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_' || bytes[0] == b'$') {
        return None;
    }
    let mut end = 1;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    Some(&trimmed[..end])
}

fn extract_symbols_from_line(line: &str) -> Option<(&'static str, &str)> {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with("//") || t.starts_with('#') || t.starts_with('*') {
        return None;
    }
    // Strip common visibility/export prefixes
    let mut rest = t;
    for prefix in &[
        "export default ", "export ", "pub(crate) ", "pub(super) ", "pub ", "async ", "unsafe ", "default ",
    ] {
        if let Some(next) = rest.strip_prefix(prefix) {
            rest = next.trim_start();
        }
    }
    // Second pass for `export async function` / `pub async fn`
    for prefix in &["async ", "unsafe ", "const "] {
        if let Some(next) = rest.strip_prefix(prefix) {
            if *prefix == "const " && (next.contains("=>") || next.contains("function(") || next.contains("= {") || next.contains("= [") || next.contains("= new ")) {
                if let Some(id) = extract_ident(next) {
                    return Some(("const", id));
                }
            }
            if *prefix != "const " {
                rest = next.trim_start();
            }
        }
    }

    let patterns: &[(&str, &'static str)] = &[
        ("function ", "function"),
        ("class ", "class"),
        ("interface ", "interface"),
        ("type ", "type"),
        ("enum ", "enum"),
        ("fn ", "fn"),
        ("struct ", "struct"),
        ("trait ", "trait"),
        ("impl ", "impl"),
        ("def ", "def"),
        ("func ", "func"),
    ];
    for (kw, kind) in patterns {
        if let Some(after) = rest.strip_prefix(kw) {
            let candidate = after.trim_start();
            // Go receiver: func (r *Recv) Name(...)
            let target = if *kw == "func " && candidate.starts_with('(') {
                candidate.find(')').map(|idx| candidate[idx + 1..].trim_start()).unwrap_or(candidate)
            } else if *kw == "impl " && candidate.starts_with('<') {
                candidate.find('>').map(|idx| candidate[idx + 1..].trim_start()).unwrap_or(candidate)
            } else {
                candidate
            };
            if let Some(id) = extract_ident(target) {
                return Some((kind, id));
            }
        }
    }
    None
}

fn cmd_index(root: &Path, max_files: usize, max_symbols: usize) -> String {
    let t0 = Instant::now();
    let (files, files_truncated) = collect_files(root, max_files, false);
    let code_files: Vec<String> = files
        .iter()
        .filter(|(rel, size)| *size <= 512 * 1024 && is_code_ext(Path::new(rel)))
        .map(|(rel, _)| rel.clone())
        .collect();

    let workers = thread::available_parallelism().map(|n| n.get().min(8)).unwrap_or(4);
    let root_buf = root.to_path_buf();
    let symbols_acc: Arc<Mutex<Vec<SymbolHit>>> = Arc::new(Mutex::new(Vec::new()));
    let symbols_truncated = Arc::new(AtomicBool::new(false));

    if !code_files.is_empty() {
        let chunk_size = (code_files.len() + workers - 1) / workers;
        thread::scope(|s| {
            for chunk in code_files.chunks(chunk_size.max(1)) {
                let root_ref = &root_buf;
                let acc = Arc::clone(&symbols_acc);
                let sym_trunc = Arc::clone(&symbols_truncated);
                s.spawn(move || {
                    let mut local = Vec::new();
                    for rel in chunk {
                        if sym_trunc.load(Ordering::Relaxed) {
                            break;
                        }
                        let full = root_ref.join(rel);
                        let Ok(bytes) = fs::read(&full) else { continue; };
                        if bytes.iter().take(2048).any(|&b| b == 0) {
                            continue;
                        }
                        let Ok(text) = std::str::from_utf8(&bytes) else { continue; };
                        for (idx, line) in text.lines().enumerate() {
                            if let Some((kind, name)) = extract_symbols_from_line(line) {
                                local.push(SymbolHit {
                                    file: rel.clone(),
                                    line: idx + 1,
                                    kind,
                                    name: name.to_string(),
                                });
                            }
                        }
                    }
                    if let Ok(mut guard) = acc.lock() {
                        if guard.len() + local.len() > max_symbols {
                            sym_trunc.store(true, Ordering::Relaxed);
                        }
                        if guard.len() < max_symbols {
                            let remain = max_symbols - guard.len();
                            guard.extend(local.into_iter().take(remain));
                        }
                    }
                });
            }
        });
    }

    let symbols = symbols_acc.lock().map(|g| g.clone()).unwrap_or_default();
    let sym_truncated = symbols_truncated.load(Ordering::Relaxed);
    let truncated = files_truncated || sym_truncated;
    let elapsed_us = t0.elapsed().as_micros();

    let mut out = String::with_capacity(files.len() * 32 + symbols.len() * 64 + 192);
    out.push_str("{\"ok\":true,\"engine\":\"rust-native\",\"elapsedUs\":");
    out.push_str(&elapsed_us.to_string());
    out.push_str(",\"truncated\":");
    out.push_str(if truncated { "true" } else { "false" });
    out.push_str(",\"filesTruncated\":");
    out.push_str(if files_truncated { "true" } else { "false" });
    out.push_str(",\"symbolsTruncated\":");
    out.push_str(if sym_truncated { "true" } else { "false" });
    out.push_str(",\"files\":[");
    for (i, (rel, size)) in files.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str("{\"path\":\"");
        out.push_str(&json_escape(rel));
        out.push_str("\",\"size\":");
        out.push_str(&size.to_string());
        out.push('}');
    }
    out.push_str("],\"symbols\":[");
    for (i, sym) in symbols.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str("{\"name\":\"");
        out.push_str(&json_escape(&sym.name));
        out.push_str("\",\"kind\":\"");
        out.push_str(sym.kind);
        out.push_str("\",\"file\":\"");
        out.push_str(&json_escape(&sym.file));
        out.push_str("\",\"line\":");
        out.push_str(&sym.line.to_string());
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn cmd_search(root: &Path, query: &str, case_sensitive: bool, max_results: usize) -> String {
    let t0 = Instant::now();
    let (files, _) = collect_files(root, 12000, false);
    let needle = if case_sensitive { query.to_string() } else { query.to_ascii_lowercase() };
    let scan_files: Vec<String> = files
        .into_iter()
        .filter(|(rel, size)| *size <= 2 * 1024 * 1024 && !is_binary_ext(Path::new(rel)))
        .map(|(rel, _)| rel)
        .collect();

    let workers = thread::available_parallelism().map(|n| n.get().min(8)).unwrap_or(4);
    let root_buf = root.to_path_buf();
    let matches_acc: Arc<Mutex<Vec<(String, usize, usize, String)>>> = Arc::new(Mutex::new(Vec::new()));

    if !scan_files.is_empty() && !needle.is_empty() {
        let chunk_size = (scan_files.len() + workers - 1) / workers;
        thread::scope(|s| {
            for chunk in scan_files.chunks(chunk_size.max(1)) {
                let root_ref = &root_buf;
                let acc = Arc::clone(&matches_acc);
                let needle_ref = &needle;
                s.spawn(move || {
                    let mut local = Vec::new();
                    for rel in chunk {
                        if let Ok(g) = acc.lock() {
                            if g.len() >= max_results { return; }
                        }
                        let full = root_ref.join(rel);
                        let Ok(bytes) = fs::read(&full) else { continue; };
                        if bytes.iter().take(4096).any(|&b| b == 0) { continue; }
                        let Ok(text) = std::str::from_utf8(&bytes) else { continue; };
                        for (idx, line) in text.lines().enumerate() {
                            let pos = if case_sensitive {
                                line.find(needle_ref.as_str())
                            } else {
                                line.to_ascii_lowercase().find(needle_ref.as_str())
                            };
                            if let Some(col) = pos {
                                let preview: String = line.chars().take(400).collect();
                                local.push((full.to_string_lossy().to_string(), idx + 1, col + 1, preview));
                                if local.len() >= max_results { break; }
                            }
                        }
                    }
                    if let Ok(mut g) = acc.lock() {
                        if g.len() < max_results {
                            let remain = max_results - g.len();
                            g.extend(local.into_iter().take(remain));
                        }
                    }
                });
            }
        });
    }

    let hits = matches_acc.lock().map(|g| g.clone()).unwrap_or_default();
    let truncated = hits.len() >= max_results;
    let elapsed_us = t0.elapsed().as_micros();

    let mut out = String::with_capacity(hits.len() * 96 + 128);
    out.push_str("{\"ok\":true,\"engine\":\"rust-native\",\"elapsedUs\":");
    out.push_str(&elapsed_us.to_string());
    out.push_str(",\"truncated\":");
    out.push_str(if truncated { "true" } else { "false" });
    out.push_str(",\"matches\":[");
    for (i, (file, line, col, text)) in hits.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str("{\"file\":\"");
        out.push_str(&json_escape(file));
        out.push_str("\",\"line\":");
        out.push_str(&line.to_string());
        out.push_str(",\"col\":");
        out.push_str(&col.to_string());
        out.push_str(",\"text\":\"");
        out.push_str(&json_escape(text));
        out.push_str("\"}");
    }
    out.push_str("]}");
    out
}

const VERSION_JSON: &str = concat!("{\"ok\":true,\"name\":\"pcc-native\",\"version\":\"", env!("CARGO_PKG_VERSION"), "\"}");

fn dispatch_args(args: &[String]) -> String {
    if args.is_empty() {
        return VERSION_JSON.to_string();
    }
    match args[0].as_str() {
        "version" | "--version" | "-v" => VERSION_JSON.to_string(),
        "index" => {
            let root = args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
            let max_files = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(20000);
            let max_symbols = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(20000);
            cmd_index(&root, max_files, max_symbols)
        }
        "search" => {
            let root = args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
            let query = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let case_sensitive = args.get(3).map(|s| s == "1" || s == "true").unwrap_or(false);
            let max_results = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(100);
            cmd_search(&root, query, case_sensitive, max_results)
        }
        _ => format!("{{\"ok\":false,\"error\":\"Unknown command: {}\"}}", json_escape(&args[0])),
    }
}

fn run_stdio_worker() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<String> = trimmed.split('\t').map(|s| s.to_string()).collect();
        let resp = dispatch_args(&parts);
        let _ = writeln!(out, "{}", resp);
        let _ = out.flush();
    }
}

#[cfg(unix)]
mod pty_unix {
    use std::ffi::{CStr, CString};
    use std::io::{self, Read, Write};
    use std::os::raw::{c_char, c_int, c_ulong, c_ushort, c_void};
    use std::thread;

    #[repr(C)]
    struct Winsize {
        ws_row: c_ushort,
        ws_col: c_ushort,
        ws_xpixel: c_ushort,
        ws_ypixel: c_ushort,
    }

    #[cfg(target_os = "linux")]
    const TIOCSCTTY: c_ulong = 0x540E;
    #[cfg(target_os = "linux")]
    const TIOCSWINSZ: c_ulong = 0x5414;
    #[cfg(target_os = "linux")]
    const O_RDWR: c_int = 2;
    #[cfg(target_os = "linux")]
    const O_NOCTTY: c_int = 0x100;

    #[cfg(target_os = "macos")]
    const TIOCSCTTY: c_ulong = 0x20007461;
    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: c_ulong = 0x80087467;
    #[cfg(target_os = "macos")]
    const O_RDWR: c_int = 2;
    #[cfg(target_os = "macos")]
    const O_NOCTTY: c_int = 0x20000;

    unsafe extern "C" {
        fn posix_openpt(flags: c_int) -> c_int;
        fn grantpt(fd: c_int) -> c_int;
        fn unlockpt(fd: c_int) -> c_int;
        fn ptsname(fd: c_int) -> *const c_char;
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
        fn fork() -> c_int;
        fn setsid() -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn _exit(status: c_int) -> !;
    }

    pub fn run_pty(cols: u16, rows: u16, cmd: &[String]) -> i32 {
        if cmd.is_empty() {
            eprintln!("pcc-native pty: missing command");
            return 2;
        }
        unsafe {
            let master = posix_openpt(O_RDWR | O_NOCTTY);
            if master < 0 || grantpt(master) != 0 || unlockpt(master) != 0 {
                eprintln!("pcc-native pty: failed to allocate master PTY");
                if master >= 0 { close(master); }
                return 1;
            }
            let slave_ptr = ptsname(master);
            if slave_ptr.is_null() {
                eprintln!("pcc-native pty: ptsname failed");
                close(master);
                return 1;
            }
            let slave_path = CStr::from_ptr(slave_ptr).to_owned();
            let ws = Winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
            let _ = ioctl(master, TIOCSWINSZ, &ws as *const Winsize);

            let pid = fork();
            if pid < 0 {
                close(master);
                eprintln!("pcc-native pty: fork failed");
                return 1;
            }
            if pid == 0 {
                close(master);
                setsid();
                let slave = open(slave_path.as_ptr(), O_RDWR);
                if slave < 0 {
                    _exit(126);
                }
                let _ = ioctl(slave, TIOCSCTTY, 0 as c_int);
                let _ = ioctl(slave, TIOCSWINSZ, &ws as *const Winsize);
                dup2(slave, 0);
                dup2(slave, 1);
                dup2(slave, 2);
                if slave > 2 {
                    close(slave);
                }
                let c_args: Vec<CString> = cmd
                    .iter()
                    .map(|s| CString::new(s.as_str()).unwrap_or_else(|_| CString::new("").unwrap()))
                    .collect();
                let mut ptrs: Vec<*const c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
                ptrs.push(std::ptr::null());
                execvp(ptrs[0], ptrs.as_ptr());
                _exit(127);
            }

            // Parent: forward stdin -> master PTY in background thread
            thread::spawn(move || {
                let mut stdin = io::stdin();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stdin.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let mut off = 0;
                    while off < n {
                        let w = write(master, buf[off..n].as_ptr() as *const c_void, n - off);
                        if w <= 0 {
                            return;
                        }
                        off += w as usize;
                    }
                }
            });

            // Forward master PTY -> stdout immediately
            let mut stdout = io::stdout();
            let mut out_buf = [0u8; 8192];
            loop {
                let n = read(master, out_buf.as_mut_ptr() as *mut c_void, out_buf.len());
                if n <= 0 {
                    break;
                }
                let _ = stdout.write_all(&out_buf[..n as usize]);
                let _ = stdout.flush();
            }
            close(master);

            let mut status: c_int = 0;
            waitpid(pid, &mut status as *mut c_int, 0);
            if (status & 0x7f) == 0 {
                (status >> 8) & 0xff
            } else {
                128 + (status & 0x7f)
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("pty") {
        #[cfg(unix)]
        {
            let cols = args.get(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(120).clamp(20, 400);
            let rows = args.get(2).and_then(|s| s.parse::<u16>().ok()).unwrap_or(36).clamp(5, 200);
            let cmd = if args.len() > 3 { &args[3..] } else { &[] };
            std::process::exit(pty_unix::run_pty(cols, rows, cmd));
        }
        #[cfg(not(unix))]
        {
            eprintln!("pcc-native pty is only supported on Unix platforms");
            std::process::exit(1);
        }
    }
    if args.first().map(|s| s.as_str()) == Some("--stdio") {
        run_stdio_worker();
        return;
    }
    println!("{}", dispatch_args(&args));
}
