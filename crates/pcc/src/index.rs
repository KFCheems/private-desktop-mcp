use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Instant;

const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", ".next", ".nuxt", ".venv", "venv", "__pycache__", "target", ".cache",
    "dist", "build", "vendor", "coverage", ".turbo", ".gradle", ".idea",
];

const HOME_NOISE_DIRS: &[&str] = &[
    "google-cloud-sdk", "Android", "android-sdk", "Library", "Downloads", "Pictures", "Music",
    "Videos", "Movies", "Applications", "snap", "flatpak", "go", "VirtualBox VMs", "Parallels",
    "Dropbox", "OneDrive", "iCloud", "Steam", "Backups",
];

const CODE_EXTS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "rs", "py", "go", "java", "kt", "c", "h", "cpp", "hpp",
    "cs", "rb", "php", "swift", "sh", "bash", "zsh", "sql", "json", "toml", "yaml", "yml", "md",
];

#[derive(Debug, Clone, Serialize)]
pub struct IndexedFile {
    pub path: String,
    pub rel: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexedSymbol {
    pub name: String,
    pub kind: String,
    pub path: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default)]
pub struct IndexStats {
    pub files: usize,
    pub symbols: usize,
    pub truncated: bool,
    pub elapsed_ms: u64,
}

pub struct WorkspaceIndex {
    root: PathBuf,
    files: RwLock<Vec<IndexedFile>>,
    symbols: RwLock<Vec<IndexedSymbol>>,
    stats: RwLock<IndexStats>,
}

impl WorkspaceIndex {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            files: RwLock::new(Vec::new()),
            symbols: RwLock::new(Vec::new()),
            stats: RwLock::new(IndexStats::default()),
        }
    }

    #[allow(dead_code)]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn build(&self, max_files: usize, max_symbols: usize) -> IndexStats {
        let t0 = Instant::now();
        let is_home = self.root == crate::config::home_dir();
        let mut files = Vec::new();
        let mut symbols = Vec::new();
        let mut truncated = false;
        let mut stack = vec![(self.root.clone(), 0usize)];

        while let Some((dir, depth)) = stack.pop() {
            if depth > 12 || files.len() >= max_files {
                if files.len() >= max_files {
                    truncated = true;
                }
                continue;
            }
            let Ok(rd) = fs::read_dir(&dir) else { continue; };
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') && name != ".github" {
                    continue;
                }
                let p = entry.path();
                let Ok(ft) = entry.file_type() else { continue; };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if SKIP_DIRS.contains(&name.as_str()) {
                        continue;
                    }
                    if is_home && depth == 0 && HOME_NOISE_DIRS.contains(&name.as_str()) {
                        continue;
                    }
                    stack.push((p, depth + 1));
                } else if ft.is_file() {
                    if files.len() >= max_files {
                        truncated = true;
                        break;
                    }
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    let rel = p
                        .strip_prefix(&self.root)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .to_string();
                    if symbols.len() < max_symbols && size <= 256 * 1024 && is_code_ext(&p) {
                        extract_symbols(&p, &mut symbols, max_symbols);
                    }
                    files.push(IndexedFile {
                        path: p.to_string_lossy().to_string(),
                        rel,
                        size,
                    });
                }
            }
        }

        let stats = IndexStats {
            files: files.len(),
            symbols: symbols.len(),
            truncated,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        };
        if let Ok(mut g) = self.files.write() {
            *g = files;
        }
        if let Ok(mut g) = self.symbols.write() {
            *g = symbols;
        }
        if let Ok(mut g) = self.stats.write() {
            *g = stats.clone();
        }
        stats
    }

    pub fn stats(&self) -> IndexStats {
        self.stats.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn locate(&self, query: &str, limit: usize) -> Vec<IndexedFile> {
        let q = query.to_ascii_lowercase();
        let Ok(guard) = self.files.read() else { return Vec::new(); };
        let mut scored: Vec<(i32, &IndexedFile)> = guard
            .iter()
            .filter_map(|f| {
                let rel_l = f.rel.to_ascii_lowercase();
                if q.is_empty() {
                    return Some((0, f));
                }
                let base = Path::new(&rel_l)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if base == q {
                    Some((1000, f))
                } else if base.contains(&q) {
                    Some((500 - base.len() as i32, f))
                } else if rel_l.contains(&q) {
                    Some((200 - rel_l.len() as i32, f))
                } else {
                    None
                }
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        scored.into_iter().take(limit).map(|(_, f)| f.clone()).collect()
    }

    pub fn find_symbols(&self, query: &str, limit: usize) -> Vec<IndexedSymbol> {
        let q = query.to_ascii_lowercase();
        let Ok(guard) = self.symbols.read() else { return Vec::new(); };
        let mut scored: Vec<(i32, &IndexedSymbol)> = guard
            .iter()
            .filter_map(|s| {
                let n = s.name.to_ascii_lowercase();
                if n == q {
                    Some((1000, s))
                } else if n.starts_with(&q) {
                    Some((500 - n.len() as i32, s))
                } else if n.contains(&q) {
                    Some((200 - n.len() as i32, s))
                } else {
                    None
                }
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        scored.into_iter().take(limit).map(|(_, s)| s.clone()).collect()
    }
}

fn is_code_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .map(|e| CODE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn extract_symbols(path: &Path, out: &mut Vec<IndexedSymbol>, cap: usize) {
    let Ok(content) = fs::read_to_string(path) else { return; };
    let path_str = path.to_string_lossy().to_string();
    for (idx, line) in content.lines().enumerate() {
        if out.len() >= cap {
            break;
        }
        let t = line.trim();
        let prefixes: &[(&str, &str)] = &[
            ("pub async fn ", "fn"),
            ("pub fn ", "fn"),
            ("async fn ", "fn"),
            ("fn ", "fn"),
            ("pub struct ", "struct"),
            ("struct ", "struct"),
            ("pub enum ", "enum"),
            ("enum ", "enum"),
            ("pub trait ", "trait"),
            ("trait ", "trait"),
            ("export async function ", "function"),
            ("export function ", "function"),
            ("async function ", "function"),
            ("function ", "function"),
            ("export class ", "class"),
            ("class ", "class"),
            ("def ", "def"),
        ];
        for &(pref, kind) in prefixes {
            if let Some(rest) = t.strip_prefix(pref) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if name.len() >= 2 {
                    out.push(IndexedSymbol {
                        name,
                        kind: kind.to_string(),
                        path: path_str.clone(),
                        line: idx + 1,
                    });
                }
                break;
            }
        }
    }
}
