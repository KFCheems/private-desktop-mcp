use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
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
    pub trigrams: usize,
    pub truncated: bool,
    pub watching: bool,
    pub elapsed_ms: u64,
}

#[derive(Default)]
struct TrigramStore {
    /// file_id -> absolute path
    paths: Vec<String>,
    /// path -> file_id
    path_to_id: HashMap<String, u32>,
    /// 3-byte lowercase trigram -> sorted deduplicated file_ids
    postings: HashMap<[u8; 3], Vec<u32>>,
}

impl TrigramStore {
    fn index_file(&mut self, path: &str, content: &str) {
        let fid = if let Some(&existing) = self.path_to_id.get(path) {
            existing
        } else {
            let id = self.paths.len() as u32;
            self.paths.push(path.to_string());
            self.path_to_id.insert(path.to_string(), id);
            id
        };
        let lower = content.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        if bytes.len() < 3 {
            return;
        }
        let mut seen: HashSet<[u8; 3]> = HashSet::with_capacity(bytes.len().min(4096));
        for w in bytes.windows(3) {
            let tri = [w[0], w[1], w[2]];
            if seen.insert(tri) {
                let list = self.postings.entry(tri).or_default();
                if list.last().copied() != Some(fid) {
                    list.push(fid);
                }
            }
        }
    }

    fn candidate_paths(&self, query_lower: &str) -> Option<Vec<String>> {
        let bytes = query_lower.as_bytes();
        if bytes.len() < 3 || self.postings.is_empty() {
            return None;
        }
        let mut lists: Vec<&Vec<u32>> = Vec::new();
        for w in bytes.windows(3) {
            let tri = [w[0], w[1], w[2]];
            match self.postings.get(&tri) {
                Some(list) => lists.push(list),
                None => return Some(Vec::new()),
            }
        }
        lists.sort_by_key(|l| l.len());
        let mut acc: Vec<u32> = lists[0].clone();
        for next in &lists[1..] {
            let next_set: HashSet<u32> = next.iter().copied().collect();
            acc.retain(|id| next_set.contains(id));
            if acc.is_empty() {
                break;
            }
        }
        Some(
            acc.into_iter()
                .filter_map(|id| self.paths.get(id as usize).cloned())
                .collect(),
        )
    }
}

pub struct WorkspaceIndex {
    root: PathBuf,
    files: RwLock<Vec<IndexedFile>>,
    symbols: RwLock<Vec<IndexedSymbol>>,
    trigrams: RwLock<TrigramStore>,
    stats: RwLock<IndexStats>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl WorkspaceIndex {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            files: RwLock::new(Vec::new()),
            symbols: RwLock::new(Vec::new()),
            trigrams: RwLock::new(TrigramStore::default()),
            stats: RwLock::new(IndexStats::default()),
            watcher: Mutex::new(None),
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
        let mut trigram_store = TrigramStore::default();
        let mut truncated = false;
        let mut stack = vec![(self.root.clone(), 0usize)];

        while let Some((dir, depth)) = stack.pop() {
            if depth > 14 || files.len() >= max_files {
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
                    let path_str = p.to_string_lossy().to_string();
                    let rel = p
                        .strip_prefix(&self.root)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .to_string();
                    if size <= 256 * 1024 && is_code_ext(&p) {
                        if let Ok(content) = fs::read_to_string(&p) {
                            if symbols.len() < max_symbols {
                                extract_symbols_from_str(&path_str, &content, &mut symbols, max_symbols);
                            }
                            if trigram_store.paths.len() < 15_000 {
                                trigram_store.index_file(&path_str, &content);
                            }
                        }
                    }
                    files.push(IndexedFile {
                        path: path_str,
                        rel,
                        size,
                    });
                }
            }
        }

        let trigram_count = trigram_store.postings.len();
        let watching = self.watcher.lock().map(|g| g.is_some()).unwrap_or(false);
        let stats = IndexStats {
            files: files.len(),
            symbols: symbols.len(),
            trigrams: trigram_count,
            truncated,
            watching,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        };
        if let Ok(mut g) = self.files.write() {
            *g = files;
        }
        if let Ok(mut g) = self.symbols.write() {
            *g = symbols;
        }
        if let Ok(mut g) = self.trigrams.write() {
            *g = trigram_store;
        }
        if let Ok(mut g) = self.stats.write() {
            *g = stats.clone();
        }
        stats
    }

    /// Start OS-native filesystem watcher (`inotify` / `FSEvents` / `ReadDirectoryChangesW`)
    /// to incrementally keep file, symbol, and trigram indices fresh without full rescans.
    pub fn start_watcher(self: &Arc<Self>) -> bool {
        // Avoid watching an entire massive home directory recursively if root == home_dir
        if self.root == crate::config::home_dir() {
            return false;
        }
        let idx = Arc::downgrade(self);
        let Ok(mut watcher) = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            let Ok(event) = res else { return; };
            let Some(this) = idx.upgrade() else { return; };
            match event.kind {
                EventKind::Create(_) | EventKind::Modify(_) => {
                    for p in event.paths {
                        if should_skip_path(&p, &this.root) {
                            continue;
                        }
                        this.upsert_file(&p);
                    }
                }
                EventKind::Remove(_) => {
                    for p in event.paths {
                        this.remove_file(&p);
                    }
                }
                _ => {}
            }
        }) else {
            return false;
        };

        if watcher.watch(&self.root, RecursiveMode::Recursive).is_err() {
            return false;
        }
        if let Ok(mut g) = self.watcher.lock() {
            *g = Some(watcher);
        }
        if let Ok(mut st) = self.stats.write() {
            st.watching = true;
        }
        true
    }

    fn upsert_file(&self, p: &Path) {
        let Ok(meta) = fs::metadata(p) else { return; };
        if !meta.is_file() {
            return;
        }
        let size = meta.len();
        let path_str = p.to_string_lossy().to_string();
        let rel = p
            .strip_prefix(&self.root)
            .unwrap_or(p)
            .to_string_lossy()
            .to_string();

        if let Ok(mut files) = self.files.write() {
            if let Some(existing) = files.iter_mut().find(|f| f.path == path_str) {
                existing.size = size;
            } else {
                files.push(IndexedFile {
                    path: path_str.clone(),
                    rel,
                    size,
                });
            }
        }
        if size <= 256 * 1024 && is_code_ext(p) {
            if let Ok(content) = fs::read_to_string(p) {
                if let Ok(mut syms) = self.symbols.write() {
                    syms.retain(|s| s.path != path_str);
                    extract_symbols_from_str(&path_str, &content, &mut syms, 60_000);
                }
                if let Ok(mut tri) = self.trigrams.write() {
                    tri.index_file(&path_str, &content);
                }
            }
        }
        if let Ok(mut st) = self.stats.write() {
            st.files = self.files.read().map(|g| g.len()).unwrap_or(st.files);
            st.symbols = self.symbols.read().map(|g| g.len()).unwrap_or(st.symbols);
            st.trigrams = self.trigrams.read().map(|g| g.postings.len()).unwrap_or(st.trigrams);
        }
    }

    fn remove_file(&self, p: &Path) {
        let path_str = p.to_string_lossy().to_string();
        if let Ok(mut files) = self.files.write() {
            files.retain(|f| f.path != path_str);
        }
        if let Ok(mut syms) = self.symbols.write() {
            syms.retain(|s| s.path != path_str);
        }
    }

    pub fn stats(&self) -> IndexStats {
        self.stats.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Sub-millisecond Trigram inverted-index candidate lookup + exact line verification.
    pub fn trigram_search(
        &self,
        query: &str,
        search_root: &Path,
        case_insensitive: bool,
        max_matches: usize,
    ) -> Option<Vec<(String, usize, String)>> {
        if query.len() < 3 || !search_root.starts_with(&self.root) {
            return None;
        }
        let q_lower = query.to_ascii_lowercase();
        let candidates = {
            let guard = self.trigrams.read().ok()?;
            guard.candidate_paths(&q_lower)?
        };
        let root_prefix = search_root.to_string_lossy().to_string();
        let mut results = Vec::new();
        for path in candidates {
            if !path.starts_with(&root_prefix) {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else { continue; };
            for (idx, line) in content.lines().enumerate() {
                let matched = if case_insensitive {
                    line.to_ascii_lowercase().contains(&q_lower)
                } else {
                    line.contains(query)
                };
                if matched {
                    results.push((path.clone(), idx + 1, line.to_string()));
                    if results.len() >= max_matches {
                        return Some(results);
                    }
                }
            }
        }
        Some(results)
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

/// Extract the full source body of a symbol starting at 1-based `start_line`.
/// Uses brace-depth tracking for C/Rust/JS/TS/Go/Java and indentation tracking for Python.
pub fn extract_symbol_body(path: &str, start_line: usize, max_lines: usize) -> Option<(usize, String)> {
    let content = fs::read_to_string(path).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    if start_line == 0 || start_line > lines.len() {
        return None;
    }
    let start_idx = start_line - 1;
    let is_py = path.ends_with(".py");
    let cap = (start_idx + max_lines.clamp(10, 400)).min(lines.len());

    let mut end_idx = start_idx;
    if is_py {
        let base_indent = lines[start_idx].chars().take_while(|c| *c == ' ' || *c == '\t').count();
        for i in (start_idx + 1)..cap {
            let l = lines[i];
            if l.trim().is_empty() {
                end_idx = i;
                continue;
            }
            let indent = l.chars().take_while(|c| *c == ' ' || *c == '\t').count();
            if indent <= base_indent {
                break;
            }
            end_idx = i;
        }
    } else {
        let mut depth: i32 = 0;
        let mut seen_open = false;
        for i in start_idx..cap {
            let l = lines[i];
            for ch in l.chars() {
                if ch == '{' {
                    depth += 1;
                    seen_open = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            end_idx = i;
            if seen_open && depth <= 0 {
                break;
            }
            if !seen_open && l.trim_end().ends_with(';') {
                break;
            }
        }
    }

    let body = lines[start_idx..=end_idx]
        .iter()
        .enumerate()
        .map(|(off, l)| format!("{}: {}", start_line + off, l))
        .collect::<Vec<_>>()
        .join("\n");
    Some((end_idx + 1, body))
}

fn should_skip_path(p: &Path, root: &Path) -> bool {
    let rel = p.strip_prefix(root).unwrap_or(p);
    for comp in rel.components() {
        let s = comp.as_os_str().to_string_lossy();
        if SKIP_DIRS.contains(&s.as_ref()) || (s.starts_with('.') && s != ".github") {
            return true;
        }
    }
    false
}

fn is_code_ext(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .map(|e| CODE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn extract_symbols_from_str(path_str: &str, content: &str, out: &mut Vec<IndexedSymbol>, cap: usize) {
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
                        path: path_str.to_string(),
                        line: idx + 1,
                    });
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trigram_search_and_symbol_body_extraction_work() {
        let dir = std::env::temp_dir().join(format!("pcc-idx-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("sample.rs");
        fs::write(
            &f,
            "pub fn compute_turbo_hash(input: &str) -> usize {\n    let magic = \"HYPER_TRIGRAM_TOKEN\";\n    input.len() + magic.len()\n}\n",
        )
        .unwrap();

        let idx = WorkspaceIndex::new(dir.clone());
        let st = idx.build(1000, 1000);
        assert_eq!(st.files, 1);
        assert!(st.trigrams > 10);

        let hits = idx
            .trigram_search("HYPER_TRIGRAM_TOKEN", &dir, false, 10)
            .expect("trigram hit");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, 2);

        let syms = idx.find_symbols("compute_turbo_hash", 5);
        assert_eq!(syms.len(), 1);
        let (end_line, body) = extract_symbol_body(&syms[0].path, syms[0].line, 50).unwrap();
        assert_eq!(end_line, 4);
        assert!(body.contains("HYPER_TRIGRAM_TOKEN"));

        let _ = fs::remove_dir_all(&dir);
    }
}
