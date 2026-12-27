use serde_json::{json, Value};
use std::collections::HashSet;

fn tokenize(s: &str) -> HashSet<String> {
    s.to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| t.len() >= 2)
        .map(|t| t.to_string())
        .collect()
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().take(1200).collect();
    let b_chars: Vec<char> = b.chars().take(1200).collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

fn char_diff(expected: &str, actual: &str) -> String {
    let e: Vec<char> = expected.chars().collect();
    let a: Vec<char> = actual.chars().collect();
    let mut prefix = 0;
    while prefix < e.len() && prefix < a.len() && e[prefix] == a[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < (e.len() - prefix)
        && suffix < (a.len() - prefix)
        && e[e.len() - 1 - suffix] == a[a.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let pre: String = e[..prefix].iter().collect();
    let rem: String = e[prefix..e.len() - suffix].iter().collect();
    let add: String = a[prefix..a.len() - suffix].iter().collect();
    let suf: String = e[e.len() - suffix..].iter().collect();
    let mut out = String::new();
    out.push_str(&pre);
    if !rem.is_empty() {
        out.push_str("{-");
        out.push_str(&rem);
        out.push_str("-}");
    }
    if !add.is_empty() {
        out.push_str("{+");
        out.push_str(&add);
        out.push_str("+}");
    }
    out.push_str(&suf);
    if out.len() > 600 {
        let mut cut = 600;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &out[..cut])
    } else {
        out
    }
}

pub fn find_closest_match(content: &str, needle: &str) -> Option<Value> {
    if content.is_empty() || needle.is_empty() {
        return None;
    }
    let lines: Vec<&str> = content.split('\n').collect();
    let needle_lines: Vec<&str> = needle.split('\n').collect();
    let win = needle_lines.len().max(1);
    if lines.is_empty() {
        return None;
    }
    let needle_tokens = tokenize(needle);

    let mut candidates: Vec<(usize, f64)> = Vec::new();
    let max_start = lines.len().saturating_sub(win);
    for start in 0..=max_start {
        let slice = lines[start..(start + win).min(lines.len())].join("\n");
        let score = if needle_tokens.is_empty() {
            0.5
        } else {
            let slice_tokens = tokenize(&slice);
            let overlap = needle_tokens.intersection(&slice_tokens).count();
            overlap as f64 / needle_tokens.len().max(1) as f64
        };
        if score >= 0.2 {
            candidates.push((start, score));
        }
    }
    candidates.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    candidates.truncate(24);
    if candidates.is_empty() {
        return None;
    }

    let mut best: Option<(usize, usize, f64, String)> = None;
    for (start, _) in candidates {
        let end = (start + win).min(lines.len());
        let slice = lines[start..end].join("\n");
        let dist = levenshtein(needle, &slice);
        let max_len = needle.chars().count().max(slice.chars().count()).max(1);
        let sim = 1.0 - (dist as f64 / max_len as f64);
        if best.as_ref().map(|b| sim > b.2).unwrap_or(true) {
            best = Some((start, end, sim, slice));
        }
    }

    let (start, end, sim, slice) = best?;
    if sim < 0.35 {
        return None;
    }

    let mut hints = Vec::new();
    if needle.contains('\r') != slice.contains('\r') {
        hints.push("line ending mismatch (CRLF vs LF)");
    }
    if needle.contains('\t') != slice.contains('\t') {
        hints.push("indentation mismatch (tabs vs spaces)");
    }
    if needle.to_ascii_lowercase() == slice.to_ascii_lowercase() && needle != slice {
        hints.push("case sensitivity mismatch");
    }
    if needle.lines().map(|l| l.trim_end()).collect::<Vec<_>>()
        == slice.lines().map(|l| l.trim_end()).collect::<Vec<_>>()
    {
        hints.push("trailing whitespace mismatch");
    }

    Some(json!({
        "startLine": start + 1,
        "endLine": end,
        "similarity": (sim * 1000.0).round() / 1000.0,
        "snippet": slice.chars().take(400).collect::<String>(),
        "charDiff": char_diff(needle, &slice),
        "hints": hints
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_fuzzy_close_match_with_diff() {
        let doc = "fn main() {\n    let alpha = 42;\n    println!(\"{}\", alpha);\n}\n";
        let m = find_closest_match(doc, "    let alpha = 43;").expect("should find match");
        assert_eq!(m["startLine"], 2);
        assert!(m["similarity"].as_f64().unwrap() > 0.8);
        assert!(m["charDiff"].as_str().unwrap().contains("{-3-}{+2+}"));
    }
}
