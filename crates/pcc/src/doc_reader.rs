use flate2::read::DeflateDecoder;
use regex::Regex;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::Command;

pub struct TailResult {
    pub lines: Vec<String>,
    pub total_bytes: u64,
    pub truncated: bool,
}

/// O(1)-memory reverse-seek tail reader reading 64 KiB chunks backward from EOF.
pub fn read_tail_lines(path: &Path, tail_count: usize, max_bytes: usize) -> std::io::Result<TailResult> {
    let mut f = File::open(path)?;
    let total_bytes = f.metadata()?.len();
    if total_bytes == 0 || tail_count == 0 {
        return Ok(TailResult {
            lines: Vec::new(),
            total_bytes,
            truncated: false,
        });
    }
    let chunk_size: u64 = 64 * 1024;
    let mut pos = total_bytes;
    let mut collected = Vec::<u8>::new();
    let mut newlines = 0usize;
    let mut truncated = false;

    while pos > 0 && newlines <= tail_count {
        let to_read = chunk_size.min(pos);
        pos -= to_read;
        f.seek(SeekFrom::Start(pos))?;
        let mut buf = vec![0u8; to_read as usize];
        f.read_exact(&mut buf)?;
        newlines += buf.iter().filter(|&&b| b == b'\n').count();
        buf.extend_from_slice(&collected);
        collected = buf;
        if collected.len() >= max_bytes {
            truncated = pos > 0;
            break;
        }
    }

    let text = String::from_utf8_lossy(&collected);
    let mut all_lines: Vec<String> = text.split('\n').map(|s| s.trim_end_matches('\r').to_string()).collect();
    if all_lines.last().map(|s| s.is_empty()).unwrap_or(false) {
        all_lines.pop();
    }
    let start = all_lines.len().saturating_sub(tail_count);
    Ok(TailResult {
        lines: all_lines.split_off(start),
        total_bytes,
        truncated,
    })
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Zero-dependency ZIP Central Directory + raw deflate extractor (for .docx/.xlsx/.pptx).
pub fn parse_zip_entries(buf: &[u8]) -> Result<HashMap<String, Vec<u8>>, String> {
    if buf.len() < 22 {
        return Err("File too small to be a ZIP archive".into());
    }
    let search_start = buf.len().saturating_sub(65557);
    let mut eocd = None;
    for i in (search_start..=buf.len() - 22).rev() {
        if &buf[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
    }
    let eocd_off = eocd.ok_or_else(|| "ZIP End of Central Directory not found".to_string())?;
    let total_entries = read_u16_le(buf, eocd_off + 10) as usize;
    let cd_offset = read_u32_le(buf, eocd_off + 16) as usize;

    let mut out = HashMap::new();
    let mut off = cd_offset;
    for _ in 0..total_entries {
        if off + 46 > buf.len() || &buf[off..off + 4] != b"PK\x01\x02" {
            break;
        }
        let method = read_u16_le(buf, off + 10);
        let comp_size = read_u32_le(buf, off + 20) as usize;
        let name_len = read_u16_le(buf, off + 28) as usize;
        let extra_len = read_u16_le(buf, off + 30) as usize;
        let comment_len = read_u16_le(buf, off + 32) as usize;
        let local_off = read_u32_le(buf, off + 42) as usize;
        if off + 46 + name_len > buf.len() {
            break;
        }
        let name = String::from_utf8_lossy(&buf[off + 46..off + 46 + name_len]).to_string();
        off += 46 + name_len + extra_len + comment_len;

        if local_off + 30 <= buf.len() && &buf[local_off..local_off + 4] == b"PK\x03\x04" {
            let l_name_len = read_u16_le(buf, local_off + 26) as usize;
            let l_extra_len = read_u16_le(buf, local_off + 28) as usize;
            let data_start = local_off + 30 + l_name_len + l_extra_len;
            let data_end = data_start.saturating_add(comp_size);
            if data_end <= buf.len() {
                let raw = &buf[data_start..data_end];
                if method == 0 {
                    out.insert(name, raw.to_vec());
                } else if method == 8 {
                    let mut dec = DeflateDecoder::new(raw);
                    let mut inflated = Vec::new();
                    if dec.read_to_end(&mut inflated).is_ok() {
                        out.insert(name, inflated);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn strip_xml_tags(s: &str) -> String {
    let re = Regex::new(r"<[^>]+>").unwrap();
    decode_xml_entities(&re.replace_all(s, ""))
}

pub fn is_rich_document(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("docx" | "xlsx" | "pptx" | "pdf")
    )
}

pub fn extract_rich_document(path: &Path, sheet_filter: Option<&str>) -> Result<String, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "docx" => extract_docx(path),
        "xlsx" => extract_xlsx(path, sheet_filter),
        "pptx" => extract_pptx(path),
        "pdf" => extract_pdf(path),
        _ => Err(format!("Unsupported document type: .{}", ext)),
    }
}

fn extract_docx(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let entries = parse_zip_entries(&bytes)?;
    let doc_xml = entries
        .get("word/document.xml")
        .ok_or_else(|| "word/document.xml not found in .docx".to_string())?;
    let xml = String::from_utf8_lossy(doc_xml);
    let para_re = Regex::new(r"(?s)<w:p\b[^>]*>(.*?)</w:p>").unwrap();
    let mut paras = Vec::new();
    for cap in para_re.captures_iter(&xml) {
        let text = strip_xml_tags(&cap[1]).trim().to_string();
        if !text.is_empty() {
            paras.push(text);
        }
    }
    Ok(paras.join("\n\n"))
}

fn extract_pptx(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let entries = parse_zip_entries(&bytes)?;
    let mut slides: Vec<(usize, String)> = Vec::new();
    let slide_re = Regex::new(r"^ppt/slides/slide(\d+)\.xml$").unwrap();
    let text_re = Regex::new(r"(?s)<a:t[^>]*>(.*?)</a:t>").unwrap();

    for (name, data) in &entries {
        if let Some(cap) = slide_re.captures(name) {
            let num: usize = cap[1].parse().unwrap_or(0);
            let xml = String::from_utf8_lossy(data);
            let mut parts = Vec::new();
            for tcap in text_re.captures_iter(&xml) {
                let t = decode_xml_entities(&tcap[1]).trim().to_string();
                if !t.is_empty() {
                    parts.push(t);
                }
            }
            slides.push((num, format!("## Slide {}\n{}", num, parts.join("\n"))));
        }
    }
    slides.sort_by_key(|(n, _)| *n);
    Ok(slides.into_iter().map(|(_, s)| s).collect::<Vec<_>>().join("\n\n"))
}

fn extract_xlsx(path: &Path, sheet_filter: Option<&str>) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let entries = parse_zip_entries(&bytes)?;

    let mut shared = Vec::new();
    if let Some(ss) = entries.get("xl/sharedStrings.xml") {
        let xml = String::from_utf8_lossy(ss);
        let si_re = Regex::new(r"(?s)<si\b[^>]*>(.*?)</si>").unwrap();
        for cap in si_re.captures_iter(&xml) {
            shared.push(strip_xml_tags(&cap[1]));
        }
    }

    let mut sheet_names = Vec::new();
    if let Some(wb) = entries.get("xl/workbook.xml") {
        let xml = String::from_utf8_lossy(wb);
        let sh_re = Regex::new(r#"<sheet\b[^>]*name="([^"]+)""#).unwrap();
        for cap in sh_re.captures_iter(&xml) {
            sheet_names.push(decode_xml_entities(&cap[1]));
        }
    }

    let mut sheet_files: Vec<(usize, String)> = entries
        .keys()
        .filter_map(|k| {
            let re = Regex::new(r"^xl/worksheets/sheet(\d+)\.xml$").unwrap();
            re.captures(k).map(|c| (c[1].parse::<usize>().unwrap_or(0), k.clone()))
        })
        .collect();
    sheet_files.sort_by_key(|(n, _)| *n);

    let row_re = Regex::new(r"(?s)<row\b[^>]*>(.*?)</row>").unwrap();
    let cell_re = Regex::new(r#"(?s)<c\b([^>]*)>(.*?)</c>"#).unwrap();
    let v_re = Regex::new(r"(?s)<v>(.*?)</v>").unwrap();

    let mut out = Vec::new();
    for (idx, (_num, key)) in sheet_files.iter().enumerate() {
        let sname = sheet_names.get(idx).cloned().unwrap_or_else(|| format!("Sheet{}", idx + 1));
        if let Some(filter) = sheet_filter {
            let f = filter.trim();
            if !f.is_empty() && f != sname && f != (idx + 1).to_string() {
                continue;
            }
        }
        let xml = String::from_utf8_lossy(&entries[key]);
        let mut rows: Vec<Vec<String>> = Vec::new();
        for rcap in row_re.captures_iter(&xml) {
            let mut cols = Vec::new();
            for ccap in cell_re.captures_iter(&rcap[1]) {
                let attrs = &ccap[1];
                let inner = &ccap[2];
                let is_shared = attrs.contains("t=\"s\"");
                let val = if let Some(vcap) = v_re.captures(inner) {
                    let raw = decode_xml_entities(&vcap[1]);
                    if is_shared {
                        raw.parse::<usize>()
                            .ok()
                            .and_then(|i| shared.get(i).cloned())
                            .unwrap_or(raw)
                    } else {
                        raw
                    }
                } else {
                    strip_xml_tags(inner)
                };
                cols.push(val.replace('|', "\\|").replace('\n', " "));
            }
            if !cols.is_empty() {
                rows.push(cols);
            }
        }
        let mut md = format!("## Sheet: {} ({} rows)\n", sname, rows.len());
        if let Some(header) = rows.first() {
            md.push_str("| ");
            md.push_str(&header.join(" | "));
            md.push_str(" |\n| ");
            md.push_str(&header.iter().map(|_| "---").collect::<Vec<_>>().join(" | "));
            md.push_str(" |\n");
            for r in rows.iter().skip(1).take(500) {
                md.push_str("| ");
                md.push_str(&r.join(" | "));
                md.push_str(" |\n");
            }
        }
        out.push(md);
    }
    Ok(out.join("\n"))
}

fn extract_pdf(path: &Path) -> Result<String, String> {
    if let Ok(output) = Command::new("pdftotext").arg("-layout").arg(path).arg("-").output() {
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).to_string());
        }
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let raw = String::from_utf8_lossy(&bytes);
    let tj_re = Regex::new(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj").unwrap();
    let mut parts = Vec::new();
    for cap in tj_re.captures_iter(&raw) {
        let s = cap[1]
            .replace("\\(", "(")
            .replace("\\)", ")")
            .replace("\\\\", "\\");
        if !s.trim().is_empty() {
            parts.push(s);
        }
    }
    if parts.is_empty() {
        Err("PDF text extraction requires pdftotext for compressed/scanned PDFs".into())
    } else {
        Ok(parts.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_reads_last_lines_correctly() {
        let tmp = std::env::temp_dir().join("pcc_tail_test.txt");
        let content: String = (1..=200).map(|i| format!("line-{}\n", i)).collect();
        fs::write(&tmp, &content).unwrap();
        let res = read_tail_lines(&tmp, 5, 1024 * 1024).unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(res.lines, vec!["line-196", "line-197", "line-198", "line-199", "line-200"]);
    }
}
