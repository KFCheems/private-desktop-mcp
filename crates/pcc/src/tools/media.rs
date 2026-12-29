use crate::config::config_dir;
use crate::policy::Policy;
use crate::tools::gui::{self, SomElement};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use image::{codecs::jpeg::JpegEncoder, DynamicImage, GenericImageView, ImageFormat, Rgba, RgbaImage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

static LAST_SCREENSHOT_FRAME: OnceLock<Mutex<Option<RgbaImage>>> = OnceLock::new();

// Tiny 3x5 pixel bitmap glyphs for digits 0-9 (zero external font dependency)
const DIGITS_3X5: [[u8; 5]; 10] = [
    [0b111, 0b101, 0b101, 0b101, 0b111], // 0
    [0b010, 0b110, 0b010, 0b010, 0b111], // 1
    [0b111, 0b001, 0b111, 0b100, 0b111], // 2
    [0b111, 0b001, 0b111, 0b001, 0b111], // 3
    [0b101, 0b101, 0b111, 0b001, 0b001], // 4
    [0b111, 0b100, 0b111, 0b001, 0b111], // 5
    [0b111, 0b100, 0b111, 0b101, 0b111], // 6
    [0b111, 0b001, 0b001, 0b010, 0b010], // 7
    [0b111, 0b101, 0b111, 0b101, 0b111], // 8
    [0b111, 0b101, 0b111, 0b001, 0b111], // 9
];

fn draw_rect_outline(img: &mut RgbaImage, x: i32, y: i32, w: i32, h: i32, color: Rgba<u8>) {
    let (iw, ih) = (img.width() as i32, img.height() as i32);
    let x0 = x.clamp(0, iw - 1);
    let y0 = y.clamp(0, ih - 1);
    let x1 = (x + w).clamp(0, iw - 1);
    let y1 = (y + h).clamp(0, ih - 1);
    for px in x0..=x1 {
        for dy in 0..2 {
            if y0 + dy < ih { img.put_pixel(px as u32, (y0 + dy) as u32, color); }
            if y1 - dy >= 0 { img.put_pixel(px as u32, (y1 - dy) as u32, color); }
        }
    }
    for py in y0..=y1 {
        for dx in 0..2 {
            if x0 + dx < iw { img.put_pixel((x0 + dx) as u32, py as u32, color); }
            if x1 - dx >= 0 { img.put_pixel((x1 - dx) as u32, py as u32, color); }
        }
    }
}

fn draw_som_badge(img: &mut RgbaImage, x: i32, y: i32, id: usize) {
    let s = id.to_string();
    let scale = 2i32;
    let badge_w = (s.len() as i32) * (4 * scale) + 6;
    let badge_h = 5 * scale + 6;
    let (iw, ih) = (img.width() as i32, img.height() as i32);
    let bx = x.clamp(0, (iw - badge_w).max(0));
    let by = y.clamp(0, (ih - badge_h).max(0));
    let bg = Rgba([220, 38, 38, 255]);
    let fg = Rgba([255, 255, 255, 255]);

    for py in by..(by + badge_h).min(ih) {
        for px in bx..(bx + badge_w).min(iw) {
            img.put_pixel(px as u32, py as u32, bg);
        }
    }
    let mut cursor_x = bx + 3;
    for ch in s.chars() {
        if let Some(d) = ch.to_digit(10) {
            let glyph = DIGITS_3X5[d as usize];
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..3 {
                    if (bits >> (2 - col)) & 1 == 1 {
                        for sy in 0..scale {
                            for sx in 0..scale {
                                let px = cursor_x + col * scale + sx;
                                let py = by + 3 + (row as i32) * scale + sy;
                                if px >= 0 && py >= 0 && px < iw && py < ih {
                                    img.put_pixel(px as u32, py as u32, fg);
                                }
                            }
                        }
                    }
                }
            }
            cursor_x += 4 * scale;
        }
    }
}

pub fn annotate_som_image(img: &mut RgbaImage, elems: &[SomElement]) {
    let box_color = Rgba([239, 68, 68, 255]);
    for el in elems {
        draw_rect_outline(img, el.x, el.y, el.w, el.h, box_color);
        draw_som_badge(img, el.x, (el.y - 16).max(0), el.id);
    }
}

/// Compute the dirty bounding rectangle between two equal-sized RGBA frames.
/// Returns `None` if fewer than 0.05% of pixels changed, or `Some((x, y, w, h, changed_pct))`.
pub fn compute_dirty_rect(prev: &RgbaImage, curr: &RgbaImage) -> Option<(u32, u32, u32, u32, f64)> {
    if prev.dimensions() != curr.dimensions() {
        return Some((0, 0, curr.width(), curr.height(), 100.0));
    }
    let (w, h) = curr.dimensions();
    let mut min_x = w;
    let mut min_y = h;
    let mut max_x = 0u32;
    let mut max_y = 0u32;
    let mut changed = 0u64;
    let p_raw = prev.as_raw();
    let c_raw = curr.as_raw();

    for y in 0..h {
        let row_off = (y as usize) * (w as usize) * 4;
        for x in 0..w {
            let i = row_off + (x as usize) * 4;
            let dr = (p_raw[i] as i16 - c_raw[i] as i16).abs();
            let dg = (p_raw[i + 1] as i16 - c_raw[i + 1] as i16).abs();
            let db = (p_raw[i + 2] as i16 - c_raw[i + 2] as i16).abs();
            if dr + dg + db > 24 {
                changed += 1;
                if x < min_x { min_x = x; }
                if y < min_y { min_y = y; }
                if x > max_x { max_x = x; }
                if y > max_y { max_y = y; }
            }
        }
    }
    let total = (w as u64) * (h as u64);
    let pct = (changed as f64) * 100.0 / (total.max(1) as f64);
    if changed == 0 || pct < 0.05 {
        return None;
    }
    let pad = 16u32;
    let x0 = min_x.saturating_sub(pad);
    let y0 = min_y.saturating_sub(pad);
    let x1 = (max_x + pad).min(w.saturating_sub(1));
    let y1 = (max_y + pad).min(h.saturating_sub(1));
    Some((x0, y0, (x1 - x0 + 1).max(1), (y1 - y0 + 1).max(1), (pct * 100.0).round() / 100.0))
}

fn encode_image(img: &DynamicImage, format: &str, quality: u8) -> Result<(Vec<u8>, &'static str), String> {
    let mut buf = Cursor::new(Vec::new());
    match format {
        "jpeg" | "jpg" => {
            let rgb = img.to_rgb8();
            let mut enc = JpegEncoder::new_with_quality(&mut buf, quality.clamp(30, 95));
            enc.encode_image(&rgb).map_err(|e| e.to_string())?;
            Ok((buf.into_inner(), "image/jpeg"))
        }
        "webp" => {
            img.write_to(&mut buf, ImageFormat::WebP).map_err(|e| e.to_string())?;
            Ok((buf.into_inner(), "image/webp"))
        }
        _ => {
            img.write_to(&mut buf, ImageFormat::Png).map_err(|e| e.to_string())?;
            Ok((buf.into_inner(), "image/png"))
        }
    }
}

pub fn turbo_screenshot(args: &Value) -> Result<Value, String> {
    let max_bytes = args.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(1_500_000) as usize;
    let annotate_ui = args.get("annotate_ui").and_then(|v| v.as_bool()).unwrap_or(false);
    let diff_previous = args.get("diff_previous").and_then(|v| v.as_bool()).unwrap_or(false);
    let compress = args.get("compress").and_then(|v| v.as_bool()).unwrap_or(annotate_ui || diff_previous);
    let quality = args.get("quality").and_then(|v| v.as_u64()).unwrap_or(82) as u8;
    let format = args
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or(if compress { "jpeg" } else { "png" })
        .to_ascii_lowercase();

    let tmp = std::env::temp_dir().join(format!("pcc-shot-{}.png", uuid::Uuid::new_v4()));

    #[cfg(target_os = "linux")]
    let captured = {
        let mut ok = false;
        let cmds: &[(&str, &[&str])] = &[
            ("grim", &[]),
            ("spectacle", &["-b", "-n", "-o"]),
            ("gnome-screenshot", &["-f"]),
            ("scrot", &[]),
        ];
        for (bin, extra) in cmds {
            let mut c = Command::new(bin);
            for a in *extra {
                c.arg(a);
            }
            c.arg(&tmp);
            if c.status().map(|s| s.success()).unwrap_or(false) && tmp.exists() {
                ok = true;
                break;
            }
        }
        ok
    };

    #[cfg(target_os = "macos")]
    let captured = Command::new("screencapture")
        .args(["-x"])
        .arg(&tmp)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    #[cfg(target_os = "windows")]
    let captured = {
        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; \
             $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; \
             $bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; \
             $g=[System.Drawing.Graphics]::FromImage($bmp); \
             $g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size); \
             $bmp.Save('{}',[System.Drawing.Imaging.ImageFormat]::Png);",
            tmp.display().to_string().replace('\'', "''")
        );
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };

    if !captured || !tmp.exists() {
        let _ = fs::remove_file(&tmp);
        return Err("Screenshot capture failed (no supported screenshot utility found)".into());
    }

    let raw_bytes = fs::read(&tmp).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&tmp);

    // Fast path: raw PNG with no postprocessing requested
    if !annotate_ui && !diff_previous && format == "png" {
        if raw_bytes.len() > max_bytes * 2 {
            return Err(format!("Captured screenshot ({} bytes) exceeds limit", raw_bytes.len()));
        }
        if let Ok(decoded) = image::load_from_memory(&raw_bytes) {
            let store = LAST_SCREENSHOT_FRAME.get_or_init(|| Mutex::new(None));
            if let Ok(mut g) = store.lock() {
                *g = Some(decoded.to_rgba8());
            }
        }
        return Ok(json!({
            "content": [
                { "type": "text", "text": format!("Captured screenshot ({} bytes, PNG)", raw_bytes.len()) },
                { "type": "image", "data": B64.encode(&raw_bytes), "mimeType": "image/png" }
            ],
            "isError": false
        }));
    }

    let decoded = image::load_from_memory(&raw_bytes)
        .map_err(|e| format!("Decode screenshot failed: {}", e))?;
    let mut rgba = decoded.to_rgba8();

    // Dirty-region diff against previous frame
    let mut dirty_meta: Option<Value> = None;
    let store = LAST_SCREENSHOT_FRAME.get_or_init(|| Mutex::new(None));
    if diff_previous {
        let prev_opt = store.lock().ok().and_then(|g| g.clone());
        if let Some(prev) = prev_opt {
            match compute_dirty_rect(&prev, &rgba) {
                None => {
                    return Ok(json!({
                        "content": [{ "type": "text", "text": "SCREEN_UNCHANGED (< 0.05% pixels changed)" }],
                        "isError": false
                    }));
                }
                Some((dx, dy, dw, dh, pct)) => {
                    if let Ok(mut g) = store.lock() {
                        *g = Some(rgba.clone());
                    }
                    let cropped = DynamicImage::ImageRgba8(rgba).crop_imm(dx, dy, dw, dh);
                    let (out_bytes, mime) = encode_image(&cropped, &format, quality)?;
                    return Ok(json!({
                        "content": [
                            {
                                "type": "text",
                                "text": format!(
                                    "Captured dirty-region diff rect=[{}, {}, {}, {}] changed={}% ({} bytes, {})",
                                    dx, dy, dw, dh, pct, out_bytes.len(), mime
                                )
                            },
                            { "type": "image", "data": B64.encode(&out_bytes), "mimeType": mime }
                        ],
                        "isError": false
                    }));
                }
            }
        }
    }
    if let Ok(mut g) = store.lock() {
        *g = Some(rgba.clone());
    }

    // Set-of-Mark (SoM) UI element overlay
    let mut legend = String::new();
    if annotate_ui {
        let max_el = args.get("max_elements").and_then(|v| v.as_u64()).unwrap_or(40) as usize;
        let elems = gui::collect_ui_elements(max_el);
        if !elems.is_empty() {
            annotate_som_image(&mut rgba, &elems);
            gui::set_som_elements(elems.clone());
            let lines: Vec<String> = elems
                .iter()
                .map(|e| format!("#{} [{}] \"{}\" center=({},{})", e.id, e.role, e.name, e.cx, e.cy))
                .collect();
            legend = format!("\nSoM Elements (use turbo_gui action=\"click_id\", id=N):\n{}", lines.join("\n"));
        }
    }

    let dyn_img = DynamicImage::ImageRgba8(rgba);
    let (w, h) = dyn_img.dimensions();
    let (out_bytes, mime) = encode_image(&dyn_img, &format, quality)?;
    if out_bytes.len() > max_bytes * 2 {
        return Err(format!("Captured screenshot ({} bytes) exceeds limit", out_bytes.len()));
    }
    let _ = dirty_meta.take();

    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": format!("Captured screenshot {}x{} ({} bytes, {}){}", w, h, out_bytes.len(), mime, legend)
            },
            { "type": "image", "data": B64.encode(&out_bytes), "mimeType": mime }
        ],
        "isError": false
    }))
}

pub fn turbo_annotate(args: &Value) -> Result<String, String> {
    let bin_name = if cfg!(target_os = "macos") {
        "pcc-overlay-macos"
    } else if cfg!(windows) {
        "pcc-overlay.exe"
    } else {
        "pcc-overlay"
    };
    let candidate = config_dir().join("bin").join(bin_name);
    if !candidate.exists() {
        return Err(format!(
            "HUD overlay binary not installed at {} (install pcc-overlay to enable turbo_annotate)",
            candidate.display()
        ));
    }
    let payload = serde_json::to_string(args).map_err(|e| e.to_string())?;
    let mut child = Command::new(&candidate)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed launching overlay: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    Ok(json!({ "ok": true, "overlay": candidate.display().to_string() }).to_string())
}

pub async fn turbo_file_transfer(args: &Value, cwd: &Path, policy: &Policy) -> Result<String, String> {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("stat");
    let raw_path = args.get("path").and_then(|v| v.as_str()).ok_or("path is required")?;
    let p = {
        let pb = PathBuf::from(raw_path);
        if pb.is_absolute() { pb } else { cwd.join(pb) }
    };
    let is_write = matches!(action, "upload" | "p2p_listen");
    let target = policy.check_path(&p, is_write)?;

    match action {
        "p2p_listen" => {
            let key_hex = args.get("key_hex").and_then(|v| v.as_str()).ok_or("key_hex is required")?.to_string();
            let token = args.get("token").and_then(|v| v.as_str()).ok_or("token is required")?.to_string();
            let timeout_secs = args.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(30);
            let bind_ip = args.get("advertise_ip").and_then(|v| v.as_str()).map(|s| s.to_string());
            let res = crate::p2p::p2p_listen(target, key_hex, token, timeout_secs, bind_ip).await?;
            Ok(res.to_string())
        }
        "p2p_send" => {
            let peer_addr = args.get("peer_addr").and_then(|v| v.as_str()).ok_or("peer_addr is required")?;
            let key_hex = args.get("key_hex").and_then(|v| v.as_str()).ok_or("key_hex is required")?;
            let token = args.get("token").and_then(|v| v.as_str()).ok_or("token is required")?;
            let timeout_secs = args.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(8);
            let res = crate::p2p::p2p_send(&target, peer_addr, key_hex, token, timeout_secs).await?;
            Ok(res.to_string())
        }
        "stat" => {
            let mut f = File::open(&target).map_err(|e| e.to_string())?;
            let size = f.metadata().map_err(|e| e.to_string())?.len();
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = f.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 { break; }
                hasher.update(&buf[..n]);
            }
            Ok(json!({
                "path": target.display().to_string(),
                "size": size,
                "sha256": format!("{:x}", hasher.finalize()),
            })
            .to_string())
        }
        "download" => {
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
            let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(524288).clamp(1, 4_194_304) as usize;
            let mut f = File::open(&target).map_err(|e| e.to_string())?;
            let total = f.metadata().map_err(|e| e.to_string())?.len();
            f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; length];
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            buf.truncate(n);
            let sha = format!("{:x}", Sha256::digest(&buf));
            Ok(json!({
                "path": target.display().to_string(),
                "offset": offset,
                "bytesRead": n,
                "totalBytes": total,
                "eof": offset + (n as u64) >= total,
                "chunkSha256": sha,
                "dataBase64": B64.encode(&buf),
            })
            .to_string())
        }
        "upload" => {
            let data_b64 = args.get("data_base64").and_then(|v| v.as_str()).ok_or("data_base64 is required")?;
            let append = args.get("append").and_then(|v| v.as_bool()).unwrap_or(false);
            let expected_sha = args.get("sha256").and_then(|v| v.as_str());
            let bytes = B64.decode(data_b64).map_err(|e| format!("Invalid base64: {}", e))?;
            let actual_sha = format!("{:x}", Sha256::digest(&bytes));
            if let Some(exp) = expected_sha {
                if !exp.is_empty() && !exp.eq_ignore_ascii_case(&actual_sha) {
                    return Err(format!("SHA-256 mismatch: expected {}, got {}", exp, actual_sha));
                }
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            if append {
                let mut f = fs::OpenOptions::new().create(true).append(true).open(&target).map_err(|e| e.to_string())?;
                f.write_all(&bytes).map_err(|e| e.to_string())?;
            } else {
                fs::write(&target, &bytes).map_err(|e| e.to_string())?;
            }
            Ok(json!({
                "ok": true,
                "path": target.display().to_string(),
                "bytesWritten": bytes.len(),
                "sha256": actual_sha,
            })
            .to_string())
        }
        _ => Err(format!("Unsupported turbo_file_transfer action: {}", action)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn som_annotation_and_dirty_rect_diff_work() {
        let mut frame1 = RgbaImage::from_pixel(200, 120, Rgba([20, 20, 20, 255]));
        let mut frame2 = frame1.clone();
        // Mutate a small 30x20 patch
        for y in 40..60 {
            for x in 80..110 {
                frame2.put_pixel(x, y, Rgba([250, 250, 250, 255]));
            }
        }
        let rect = compute_dirty_rect(&frame1, &frame2).expect("dirty rect");
        assert!(rect.0 <= 80 && rect.1 <= 40);
        assert!(rect.2 < 200 && rect.3 < 120);
        assert!(compute_dirty_rect(&frame1, &frame1).is_none());

        let elems = vec![SomElement {
            id: 1,
            name: "Submit".into(),
            role: "Button".into(),
            x: 10,
            y: 25,
            w: 60,
            h: 24,
            cx: 40,
            cy: 37,
        }];
        annotate_som_image(&mut frame1, &elems);
        let (jpg, mime) = encode_image(&DynamicImage::ImageRgba8(frame1), "jpeg", 80).unwrap();
        assert_eq!(mime, "image/jpeg");
        assert!(jpg.len() > 200);
    }
}
