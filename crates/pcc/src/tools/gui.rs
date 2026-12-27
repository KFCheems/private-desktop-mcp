use serde_json::{json, Value};
use std::process::Command;

pub fn turbo_gui(args: &Value) -> Result<String, String> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or("action is required")?;

    #[cfg(target_os = "windows")]
    return gui_windows(action, args);

    #[cfg(target_os = "macos")]
    return gui_macos(action, args);

    #[cfg(target_os = "linux")]
    return gui_linux(action, args);
}

#[cfg(target_os = "linux")]
fn gui_linux(action: &str, args: &Value) -> Result<String, String> {
    let x = args.get("x").and_then(|v| v.as_i64()).unwrap_or(0);
    let y = args.get("y").and_then(|v| v.as_i64()).unwrap_or(0);
    let run_ok = |bin: &str, cargs: &[String]| -> Result<String, String> {
        let out = Command::new(bin)
            .args(cargs)
            .output()
            .map_err(|e| format!("{}: {}", bin, e))?;
        if !out.status.success() {
            return Err(format!(
                "{} failed: {}",
                bin,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    };

    match action {
        "windows" => {
            if let Ok(out) = run_ok("wmctrl", &["-lG".into()]) {
                return Ok(json!({ "ok": true, "backend": "wmctrl", "windows": out.lines().collect::<Vec<_>>() }).to_string());
            }
            if let Ok(out) = run_ok("hyprctl", &["clients".into(), "-j".into()]) {
                return Ok(out);
            }
            if let Ok(out) = run_ok("xdotool", &["search".into(), "--onlyvisible".into(), "--name".into(), ".".into()]) {
                return Ok(json!({ "ok": true, "backend": "xdotool", "windowIds": out.lines().collect::<Vec<_>>() }).to_string());
            }
            Err("No Linux window lister found (install wmctrl, xdotool, or hyprctl)".into())
        }
        "focus" => {
            let title = args.get("title").and_then(|v| v.as_str()).ok_or("title is required")?;
            if run_ok("wmctrl", &["-a".into(), title.into()]).is_ok() {
                return Ok(json!({ "ok": true, "focused": title, "backend": "wmctrl" }).to_string());
            }
            run_ok("xdotool", &["search".into(), "--name".into(), title.into(), "windowactivate".into()])?;
            Ok(json!({ "ok": true, "focused": title, "backend": "xdotool" }).to_string())
        }
        "ui_tree" => {
            // Best-effort window + active window info on Linux
            let active = run_ok("xdotool", &["getactivewindow".into(), "getwindowname".into()])
                .unwrap_or_else(|_| "unknown".into());
            let geom = run_ok("xdotool", &["getactivewindow".into(), "getwindowgeometry".into()])
                .unwrap_or_default();
            let wins = run_ok("wmctrl", &["-lG".into()]).unwrap_or_default();
            Ok(json!({
                "ok": true,
                "platform": "linux",
                "activeWindow": active.trim(),
                "activeGeometry": geom.trim(),
                "windows": wins.lines().take(50).collect::<Vec<_>>()
            })
            .to_string())
        }
        "move" => {
            run_ok("xdotool", &["mousemove".into(), x.to_string(), y.to_string()])
                .or_else(|_| run_ok("ydotool", &["mousemove".into(), "--absolute".into(), "-x".into(), x.to_string(), "-y".into(), y.to_string()]))?;
            Ok(json!({ "ok": true, "action": "move", "x": x, "y": y }).to_string())
        }
        "click" | "double_click" | "right_click" => {
            let btn = if action == "right_click" { "3" } else { "1" };
            let mut cargs = vec!["mousemove".into(), x.to_string(), y.to_string(), "click".into()];
            if action == "double_click" {
                cargs.push("--repeat".into());
                cargs.push("2".into());
            }
            cargs.push(btn.into());
            run_ok("xdotool", &cargs)?;
            Ok(json!({ "ok": true, "action": action, "x": x, "y": y }).to_string())
        }
        "drag" => {
            let to_x = args.get("to_x").and_then(|v| v.as_i64()).ok_or("to_x is required")?;
            let to_y = args.get("to_y").and_then(|v| v.as_i64()).ok_or("to_y is required")?;
            run_ok("xdotool", &[
                "mousemove".into(), x.to_string(), y.to_string(),
                "mousedown".into(), "1".into(),
                "mousemove".into(), to_x.to_string(), to_y.to_string(),
                "mouseup".into(), "1".into(),
            ])?;
            Ok(json!({ "ok": true, "action": "drag", "from": [x, y], "to": [to_x, to_y] }).to_string())
        }
        "scroll" => {
            let delta = args.get("delta").and_then(|v| v.as_i64()).unwrap_or(-3);
            let btn = if delta > 0 { "4" } else { "5" };
            let clicks = delta.unsigned_abs().clamp(1, 20).to_string();
            run_ok("xdotool", &["click".into(), "--repeat".into(), clicks, btn.into()])?;
            Ok(json!({ "ok": true, "action": "scroll", "delta": delta }).to_string())
        }
        "type_text" => {
            let text = args.get("text").and_then(|v| v.as_str()).ok_or("text is required")?;
            run_ok("xdotool", &["type".into(), "--clearmodifiers".into(), "--".into(), text.into()])
                .or_else(|_| run_ok("wtype", &[text.into()]))?;
            Ok(json!({ "ok": true, "action": "type_text", "chars": text.chars().count() }).to_string())
        }
        "hotkey" => {
            let keys = args.get("keys").and_then(|v| v.as_str()).ok_or("keys is required (e.g. 'ctrl+c')")?;
            run_ok("xdotool", &["key".into(), "--clearmodifiers".into(), keys.into()])?;
            Ok(json!({ "ok": true, "action": "hotkey", "keys": keys }).to_string())
        }
        _ => Err(format!("Unsupported turbo_gui action: {}", action)),
    }
}

#[cfg(target_os = "windows")]
fn gui_windows(action: &str, args: &Value) -> Result<String, String> {
    let x = args.get("x").and_then(|v| v.as_i64()).unwrap_or(0);
    let y = args.get("y").and_then(|v| v.as_i64()).unwrap_or(0);
    let ps_run = |script: &str| -> Result<String, String> {
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let mouse_hdr = "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public class PccWin32 { [DllImport(\"user32.dll\")] public static extern bool SetCursorPos(int X, int Y); [DllImport(\"user32.dll\")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo); }';";

    match action {
        "windows" => {
            let s = "Get-Process | Where-Object { $_.MainWindowTitle -ne '' } | Select-Object Id, ProcessName, MainWindowTitle | ConvertTo-Json -Compress";
            ps_run(s)
        }
        "focus" => {
            let title = args.get("title").and_then(|v| v.as_str()).ok_or("title is required")?.replace('\'', "''");
            let s = format!("$ws = New-Object -ComObject WScript.Shell; $ok = $ws.AppActivate('{}'); @{{ ok = $ok; focused = '{}' }} | ConvertTo-Json -Compress", title, title);
            ps_run(&s)
        }
        "ui_tree" => {
            let max_nodes = args.get("max_nodes").and_then(|v| v.as_u64()).unwrap_or(60).clamp(1, 200);
            let s = format!(
                "Add-Type -AssemblyName UIAutomationClient; \
                 $root = [System.Windows.Automation.AutomationElement]::FocusedElement; \
                 if (-not $root) {{ $root = [System.Windows.Automation.AutomationElement]::RootElement }}; \
                 $win = $root; $w = [System.Windows.Automation.TreeWalker]::ControlViewWalker; \
                 while ($win -and $win.Current.ControlType -ne [System.Windows.Automation.ControlType]::Window -and $win -ne [System.Windows.Automation.AutomationElement]::RootElement) {{ $p = $w.GetParent($win); if (-not $p) {{ break }}; $win = $p }}; \
                 $all = $win.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition); \
                 $items = @(); $n = [Math]::Min($all.Count, {}); \
                 for ($i=0; $i -lt $n; $i++) {{ $el = $all.Item($i).Current; $r = $el.BoundingRectangle; if ($el.Name -or $r.Width -gt 0) {{ $items += @{{ name=$el.Name; type=$el.ControlType.ProgrammaticName; x=[int]$r.X; y=[int]$r.Y; w=[int]$r.Width; h=[int]$r.Height }} }} }}; \
                 @{{ ok=$true; window=$win.Current.Name; count=$items.Count; elements=$items }} | ConvertTo-Json -Compress -Depth 4",
                max_nodes
            );
            ps_run(&s)
        }
        "move" => {
            ps_run(&format!("{} [PccWin32]::SetCursorPos({}, {}) | Out-Null", mouse_hdr, x, y))?;
            Ok(json!({ "ok": true, "action": "move", "x": x, "y": y }).to_string())
        }
        "click" | "double_click" | "right_click" => {
            let ev = match action {
                "right_click" => "[PccWin32]::mouse_event(0x0008,0,0,0,[UIntPtr]::Zero); [PccWin32]::mouse_event(0x0010,0,0,0,[UIntPtr]::Zero);",
                "double_click" => "[PccWin32]::mouse_event(0x0002,0,0,0,[UIntPtr]::Zero); [PccWin32]::mouse_event(0x0004,0,0,0,[UIntPtr]::Zero); Start-Sleep -Milliseconds 50; [PccWin32]::mouse_event(0x0002,0,0,0,[UIntPtr]::Zero); [PccWin32]::mouse_event(0x0004,0,0,0,[UIntPtr]::Zero);",
                _ => "[PccWin32]::mouse_event(0x0002,0,0,0,[UIntPtr]::Zero); [PccWin32]::mouse_event(0x0004,0,0,0,[UIntPtr]::Zero);",
            };
            ps_run(&format!("{} [PccWin32]::SetCursorPos({}, {}) | Out-Null; {}", mouse_hdr, x, y, ev))?;
            Ok(json!({ "ok": true, "action": action, "x": x, "y": y }).to_string())
        }
        "drag" => {
            let to_x = args.get("to_x").and_then(|v| v.as_i64()).ok_or("to_x is required")?;
            let to_y = args.get("to_y").and_then(|v| v.as_i64()).ok_or("to_y is required")?;
            ps_run(&format!(
                "{} [PccWin32]::SetCursorPos({},{}) | Out-Null; [PccWin32]::mouse_event(0x0002,0,0,0,[UIntPtr]::Zero); Start-Sleep -Milliseconds 50; [PccWin32]::SetCursorPos({},{}) | Out-Null; [PccWin32]::mouse_event(0x0004,0,0,0,[UIntPtr]::Zero);",
                mouse_hdr, x, y, to_x, to_y
            ))?;
            Ok(json!({ "ok": true, "action": "drag", "from": [x, y], "to": [to_x, to_y] }).to_string())
        }
        "scroll" => {
            let delta = args.get("delta").and_then(|v| v.as_i64()).unwrap_or(-3) * 120;
            ps_run(&format!("{} [PccWin32]::mouse_event(0x0800,0,0,{},[UIntPtr]::Zero);", mouse_hdr, delta))?;
            Ok(json!({ "ok": true, "action": "scroll", "delta": delta }).to_string())
        }
        "type_text" | "hotkey" => {
            let raw = args
                .get(if action == "type_text" { "text" } else { "keys" })
                .and_then(|v| v.as_str())
                .ok_or("text/keys is required")?
                .replace('\'', "''");
            ps_run(&format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{}')", raw))?;
            Ok(json!({ "ok": true, "action": action }).to_string())
        }
        _ => Err(format!("Unsupported turbo_gui action: {}", action)),
    }
}

#[cfg(target_os = "macos")]
fn gui_macos(action: &str, args: &Value) -> Result<String, String> {
    let x = args.get("x").and_then(|v| v.as_i64()).unwrap_or(0);
    let y = args.get("y").and_then(|v| v.as_i64()).unwrap_or(0);
    let osa = |script: &str| -> Result<String, String> {
        let out = Command::new("osascript")
            .args(["-e", script])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };

    match action {
        "windows" => {
            let out = osa("tell application \"System Events\" to get {name, (name of every window)} of (every process whose visible is true)")?;
            Ok(json!({ "ok": true, "platform": "macos", "windows": out }).to_string())
        }
        "focus" => {
            let title = args.get("title").and_then(|v| v.as_str()).ok_or("title is required")?.replace('"', "\\\"");
            osa(&format!("tell application \"{}\" to activate", title))?;
            Ok(json!({ "ok": true, "focused": title }).to_string())
        }
        "ui_tree" => {
            let out = osa("tell application \"System Events\" to tell (first process whose frontmost is true) to get {name, (name of every UI element of window 1)} ")?;
            Ok(json!({ "ok": true, "platform": "macos", "uiTree": out }).to_string())
        }
        "type_text" => {
            let text = args.get("text").and_then(|v| v.as_str()).ok_or("text is required")?.replace('"', "\\\"");
            osa(&format!("tell application \"System Events\" to keystroke \"{}\"", text))?;
            Ok(json!({ "ok": true, "action": "type_text" }).to_string())
        }
        "hotkey" => {
            let keys = args.get("keys").and_then(|v| v.as_str()).ok_or("keys is required")?;
            let parts: Vec<&str> = keys.split('+').map(|s| s.trim()).collect();
            let key = parts.last().copied().unwrap_or("");
            let mut mods = Vec::new();
            for m in &parts[..parts.len().saturating_sub(1)] {
                match m.to_ascii_lowercase().as_str() {
                    "cmd" | "command" | "super" => mods.push("command down"),
                    "ctrl" | "control" => mods.push("control down"),
                    "alt" | "option" => mods.push("option down"),
                    "shift" => mods.push("shift down"),
                    _ => {}
                }
            }
            let script = if mods.is_empty() {
                format!("tell application \"System Events\" to keystroke \"{}\"", key)
            } else {
                format!("tell application \"System Events\" to keystroke \"{}\" using {{{}}}", key, mods.join(", "))
            };
            osa(&script)?;
            Ok(json!({ "ok": true, "action": "hotkey", "keys": keys }).to_string())
        }
        "click" | "double_click" | "right_click" | "move" => {
            let arg = match action {
                "click" => format!("c:{},{}", x, y),
                "double_click" => format!("dc:{},{}", x, y),
                "right_click" => format!("rc:{},{}", x, y),
                _ => format!("m:{},{}", x, y),
            };
            let out = Command::new("cliclick").arg(&arg).output().map_err(|e| format!("cliclick required on macOS for mouse ops: {}", e))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(json!({ "ok": true, "action": action, "x": x, "y": y }).to_string())
        }
        _ => Err(format!("Unsupported turbo_gui action on macOS: {}", action)),
    }
}
