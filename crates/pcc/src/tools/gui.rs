use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SomElement {
    pub id: usize,
    pub name: String,
    pub role: String,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub cx: i32,
    pub cy: i32,
}

static SOM_CACHE: OnceLock<Mutex<Vec<SomElement>>> = OnceLock::new();

pub fn set_som_elements(elems: Vec<SomElement>) {
    let cache = SOM_CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut g) = cache.lock() {
        *g = elems;
    }
}

pub fn get_som_element(id: usize) -> Option<SomElement> {
    let cache = SOM_CACHE.get_or_init(|| Mutex::new(Vec::new()));
    cache.lock().ok()?.iter().find(|e| e.id == id).cloned()
}

/// Collect interactive UI element bounding boxes for Set-of-Mark (SoM) screenshot annotation.
pub fn collect_ui_elements(max_elements: usize) -> Vec<SomElement> {
    let cap = max_elements.clamp(1, 100);
    #[cfg(target_os = "windows")]
    {
        let ps = format!(
            "Add-Type -AssemblyName UIAutomationClient; \
             $root = [System.Windows.Automation.AutomationElement]::FocusedElement; \
             if (-not $root) {{ $root = [System.Windows.Automation.AutomationElement]::RootElement }} \
             else {{ while ($root.Current.ControlType.ProgrammaticName -ne 'ControlType.Window' -and $root.Current.ProcessId -ne 0) {{ \
               $p = [System.Windows.Automation.TreeWalker]::ControlViewWalker.GetParent($root); \
               if (-not $p -or $p -eq [System.Windows.Automation.AutomationElement]::RootElement) {{ break }}; $root = $p }} }}; \
             $all = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition); \
             $res = @(); \
             foreach ($el in $all) {{ \
               if ($res.Count -ge {}) {{ break }}; \
               $r = $el.Current.BoundingRectangle; \
               if ($r.Width -ge 8 -and $r.Height -ge 8 -and -not [double]::IsInfinity($r.X) -and -not $el.Current.IsOffscreen) {{ \
                 $ct = $el.Current.ControlType.ProgrammaticName -replace 'ControlType\\.',''; \
                 if ($ct -in @('Button','Edit','MenuItem','TabItem','ListItem','Hyperlink','CheckBox','ComboBox','RadioButton')) {{ \
                   $res += @{{ name=$el.Current.Name; role=$ct; x=[int]$r.X; y=[int]$r.Y; w=[int]$r.Width; h=[int]$r.Height }} \
                 }} \
               }} \
             }}; \
             $res | ConvertTo-Json -Compress",
            cap
        );
        if let Ok(out) = Command::new("powershell").args(["-NoProfile", "-Command", &ps]).output() {
            if out.status.success() {
                if let Ok(val) = serde_json::from_slice::<Value>(&out.stdout) {
                    return parse_som_json(&val, cap);
                }
            }
        }
        return Vec::new();
    }

    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "tell application \"System Events\" to tell (first process whose frontmost is true) to \
             set elems to (UI elements of front window)\n\
             set out to \"\"\n\
             repeat with e in elems\n\
               try\n\
                 set p to position of e\n\
                 set s to size of e\n\
                 set n to name of e\n\
                 set r to role of e\n\
                 set out to out & n & \"|\" & r & \"|\" & (item 1 of p) & \"|\" & (item 2 of p) & \"|\" & (item 1 of s) & \"|\" & (item 2 of s) & linefeed\n\
               end try\n\
             end repeat\n\
             return out"
        );
        let mut elems = Vec::new();
        if let Ok(out) = Command::new("osascript").args(["-e", &script]).output() {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if elems.len() >= cap { break; }
                    let parts: Vec<&str> = line.split('|').collect();
                    if parts.len() == 6 {
                        if let (Ok(x), Ok(y), Ok(w), Ok(h)) = (
                            parts[2].trim().parse::<i32>(),
                            parts[3].trim().parse::<i32>(),
                            parts[4].trim().parse::<i32>(),
                            parts[5].trim().parse::<i32>(),
                        ) {
                            if w >= 8 && h >= 8 {
                                let id = elems.len() + 1;
                                elems.push(SomElement {
                                    id,
                                    name: parts[0].trim().to_string(),
                                    role: parts[1].trim().to_string(),
                                    x, y, w, h,
                                    cx: x + w / 2,
                                    cy: y + h / 2,
                                });
                            }
                        }
                    }
                }
            }
        }
        return elems;
    }

    #[cfg(target_os = "linux")]
    {
        let mut elems = Vec::new();
        // Try wmctrl -lG for visible window boxes
        if let Ok(out) = Command::new("wmctrl").args(["-lG"]).output() {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if elems.len() >= cap { break; }
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 8 {
                        if let (Ok(x), Ok(y), Ok(w), Ok(h)) = (
                            cols[2].parse::<i32>(),
                            cols[3].parse::<i32>(),
                            cols[4].parse::<i32>(),
                            cols[5].parse::<i32>(),
                        ) {
                            if w >= 20 && h >= 20 {
                                let id = elems.len() + 1;
                                elems.push(SomElement {
                                    id,
                                    name: cols[7..].join(" "),
                                    role: "Window".to_string(),
                                    x, y, w, h,
                                    cx: x + w / 2,
                                    cy: y + h / 2,
                                });
                            }
                        }
                    }
                }
            }
        }
        elems
    }
}

#[allow(dead_code)]
fn parse_som_json(val: &Value, cap: usize) -> Vec<SomElement> {
    let items: Vec<&Value> = match val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![val],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in items.into_iter().take(cap) {
        let x = item.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let y = item.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let w = item.get("w").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let h = item.get("h").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        if w >= 8 && h >= 8 {
            let id = out.len() + 1;
            out.push(SomElement {
                id,
                name: item.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                role: item.get("role").and_then(|v| v.as_str()).unwrap_or("Control").to_string(),
                x, y, w, h,
                cx: x + w / 2,
                cy: y + h / 2,
            });
        }
    }
    out
}

pub fn turbo_gui(args: &Value) -> Result<String, String> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or("action is required")?;

    // Set-of-Mark ID click resolution: map click_id / double_click_id / right_click_id -> (cx, cy)
    if matches!(action, "click_id" | "double_click_id" | "right_click_id") {
        let id = args
            .get("id")
            .and_then(|v| v.as_u64())
            .ok_or("id is required for click_id")? as usize;
        let elem = get_som_element(id)
            .ok_or_else(|| format!("SoM element #{} not found (run turbo_screenshot with annotate_ui: true first)", id))?;
        let mapped_action = match action {
            "double_click_id" => "double_click",
            "right_click_id" => "right_click",
            _ => "click",
        };
        let mut delegated = args.clone();
        if let Some(obj) = delegated.as_object_mut() {
            obj.insert("action".into(), json!(mapped_action));
            obj.insert("x".into(), json!(elem.cx));
            obj.insert("y".into(), json!(elem.cy));
        }
        let _ = turbo_gui(&delegated)?;
        return Ok(json!({
            "ok": true,
            "action": action,
            "id": id,
            "name": elem.name,
            "role": elem.role,
            "x": elem.cx,
            "y": elem.cy,
        })
        .to_string());
    }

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
        "bg_invoke" => {
            let ctrl_name = args
                .get("name")
                .or_else(|| args.get("text"))
                .and_then(|v| v.as_str())
                .ok_or("name is required for bg_invoke")?
                .replace('\'', "''");
            let win_title = args
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace('\'', "''");
            let s = format!(
                "Add-Type -AssemblyName UIAutomationClient; \
                 $root = [System.Windows.Automation.AutomationElement]::RootElement; \
                 $scope = $root; \
                 if ('{win}') {{ \
                   $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition); \
                   for ($i=0; $i -lt $wins.Count; $i++) {{ if ($wins.Item($i).Current.Name -like '*{win}*') {{ $scope = $wins.Item($i); break }} }} \
                 }}; \
                 $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, '{name}'); \
                 $el = $scope.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond); \
                 if (-not $el) {{ \
                   $all = $scope.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition); \
                   for ($i=0; $i -lt [Math]::Min($all.Count, 400); $i++) {{ if ($all.Item($i).Current.Name -like '*{name}*') {{ $el = $all.Item($i); break }} }} \
                 }}; \
                 if (-not $el) {{ throw 'Control not found: {name}' }}; \
                 $pat = $null; $used = ''; \
                 if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) {{ $pat.Invoke(); $used = 'InvokePattern' }} \
                 elseif ($el.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$pat)) {{ $pat.Toggle(); $used = 'TogglePattern' }} \
                 elseif ($el.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$pat)) {{ $pat.Select(); $used = 'SelectionItemPattern' }} \
                 else {{ throw 'Control does not support Invoke/Toggle/SelectionItem pattern' }}; \
                 @{{ ok=$true; action='bg_invoke'; focusFree=$true; pattern=$used; control=$el.Current.Name; window=$scope.Current.Name }} | ConvertTo-Json -Compress",
                win = win_title,
                name = ctrl_name
            );
            ps_run(&s)
        }
        "bg_set_value" => {
            let ctrl_name = args
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("name is required for bg_set_value")?
                .replace('\'', "''");
            let val = args
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or("text is required for bg_set_value")?
                .replace('\'', "''");
            let win_title = args
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace('\'', "''");
            let s = format!(
                "Add-Type -AssemblyName UIAutomationClient; \
                 $root = [System.Windows.Automation.AutomationElement]::RootElement; \
                 $scope = $root; \
                 if ('{win}') {{ \
                   $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition); \
                   for ($i=0; $i -lt $wins.Count; $i++) {{ if ($wins.Item($i).Current.Name -like '*{win}*') {{ $scope = $wins.Item($i); break }} }} \
                 }}; \
                 $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, '{name}'); \
                 $el = $scope.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond); \
                 if (-not $el) {{ \
                   $all = $scope.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition); \
                   for ($i=0; $i -lt [Math]::Min($all.Count, 400); $i++) {{ if ($all.Item($i).Current.Name -like '*{name}*') {{ $el = $all.Item($i); break }} }} \
                 }}; \
                 if (-not $el) {{ throw 'Control not found: {name}' }}; \
                 $pat = $null; \
                 if (-not $el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$pat)) {{ throw 'Control does not support ValuePattern' }}; \
                 $pat.SetValue('{val}'); \
                 @{{ ok=$true; action='bg_set_value'; focusFree=$true; pattern='ValuePattern'; control=$el.Current.Name; window=$scope.Current.Name }} | ConvertTo-Json -Compress",
                win = win_title,
                name = ctrl_name,
                val = val
            );
            ps_run(&s)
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

/// Zero-screenshot deterministic accessibility GUI script chain (`turbo_gui_chain`).
/// Executes focus/wait_ui/click_text/click_id/click/type_text/hotkey/sleep/assert_ui in ONE round-trip,
/// capturing a SoM annotated JPEG screenshot ONLY on failure (or when screenshot_on_end=true).
pub fn turbo_gui_chain(args: &Value) -> Result<Value, String> {
    let steps = args
        .get("steps")
        .and_then(|v| v.as_array())
        .ok_or("steps array is required")?;
    let screenshot_on_fail = args.get("screenshot_on_fail").and_then(|v| v.as_bool()).unwrap_or(true);
    let screenshot_on_end = args.get("screenshot_on_end").and_then(|v| v.as_bool()).unwrap_or(false);
    let t0 = std::time::Instant::now();
    let mut trace: Vec<Value> = Vec::new();
    let mut failed_err: Option<String> = None;

    for (idx, step) in steps.iter().take(40).enumerate() {
        let act = step.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let res: Result<String, String> = match act {
            "sleep" => {
                let ms = step.get("ms").and_then(|v| v.as_u64()).unwrap_or(200).clamp(10, 15_000);
                std::thread::sleep(std::time::Duration::from_millis(ms));
                Ok(format!("slept {}ms", ms))
            }
            "wait_ui" | "assert_ui" | "click_text" => {
                let needle = step
                    .get("text")
                    .or_else(|| step.get("name"))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("step #{}: text/name is required for {}", idx, act))?
                    .to_ascii_lowercase();
                let role_filter = step.get("role").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase());
                let timeout_ms = if act == "assert_ui" {
                    step.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(500)
                } else {
                    step.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(5_000)
                }
                .clamp(100, 30_000);
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
                let mut found: Option<SomElement> = None;
                loop {
                    let elems = collect_ui_elements(120);
                    if let Some(el) = elems.into_iter().find(|e| {
                        let name_ok = e.name.to_ascii_lowercase().contains(&needle);
                        let role_ok = match &role_filter {
                            Some(rf) => e.role.to_ascii_lowercase().contains(rf),
                            None => true,
                        };
                        name_ok && role_ok
                    }) {
                        found = Some(el);
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(180));
                }
                if let Some(el) = found {
                    if act == "click_text" {
                        turbo_gui(&json!({ "action": "click", "x": el.cx, "y": el.cy }))
                    } else {
                        Ok(json!({ "matched": el.name, "role": el.role, "cx": el.cx, "cy": el.cy }).to_string())
                    }
                } else {
                    Err(format!("UI element '{}' not found within {}ms", needle, timeout_ms))
                }
            }
            _ => turbo_gui(step),
        };

        match res {
            Ok(msg) => trace.push(json!({ "index": idx, "action": act, "ok": true, "output": msg })),
            Err(e) => {
                trace.push(json!({ "index": idx, "action": act, "ok": false, "error": e }));
                failed_err = Some(format!("Step #{} ({}) failed: {}", idx, act, e));
                break;
            }
        }
    }

    let ok = failed_err.is_none();
    let summary = json!({
        "ok": ok,
        "completedSteps": trace.len(),
        "totalSteps": steps.len(),
        "elapsedMs": t0.elapsed().as_millis() as u64,
        "error": failed_err,
        "trace": trace,
    })
    .to_string();

    let mut content = vec![json!({ "type": "text", "text": summary })];
    if (!ok && screenshot_on_fail) || (ok && screenshot_on_end) {
        if let Ok(shot) = crate::tools::media::turbo_screenshot(&json!({
            "annotate_ui": true,
            "format": "jpeg",
            "quality": 75
        })) {
            if let Some(arr) = shot.get("content").and_then(|v| v.as_array()) {
                for blk in arr {
                    if blk.get("type").and_then(|t| t.as_str()) == Some("image") {
                        content.push(blk.clone());
                    }
                }
            }
        }
    }

    Ok(json!({
        "content": content,
        "isError": !ok
    }))
}
