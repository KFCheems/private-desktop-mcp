use crate::hub::{
    build_device_list, derive_lane, forward_to_node, online_device_names, ping_node,
    resolve_target_node, sort_nodes, tool_error, ConnectedNode, HubState,
};
use futures_util::future::join_all;
use rand::rngs::OsRng;
use rand::RngCore;
use regex::Regex;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

const READONLY_META_TOOLS: &[&str] = &["relay_list_devices", "relay_ping_device"];
const READONLY_UPSTREAM_TOOLS: &[&str] = &[
    "turbo_read_files",
    "turbo_search",
    "turbo_sysinfo",
    "turbo_tree",
    "turbo_git",
    "turbo_screenshot",
    "turbo_annotate",
    "turbo_locate",
    "turbo_symbol",
    "turbo_read_batch",
];

#[derive(Debug, Clone)]
pub(crate) struct NodeCallResult {
    pub(crate) ok: bool,
    pub(crate) status: u16,
    pub(crate) device: Option<String>,
    pub(crate) text: String,
    pub(crate) structured_content: Option<Value>,
    pub(crate) images: Vec<Value>,
    pub(crate) elapsed_ms: u64,
    pub(crate) error: Option<String>,
}

fn rand_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub(crate) fn is_readonly_batch_call(tool: &str, args: &Value) -> bool {
    if READONLY_META_TOOLS.contains(&tool) || READONLY_UPSTREAM_TOOLS.contains(&tool) {
        return true;
    }
    match tool {
        "turbo_job" => {
            let act = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list")
                .to_ascii_lowercase();
            matches!(act.as_str(), "list" | "status" | "output")
        }
        "turbo_fs" | "turbo_file_transfer" => {
            let act = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            act == "stat"
        }
        "turbo_mem" => {
            let act = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            matches!(act.as_str(), "list" | "get" | "grep" | "stats")
        }
        _ => false,
    }
}

pub(crate) fn strip_exec_header(s: &str) -> &str {
    if s.starts_with("[EXIT ") {
        if let Some(pos) = s.find('\n') {
            return &s[pos + 1..];
        }
    }
    s
}

pub(crate) fn interp_vars(val: &Value, step_texts: &[String]) -> Value {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"\$\{steps\[(\d+)\]\.(text|trim|first_line|last_line|json\.[A-Za-z0-9_.-]+)\}")
            .unwrap()
    });
    match val {
        Value::String(s) => {
            if !s.contains("${steps[") {
                return val.clone();
            }
            let replaced = re.replace_all(s, |caps: &regex::Captures| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let Ok(idx) = caps[1].parse::<usize>() else {
                    return full.to_string();
                };
                let Some(raw) = step_texts.get(idx) else {
                    return full.to_string();
                };
                let expr = &caps[2];
                if expr == "text" {
                    return raw.clone();
                }
                let body = strip_exec_header(raw);
                match expr {
                    "trim" => body.trim().to_string(),
                    "first_line" => body.lines().next().unwrap_or("").trim().to_string(),
                    "last_line" => body
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                    _ if expr.starts_with("json.") => {
                        let Ok(mut cur) = serde_json::from_str::<Value>(body.trim()) else {
                            return full.to_string();
                        };
                        for seg in expr[5..].split('.') {
                            match cur {
                                Value::Object(ref map) => {
                                    if let Some(next) = map.get(seg) {
                                        cur = next.clone();
                                    } else {
                                        return full.to_string();
                                    }
                                }
                                _ => return full.to_string(),
                            }
                        }
                        match cur {
                            Value::String(inner) => inner,
                            other => other.to_string(),
                        }
                    }
                    _ => full.to_string(),
                }
            });
            Value::String(replaced.into_owned())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|v| interp_vars(v, step_texts)).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), interp_vars(v, step_texts)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Split `"device:/path"` or `"DESKTOP-TT4QAPO:C:\\Users\\..."` on the FIRST `:` only.
pub(crate) fn parse_transfer_spec(spec: &str) -> Result<(&str, &str), String> {
    let trimmed = spec.trim();
    let (dev, path) = trimmed
        .split_once(':')
        .ok_or_else(|| format!("Invalid transfer spec '{}' (expected 'device:path')", spec))?;
    let dev = dev.trim();
    let path = path.trim();
    if dev.is_empty() || path.is_empty() {
        return Err(format!("Invalid transfer spec '{}' (empty device or path)", spec));
    }
    Ok((dev, path))
}

fn jsonrpc_envelope(
    rpc_id: Value,
    payload: Value,
    is_error: bool,
    extra_images: Vec<Value>,
) -> String {
    let mut content = vec![json!({
        "type": "text",
        "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string())
    })];
    content.extend(extra_images);
    json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "content": content,
            "structuredContent": payload,
            "isError": is_error
        }
    })
    .to_string()
}

pub(crate) fn call_tool_on_hub<'a>(
    state: &'a Arc<HubState>,
    target_hint: &'a str,
    session_id: Option<&'a str>,
    tool_name: &'a str,
    tool_args: Value,
) -> Pin<Box<dyn Future<Output = NodeCallResult> + Send + 'a>> {
    Box::pin(async move {
        let t0 = Instant::now();
        let device_label = if target_hint.is_empty() {
            None
        } else {
            Some(target_hint.to_string())
        };

        if tool_name == "relay_list_devices" {
            let list = build_device_list(state, session_id).await;
            let sc = json!({
                "hubVersion": crate::config::PKG_VERSION,
                "onlineCount": list.len(),
                "devices": list
            });
            return NodeCallResult {
                ok: true,
                status: 200,
                device: device_label,
                text: serde_json::to_string_pretty(&list).unwrap_or_default(),
                structured_content: Some(sc),
                images: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: None,
            };
        }

        if tool_name == "relay_select_device" {
            let hint = tool_args
                .get("device_id")
                .or_else(|| tool_args.get("device_name"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            let mut nodes: Vec<ConnectedNode> = state.nodes.read().await.values().cloned().collect();
            sort_nodes(&mut nodes);
            let matched = if hint.is_empty() {
                None
            } else {
                nodes
                    .iter()
                    .find(|n| n.device_id == hint || n.name.eq_ignore_ascii_case(hint))
                    .cloned()
            };
            let Some(node) = matched else {
                let names = online_device_names(state).await;
                let msg = if hint.is_empty() {
                    format!("device_name or device_id is required. Online: {}", names)
                } else {
                    format!("Device '{}' not found online. Online: {}", hint, names)
                };
                return NodeCallResult {
                    ok: false,
                    status: 404,
                    device: device_label,
                    text: msg.clone(),
                    structured_content: None,
                    images: Vec::new(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error: Some(msg),
                };
            };
            *state.default_selected.write().await = Some(node.device_id.clone());
            if let Some(sid) = session_id {
                state
                    .session_targets
                    .write()
                    .await
                    .insert(sid.to_string(), node.device_id.clone());
            }
            let info = json!({
                "ok": true,
                "selected": {
                    "id": node.device_id,
                    "name": node.name,
                    "platform": node.platform,
                    "arch": node.arch,
                    "cliVersion": node.version,
                    "context": node.context,
                },
                "sessionScoped": session_id.is_some()
            });
            return NodeCallResult {
                ok: true,
                status: 200,
                device: Some(node.name),
                text: serde_json::to_string_pretty(&info).unwrap_or_default(),
                structured_content: Some(info),
                images: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: None,
            };
        }

        if tool_name == "relay_ping_device" {
            let hint = tool_args
                .get("device_id")
                .or_else(|| tool_args.get("device_name"))
                .or_else(|| tool_args.get("_device"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or(target_hint);
            let Some(target) = resolve_target_node(state, hint, session_id).await else {
                let msg = if hint.is_empty() {
                    "No device connected to local pcc-hub".to_string()
                } else {
                    let available = online_device_names(state).await;
                    format!("Device '{}' not found online. Online: {}", hint, available)
                };
                return NodeCallResult {
                    ok: false,
                    status: 503,
                    device: device_label,
                    text: msg.clone(),
                    structured_content: None,
                    images: Vec::new(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error: Some(msg),
                };
            };
            let ping = ping_node(state, &target).await;
            let ok = ping.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let err = if ok {
                None
            } else {
                ping.get("error").and_then(|v| v.as_str()).map(|s| s.to_string())
            };
            return NodeCallResult {
                ok,
                status: if ok { 200 } else { 504 },
                device: Some(target.name),
                text: serde_json::to_string_pretty(&ping).unwrap_or_default(),
                structured_content: Some(ping),
                images: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: err,
            };
        }

        if tool_name == "relay_transfer" {
            let src_dev = tool_args.get("source_device").and_then(|v| v.as_str()).unwrap_or("");
            let src_path = tool_args.get("source_path").and_then(|v| v.as_str()).unwrap_or("");
            let dst_dev = tool_args.get("dest_device").and_then(|v| v.as_str()).unwrap_or("");
            let dst_path = tool_args.get("dest_path").and_then(|v| v.as_str()).unwrap_or("");
            let try_p2p = tool_args.get("p2p").and_then(|v| v.as_bool()).unwrap_or(true);
            let chunk_size = tool_args
                .get("chunk_size")
                .and_then(|v| v.as_u64())
                .unwrap_or(524_288) as usize;
            let verify = tool_args.get("verify").and_then(|v| v.as_bool()).unwrap_or(true);
            return match transfer_files(
                state,
                session_id,
                src_dev,
                src_path,
                dst_dev,
                dst_path,
                try_p2p,
                chunk_size,
                verify,
            )
            .await
            {
                Ok(val) => NodeCallResult {
                    ok: true,
                    status: 200,
                    device: Some(format!("{}->{}", src_dev, dst_dev)),
                    text: serde_json::to_string_pretty(&val).unwrap_or_default(),
                    structured_content: Some(val),
                    images: Vec::new(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error: None,
                },
                Err(e) => NodeCallResult {
                    ok: false,
                    status: 500,
                    device: Some(format!("{}->{}", src_dev, dst_dev)),
                    text: e.clone(),
                    structured_content: None,
                    images: Vec::new(),
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error: Some(e),
                },
            };
        }

        let explicit = if !target_hint.is_empty() {
            target_hint.to_string()
        } else {
            tool_args
                .get("_device")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };

        let Some(target) = resolve_target_node(state, &explicit, session_id).await else {
            let msg = if explicit.is_empty() {
                "No device connected to local pcc-hub".to_string()
            } else {
                let available = online_device_names(state).await;
                format!("Device '{}' not found online. Online: {}", explicit, available)
            };
            return NodeCallResult {
                ok: false,
                status: 503,
                device: if explicit.is_empty() { None } else { Some(explicit) },
                text: msg.clone(),
                structured_content: None,
                images: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: Some(msg),
            };
        };

        let mut cleaned_args = tool_args;
        if let Some(map) = cleaned_args.as_object_mut() {
            map.remove("_device");
        }
        let body = json!({
            "jsonrpc": "2.0",
            "id": format!("hub-{}", uuid::Uuid::new_v4()),
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": cleaned_args
            }
        })
        .to_string();

        let lane = derive_lane(session_id);
        match forward_to_node(state, &target, body, &lane).await {
            Ok((status, resp_body)) => {
                let parsed: Value = serde_json::from_str(&resp_body).unwrap_or(Value::Null);
                let mut images = Vec::new();
                let mut text = String::new();
                if let Some(blocks) = parsed
                    .get("result")
                    .and_then(|r| r.get("content"))
                    .and_then(|c| c.as_array())
                {
                    for blk in blocks {
                        let btype = blk.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if btype == "image"
                            && blk.get("data").is_some()
                            && blk.get("mimeType").is_some()
                        {
                            images.push(blk.clone());
                        } else if btype == "text" && text.is_empty() {
                            text = blk
                                .get("text")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                        }
                    }
                }
                let rpc_err_msg = parsed
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .map(|s| s.to_string());
                let is_err = status >= 400
                    || rpc_err_msg.is_some()
                    || parsed
                        .get("result")
                        .and_then(|r| r.get("isError"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                if text.is_empty() {
                    if let Some(ref em) = rpc_err_msg {
                        text = em.clone();
                    } else if parsed.is_null() {
                        text = resp_body.chars().take(4000).collect();
                    }
                }
                let structured = parsed
                    .get("result")
                    .and_then(|r| r.get("structuredContent"))
                    .cloned();
                let error = if is_err {
                    rpc_err_msg.or_else(|| {
                        if text.is_empty() {
                            Some(format!("Tool '{}' failed on {}", tool_name, target.name))
                        } else {
                            Some(text.clone())
                        }
                    })
                } else {
                    None
                };
                NodeCallResult {
                    ok: !is_err,
                    status,
                    device: Some(target.name),
                    text,
                    structured_content: structured,
                    images,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    error,
                }
            }
            Err((status, err_body)) => NodeCallResult {
                ok: false,
                status,
                device: Some(target.name),
                text: err_body.clone(),
                structured_content: None,
                images: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                error: Some(err_body),
            },
        }
    })
}

pub(crate) async fn handle_relay_batch(
    state: &Arc<HubState>,
    rpc_id: Value,
    args: &Value,
    session_id: Option<&str>,
    read_only_strict: bool,
) -> String {
    let name = if read_only_strict {
        "relay_read_batch"
    } else {
        "relay_batch"
    };
    let Some(calls) = args.get("calls").and_then(|v| v.as_array()) else {
        return tool_error(rpc_id, format!("{} requires 1 to 20 calls", name));
    };
    if calls.is_empty() || calls.len() > 20 {
        return tool_error(rpc_id, format!("{} requires 1 to 20 calls", name));
    }

    let sequential = !read_only_strict && args.get("sequential").and_then(|v| v.as_bool()).unwrap_or(false);
    let stop_on_error = if let Some(b) = args.get("stop_on_error").and_then(|v| v.as_bool()) {
        b
    } else if let Some(c) = args.get("continue_on_error").and_then(|v| v.as_bool()) {
        !c
    } else {
        sequential
    };

    let t0 = Instant::now();
    let mut forwarded_images = Vec::new();
    let mut results: Vec<Value> = Vec::with_capacity(calls.len());
    let mut stopped_early = false;
    let mut skipped_count = 0usize;

    if sequential {
        let mut step_texts: Vec<String> = Vec::with_capacity(calls.len());
        let mut failed_idx: Option<usize> = None;

        for (index, sub) in calls.iter().enumerate() {
            let sub_tool = sub
                .get("tool")
                .or_else(|| sub.get("name"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            let sub_dev = sub
                .get("device")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");

            if let Some(fidx) = failed_idx {
                skipped_count += 1;
                step_texts.push(String::new());
                results.push(json!({
                    "index": index,
                    "tool": sub_tool,
                    "device": if sub_dev.is_empty() { Value::Null } else { Value::String(sub_dev.to_string()) },
                    "ok": false,
                    "skipped": true,
                    "error": format!("Skipped due to earlier failure at step #{}", fidx),
                    "elapsedMs": 0
                }));
                continue;
            }

            if sub_tool.is_empty()
                || matches!(sub_tool, "relay_batch" | "relay_read_batch" | "hub_script")
            {
                step_texts.push(String::new());
                results.push(json!({
                    "index": index,
                    "tool": sub_tool,
                    "device": if sub_dev.is_empty() { Value::Null } else { Value::String(sub_dev.to_string()) },
                    "ok": false,
                    "error": format!("Invalid or nested {} tool", name),
                    "elapsedMs": 0
                }));
                if stop_on_error {
                    stopped_early = true;
                    failed_idx = Some(index);
                }
                continue;
            }

            let raw_args = sub
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let sub_args = interp_vars(&raw_args, &step_texts);
            let effective_dev = if !sub_dev.is_empty() {
                sub_dev.to_string()
            } else {
                sub_args
                    .get("_device")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };

            let res = call_tool_on_hub(state, &effective_dev, session_id, sub_tool, sub_args).await;
            forwarded_images.extend(res.images);
            let step_text = if !res.text.is_empty() {
                res.text.clone()
            } else if let Some(ref sc) = res.structured_content {
                sc.to_string()
            } else {
                String::new()
            };
            step_texts.push(step_text);

            let mut entry = json!({
                "index": index,
                "tool": sub_tool,
                "device": res.device,
                "ok": res.ok,
                "status": res.status,
                "elapsedMs": res.elapsed_ms,
            });
            if let Some(sc) = res.structured_content {
                entry["structuredContent"] = sc;
            } else if let Some(err) = res.error {
                entry["error"] = Value::String(err);
            } else {
                entry["text"] = Value::String(res.text);
            }
            results.push(entry);

            if !res.ok && stop_on_error {
                stopped_early = true;
                failed_idx = Some(index);
            }
        }
    } else {
        let futs = calls.iter().enumerate().map(|(index, sub)| {
            let state = state.clone();
            let sid = session_id.map(|s| s.to_string());
            let sub_tool = sub
                .get("tool")
                .or_else(|| sub.get("name"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let sub_dev = sub
                .get("device")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let sub_args = sub
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            async move {
                if sub_tool.is_empty()
                    || matches!(sub_tool.as_str(), "relay_batch" | "relay_read_batch" | "hub_script")
                {
                    return (
                        json!({
                            "index": index,
                            "tool": sub_tool,
                            "device": if sub_dev.is_empty() { Value::Null } else { Value::String(sub_dev) },
                            "ok": false,
                            "error": format!("Invalid or nested {} tool", name),
                            "elapsedMs": 0
                        }),
                        Vec::new(),
                    );
                }
                if read_only_strict && !is_readonly_batch_call(&sub_tool, &sub_args) {
                    return (
                        json!({
                            "index": index,
                            "tool": sub_tool,
                            "device": if sub_dev.is_empty() { Value::Null } else { Value::String(sub_dev) },
                            "ok": false,
                            "status": 403,
                            "error": format!("Blocked by relay_read_batch: \"{}\" is not a read-only tool; use relay_batch for mutating operations.", sub_tool),
                            "elapsedMs": 0
                        }),
                        Vec::new(),
                    );
                }
                let effective_dev = if !sub_dev.is_empty() {
                    sub_dev.clone()
                } else {
                    sub_args
                        .get("_device")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default()
                };
                let res = call_tool_on_hub(
                    &state,
                    &effective_dev,
                    sid.as_deref(),
                    &sub_tool,
                    sub_args,
                )
                .await;
                let mut entry = json!({
                    "index": index,
                    "tool": sub_tool,
                    "device": res.device,
                    "ok": res.ok,
                    "status": res.status,
                    "elapsedMs": res.elapsed_ms,
                });
                if let Some(sc) = res.structured_content {
                    entry["structuredContent"] = sc;
                } else if let Some(err) = res.error {
                    entry["error"] = Value::String(err);
                } else {
                    entry["text"] = Value::String(res.text);
                }
                (entry, res.images)
            }
        });

        for (entry, imgs) in join_all(futs).await {
            results.push(entry);
            forwarded_images.extend(imgs);
        }
    }

    let ok_count = results
        .iter()
        .filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
        .count();
    let count = results.len();
    let mut payload = json!({
        "mode": if sequential { "sequential" } else { "parallel" },
        "count": count,
        "okCount": ok_count,
        "errorCount": count - ok_count,
        "readOnly": read_only_strict,
        "elapsedMs": t0.elapsed().as_millis() as u64,
        "results": results,
    });
    if sequential {
        payload["skippedCount"] = json!(skipped_count);
        payload["stoppedEarly"] = json!(stopped_early);
    }
    jsonrpc_envelope(rpc_id, payload, ok_count == 0 && count > 0, forwarded_images)
}

async fn call_transfer_node(
    state: &Arc<HubState>,
    session_id: Option<&str>,
    dev_name: &str,
    tool_args: Value,
) -> Result<Value, String> {
    let res = call_tool_on_hub(state, dev_name, session_id, "turbo_file_transfer", tool_args).await;
    if !res.ok {
        return Err(res
            .error
            .unwrap_or_else(|| format!("Transfer call failed on {}", dev_name)));
    }
    serde_json::from_str::<Value>(&res.text)
        .map_err(|e| format!("Invalid transfer JSON from {}: {} ({})", dev_name, e, res.text))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn transfer_files(
    state: &Arc<HubState>,
    session_id: Option<&str>,
    src_dev: &str,
    src_path: &str,
    dst_dev: &str,
    dst_path: &str,
    try_p2p: bool,
    chunk_size: usize,
    verify: bool,
) -> Result<Value, String> {
    let src_dev = src_dev.trim();
    let src_path = src_path.trim();
    let dst_dev = dst_dev.trim();
    let dst_path = dst_path.trim();
    if src_dev.is_empty() || src_path.is_empty() || dst_dev.is_empty() || dst_path.is_empty() {
        return Err("source_device, source_path, dest_device, and dest_path are required".into());
    }

    let t0 = Instant::now();
    let src_node = resolve_target_node(state, src_dev, session_id)
        .await
        .ok_or_else(|| {
            format!(
                "Source device '{}' not found online",
                src_dev
            )
        })?;
    let dst_node = resolve_target_node(state, dst_dev, session_id)
        .await
        .ok_or_else(|| {
            format!(
                "Destination device '{}' not found online",
                dst_dev
            )
        })?;

    let eff_chunk = chunk_size.clamp(16_384, 2_097_152);
    let mut p2p_fallback_reason = String::new();

    if try_p2p && src_node.device_id != dst_node.device_id {
        let key_hex = rand_hex(32);
        let token = rand_hex(16);
        let listen_res = call_transfer_node(
            state,
            session_id,
            &dst_node.name,
            json!({
                "action": "p2p_listen",
                "path": dst_path,
                "key_hex": key_hex,
                "token": token,
                "timeout_secs": 30
            }),
        )
        .await;

        match listen_res {
            Ok(listen) => {
                if let (Some(true), Some(addr)) = (
                    listen.get("ok").and_then(|v| v.as_bool()),
                    listen.get("addr").and_then(|v| v.as_str()),
                ) {
                    match call_transfer_node(
                        state,
                        session_id,
                        &src_node.name,
                        json!({
                            "action": "p2p_send",
                            "path": src_path,
                            "peer_addr": addr,
                            "key_hex": key_hex,
                            "token": token,
                            "timeout_secs": 10
                        }),
                    )
                    .await
                    {
                        Ok(sent) if sent.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) => {
                            let sha = sent
                                .get("sha256")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let mut out = json!({
                                "ok": true,
                                "transport": "tailscale-p2p-direct",
                                "peer": addr,
                                "sourceDevice": src_node.name,
                                "sourcePath": src_path,
                                "destDevice": dst_node.name,
                                "destPath": dst_path,
                                "bytes": sent.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
                                "chunks": sent.get("chunks").and_then(|v| v.as_u64()).unwrap_or(0),
                                "sourceSha256": sha,
                                "throughputMbps": sent.get("throughputMbps").and_then(|v| v.as_f64()).unwrap_or(0.0),
                                "p2pElapsedMs": sent.get("elapsedMs").and_then(|v| v.as_u64()).unwrap_or(0),
                                "elapsedMs": t0.elapsed().as_millis() as u64,
                            });
                            if verify {
                                out["destSha256"] = json!(sha);
                                out["verified"] = json!(true);
                            }
                            return Ok(out);
                        }
                        Ok(sent) => {
                            p2p_fallback_reason = sent
                                .get("error")
                                .and_then(|v| v.as_str())
                                .unwrap_or("p2p_send returned ok=false")
                                .chars()
                                .take(160)
                                .collect();
                        }
                        Err(e) => {
                            p2p_fallback_reason = e.chars().take(160).collect();
                        }
                    }
                } else {
                    p2p_fallback_reason = "p2p_listen did not return peer addr".to_string();
                }
            }
            Err(e) => {
                p2p_fallback_reason = e.chars().take(160).collect();
            }
        }
    }

    // Hub chunked-relay fallback
    let st = call_transfer_node(
        state,
        session_id,
        &src_node.name,
        json!({ "action": "stat", "path": src_path }),
    )
    .await?;
    let total_size = st.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let source_sha = st
        .get("sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let mut offset = 0u64;
    let mut chunks = 0u64;
    while offset < total_size || (total_size == 0 && chunks == 0) {
        let dl = call_transfer_node(
            state,
            session_id,
            &src_node.name,
            json!({
                "action": "download",
                "path": src_path,
                "offset": offset,
                "length": eff_chunk
            }),
        )
        .await?;
        let b64 = dl
            .get("dataBase64")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let bytes_read = dl.get("bytesRead").and_then(|v| v.as_u64()).unwrap_or(0);
        let chunk_sha = dl
            .get("chunkSha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let eof = dl.get("eof").and_then(|v| v.as_bool()).unwrap_or(false);

        call_transfer_node(
            state,
            session_id,
            &dst_node.name,
            json!({
                "action": "upload",
                "path": dst_path,
                "data_base64": b64,
                "sha256": chunk_sha,
                "append": chunks > 0
            }),
        )
        .await?;

        offset = offset.saturating_add(bytes_read);
        chunks += 1;
        if eof || bytes_read == 0 {
            break;
        }
    }

    let mut out = json!({
        "ok": true,
        "transport": "hub-chunked-relay",
        "sourceDevice": src_node.name,
        "sourcePath": src_path,
        "destDevice": dst_node.name,
        "destPath": dst_path,
        "bytes": total_size,
        "chunks": chunks,
        "sourceSha256": source_sha,
        "elapsedMs": t0.elapsed().as_millis() as u64,
    });
    if !p2p_fallback_reason.is_empty() {
        out["p2pFallbackReason"] = json!(p2p_fallback_reason);
    }
    if verify {
        let dst_stat = call_transfer_node(
            state,
            session_id,
            &dst_node.name,
            json!({ "action": "stat", "path": dst_path }),
        )
        .await?;
        let dest_sha = dst_stat
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let verified = !source_sha.is_empty()
            && !dest_sha.is_empty()
            && source_sha.eq_ignore_ascii_case(&dest_sha);
        if !verified {
            return Err(format!(
                "End-to-end SHA-256 mismatch: source={} dest={}",
                source_sha, dest_sha
            ));
        }
        out["destSha256"] = json!(dest_sha);
        out["verified"] = json!(true);
    }

    Ok(out)
}

pub(crate) async fn handle_relay_transfer(
    state: &Arc<HubState>,
    rpc_id: Value,
    args: &Value,
    session_id: Option<&str>,
) -> String {
    let t0 = Instant::now();
    let src_dev = args.get("source_device").and_then(|v| v.as_str()).unwrap_or("");
    let src_path = args.get("source_path").and_then(|v| v.as_str()).unwrap_or("");
    let dst_dev = args.get("dest_device").and_then(|v| v.as_str()).unwrap_or("");
    let dst_path = args.get("dest_path").and_then(|v| v.as_str()).unwrap_or("");
    let try_p2p = args.get("p2p").and_then(|v| v.as_bool()).unwrap_or(true);
    let chunk_size = args
        .get("chunk_size")
        .and_then(|v| v.as_u64())
        .unwrap_or(524_288) as usize;
    let verify = args.get("verify").and_then(|v| v.as_bool()).unwrap_or(true);

    match transfer_files(
        state, session_id, src_dev, src_path, dst_dev, dst_path, try_p2p, chunk_size, verify,
    )
    .await
    {
        Ok(val) => jsonrpc_envelope(rpc_id, val, false, Vec::new()),
        Err(err) => jsonrpc_envelope(
            rpc_id,
            json!({
                "ok": false,
                "error": err,
                "elapsedMs": t0.elapsed().as_millis() as u64
            }),
            true,
            Vec::new(),
        ),
    }
}

fn build_fleet_upgrade_command(is_win: bool, tag_flag: &str, restart: bool) -> String {
    if is_win {
        let restart_ps = if restart {
            concat!(
                "\n$pccRestart = @'\n",
                "Start-Sleep -Seconds 2\n",
                "Get-Process pcc -ErrorAction SilentlyContinue | Stop-Process -Force\n",
                "Start-Sleep -Milliseconds 400\n",
                "if (Test-Path \"$env:USERPROFILE\\homelab-tools\\start-pcc-local.ps1\") { & \"$env:USERPROFILE\\homelab-tools\\start-pcc-local.ps1\" }\n",
                "if (Test-Path \"$env:USERPROFILE\\homelab-tools\\start-pcc.ps1\") { & \"$env:USERPROFILE\\homelab-tools\\start-pcc.ps1\" } else { Start-Process \"$env:LOCALAPPDATA\\pcc\\pcc.exe\" -ArgumentList up -WindowStyle Hidden }\n",
                "'@\n",
                "$pccRestartPath = Join-Path $env:TEMP 'pcc-restart.ps1'\n",
                "Set-Content -Path $pccRestartPath -Value $pccRestart -Encoding UTF8\n",
                "Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',$pccRestartPath"
            )
        } else {
            ""
        };
        format!(
            "$pcc = if (Test-Path \"$env:LOCALAPPDATA\\pcc\\pcc.exe\") {{ \"$env:LOCALAPPDATA\\pcc\\pcc.exe\" }} else {{ (Get-Command pcc.exe -ErrorAction Stop).Source }}; & $pcc upgrade{tf}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}; & $pcc --version{rp}",
            tf = tag_flag,
            rp = restart_ps
        )
    } else {
        let restart_sh = if restart {
            " && (nohup sh -c 'sleep 2; for u in pcc.service pcc-local.service pcc-hub.service; do systemctl --user is-active --quiet \"$u\" && systemctl --user restart \"$u\"; done' >/dev/null 2>&1 &)"
        } else {
            ""
        };
        format!(
            "PCC=$(command -v pcc 2>/dev/null || echo \"$HOME/.local/bin/pcc\") && \"$PCC\" upgrade{tf} && \"$PCC\" --version{rs}",
            tf = tag_flag,
            rs = restart_sh
        )
    }
}

pub(crate) async fn handle_relay_fleet_upgrade(
    state: &Arc<HubState>,
    rpc_id: Value,
    args: &Value,
    session_id: Option<&str>,
) -> String {
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    let ver_re = VER_RE.get_or_init(|| Regex::new(r"\bpcc\s+(\d+\.\d+\.\d+[^\s]*)").unwrap());

    let t0 = Instant::now();
    let want_tag: String = args
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '.' | '_' | '-'))
        .collect();
    let restart = args.get("restart").and_then(|v| v.as_bool()).unwrap_or(true);
    let filter: Vec<String> = args
        .get("devices")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut targets: Vec<ConnectedNode> = state
        .nodes
        .read()
        .await
        .values()
        .filter(|n| {
            if filter.is_empty() {
                true
            } else {
                filter.iter().any(|q| {
                    n.device_id.eq_ignore_ascii_case(q) || n.name.eq_ignore_ascii_case(q)
                })
            }
        })
        .cloned()
        .collect();
    sort_nodes(&mut targets);

    if targets.is_empty() {
        return jsonrpc_envelope(
            rpc_id,
            json!({
                "ok": false,
                "error": "No matching online devices found for fleet upgrade"
            }),
            true,
            Vec::new(),
        );
    }

    let tag_flag = if want_tag.is_empty() {
        String::new()
    } else {
        format!(" --tag {}", want_tag)
    };

    let futs = targets.into_iter().map(|dev| {
        let state = state.clone();
        let sid = session_id.map(|s| s.to_string());
        let tag_flag = tag_flag.clone();
        async move {
            let n0 = Instant::now();
            let is_win = dev.platform.eq_ignore_ascii_case("win32");
            let cmd = build_fleet_upgrade_command(is_win, &tag_flag, restart);
            let mut exec_args = json!({
                "command": cmd,
                "warm": false,
                "yield_after_ms": 45000
            });
            if is_win {
                exec_args["shell"] = json!("powershell");
            }

            let res = call_tool_on_hub(
                &state,
                &dev.device_id,
                sid.as_deref(),
                "turbo_exec",
                exec_args,
            )
            .await;

            let ok = res.ok
                && !res.text.contains("[EXIT 1")
                && !res.text.contains("Upgrade failed");
            let after_version = ver_re
                .captures(&res.text)
                .map(|c| c[1].to_string())
                .unwrap_or_default();
            let snippet: String = res.text.chars().take(1200).collect();

            json!({
                "deviceId": dev.device_id,
                "name": dev.name,
                "platform": format!("{}/{}", dev.platform, dev.arch),
                "beforeVersion": dev.version,
                "afterVersion": after_version,
                "restartScheduled": ok && restart,
                "ok": ok,
                "elapsedMs": n0.elapsed().as_millis() as u64,
                "output": snippet,
            })
        }
    });

    let results = join_all(futs).await;
    let total = results.len();
    let ok_count = results
        .iter()
        .filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
        .count();

    let payload = json!({
        "ok": ok_count == total,
        "upgraded": ok_count,
        "total": total,
        "tag": if want_tag.is_empty() { "latest" } else { &want_tag },
        "restart": restart,
        "elapsedMs": t0.elapsed().as_millis() as u64,
        "results": results,
    });
    jsonrpc_envelope(rpc_id, payload, ok_count == 0, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interp_vars_supports_header_strip_and_json_paths() {
        let steps = vec![
            "[EXIT 0 elapsed=1ms warm=true]\nhello-world\nsecond line\n".to_string(),
            "[EXIT 0 elapsed=2ms]\n{\"node\":{\"name\":\"nx729j-server\",\"port\":8788}}".to_string(),
        ];
        let input = json!({
            "trim": "${steps[0].trim}",
            "first": "${steps[0].first_line}",
            "last": "${steps[0].last_line}",
            "raw_kept": "${steps[0].text}",
            "nested": {
                "host": "${steps[1].json.node.name}",
                "port": "${steps[1].json.node.port}"
            },
            "missing": "${steps[9].trim}"
        });
        let out = interp_vars(&input, &steps);
        assert_eq!(out["trim"], "hello-world\nsecond line");
        assert_eq!(out["first"], "hello-world");
        assert_eq!(out["last"], "second line");
        assert!(out["raw_kept"].as_str().unwrap().starts_with("[EXIT 0"));
        assert_eq!(out["nested"]["host"], "nx729j-server");
        assert_eq!(out["nested"]["port"], "8788");
        assert_eq!(out["missing"], "${steps[9].trim}");
    }

    #[test]
    fn readonly_batch_allow_and_deny_matrix() {
        assert!(is_readonly_batch_call("relay_list_devices", &json!({})));
        assert!(is_readonly_batch_call("relay_ping_device", &json!({})));
        assert!(is_readonly_batch_call("turbo_read_files", &json!({})));
        assert!(is_readonly_batch_call("turbo_sysinfo", &json!({})));
        assert!(is_readonly_batch_call("turbo_job", &json!({ "action": "status" })));
        assert!(is_readonly_batch_call("turbo_fs", &json!({ "action": "stat" })));
        assert!(is_readonly_batch_call("turbo_file_transfer", &json!({ "action": "stat" })));
        assert!(is_readonly_batch_call("turbo_mem", &json!({ "action": "grep" })));

        assert!(!is_readonly_batch_call("turbo_exec", &json!({ "command": "ls" })));
        assert!(!is_readonly_batch_call("turbo_write_file", &json!({})));
        assert!(!is_readonly_batch_call("turbo_edit", &json!({})));
        assert!(!is_readonly_batch_call("turbo_job", &json!({ "action": "kill" })));
        assert!(!is_readonly_batch_call("turbo_fs", &json!({ "action": "rm" })));
        assert!(!is_readonly_batch_call("turbo_file_transfer", &json!({ "action": "upload" })));
        assert!(!is_readonly_batch_call("turbo_mem", &json!({ "action": "put" })));
        assert!(!is_readonly_batch_call("relay_batch", &json!({})));
        assert!(!is_readonly_batch_call("hub_script", &json!({})));
    }

    #[test]
    fn parse_transfer_spec_handles_unix_and_windows_drive_paths() {
        let (d1, p1) = parse_transfer_spec("kfcheemsFedora:/tmp/test.bin").unwrap();
        assert_eq!(d1, "kfcheemsFedora");
        assert_eq!(p1, "/tmp/test.bin");

        let (d2, p2) =
            parse_transfer_spec(r"DESKTOP-TT4QAPO:C:\Users\KFCheems\file.txt").unwrap();
        assert_eq!(d2, "DESKTOP-TT4QAPO");
        assert_eq!(p2, r"C:\Users\KFCheems\file.txt");

        assert!(parse_transfer_spec("no-colon-here").is_err());
        assert!(parse_transfer_spec(":/missing-dev").is_err());
        assert!(parse_transfer_spec("dev:").is_err());
    }

    #[test]
    fn fleet_upgrade_windows_command_avoids_nested_quote_escaping() {
        let with_restart = build_fleet_upgrade_command(true, " --tag v3.1.1", true);
        assert!(!with_restart.contains("powershell -NoProfile -Command"));
        assert!(with_restart.contains("Test-Path \"$env:LOCALAPPDATA\\pcc\\pcc.exe\""));
        assert!(with_restart.contains("& $pcc upgrade --tag v3.1.1"));
        assert!(with_restart.contains("pcc-restart.ps1"));
        assert!(with_restart.contains("'-File',$pccRestartPath"));
        assert!(!with_restart.contains("Get-Process pcc*"));

        let no_restart = build_fleet_upgrade_command(true, "", false);
        assert!(!no_restart.contains("pcc-restart.ps1"));

        let unix = build_fleet_upgrade_command(false, " --tag v3.1.1", true);
        assert!(unix.contains("systemctl --user restart"));
        assert!(unix.contains("upgrade --tag v3.1.1"));
    }
}
