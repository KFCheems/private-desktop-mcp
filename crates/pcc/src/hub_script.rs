use crate::hub::{build_device_list, ping_node, resolve_target_node, HubState};
use crate::hub_ops::{call_tool_on_hub, parse_transfer_spec, transfer_files, NodeCallResult};
use futures_util::future::join_all;
use rhai::{Array, Dynamic, Engine, ImmutableString, Map, Scope};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct NodeHandle {
    name: String,
    state: Arc<HubState>,
    session_id: Option<String>,
    rt: tokio::runtime::Handle,
}

impl NodeHandle {
    fn call_sync(&self, tool: &str, args: Value) -> NodeCallResult {
        let state = self.state.clone();
        let name = self.name.clone();
        let sid = self.session_id.clone();
        self.rt
            .block_on(call_tool_on_hub(&state, &name, sid.as_deref(), tool, args))
    }

    fn exec_map(&self, cmd: &str, cwd: Option<&str>) -> Map {
        let mut args = json!({ "command": cmd });
        if let Some(dir) = cwd {
            if !dir.trim().is_empty() {
                args["cwd"] = json!(dir);
            }
        }
        let res = self.call_sync("turbo_exec", args);
        exec_result_to_map(res)
    }
}

fn parse_exit_header(raw: &str) -> (Option<i64>, String) {
    if let Some(rest) = raw.strip_prefix("[EXIT ") {
        if let Some(nl) = rest.find('\n') {
            let hdr = &rest[..nl];
            let code = hdr
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<i64>().ok());
            return (code, rest[nl + 1..].to_string());
        }
    }
    (None, raw.to_string())
}

fn exec_result_to_map(res: NodeCallResult) -> Map {
    let (parsed_code, out) = parse_exit_header(&res.text);
    let code = parsed_code.unwrap_or(if res.ok { 0 } else { -1 });
    let mut m = Map::new();
    m.insert("ok".into(), Dynamic::from(res.ok && code == 0));
    m.insert("code".into(), Dynamic::from(code));
    m.insert("out".into(), Dynamic::from(out));
    m.insert("raw".into(), Dynamic::from(res.text));
    m.insert("ms".into(), Dynamic::from(res.elapsed_ms as i64));
    m
}

fn strip_read_header(raw: &str) -> String {
    if raw.starts_with("=== ") {
        if let Some(nl) = raw.find('\n') {
            let body = &raw[nl + 1..];
            return body.strip_suffix('\n').unwrap_or(body).to_string();
        }
    }
    raw.to_string()
}

pub(crate) fn json_to_dynamic(v: &Value) -> Dynamic {
    match v {
        Value::Null => Dynamic::UNIT,
        Value::Bool(b) => Dynamic::from(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Dynamic::from(i)
            } else if let Some(u) = n.as_u64() {
                Dynamic::from(u as i64)
            } else {
                Dynamic::from(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => Dynamic::from(s.clone()),
        Value::Array(arr) => Dynamic::from_array(arr.iter().map(json_to_dynamic).collect()),
        Value::Object(obj) => {
            let mut m = Map::new();
            for (k, val) in obj {
                m.insert(k.clone().into(), json_to_dynamic(val));
            }
            Dynamic::from_map(m)
        }
    }
}

pub(crate) fn dynamic_to_json(d: &Dynamic) -> Value {
    if d.is_unit() {
        Value::Null
    } else if let Some(b) = d.clone().try_cast::<bool>() {
        Value::Bool(b)
    } else if let Some(i) = d.clone().try_cast::<i64>() {
        json!(i)
    } else if let Some(f) = d.clone().try_cast::<f64>() {
        json!(f)
    } else if let Some(s) = d.clone().try_cast::<ImmutableString>() {
        Value::String(s.into_owned())
    } else if let Some(arr) = d.clone().try_cast::<Array>() {
        Value::Array(arr.iter().map(dynamic_to_json).collect())
    } else if let Some(map) = d.clone().try_cast::<Map>() {
        let mut obj = serde_json::Map::new();
        for (k, v) in map {
            obj.insert(k.into(), dynamic_to_json(&v));
        }
        Value::Object(obj)
    } else {
        Value::String(d.to_string())
    }
}

fn transfer_result_to_map(res: Result<Value, String>, elapsed_ms: i64) -> Map {
    let mut m = Map::new();
    match res {
        Ok(v) => {
            m.insert("ok".into(), Dynamic::from(true));
            m.insert(
                "transport".into(),
                Dynamic::from(
                    v.get("transport")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                ),
            );
            m.insert(
                "bytes".into(),
                Dynamic::from(v.get("bytes").and_then(|x| x.as_i64()).unwrap_or(0)),
            );
            m.insert(
                "sha256".into(),
                Dynamic::from(
                    v.get("sourceSha256")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                ),
            );
            m.insert(
                "mbps".into(),
                Dynamic::from(v.get("throughputMbps").and_then(|x| x.as_f64()).unwrap_or(0.0)),
            );
            m.insert("ms".into(), Dynamic::from(elapsed_ms));
            m.insert("error".into(), Dynamic::from(String::new()));
        }
        Err(e) => {
            m.insert("ok".into(), Dynamic::from(false));
            m.insert("transport".into(), Dynamic::from(String::new()));
            m.insert("bytes".into(), Dynamic::from(0_i64));
            m.insert("sha256".into(), Dynamic::from(String::new()));
            m.insert("mbps".into(), Dynamic::from(0.0_f64));
            m.insert("ms".into(), Dynamic::from(elapsed_ms));
            m.insert("error".into(), Dynamic::from(e));
        }
    }
    m
}

fn ping_value_to_map(v: Value) -> Map {
    let ok = v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
    let mut m = Map::new();
    m.insert("ok".into(), Dynamic::from(ok));
    m.insert(
        "rtt_ms".into(),
        Dynamic::from(v.get("rttMs").and_then(|x| x.as_i64()).unwrap_or(0)),
    );
    m.insert(
        "version".into(),
        Dynamic::from(
            v.get("pong")
                .and_then(|p| p.get("version"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        ),
    );
    if let Some(err) = v.get("error").and_then(|x| x.as_str()) {
        m.insert("error".into(), Dynamic::from(err.to_string()));
    }
    m
}

pub(crate) async fn handle_hub_script(
    state: &Arc<HubState>,
    rpc_id: Value,
    args: &Value,
    session_id: Option<&str>,
) -> String {
    let Some(code) = args.get("code").and_then(|v| v.as_str()) else {
        let payload = json!({ "ok": false, "error": "code (Rhai script string) is required" });
        return json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "content": [{ "type": "text", "text": payload.to_string() }],
                "structuredContent": payload,
                "isError": true
            }
        })
        .to_string();
    };
    let code = code.to_string();
    let max_ops = args
        .get("max_ops")
        .and_then(|v| v.as_u64())
        .unwrap_or(100_000)
        .clamp(1_000, 500_000);
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(120)
        .clamp(5, 300);
    let params_val = args.get("params").cloned().unwrap_or_else(|| json!({}));

    let state_c = state.clone();
    let sid_c = session_id.map(|s| s.to_string());
    let rt = tokio::runtime::Handle::current();

    let eval_out = tokio::task::spawn_blocking(move || {
        let t0 = Instant::now();
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mut engine = Engine::new();
        engine.set_max_operations(max_ops);
        engine.set_max_call_levels(32);
        engine.set_max_string_size(4 * 1024 * 1024);

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        engine.on_progress(move |_ops| {
            if Instant::now() > deadline {
                Some(Dynamic::from(format!(
                    "Script timed out after {}s",
                    timeout_secs
                )))
            } else {
                None
            }
        });

        engine.register_type_with_name::<NodeHandle>("NodeHandle");
        engine.register_get("name", |h: &mut NodeHandle| h.name.clone());

        engine.register_fn("exec", |h: &mut NodeHandle, cmd: &str| -> Map {
            h.exec_map(cmd, None)
        });
        engine.register_fn("exec_in", |h: &mut NodeHandle, cmd: &str, cwd: &str| -> Map {
            h.exec_map(cmd, Some(cwd))
        });
        engine.register_fn("read", |h: &mut NodeHandle, path: &str| -> String {
            let res = h.call_sync(
                "turbo_read_files",
                json!({ "paths": [path], "line_numbers": false }),
            );
            if res.ok {
                strip_read_header(&res.text)
            } else {
                format!(
                    "__ERROR__: {}",
                    res.error.unwrap_or_else(|| res.text)
                )
            }
        });
        engine.register_fn("write", |h: &mut NodeHandle, path: &str, content: &str| -> bool {
            let res = h.call_sync(
                "turbo_write_file",
                json!({ "path": path, "content": content, "create_dirs": true }),
            );
            res.ok
        });
        engine.register_fn(
            "edit",
            |h: &mut NodeHandle, path: &str, old: &str, new: &str| -> bool {
                let res = h.call_sync(
                    "turbo_edit",
                    json!({ "edits": [{ "path": path, "old_text": old, "new_text": new }] }),
                );
                res.ok
            },
        );
        engine.register_fn("search", |h: &mut NodeHandle, query: &str, path: &str| -> String {
            let res = h.call_sync(
                "turbo_search",
                json!({ "query": query, "path": path }),
            );
            if res.ok {
                res.text
            } else {
                format!("__ERROR__: {}", res.error.unwrap_or_else(|| res.text))
            }
        });
        engine.register_fn("sysinfo", |h: &mut NodeHandle| -> String {
            let res = h.call_sync("turbo_sysinfo", json!({ "action": "summary" }));
            if res.ok {
                res.text
            } else {
                format!("__ERROR__: {}", res.error.unwrap_or_else(|| res.text))
            }
        });
        engine.register_fn("ping", |h: &mut NodeHandle| -> Map {
            let state = h.state.clone();
            let name = h.name.clone();
            let sid = h.session_id.clone();
            let val = h.rt.block_on(async move {
                match resolve_target_node(&state, &name, sid.as_deref()).await {
                    Some(node) => ping_node(&state, &node).await,
                    None => json!({ "ok": false, "error": format!("Device '{}' not found online", name) }),
                }
            });
            ping_value_to_map(val)
        });
        engine.register_fn("call", |h: &mut NodeHandle, tool: &str, args: Map| -> Map {
            let json_args = dynamic_to_json(&Dynamic::from_map(args));
            let res = h.call_sync(tool, json_args);
            let mut m = Map::new();
            m.insert("ok".into(), Dynamic::from(res.ok));
            m.insert("text".into(), Dynamic::from(res.text));
            let data = res
                .structured_content
                .map(|v| json_to_dynamic(&v))
                .unwrap_or(Dynamic::UNIT);
            m.insert("data".into(), data);
            m.insert("ms".into(), Dynamic::from(res.elapsed_ms as i64));
            if let Some(err) = res.error {
                m.insert("error".into(), Dynamic::from(err));
            }
            m
        });

        // on(device) and node(device)
        {
            let st = state_c.clone();
            let sid = sid_c.clone();
            let rt_h = rt.clone();
            engine.register_fn("on", move |dev: &str| -> NodeHandle {
                NodeHandle {
                    name: dev.to_string(),
                    state: st.clone(),
                    session_id: sid.clone(),
                    rt: rt_h.clone(),
                }
            });
        }
        {
            let st = state_c.clone();
            let sid = sid_c.clone();
            let rt_h = rt.clone();
            engine.register_fn("node", move |dev: &str| -> NodeHandle {
                NodeHandle {
                    name: dev.to_string(),
                    state: st.clone(),
                    session_id: sid.clone(),
                    rt: rt_h.clone(),
                }
            });
        }

        // devices() -> Array of Maps
        {
            let st = state_c.clone();
            let sid = sid_c.clone();
            let rt_h = rt.clone();
            engine.register_fn("devices", move || -> Array {
                let st = st.clone();
                let sid = sid.clone();
                let list = rt_h.block_on(build_device_list(&st, sid.as_deref()));
                list.into_iter()
                    .map(|d| {
                        let mut m = Map::new();
                        m.insert("id".into(), Dynamic::from(d["id"].as_str().unwrap_or("").to_string()));
                        m.insert("name".into(), Dynamic::from(d["name"].as_str().unwrap_or("").to_string()));
                        m.insert("platform".into(), Dynamic::from(d["platform"].as_str().unwrap_or("").to_string()));
                        m.insert("arch".into(), Dynamic::from(d["arch"].as_str().unwrap_or("").to_string()));
                        m.insert("version".into(), Dynamic::from(d["cliVersion"].as_str().unwrap_or("").to_string()));
                        m.insert("selected".into(), Dynamic::from(d["selected"].as_bool().unwrap_or(false)));
                        m.insert(
                            "cwd".into(),
                            Dynamic::from(
                                d.get("context")
                                    .and_then(|c| c.get("cwd"))
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                            ),
                        );
                        Dynamic::from_map(m)
                    })
                    .collect()
            });
        }

        // transfer(src_spec, dst_spec)
        {
            let st = state_c.clone();
            let sid = sid_c.clone();
            let rt_h = rt.clone();
            engine.register_fn("transfer", move |src_spec: &str, dst_spec: &str| -> Map {
                let x0 = Instant::now();
                let parsed = (|| -> Result<(&str, &str, &str, &str), String> {
                    let (sd, sp) = parse_transfer_spec(src_spec)?;
                    let (dd, dp) = parse_transfer_spec(dst_spec)?;
                    Ok((sd, sp, dd, dp))
                })();
                let res = match parsed {
                    Ok((sd, sp, dd, dp)) => rt_h.block_on(transfer_files(
                        &st,
                        sid.as_deref(),
                        sd,
                        sp,
                        dd,
                        dp,
                        true,
                        524_288,
                        true,
                    )),
                    Err(e) => Err(e),
                };
                transfer_result_to_map(res, x0.elapsed().as_millis() as i64)
            });
        }

        // transfer(src_dev, src_path, dst_dev, dst_path)
        {
            let st = state_c.clone();
            let sid = sid_c.clone();
            let rt_h = rt.clone();
            engine.register_fn(
                "transfer",
                move |src_dev: &str, src_path: &str, dst_dev: &str, dst_path: &str| -> Map {
                    let x0 = Instant::now();
                    let res = rt_h.block_on(transfer_files(
                        &st,
                        sid.as_deref(),
                        src_dev,
                        src_path,
                        dst_dev,
                        dst_path,
                        true,
                        524_288,
                        true,
                    ));
                    transfer_result_to_map(res, x0.elapsed().as_millis() as i64)
                },
            );
        }

        // parallel_exec(devices, cmd) -> Map keyed by device name
        {
            let st = state_c.clone();
            let sid = sid_c.clone();
            let rt_h = rt.clone();
            engine.register_fn("parallel_exec", move |devs: Array, cmd: &str| -> Map {
                let names: Vec<String> = devs
                    .into_iter()
                    .map(|d| {
                        if let Some(h) = d.clone().try_cast::<NodeHandle>() {
                            h.name
                        } else {
                            d.to_string()
                        }
                    })
                    .filter(|s| !s.trim().is_empty())
                    .collect();
                let cmd_owned = cmd.to_string();
                let st = st.clone();
                let sid = sid.clone();
                let pairs = rt_h.block_on(async move {
                    let futs = names.into_iter().map(|dev| {
                        let st = st.clone();
                        let sid = sid.clone();
                        let cmd = cmd_owned.clone();
                        async move {
                            let res = call_tool_on_hub(
                                &st,
                                &dev,
                                sid.as_deref(),
                                "turbo_exec",
                                json!({ "command": cmd }),
                            )
                            .await;
                            (dev, exec_result_to_map(res))
                        }
                    });
                    join_all(futs).await
                });
                let mut out = Map::new();
                for (dev, map) in pairs {
                    out.insert(dev.into(), Dynamic::from_map(map));
                }
                out
            });
        }

        // ping(device)
        {
            let st = state_c.clone();
            let sid = sid_c.clone();
            let rt_h = rt.clone();
            engine.register_fn("ping", move |dev: &str| -> Map {
                let st = st.clone();
                let sid = sid.clone();
                let dev = dev.to_string();
                let val = rt_h.block_on(async move {
                    match resolve_target_node(&st, &dev, sid.as_deref()).await {
                        Some(node) => ping_node(&st, &node).await,
                        None => json!({ "ok": false, "error": format!("Device '{}' not found online", dev) }),
                    }
                });
                ping_value_to_map(val)
            });
        }

        // log(msg)
        {
            let logs_c = logs.clone();
            engine.register_fn("log", move |msg: Dynamic| {
                if let Ok(mut g) = logs_c.lock() {
                    if g.len() < 500 {
                        g.push(msg.to_string());
                    }
                }
            });
        }

        // sleep_ms(ms)
        engine.register_fn("sleep_ms", |ms: i64| {
            let clamped = ms.clamp(0, 30_000) as u64;
            std::thread::sleep(Duration::from_millis(clamped));
        });

        // JSON helpers
        engine.register_fn("json_parse", |s: &str| -> Dynamic {
            serde_json::from_str::<Value>(s)
                .map(|v| json_to_dynamic(&v))
                .unwrap_or(Dynamic::UNIT)
        });
        engine.register_fn("json_stringify", |v: Dynamic| -> String {
            dynamic_to_json(&v).to_string()
        });

        let mut scope = Scope::new();
        scope.push_dynamic("params", json_to_dynamic(&params_val));

        let eval_res = engine.eval_with_scope::<Dynamic>(&mut scope, &code);
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let captured_logs = logs.lock().map(|g| g.clone()).unwrap_or_default();

        match eval_res {
            Ok(val) => Ok(json!({
                "ok": true,
                "elapsedMs": elapsed_ms,
                "result": dynamic_to_json(&val),
                "logs": captured_logs,
            })),
            Err(e) => Err((
                elapsed_ms,
                captured_logs,
                format!("hub_script error ({}ms): {}", elapsed_ms, e),
            )),
        }
    })
    .await;

    let (payload, is_err) = match eval_out {
        Ok(Ok(p)) => (p, false),
        Ok(Err((elapsed_ms, logs, err))) => (
            json!({
                "ok": false,
                "elapsedMs": elapsed_ms,
                "error": err,
                "logs": logs,
            }),
            true,
        ),
        Err(join_err) => (
            json!({
                "ok": false,
                "error": format!("hub_script task join error: {}", join_err),
            }),
            true,
        ),
    };

    json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()) }],
            "structuredContent": payload,
            "isError": is_err
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_dynamic_roundtrip_preserves_types() {
        let orig = json!({
            "name": "pcc-hub",
            "count": 3,
            "ratio": 1.5,
            "ok": true,
            "empty": null,
            "tags": ["rust", "rhai", "lan"]
        });
        let dyn_val = json_to_dynamic(&orig);
        let back = dynamic_to_json(&dyn_val);
        assert_eq!(back, orig);
    }

    #[tokio::test]
    async fn hub_script_runs_helpers_params_and_missing_node_gracefully() {
        let state = Arc::new(HubState::new(String::new()));
        let script = r#"
            let devs = devices();
            let parsed = json_parse("{\"k\":42}");
            let miss = ping("ghost-node");
            log("count=" + devs.len() + " k=" + parsed.k + " tag=" + params.tag);
            #{
                deviceCount: devs.len(),
                tag: params.tag,
                k: parsed.k,
                missOk: miss.ok,
                serialized: json_stringify(#{ a: 1, b: true })
            }
        "#;
        let raw = handle_hub_script(
            &state,
            json!(99),
            &json!({ "code": script, "params": { "tag": "v3.1" } }),
            None,
        )
        .await;
        let resp: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(sc["ok"], true);
        assert_eq!(sc["result"]["deviceCount"], 0);
        assert_eq!(sc["result"]["tag"], "v3.1");
        assert_eq!(sc["result"]["k"], 42);
        assert_eq!(sc["result"]["missOk"], false);
        assert_eq!(sc["logs"][0], "count=0 k=42 tag=v3.1");
    }
}
