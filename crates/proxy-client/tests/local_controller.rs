use std::io::Write;
use std::process::Stdio;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};

#[tokio::test]
async fn cli_controller_switches_drains_and_routes_website_rules() {
    tokio::time::timeout(Duration::from_secs(20), exercise_cli())
        .await
        .unwrap();
}

async fn exercise_cli() {
    let home = tempfile::tempdir().unwrap();
    let quic = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let quic_port = quic.local_addr().unwrap().port();
    let mut config = tempfile::NamedTempFile::new_in(home.path()).unwrap();
    writeln!(
        config,
        r#"server_host = "127.0.0.1"
listen_host = "127.0.0.1"
client_port = 0
auto_proxy = false
udp = false
[controller_nodes]
second = ["quic://127.0.0.1:{quic_port}"]"#
    )
    .unwrap();

    let token = "local-controller-integration-test-only";
    let mut process = tokio::process::Command::new(env!("CARGO_BIN_EXE_http-proxy-cli"))
        .arg("-f")
        .arg(config.path())
        .args(["--controller-port", "0"])
        .env("CIPHERRELAY_CONTROLLER_TOKEN", token)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("PROXY_DATA_DIR", home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(process.stderr.take().unwrap()).lines();
    let base = loop {
        let line = lines
            .next_line()
            .await
            .unwrap()
            .expect("CLI exited before binding controller");
        if let Some(base) = line.strip_prefix("Local controller: ") {
            break base.to_owned();
        }
    };

    let http = proxy_core::util::http_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let status_url = format!("{base}/v1/status");
    let denied = http.get(&status_url).send().await.unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        denied.json::<Value>().await.unwrap()["error"]["kind"],
        "unauthorized"
    );
    let browser_origin = http
        .get(&status_url)
        .bearer_auth(token)
        .header("Origin", "https://attacker.example")
        .send()
        .await
        .unwrap();
    assert_eq!(browser_origin.status(), StatusCode::UNAUTHORIZED);
    let rebound_host = http
        .get(&status_url)
        .bearer_auth(token)
        .header("Host", "rebind.attacker.example:9090")
        .send()
        .await
        .unwrap();
    assert_eq!(rebound_host.status(), StatusCode::UNAUTHORIZED);
    let status: Value = http
        .get(&status_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proxy = (
        "127.0.0.1",
        u16::try_from(status["local_port"].as_u64().unwrap()).unwrap(),
    );
    assert_eq!(status["active"]["node_id"], "startup");
    let usage_url = format!("{base}/v1/usage");
    assert_eq!(
        http.get(&usage_url).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let usage: Value = http
        .get(&usage_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(usage["retained_days"], 30);
    assert_eq!(usage["days"], json!([]));
    let nodes: Value = http
        .get(format!("{base}/v1/nodes"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let node = nodes["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "second")
        .unwrap();
    let access = format!("{base}/v1/access");
    assert_eq!(
        http.get(&access).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let view: Value = http
        .get(&access)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(view["generation"], 0);
    let apply = |body: &Value| http.put(&access).bearer_auth(token).json(body).send();
    let mut update = json!({"expected_generation":0, "policy": {"version":1,
        "upstream":{"mode":"auto","node_id":"second","endpoints":node["endpoints"],
        "min_wire":"v3","wire":"auto","setup_budget_ms":4000}}});
    update["policy"]["upstream"]["endpoints"][0]["host"] = json!("outside.example");
    assert_eq!(
        apply(&update).await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    update["policy"]["upstream"]["endpoints"] = node["endpoints"].clone();
    let updated: Value = apply(&update)
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated["generation"], 1);
    assert_eq!(updated["selections"][0]["bound"], false);
    let port = reqwest::Url::parse(&base)
        .unwrap()
        .port()
        .unwrap()
        .to_string();
    let status_command = tokio::process::Command::new(env!("CARGO_BIN_EXE_http-proxy-cli"))
        .args(["--access-status", &port])
        .env("CIPHERRELAY_CONTROLLER_TOKEN", token)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("PROXY_DATA_DIR", home.path())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(status_command.status.success());
    let shown: Value = serde_json::from_slice(&status_command.stdout).unwrap();
    assert_eq!(shown["policy"], updated["policy"]);
    assert_eq!(shown["selections"], updated["selections"]);
    assert_eq!(apply(&update).await.unwrap().status(), StatusCode::CONFLICT);
    let refresh = http
        .post(format!("{access}/refresh"))
        .bearer_auth(token)
        .json(&json!({"node_id":"missing"}))
        .send()
        .await
        .unwrap();
    assert_eq!(refresh.status(), StatusCode::NOT_FOUND);
    let clear = json!({"expected_generation":1,"policy":{"version":1}});
    assert!(apply(&clear).await.unwrap().status().is_success());
    let switch = |selection: Value| {
        http.post(format!("{base}/v1/switch"))
            .bearer_auth(token)
            .json(&selection)
            .send()
    };
    let invalid = switch(json!({"node_id":"second","transport":"tcp"}))
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        invalid.json::<Value>().await.unwrap()["error"]["kind"],
        "unsupported_transport"
    );

    // Complete the SOCKS greeting before selecting the new carrier. The old
    // connection can still send its request after a non-draining switch.
    let mut existing = TcpStream::connect(proxy).await.unwrap();
    existing.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    existing.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let selection = json!({"node_id":node["id"],"transport":node["endpoints"][0]["transport"]});
    let committed: Value = switch(selection.clone())
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(committed["active"]["endpoint"]["port"], quic_port);
    assert_eq!(committed["local_port"], status["local_port"]);
    // The disabled UDP association receives its policy reply on the retained socket.
    existing
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0; 10];
    existing.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 7);

    let mut dialing = TcpStream::connect(proxy).await.unwrap();
    dialing.write_all(&[5, 1, 0]).await.unwrap();
    dialing.read_exact(&mut greeting).await.unwrap();
    dialing
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let mut datagram = [0; 2048];
    assert!(quic.recv(&mut datagram).await.unwrap() >= 1200);
    let mut drain = selection;
    drain["close_existing"] = true.into();
    switch(drain).await.unwrap().error_for_status().unwrap();
    let mut tail = Vec::new();
    match dialing.read_to_end(&mut tail).await {
        Ok(_) => {}
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
    }
    let mut next = TcpStream::connect(proxy).await.unwrap();
    next.write_all(&[5, 1, 0]).await.unwrap();
    next.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);

    let limit_url = format!("{base}/v1/rules/limit");
    let read_limit = || http.get(&limit_url).bearer_auth(token).send();
    let set_limit = |limit: u32| {
        http.put(&limit_url)
            .bearer_auth(token)
            .json(&json!({"rule_limit": limit}))
            .send()
    };
    let current = read_limit().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(current["rule_limit"], 1024);
    let invalid_limit = set_limit(0).await.unwrap();
    assert_eq!(invalid_limit.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid_limit.json::<Value>().await.unwrap()["error"]["kind"],
        "invalid_rule_limit"
    );
    set_limit(1).await.unwrap().error_for_status().unwrap();

    // Both upstreams are unreachable, so only a direct rule reaches this echo.
    let echo = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.unwrap();
        let (mut read, mut write) = stream.split();
        tokio::io::copy(&mut read, &mut write).await.unwrap();
    });
    let rules = |method: reqwest::Method, body: Value| {
        http.request(method, format!("{base}/v1/rules"))
            .bearer_auth(token)
            .json(&body)
            .send()
    };
    let site = format!("*calho*:{echo_port}");
    let unknown = rules(
        reqwest::Method::PUT,
        json!({"site": site, "target": {"action":"node","node_id":"missing","transport":"tcp"}}),
    )
    .await
    .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let saved: Value = rules(
        reqwest::Method::PUT,
        json!({"site": format!("http://{site}/ignored?path"), "target": {"action":"direct"}}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(saved["rules"][0]["site"], site);
    assert_eq!(saved["rule_limit"], 1);
    let extra = json!({"site":"unmatched.example", "target":{"action":"direct"}});
    let full = rules(reqwest::Method::PUT, extra.clone()).await.unwrap();
    assert_eq!(full.status(), StatusCode::CONFLICT);
    assert_eq!(
        full.json::<Value>().await.unwrap()["error"]["kind"],
        "rule_limit_reached"
    );
    let raised = set_limit(2048)
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(raised["rule_limit"], 2048);
    rules(reqwest::Method::PUT, extra)
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let too_low = set_limit(1).await.unwrap();
    assert_eq!(too_low.status(), StatusCode::CONFLICT);
    assert_eq!(
        too_low.json::<Value>().await.unwrap()["error"]["kind"],
        "rule_limit_below_count"
    );
    let reloaded =
        proxy_client::site_rules::SiteRules::open(config.path().with_added_extension("sites.json"))
            .unwrap();
    assert_eq!(reloaded.snapshot().rule_limit().get(), 2048);
    assert_eq!(reloaded.snapshot().rules().len(), 2);
    rules(
        reqwest::Method::DELETE,
        json!({"site": "unmatched.example"}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();

    let mut routed = TcpStream::connect(proxy).await.unwrap();
    routed.write_all(&[5, 1, 0]).await.unwrap();
    routed.read_exact(&mut greeting).await.unwrap();
    let mut connect = b"\x05\x01\x00\x03\x09LocalHost".to_vec();
    connect.extend_from_slice(&echo_port.to_be_bytes());
    routed.write_all(&connect).await.unwrap();
    let mut reply = [0; 10];
    routed.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "the direct rule should connect");
    routed.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    routed.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    let removed: Value = rules(reqwest::Method::DELETE, json!({ "site": site }))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(removed["rules"], json!([]));

    // The same operations as MCP tools, called the way an agent host does.
    let mcp_url = format!("{base}/mcp");
    let anonymous = http.post(&mcp_url).json(&json!({})).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let rpc = |id: u64, method: &str, params: Value| {
        http.post(&mcp_url)
            .bearer_auth(token)
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .send()
    };
    let call = |id: u64, name: &str, arguments: Value| {
        rpc(
            id,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        )
    };
    let answer = |response: reqwest::Response| async move {
        let body: Value = response.error_for_status().unwrap().json().await.unwrap();
        body["result"].clone()
    };
    let initialized = answer(
        rpc(
            1,
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "1"},
            }),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(initialized["serverInfo"]["name"], "cipherrelay");
    let listed = answer(rpc(2, "tools/list", json!({})).await.unwrap()).await;
    let clear = &listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "set_default_route")
        .unwrap()["inputSchema"];
    assert_eq!(clear["required"], json!(["graph_id"]), "{clear}");
    assert!(
        clear["properties"]["graph_id"]
            .to_string()
            .contains("\"null\""),
        "{clear}"
    );
    let mut names = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .inspect(|tool| assert!(tool["outputSchema"].is_object(), "{tool}"))
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        [
            "delete_route_graph",
            "get_access_status",
            "get_node_health",
            "get_probe_scheduler",
            "get_proxy_state",
            "get_traffic_usage",
            "list_probe_events",
            "list_route_graphs",
            "promote_route_node",
            "refresh_access",
            "resolve_route",
            "run_node_probe",
            "set_access_policy",
            "set_default_route",
            "set_probe_scheduler",
            "set_route_graph",
            "set_route_graphs_paused",
            "set_website_rule",
            "switch_node",
        ]
    );

    let access = answer(call(91, "get_access_status", json!({})).await.unwrap()).await;
    assert_eq!(access["structuredContent"]["generation"], 2);
    let report = answer(call(90, "get_traffic_usage", json!({})).await.unwrap()).await;
    assert_eq!(report["structuredContent"]["retained_days"], 30);
    assert_eq!(report["structuredContent"]["days"], json!([]));

    let routed = answer(
        call(
            3,
            "set_website_rule",
            json!({"site": site, "route": "direct"}),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(
        routed["structuredContent"]["website_rules"],
        json!([{"site": site, "route": "direct"}])
    );
    let refused = answer(
        call(4, "switch_node", json!({"node_id": "missing"}))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(refused["isError"], true);
    assert!(
        refused["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("unknown_node:")
    );
    let state = answer(call(5, "get_proxy_state", json!({})).await.unwrap()).await;
    let state = &state["structuredContent"];
    assert_eq!(state["website_rule_limit"], 2048);
    assert_eq!(state["active"]["node_id"], "second");
    assert!(state["nodes"].as_array().unwrap().len() >= 2);
    let reset = answer(
        call(
            6,
            "set_website_rule",
            json!({"site": site, "route": "default"}),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(reset["structuredContent"]["website_rules"], json!([]));
    // Exercise both adapters against the same live store and catalogue.
    let api = |method: reqwest::Method, path: &str| {
        http.request(method, format!("{base}/v1/{path}"))
            .bearer_auth(token)
    };
    let graph = json!({"id":"work", "name":"Work", "chain":[
        {"node_id":"second", "transport":"quic"},
        {"node_id":"startup", "transport":"tcp"}
    ]});
    let mut injected = graph.clone();
    injected["chain"][0]["host"] = json!("example.org");
    let rejected = api(reqwest::Method::PUT, "routes/work")
        .json(&injected)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let saved = api(reqwest::Method::PUT, "routes/work")
        .json(&graph)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(saved["graphs"][0]["chain"][0]["port"], quic_port);
    assert_eq!(saved["activity"][0]["flows"], json!([]));
    let set = answer(
        call(7, "set_default_route", json!({"graph_id":"work"}))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(set["structuredContent"]["default_graph"], "work", "{set}");
    let invalid = api(reqwest::Method::PUT, "routes/default")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    rules(
        reqwest::Method::PUT,
        json!({"site":"old.example.org","target":{"action":"direct"}}),
    )
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let bound = answer(
        call(
            8,
            "set_website_rule",
            json!({"previous":"old.example.org","site":"*.example.org","route":"graph","graph_id":"work"}),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(
        bound["structuredContent"]["website_rules"][0]["graph_id"],
        "work"
    );
    assert_eq!(bound["structuredContent"]["default_graph"], "work");
    assert_eq!(
        bound["structuredContent"]["website_rules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let preview = api(reqwest::Method::POST, "routes/resolve")
        .json(&json!({"url":"https://api.example.org/hidden?x=private"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(preview["chosen"]["transport"], "quic");
    assert_eq!(preview["matched_rule"], "*.example.org");
    assert!(!preview.to_string().contains("private"));
    let single = api(reqwest::Method::PATCH, "routes")
        .json(&json!({"paused":true}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(single["graphs_paused"], true);
    assert_eq!(single["default_graph"], "work");
    let view = answer(
        call(12, "resolve_route", json!({"host":"api.example.org"}))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(view["structuredContent"]["use_upstream"], true);
    let promote = json!({"id":"work","node":graph["chain"][1],"resume":true});
    let changed = answer(call(13, "promote_route_node", promote).await.unwrap()).await;
    assert_eq!(changed["structuredContent"]["graphs_paused"], false);
    assert_eq!(
        changed["structuredContent"]["graphs"][0]["chain"][0]["node_id"],
        "startup"
    );
    let paused_graphs = answer(
        call(14, "set_route_graphs_paused", json!({"paused":true}))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(paused_graphs["structuredContent"]["graphs_paused"], true);
    let changed = api(reqwest::Method::PATCH, "routes/work")
        .json(&json!({"id":"work","node":graph["chain"][0],"resume":true}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(changed["graphs"], saved["graphs"]);
    assert_eq!(changed["graphs_paused"], false);
    let removed = api(reqwest::Method::DELETE, "routes/work")
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::CONFLICT);
    assert_eq!(
        removed.json::<Value>().await.unwrap()["error"]["kind"],
        "route_in_use"
    );
    let paused = answer(
        call(9, "set_probe_scheduler", json!({"enabled":false}))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        paused["structuredContent"]["policy"]["enabled"], false,
        "{paused}"
    );
    let read = api(reqwest::Method::GET, "scheduler")
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(read["policy"]["enabled"], false);
    assert_eq!(read["graphs"][0]["flows"], json!([]));
    assert_eq!(paused["structuredContent"]["graphs"][0]["flows"], json!([]));
    assert_eq!(
        read["graphs"][0]["active"], false,
        "a preview must not activate a graph"
    );
    let checked = answer(
        call(10, "run_node_probe", json!({"graph_id":"work"}))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(checked["structuredContent"]["queued"], 2, "{checked}");
    let pinned = api(reqwest::Method::POST, "probes")
        .json(&json!({"graph_id":"work", "node_id":"second", "transport":"quic"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        pinned["queued"].as_u64().unwrap() + pinned["coalesced"].as_u64().unwrap(),
        1
    );
    let cleared = api(reqwest::Method::PUT, "routes/default")
        .json(&json!({"graph_id":null}))
        .send()
        .await
        .unwrap();
    assert!(cleared.status().is_success());
    rules(reqwest::Method::DELETE, json!({"site":"*.example.org"}))
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let deleted = answer(
        call(11, "delete_route_graph", json!({"id":"work"}))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(deleted["structuredContent"]["graphs"], json!([]));
    process.kill().await.unwrap();
}
