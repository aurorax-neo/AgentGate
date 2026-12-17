use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg as ServerMsg, Session as ServerSession, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXF_WRITE: u32 = 0x02;
const SSH_FXF_TRUNC: u32 = 0x10;

struct MiniSftp {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    buf: Vec<u8>,
    handles: HashMap<String, String>,
    next_id: u32,
}

impl MiniSftp {
    fn new(files: Arc<Mutex<HashMap<String, Vec<u8>>>>) -> Self {
        Self {
            files,
            buf: Vec::new(),
            handles: HashMap::new(),
            next_id: 1,
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while self.buf.len() >= 4 {
            let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                as usize;
            if self.buf.len() < 4 + len {
                break;
            }
            let pkt = self.buf[4..4 + len].to_vec();
            self.buf.drain(..4 + len);
            let resp = self.dispatch(&pkt);
            out.extend_from_slice(&(resp.len() as u32).to_be_bytes());
            out.extend_from_slice(&resp);
        }
        out
    }

    fn dispatch(&mut self, pkt: &[u8]) -> Vec<u8> {
        let pkt_type = pkt[0];
        if pkt_type == SSH_FXP_INIT {
            let mut r = vec![SSH_FXP_VERSION];
            r.extend_from_slice(&3u32.to_be_bytes());
            return r;
        }
        let mut pos = 1usize;
        let req_id = read_u32(pkt, &mut pos);
        match pkt_type {
            SSH_FXP_OPEN => {
                let path = String::from_utf8_lossy(&read_bytes(pkt, &mut pos)).to_string();
                let pflags = read_u32(pkt, &mut pos);
                let mut files = self.files.lock().unwrap();
                if (pflags & SSH_FXF_WRITE) != 0 {
                    if (pflags & SSH_FXF_TRUNC) != 0 || !files.contains_key(&path) {
                        files.insert(path.clone(), Vec::new());
                    }
                } else if !files.contains_key(&path) {
                    return sftp_status(req_id, 2, &format!("missing file {}", path));
                }
                let hid = format!("e2e_{}", self.next_id);
                self.next_id += 1;
                self.handles.insert(hid.clone(), path);
                let mut r = vec![SSH_FXP_HANDLE];
                r.extend_from_slice(&req_id.to_be_bytes());
                push_bytes(&mut r, hid.as_bytes());
                r
            }
            SSH_FXP_WRITE => {
                let hid = String::from_utf8_lossy(&read_bytes(pkt, &mut pos)).to_string();
                let hi = read_u32(pkt, &mut pos) as u64;
                let lo = read_u32(pkt, &mut pos) as u64;
                let off = ((hi << 32) | lo) as usize;
                let data = read_bytes(pkt, &mut pos);
                if let Some(path) = self.handles.get(&hid) {
                    let mut files = self.files.lock().unwrap();
                    let buf = files.entry(path.clone()).or_default();
                    if buf.len() < off + data.len() {
                        buf.resize(off + data.len(), 0);
                    }
                    buf[off..off + data.len()].copy_from_slice(&data);
                    sftp_status(req_id, 0, "ok")
                } else {
                    sftp_status(req_id, 4, "bad handle")
                }
            }
            SSH_FXP_READ => {
                let hid = String::from_utf8_lossy(&read_bytes(pkt, &mut pos)).to_string();
                let hi = read_u32(pkt, &mut pos) as u64;
                let lo = read_u32(pkt, &mut pos) as u64;
                let off = ((hi << 32) | lo) as usize;
                let req_len = read_u32(pkt, &mut pos) as usize;
                let Some(path) = self.handles.get(&hid) else {
                    return sftp_status(req_id, 4, "bad handle");
                };
                let files = self.files.lock().unwrap();
                let Some(buf) = files.get(path) else {
                    return sftp_status(req_id, 2, "missing");
                };
                if off >= buf.len() {
                    return sftp_status(req_id, 1, "eof");
                }
                let end = (off + req_len).min(buf.len());
                let mut r = vec![SSH_FXP_DATA];
                r.extend_from_slice(&req_id.to_be_bytes());
                push_bytes(&mut r, &buf[off..end]);
                r
            }
            SSH_FXP_CLOSE => {
                let hid = String::from_utf8_lossy(&read_bytes(pkt, &mut pos)).to_string();
                self.handles.remove(&hid);
                sftp_status(req_id, 0, "closed")
            }
            _ => sftp_status(req_id, 4, "unsupported"),
        }
    }
}

fn read_u32(buf: &[u8], pos: &mut usize) -> u32 {
    let v = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    v
}

fn read_bytes(buf: &[u8], pos: &mut usize) -> Vec<u8> {
    let len = read_u32(buf, pos) as usize;
    let out = buf[*pos..*pos + len].to_vec();
    *pos += len;
    out
}

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn sftp_status(req_id: u32, code: u32, msg: &str) -> Vec<u8> {
    let mut r = vec![SSH_FXP_STATUS];
    r.extend_from_slice(&req_id.to_be_bytes());
    r.extend_from_slice(&code.to_be_bytes());
    push_bytes(&mut r, msg.as_bytes());
    push_bytes(&mut r, b"en");
    r
}

struct E2eUpstreamServer {
    expected_user: String,
    expected_pubkey: PublicKey,
    remote_port: u16,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    sftps: HashMap<ChannelId, MiniSftp>,
}

impl server::Handler for E2eUpstreamServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.expected_user && key.public_key == &self.expected_pubkey {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<ServerMsg>,
        reply: server::ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        drop(channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_string();
        let _ = session.channel_success(channel);
        let handle = session.handle();
        let out = format!(
            "E2E_OK cmd={} secret_echo={}@127.0.0.1:{}\n",
            cmd, self.expected_user, self.remote_port
        );
        let _ = handle.data(channel, Bytes::from(out)).await;
        let _ = handle.exit_status_request(channel, 0).await;
        let _ = handle.eof(channel).await;
        let _ = handle.close(channel).await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            self.sftps.insert(channel, MiniSftp::new(self.files.clone()));
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if let Some(s) = self.sftps.get_mut(&channel) {
            let resp = s.feed(data);
            if !resp.is_empty() {
                let _ = session.handle().data(channel, Bytes::from(resp)).await;
            }
        }
        Ok(())
    }
}

/// 检查指定 PID 是否持有任何监听态 TCP 端口或 UDP 端口（确认 MCP 模式零监听端口）
fn assert_process_has_zero_listening_ports(pid: u32) {
    #[cfg(target_os = "macos")]
    {
        let tcp_out = Command::new("/usr/sbin/lsof")
            .args(["-nP", "-a", "-p", &pid.to_string(), "-iTCP", "-sTCP:LISTEN"])
            .output()
            .expect("run lsof tcp");
        let tcp_stdout = String::from_utf8_lossy(&tcp_out.stdout);
        assert!(
            tcp_stdout.trim().is_empty(),
            "agent-gate mcp process must not bind any TCP listening port, found:\n{}",
            tcp_stdout
        );

        let udp_out = Command::new("/usr/sbin/lsof")
            .args(["-nP", "-a", "-p", &pid.to_string(), "-iUDP"])
            .output()
            .expect("run lsof udp");
        let udp_stdout = String::from_utf8_lossy(&udp_out.stdout);
        assert!(
            udp_stdout.trim().is_empty(),
            "agent-gate mcp process must not bind any UDP port, found:\n{}",
            udp_stdout
        );
    }

    #[cfg(target_os = "linux")]
    {
        let mut socket_inodes = std::collections::HashSet::new();
        if let Ok(entries) = fs::read_dir(format!("/proc/{}/fd", pid)) {
            for entry in entries.flatten() {
                if let Ok(target) = fs::read_link(entry.path()) {
                    let s = target.to_string_lossy();
                    if let Some(rest) = s.strip_prefix("socket:[")
                        && let Some(ino) = rest.strip_suffix(']')
                    {
                        socket_inodes.insert(ino.to_string());
                    }
                }
            }
        }
        for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(content) = fs::read_to_string(table) {
                for line in content.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 10 && cols[3] == "0A" && socket_inodes.contains(cols[9]) {
                        panic!("agent-gate mcp bound listening TCP socket in {}: {}", table, line);
                    }
                }
            }
        }
        for table in ["/proc/net/udp", "/proc/net/udp6"] {
            if let Ok(content) = fs::read_to_string(table) {
                for line in content.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 10 && socket_inodes.contains(cols[9]) {
                        panic!("agent-gate mcp bound UDP socket in {}: {}", table, line);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let pid_str = pid.to_string();
        if let Ok(out) = Command::new("netstat").args(["-ano"]).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.last().copied() == Some(pid_str.as_str())
                    && ((cols.first().copied() == Some("TCP")
                        && cols.get(3).copied() == Some("LISTENING"))
                        || cols.first().copied() == Some("UDP"))
                {
                    panic!(
                        "agent-gate mcp process must not bind any listening TCP/UDP port on Windows, found:\n{}",
                        line
                    );
                }
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = pid;
    }
}

fn rpc_roundtrip(stdin: &mut impl Write, stdout: &mut impl BufRead, req: Value) -> Value {
    let mut line = serde_json::to_vec(&req).unwrap();
    line.push(b'\n');
    stdin.write_all(&line).expect("write mcp req");
    stdin.flush().expect("flush mcp req");
    let mut resp = String::new();
    let n = stdout.read_line(&mut resp).expect("read mcp resp");
    assert!(n > 0, "agent-gate mcp closed stdout unexpectedly");
    serde_json::from_str(resp.trim()).expect("valid json-rpc response")
}

#[tokio::test]
async fn test_cli_import_mcp_config_and_zero_port_stdio_mcp_e2e() {
    let bin = env!("CARGO_BIN_EXE_agent-gate");
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("agentgate_data");
    fs::create_dir_all(&data_dir).expect("mkdir data_dir");

    // 1. 启动模拟真实远端 SSH + SFTP 服务器
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
    let remote_port = listener.local_addr().unwrap().port();
    let server_host_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("server key");
    let client_priv_key =
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("client key");
    let client_pub_key = client_priv_key.public_key().clone();
    let client_pem = client_priv_key
        .to_openssh(LineEnding::LF)
        .expect("openssh pem")
        .to_string();

    let cfg = Arc::new(server::Config {
        keys: vec![server_host_key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let remote_files = Arc::new(Mutex::new(HashMap::new()));
    let files_srv = remote_files.clone();

    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let c = cfg.clone();
            let pk = client_pub_key.clone();
            let fs_map = files_srv.clone();
            tokio::spawn(async move {
                let _ = server::run_stream(
                    c,
                    socket,
                    E2eUpstreamServer {
                        expected_user: "e2e_hidden_admin".to_string(),
                        expected_pubkey: pk,
                        remote_port,
                        files: fs_map,
                        sftps: HashMap::new(),
                    },
                )
                .await;
            });
        }
    });

    // 2. 通过真实 CLI `agent-gate import-ssh-config` 导入 Termius 风格 ssh_config
    let key_file = temp.path().join("e2e_id_ed25519");
    fs::write(&key_file, &client_pem).expect("write key file");
    let ssh_cfg_file = temp.path().join("termius_ssh_config");
    fs::write(
        &ssh_cfg_file,
        format!(
            "# Added by Termius\n\
             Host e2e_hidden_admin\n\
                 HostName 127.0.0.1\n\
                 Port {}\n\
                 User e2e_hidden_admin\n\
                 IdentityFile \"{}\"\n",
            remote_port,
            key_file.display()
        ),
    )
    .expect("write ssh_config");

    let import_out = Command::new(bin)
        .env("AGENTGATE_DATA_DIR", &data_dir)
        .args(["import-ssh-config", ssh_cfg_file.to_str().unwrap()])
        .output()
        .expect("run import-ssh-config");
    assert!(
        import_out.status.success(),
        "import-ssh-config failed: stderr={}",
        String::from_utf8_lossy(&import_out.stderr)
    );
    let import_stdout = String::from_utf8_lossy(&import_out.stdout);
    // 确认避开了 codename == real_user 约束，生成中性代号 ssh-node
    assert!(
        import_stdout.contains("[ssh-node]"),
        "expected safe neutral codename [ssh-node] in import output: {}",
        import_stdout
    );
    assert!(!import_stdout.contains("OPENSSH PRIVATE KEY"));

    // 3. 通过真实 CLI `agent-gate mcp-config` 验证标准 JSON 与 Codex TOML 输出
    let mcp_cfg_out = Command::new(bin)
        .args(["mcp-config"])
        .output()
        .expect("run mcp-config");
    assert!(mcp_cfg_out.status.success());
    let mcp_cfg_json: Value =
        serde_json::from_slice(&mcp_cfg_out.stdout).expect("mcp-config stdout must be valid JSON");
    assert_eq!(
        mcp_cfg_json["mcpServers"]["agent-gate"]["args"],
        json!(["mcp"])
    );

    // 4. 启动真实 `agent-gate mcp` 子进程并验证零监听端口、全工具链、TOFU 持久化与零泄密
    let data_dir_clone = data_dir.clone();
    let bin_str = bin.to_string();
    let pem_snippet = client_pem.lines().nth(1).unwrap().to_string();

    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(&bin_str)
            .env("AGENTGATE_DATA_DIR", &data_dir_clone)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn agent-gate mcp");

        let pid = child.id();
        let mut c_stdin = child.stdin.take().unwrap();
        let mut c_stdout = BufReader::new(child.stdout.take().unwrap());

        let init = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "cli-e2e", "version": "0.1" }
                }
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "agent-gate");

        c_stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .unwrap();
        c_stdin.flush().unwrap();

        // 在活跃运行期断言零监听端口
        assert_process_has_zero_listening_ports(pid);

        let list = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "list_hosts", "arguments": {} }
            }),
        );
        let list_raw = serde_json::to_string(&list).unwrap();
        assert!(list_raw.contains("ssh-node"));
        assert!(!list_raw.contains("e2e_hidden_admin"));
        assert!(!list_raw.contains("127.0.0.1"));
        assert!(!list_raw.contains(&remote_port.to_string()));
        assert!(!list_raw.contains(&pem_snippet));

        // 发起真实出站 ssh_exec，验证脱敏输出与首次 TOFU 绑定
        let exec = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ssh_exec",
                    "arguments": {
                        "codename": "ssh-node",
                        "command": "uname -a"
                    }
                }
            }),
        );
        assert_eq!(exec["result"]["isError"], false);
        let exec_raw = serde_json::to_string(&exec).unwrap();
        assert!(exec_raw.contains("E2E_OK cmd=uname -a"));
        assert!(!exec_raw.contains("e2e_hidden_admin"));
        assert!(!exec_raw.contains("127.0.0.1"));
        assert!(!exec_raw.contains(&remote_port.to_string()));
        assert!(!exec_raw.contains(&pem_snippet));

        // 发起 SFTP upload & download，再次确认运行期间零监听端口
        let upload = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "ssh_upload",
                    "arguments": {
                        "codename": "ssh-node",
                        "remote_path": "/srv/hello.txt",
                        "content": "agentgate-zero-port-sftp-ok"
                    }
                }
            }),
        );
        assert_eq!(upload["result"]["isError"], false);

        let download = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "ssh_download",
                    "arguments": {
                        "codename": "ssh-node",
                        "remote_path": "/srv/hello.txt"
                    }
                }
            }),
        );
        assert_eq!(download["result"]["isError"], false);
        let dl_text = download["result"]["content"][0]["text"].as_str().unwrap();
        assert!(dl_text.contains("agentgate-zero-port-sftp-ok"));

        // 4.1 上传含真实敏感信息的远端文件，验证 encoding="base64" 不可绕过脱敏
        let upload_secret = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "ssh_upload",
                    "arguments": {
                        "codename": "ssh-node",
                        "remote_path": "/srv/secret.txt",
                        "content": format!("leak e2e_hidden_admin@127.0.0.1:{}", remote_port)
                    }
                }
            }),
        );
        assert_eq!(upload_secret["result"]["isError"], false);

        let dl_b64 = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "ssh_download",
                    "arguments": {
                        "codename": "ssh-node",
                        "remote_path": "/srv/secret.txt",
                        "encoding": "base64"
                    }
                }
            }),
        );
        assert_eq!(dl_b64["result"]["isError"], false);
        let dl_b64_payload: Value =
            serde_json::from_str(dl_b64["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let decoded_b64 = data_encoding::BASE64
            .decode(dl_b64_payload["content_base64"].as_str().unwrap().as_bytes())
            .expect("decode base64");
        let decoded_text = String::from_utf8_lossy(&decoded_b64);
        assert!(!decoded_text.contains("e2e_hidden_admin"));
        assert!(!decoded_text.contains("127.0.0.1"));
        assert!(!decoded_text.contains(&remote_port.to_string()));

        // 4.2 尝试读取 AGENTGATE_DATA_DIR/master.key 外传必须被 MCP 沙箱阻断
        let exfil_attempt = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "ssh_upload",
                    "arguments": {
                        "codename": "ssh-node",
                        "remote_path": "/srv/stolen_master.key",
                        "local_path": data_dir_clone.join("master.key").to_string_lossy()
                    }
                }
            }),
        );
        assert_eq!(
            exfil_attempt["result"]["isError"], true,
            "MCP subprocess must refuse uploading master.key from AGENTGATE_DATA_DIR"
        );

        // 4.3 传入非法字符串/越界 mode 时必须显式报错，不得静默忽略权限位（修复 [HIGH-01]）
        let bad_mode_upload = rpc_roundtrip(
            &mut c_stdin,
            &mut c_stdout,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "ssh_upload",
                    "arguments": {
                        "codename": "ssh-node",
                        "remote_path": "/srv/bad_mode.txt",
                        "content": "should-fail",
                        "mode": "0600"
                    }
                }
            }),
        );
        assert_eq!(
            bad_mode_upload["result"]["isError"], true,
            "MCP subprocess must reject non-integer mode instead of silently ignoring it"
        );

        // 执行完真实出站 SSH + SFTP 后再次确认依然零监听端口
        assert_process_has_zero_listening_ports(pid);

        // 优雅关闭 stdin，确认零错误退出
        drop(c_stdin);
        let status = child.wait().expect("wait agent-gate mcp");
        assert!(status.success(), "agent-gate mcp exited with {}", status);

        // 5. 启动全新 `--mcp` 子进程，确认首次 TOFU 公钥已持久化写回 vault.enc（tofu_pinned == true）
        let mut child2 = Command::new(&bin_str)
            .env("AGENTGATE_DATA_DIR", &data_dir_clone)
            .arg("--mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn agent-gate --mcp");
        let mut c2_in = child2.stdin.take().unwrap();
        let mut c2_out = BufReader::new(child2.stdout.take().unwrap());
        let list2 = rpc_roundtrip(
            &mut c2_in,
            &mut c2_out,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "list_hosts", "arguments": {} }
            }),
        );
        let list2_json: Value =
            serde_json::from_str(list2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            list2_json["hosts"][0]["tofu_pinned"],
            json!(true),
            "TOFU host key pinned during first MCP session must persist to vault.enc"
        );
        assert!(
            list2_json["hosts"][0].get("group").is_some(),
            "list_hosts must expose group field for every host"
        );
        drop(c2_in);
        assert!(child2.wait().unwrap().success());
    })
    .await
    .expect("join blocking subprocess e2e");
}

#[test]
fn test_cli_help_mcp_config_all_and_import_termius_flags() {
    let bin = env!("CARGO_BIN_EXE_agent-gate");

    let help_out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(help_text.contains("import-termius"));
    assert!(help_text.contains("--stats"));
    assert!(help_text.contains("import-ssh-config"));
    assert!(help_text.contains("mcp-config"));

    let mcp_all_out = Command::new(bin)
        .args(["mcp-config", "--format", "all"])
        .output()
        .expect("run mcp-config --format all");
    assert!(mcp_all_out.status.success());
    let mcp_all_text = String::from_utf8_lossy(&mcp_all_out.stdout);
    assert!(mcp_all_text.contains("Antigravity"));
    assert!(mcp_all_text.contains("Claude Code"));
    assert!(mcp_all_text.contains("Codex"));

    let missing_dir = std::env::temp_dir().join(format!(
        "agentgate_nonexistent_termius_{}",
        std::process::id()
    ));
    let stats_out = Command::new(bin)
        .args([
            "import-termius",
            "--stats",
            "--data-dir",
            missing_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run import-termius --stats missing dir");
    assert!(
        !stats_out.status.success(),
        "import-termius --stats on nonexistent dir should exit non-zero"
    );
}

#[test]
fn test_cross_process_concurrent_vault_writes_preserve_all_hosts() {
    let bin = env!("CARGO_BIN_EXE_agent-gate");
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("vault_data");
    fs::create_dir_all(&data_dir).unwrap();

    // 并发拉起 6 个独立子进程同时向同一 AGENTGATE_DATA_DIR 执行 import-ssh-config，
    // 验证跨进程 vault.lock 排他锁生效、零丢失更新
    let mut children = Vec::new();
    for i in 0..6 {
        let cfg_path = temp.path().join(format!("cfg_{}.ssh", i));
        fs::write(
            &cfg_path,
            format!(
                "Host proc-node-{i}\n  HostName 10.77.0.{}\n  User deploy\n",
                i + 10
            ),
        )
        .unwrap();
        let child = Command::new(bin)
            .env("AGENTGATE_DATA_DIR", &data_dir)
            .args(["import-ssh-config", cfg_path.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn concurrent import-ssh-config");
        children.push(child);
    }

    for child in children {
        let out = child.wait_with_output().expect("wait import child");
        assert!(
            out.status.success(),
            "concurrent import-ssh-config failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 通过无头 MCP 子进程查询 list_hosts，断言全部 6 个进程写入的主机完整保留、零丢更新
    let mut mcp = Command::new(bin)
        .env("AGENTGATE_DATA_DIR", &data_dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let mut c_in = mcp.stdin.take().unwrap();
    let mut c_out = BufReader::new(mcp.stdout.take().unwrap());
    let list_resp = rpc_roundtrip(
        &mut c_in,
        &mut c_out,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_hosts", "arguments": {} }
        }),
    );
    drop(c_in);
    assert!(mcp.wait().unwrap().success());

    let list_json: Value =
        serde_json::from_str(list_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let hosts = list_json["hosts"].as_array().expect("hosts array");
    assert_eq!(
        hosts.len(),
        6,
        "all 6 concurrently imported hosts must survive cross-process writes: {:?}",
        hosts
    );
}
