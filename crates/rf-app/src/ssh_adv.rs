//! SSH 高级版 / 专业版纯逻辑模块（无 UI 依赖，便于单测）：
//! - 多网卡速率、TCP 监听端口与连接（ss / netstat 降级）、进程详情与环境变量、系统信息大表解析；
//! - 无限历史命令 / 路径 LRU 存储（持久化到本机 JSON，取消 200 条上限）与 Shell 分词字段选择；
//! - 本地 tar.gz 打包与防路径穿越解包，远端临时打包/解包 shell 脚本拼装。

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Shell 转义与远端脚本
// ---------------------------------------------------------------------------

pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@' | b'%' | b'+' | b'=' | b',')) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// 远端监听端口列表（优先 ss -lntup，缺失时降级 netstat -lntup，再降级 -lntp）。
pub fn listen_script() -> &'static str {
    "ss -H -lntup 2>/dev/null || netstat -lntup 2>/dev/null || netstat -lntp 2>/dev/null || true"
}

/// 远端 TCP 连接与 `ss -i` 统计（无 `ss` 时降级 netstat -antp，字节统计留空则速率为 0）。
pub fn conns_script() -> &'static str {
    "ss -H -tinp 2>/dev/null || ss -H -tanp 2>/dev/null || netstat -antp 2>/dev/null || true"
}

pub fn pack_download_remote_cmd(src_quoted_list: &[String], cwd: &str, archive_remote: &str) -> String {
    format!("cd {} && tar -czf {} -- {}", shell_quote(cwd), shell_quote(archive_remote), src_quoted_list.join(" "))
}

pub fn pack_upload_remote_unpack_cmd(archive_remote: &str, dest_dir: &str) -> String {
    format!(
        "mkdir -p {dest} && tar -xzf {arc} -C {dest}; rc=$?; rm -f {arc}; exit $rc",
        dest = shell_quote(dest_dir),
        arc = shell_quote(archive_remote)
    )
}

pub fn remote_cleanup_cmd(paths: &[String]) -> String {
    let quoted: Vec<String> = paths.iter().map(|p| shell_quote(p)).collect();
    format!("rm -f {}", quoted.join(" "))
}

/// 进程详情脚本：`\x1f`（Unit Separator）分隔 8 个字段，避免命令行/路径里的空格与冒号歧义。
pub fn proc_detail_script() -> &'static str {
    "ps -eo pid=,pcpu=,rss=,user=,comm= --sort=-pcpu 2>/dev/null | head -n 120 | while read pid cpu rss user comm; do cmd=$(tr '\\0' ' ' < /proc/$pid/cmdline 2>/dev/null); exe=$(readlink /proc/$pid/exe 2>/dev/null); cwd=$(readlink /proc/$pid/cwd 2>/dev/null); printf '%s\\x1f%s\\x1f%s\\x1f%s\\x1f%s\\x1f%s\\x1f%s\\x1f%s\\n' \"$pid\" \"$cpu\" \"$rss\" \"$user\" \"$comm\" \"$exe\" \"$cwd\" \"$cmd\"; done"
}

pub fn env_script(pid: u32) -> String {
    format!("if [ -r /proc/{pid}/environ ]; then tr '\\0' '\\n' < /proc/{pid}/environ; else echo '__RF_NO_PERM__'; fi")
}

pub fn kill_cmd(pid: u32, force: bool) -> String {
    if force { format!("kill -9 {pid}") } else { format!("kill {pid}") }
}

/// 系统信息脚本（带标签分节，两次采样 /proc/stat 计算 CPU 细分百分比）。
pub fn sysinfo_script() -> &'static str {
    "echo @OS; (. /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\"); uname -s; uname -r; uname -m; hostname; \
     echo @CPU; grep -E '^(model name|Hardware|vendor_id|cpu family|cpu MHz|cache size|bogomips|BogoMIPS)' /proc/cpuinfo 2>/dev/null | head -n 12; nproc 2>/dev/null; \
     echo @STAT1; grep '^cpu ' /proc/stat 2>/dev/null; sleep 0.5; echo @STAT2; grep '^cpu ' /proc/stat 2>/dev/null; \
     echo @MEM; cat /proc/meminfo 2>/dev/null; \
     echo @NET; cat /proc/net/dev 2>/dev/null; \
     echo @DF; df -B1 -P 2>/dev/null || df -P 2>/dev/null || true"
}

// ---------------------------------------------------------------------------
// 多网卡速率
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct NicRate {
    pub name: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

pub fn parse_netdev(text: &str) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() || name == "Inter-|   Receive" || name.starts_with("face") {
            continue;
        }
        let nums: Vec<u64> = rest.split_whitespace().filter_map(|s| s.parse::<u64>().ok()).collect();
        if nums.len() >= 9 {
            out.push((name.to_string(), nums[0], nums[8]));
        }
    }
    out
}

#[derive(Default, Debug)]
pub struct NetRateTracker {
    last: HashMap<String, (u64, u64, i64)>,
}

impl NetRateTracker {
    pub fn rates(&mut self, cur: Vec<(String, u64, u64)>, now_ms: i64) -> Vec<NicRate> {
        let mut out = Vec::new();
        for (name, rx, tx) in cur {
            let (rx_bps, tx_bps) = if let Some((prx, ptx, pt)) = self.last.get(&name).copied() {
                let dt = (now_ms - pt) as f64 / 1000.0;
                if dt > 0.05 {
                    (rx.saturating_sub(prx) as f64 / dt, tx.saturating_sub(ptx) as f64 / dt)
                } else {
                    (0.0, 0.0)
                }
            } else {
                (0.0, 0.0)
            };
            self.last.insert(name.clone(), (rx, tx, now_ms));
            out.push(NicRate { name, rx_bps, tx_bps });
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 监听端口与网络连接
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct ListenSocket {
    pub proto: String,
    pub state: String,
    pub ip: String,
    pub port: u16,
    pub pid: u32,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TcpConn {
    pub state: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub pid: u32,
    pub name: String,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub rx_bps: f64,
    pub tx_bps: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcNetSummary {
    pub pid: u32,
    pub name: String,
    pub listen_ip: String,
    pub port: u16,
    pub proto: String,
    pub conns: usize,
    pub upload_bps: f64,
    pub download_bps: f64,
}

fn split_host_port(ep: &str) -> (String, u16) {
    let ep = ep.trim();
    if let Some((host, port_s)) = ep.rsplit_once(':') {
        let host = host.trim_start_matches('[').trim_end_matches(']').split('%').next().unwrap_or(host).to_string();
        let port = port_s.parse::<u16>().unwrap_or(0);
        (host, port)
    } else {
        (ep.to_string(), 0)
    }
}

/// 从 `users:(("nginx",pid=123,fd=6))` 提取 (pid, name)。
fn parse_users_parens(s: &str) -> (u32, String) {
    let pid = s.find("pid=").and_then(|i| {
        let tail = &s[i + 4..];
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    });
    let name = s
        .find("((\"")
        .and_then(|start| s[start + 3..].find('"').map(|end| s[start + 3..start + 3 + end].to_string()));
    (pid.unwrap_or(0), name.unwrap_or_default())
}

pub fn parse_listen_sockets(text: &str) -> Vec<ListenSocket> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        // netstat: `tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 812/sshd`
        if let Some(si) = toks.iter().position(|t| *t == "LISTEN") {
            if toks[0].starts_with("tcp") && toks.len() > si + 1 && toks[1].parse::<u64>().is_ok() {
                let (ip, port) = split_host_port(toks[si - 2]);
                if port == 0 {
                    continue;
                }
                let pid_prog = toks[si + 1];
                let (pid_s, prog) = pid_prog.split_once('/').unwrap_or((pid_prog, ""));
                let pid = pid_s.parse::<u32>().unwrap_or(0);
                out.push(ListenSocket { proto: "tcp".into(), state: "LISTEN".into(), ip, port, pid, name: prog.to_string() });
                continue;
            }
        }
        // ss: `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))` / `udp UNCONN 0 0 ...`
        if toks.len() < 6 {
            continue;
        }
        let proto = toks[0].to_string();
        let (state, local_idx) = if toks[1] == "LISTEN" || toks[1] == "UNCONN" {
            (toks[1].to_string(), 4)
        } else if toks[0] == "tcp" || toks[0] == "udp" {
            (toks[1].to_string(), 4)
        } else {
            continue;
        };
        if local_idx >= toks.len() {
            continue;
        }
        let (ip, port) = split_host_port(toks[local_idx]);
        if port == 0 {
            continue;
        }
        let (pid, name) = if let Some(u) = toks.iter().find(|t| t.contains("users:(")) {
            parse_users_parens(u)
        } else {
            (0, String::new())
        };
        out.push(ListenSocket { proto, state, ip, port, pid, name });
    }
    out
}

pub fn parse_tcp_conns(text: &str) -> Vec<TcpConn> {
    let mut out: Vec<TcpConn> = Vec::new();
    for raw in text.lines() {
        if raw.trim().is_empty() {
            continue;
        }
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        if indented {
            if let Some(last) = out.last_mut() {
                for tok in raw.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("bytes_received:").and_then(|v| v.parse::<u64>().ok()) {
                        last.bytes_rx = v;
                    } else if let Some(v) = tok.strip_prefix("bytes_sent:").and_then(|v| v.parse::<u64>().ok()) {
                        last.bytes_tx = v;
                    }
                }
            }
            continue;
        }
        let toks: Vec<&str> = raw.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        // netstat -antp: `tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 231/sshd`（非 root 可能省略第 7 列 PID/程序名）
        // 与 ss 区分：netstat 第 2、3 列是数字 Recv-Q / Send-Q，第 4 列才是本地地址。
        if (toks[0].starts_with("tcp") || toks[0].starts_with("udp"))
            && toks.len() >= 6
            && toks[1].parse::<u64>().is_ok()
            && toks[2].parse::<u64>().is_ok()
            && toks[3].contains(':')
            && toks[4].contains(':')
        {
            let state = toks[5].to_string();
            if state == "LISTEN" {
                continue; // 监听占位行不计入连接明细，避免与监听表重复计数
            }
            let (local_ip, local_port) = split_host_port(toks[3]);
            let (remote_ip, remote_port) = split_host_port(toks[4]);
            if local_port == 0 {
                continue;
            }
            let (pid, name) = if let Some(p) = toks.get(6) {
                if let Some((ps, prog)) = p.split_once('/') {
                    (ps.parse::<u32>().unwrap_or(0), prog.trim_end_matches(':').to_string())
                } else {
                    (0, String::new())
                }
            } else {
                (0, String::new())
            };
            out.push(TcpConn { state, local_ip, local_port, remote_ip, remote_port, pid, name, bytes_rx: 0, bytes_tx: 0, rx_bps: 0.0, tx_bps: 0.0 });
            continue;
        }
        let start = if toks[0] == "tcp" || toks[0] == "udp" { 1 } else { 0 };
        if toks.len() < start + 5 {
            continue;
        }
        let state = toks[start].to_string();
        let local = toks[start + 3];
        let remote = toks[start + 4];
        // 跳过可能的状态/队列偏移不一致行（local 必须含冒号）
        if !local.contains(':') || !remote.contains(':') {
            continue;
        }
        let (local_ip, local_port) = split_host_port(local);
        let (remote_ip, remote_port) = split_host_port(remote);
        let (pid, name) = if let Some(u) = toks.iter().find(|t| t.contains("users:(")) {
            parse_users_parens(u)
        } else {
            (0, String::new())
        };
        out.push(TcpConn { state, local_ip, local_port, remote_ip, remote_port, pid, name, bytes_rx: 0, bytes_tx: 0, rx_bps: 0.0, tx_bps: 0.0 });
    }
    out
}

/// 下表连接明细过滤：与 `summarize_net` 计数口径严格一致（本机目标端口 + 监听 IP + 进程匹配），
/// 不把无关进程发往外部同端口的出站连接混进来。
pub fn net_detail_matches(sr: &ProcNetSummary, c: &TcpConn) -> bool {
    let match_port = c.local_port == sr.port
        && (sr.listen_ip == c.local_ip || sr.listen_ip == "0.0.0.0" || sr.listen_ip == "::" || sr.listen_ip == "*");
    let match_pid = sr.pid != 0 && sr.pid == c.pid;
    match_port && (match_pid || sr.pid == 0)
}

pub type ConnRateMap = HashMap<(String, u16, String, u16, u32), (u64, u64, i64)>;

pub fn apply_conn_rates(conns: &mut [TcpConn], prev: &ConnRateMap, now_ms: i64) -> ConnRateMap {
    let mut next = ConnRateMap::new();
    for c in conns.iter_mut() {
        let key = (c.local_ip.clone(), c.local_port, c.remote_ip.clone(), c.remote_port, c.pid);
        if let Some((prx, ptx, pt)) = prev.get(&key).copied() {
            let dt = (now_ms - pt) as f64 / 1000.0;
            if dt > 0.05 {
                c.rx_bps = c.bytes_rx.saturating_sub(prx) as f64 / dt;
                c.tx_bps = c.bytes_tx.saturating_sub(ptx) as f64 / dt;
            }
        }
        next.insert(key, (c.bytes_rx, c.bytes_tx, now_ms));
    }
    next
}

pub fn summarize_net(listen: &[ListenSocket], conns: &[TcpConn]) -> Vec<ProcNetSummary> {
    let mut rows: BTreeMap<(u32, String, String, u16, String), ProcNetSummary> = BTreeMap::new();
    for l in listen {
        let key = (l.pid, l.name.clone(), l.ip.clone(), l.port, l.proto.clone());
        let mut upload = 0.0;
        let mut download = 0.0;
        let mut nconn = 0usize;
        for c in conns {
            let match_port = c.local_port == l.port && (l.ip == c.local_ip || l.ip == "0.0.0.0" || l.ip == "::" || l.ip == "*");
            let match_pid = l.pid != 0 && l.pid == c.pid;
            if match_port && (match_pid || l.pid == 0) {
                nconn += 1;
                upload += c.tx_bps;
                download += c.rx_bps;
            }
        }
        rows.insert(
            key,
            ProcNetSummary { pid: l.pid, name: l.name.clone(), listen_ip: l.ip.clone(), port: l.port, proto: l.proto.clone(), conns: nconn, upload_bps: upload, download_bps: download },
        );
    }
    // 非监听主动外连进程也显示一行（端口为本地端口）
    let listen_pids: std::collections::HashSet<(u32, String)> = listen.iter().map(|l| (l.pid, l.ip.clone())).collect();
    for c in conns {
        if listen_pids.iter().any(|(lpid, _)| *lpid == c.pid && c.pid != 0) {
            continue;
        }
        let key = (c.pid, c.name.clone(), c.local_ip.clone(), c.local_port, "tcp".to_string());
        let e = rows.entry(key.clone()).or_insert_with(|| ProcNetSummary {
            pid: c.pid,
            name: c.name.clone(),
            listen_ip: c.local_ip.clone(),
            port: c.local_port,
            proto: "tcp".into(),
            conns: 0,
            upload_bps: 0.0,
            download_bps: 0.0,
        });
        e.conns += 1;
        e.upload_bps += c.tx_bps;
        e.download_bps += c.rx_bps;
    }
    let mut out: Vec<ProcNetSummary> = rows.into_values().collect();
    out.sort_by(|a, b| b.conns.cmp(&a.conns).then(a.port.cmp(&b.port)));
    out
}

// ---------------------------------------------------------------------------
// 进程详情与环境变量
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct ProcDetail {
    pub pid: u32,
    pub cpu_pct: f64,
    pub mem_bytes: u64,
    pub user: String,
    pub name: String,
    pub exe: String,
    pub cwd: String,
    pub cmdline: String,
}

pub fn parse_proc_details(text: &str) -> Vec<ProcDetail> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\x1f').collect();
        if f.len() < 8 {
            continue;
        }
        let Ok(pid) = f[0].trim().parse::<u32>() else { continue };
        let cpu_pct = f[1].trim().parse::<f64>().unwrap_or(0.0);
        let rss_kb: u64 = f[2].trim().parse::<u64>().unwrap_or(0);
        out.push(ProcDetail {
            pid,
            cpu_pct,
            mem_bytes: rss_kb.saturating_mul(1024),
            user: f[3].trim().to_string(),
            name: f[4].trim().to_string(),
            exe: f[5].trim().to_string(),
            cwd: f[6].trim().to_string(),
            cmdline: f[7].trim().to_string(),
        });
    }
    out
}

pub fn parse_environ(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = text
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

// ---------------------------------------------------------------------------
// 系统信息
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OsInfo {
    pub pretty_name: String,
    pub kernel_name: String,
    pub kernel_release: String,
    pub arch: String,
    pub hostname: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpuModelInfo {
    pub model_name: String,
    pub vendor_id: String,
    pub mhz: f64,
    pub cache_size: String,
    pub bogomips: String,
    pub cores: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpuBreakdown {
    pub user: f64,
    pub sys: f64,
    pub nice: f64,
    pub idle: f64,
    pub io: f64,
    pub irq: f64,
    pub softirq: f64,
    pub steal: f64,
}

pub fn parse_cpu_stat_line(line: &str) -> Option<Vec<u64>> {
    let mut it = line.split_whitespace();
    if it.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = it.filter_map(|s| s.parse::<u64>().ok()).take(8).collect();
    (vals.len() >= 5).then_some(vals)
}

pub fn cpu_breakdown(prev: &Option<Vec<u64>>, cur: &Option<Vec<u64>>) -> CpuBreakdown {
    let (Some(p), Some(c)) = (prev, cur) else { return CpuBreakdown::default() };
    let diffs: Vec<u64> = c.iter().zip(p.iter()).map(|(a, b)| a.saturating_sub(*b)).collect();
    let total: u64 = diffs.iter().sum();
    if total == 0 {
        return CpuBreakdown::default();
    }
    let pct = |i: usize| -> f64 { diffs.get(i).copied().unwrap_or(0) as f64 * 100.0 / total as f64 };
    CpuBreakdown { user: pct(0), nice: pct(1), sys: pct(2), idle: pct(3), io: pct(4), irq: pct(5), softirq: pct(6), steal: pct(7) }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MemInfo {
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub buff_cache: u64,
    pub avail: u64,
    pub swap_total: u64,
    pub swap_used: u64,
}

impl MemInfo {
    pub fn mem_pct(&self) -> f64 {
        if self.total == 0 { 0.0 } else { self.used as f64 * 100.0 / self.total as f64 }
    }
    pub fn swap_pct(&self) -> f64 {
        if self.swap_total == 0 { 0.0 } else { self.swap_used as f64 * 100.0 / self.swap_total as f64 }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FsInfo {
    pub fs: String,
    pub size: u64,
    pub used: u64,
    pub used_pct: f64,
    pub avail: u64,
    pub mount: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SysInfoReport {
    pub os: OsInfo,
    pub cpu_model: CpuModelInfo,
    pub cpu_brk: CpuBreakdown,
    pub mem: MemInfo,
    pub nics: Vec<(String, u64, u64)>,
    pub fs: Vec<FsInfo>,
}

pub fn parse_sysinfo(text: &str, prev_cpu_stat: Option<&Vec<u64>>) -> (SysInfoReport, Option<Vec<u64>>) {
    let mut report = SysInfoReport::default();
    let mut swap_free: u64 = 0;
    let mut section = "";
    let mut os_lines = Vec::new();
    let mut cpu_lines = Vec::new();
    let mut stat1 = None;
    let mut stat2 = None;
    for raw in text.lines() {
        let line = raw.trim_end();
        if let Some(tag) = line.strip_prefix('@') {
            section = tag.trim();
            continue;
        }
        match section {
            "OS" => os_lines.push(line.to_string()),
            "CPU" => cpu_lines.push(line.to_string()),
            "STAT1" => {
                if let Some(v) = parse_cpu_stat_line(line) {
                    stat1 = Some(v);
                }
            }
            "STAT2" => {
                if let Some(v) = parse_cpu_stat_line(line) {
                    stat2 = Some(v);
                }
            }
            "MEM" => {
                if let Some((k, v)) = line.split_once(':') {
                    let kb = v.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    let b = kb.saturating_mul(1024);
                    match k {
                        "MemTotal" => report.mem.total = b,
                        "MemFree" => report.mem.free = b,
                        "MemAvailable" => report.mem.avail = b,
                        "Buffers" => report.mem.buff_cache += b,
                        "Cached" => report.mem.buff_cache += b,
                        "SReclaimable" => report.mem.buff_cache += b,
                        "SwapTotal" => report.mem.swap_total = b,
                        "SwapFree" => swap_free = b,
                        _ => {}
                    }
                }
            }
            "NET" => report.nics = parse_netdev(line),
            "DF" => {
                let toks: Vec<&str> = line.split_whitespace().collect();
                if toks.len() >= 6 && toks[0] != "Filesystem" {
                    let size = toks[1].parse::<u64>().unwrap_or(0);
                    let used = toks[2].parse::<u64>().unwrap_or(0);
                    let avail = toks[3].parse::<u64>().unwrap_or(0);
                    let used_pct = toks[4].trim_end_matches('%').parse::<f64>().unwrap_or(0.0);
                    report.fs.push(FsInfo { fs: toks[0].to_string(), size, used, used_pct, avail, mount: toks[5..].join(" ") });
                }
            }
            _ => {}
        }
    }
    if os_lines.len() >= 5 {
        report.os = OsInfo { pretty_name: os_lines[0].clone(), kernel_name: os_lines[1].clone(), kernel_release: os_lines[2].clone(), arch: os_lines[3].clone(), hostname: os_lines[4].clone() };
    }
    report.cpu_model.cores = cpu_lines.iter().filter_map(|l| l.trim().parse::<u32>().ok()).next().unwrap_or(0);
    for l in &cpu_lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        match k.trim() {
            "model name" if report.cpu_model.model_name.is_empty() => report.cpu_model.model_name = v.to_string(),
            "Hardware" if report.cpu_model.model_name.is_empty() => report.cpu_model.model_name = v.to_string(),
            "vendor_id" => report.cpu_model.vendor_id = v.to_string(),
            "cpu MHz" => report.cpu_model.mhz = v.parse().unwrap_or(0.0),
            "cache size" => report.cpu_model.cache_size = v.to_string(),
            "bogomips" | "BogoMIPS" => report.cpu_model.bogomips = v.to_string(),
            _ => {}
        }
    }
    report.mem.swap_used = report.mem.swap_total.saturating_sub(swap_free);
    report.mem.used = report.mem.total.saturating_sub(report.mem.avail.max(report.mem.free));
    let base = prev_cpu_stat.map(|p| Some(p.clone())).unwrap_or(stat1.clone());
    report.cpu_brk = cpu_breakdown(&base, &stat2);
    (report, stat2)
}

// ---------------------------------------------------------------------------
// 快速路径 / 命令名补全
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathEntry {
    pub name: String,
    pub is_dir: bool,
}

pub fn remote_ls_script(dir: &str) -> String {
    // `~` 必须留在引号外，否则 bash 不会展开家目录；`~/` 后的子路径分段单独转义后拼接（如 `~/'my dir'`）。
    if dir == "~" {
        return "ls -1Ap ~ 2>/dev/null".to_string();
    }
    if let Some(rest) = dir.strip_prefix("~/") {
        if rest.is_empty() {
            return "ls -1Ap ~/ 2>/dev/null".to_string();
        }
        return format!("ls -1Ap ~/{rest_q} 2>/dev/null", rest_q = shell_quote(rest));
    }
    format!("ls -1Ap {} 2>/dev/null", shell_quote(dir))
}

pub fn parse_path_entries(text: &str) -> Vec<PathEntry> {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for line in text.lines() {
        let name = line.trim_end_matches('\r');
        if name.is_empty() || name == "./" || name == "../" {
            continue;
        }
        if let Some(stem) = name.strip_suffix('/') {
            if !stem.is_empty() && stem != "." && stem != ".." {
                dirs.push(PathEntry { name: stem.to_string(), is_dir: true });
            }
        } else if name != "." && name != ".." {
            files.push(PathEntry { name: name.to_string(), is_dir: false });
        }
    }
    dirs.sort_by(|a, b| a.name.cmp(&b.name));
    files.sort_by(|a, b| a.name.cmp(&b.name));
    dirs.extend(files);
    dirs
}

pub fn parent_remote_path(path: &str) -> String {
    let p = path.trim_end_matches('/');
    if p.is_empty() {
        return "/".to_string();
    }
    match p.rfind('/') {
        Some(0) => "/".to_string(),
        Some(i) => p[..i].to_string(),
        None => "~".to_string(),
    }
}

pub fn join_remote_path(dir: &str, name: &str) -> String {
    if dir == "/" || dir.is_empty() {
        format!("/{name}")
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub const COMMON_COMMANDS: &[&str] = &[
    "apt", "apt-get", "awk", "basename", "bash", "bc", "bzip2", "cat", "cd", "chmod", "chown", "chroot", "clear", "cmp", "cp", "cpio", "crontab", "curl", "cut",
    "date", "dd", "df", "dig", "dmesg", "docker", "du", "echo", "env", "expr", "file", "find", "free", "ftp", "gcc", "g++", "git", "grep", "gzip", "head", "hostname",
    "htop", "id", "ifconfig", "ip", "iptables", "jobs", "journalctl", "kill", "killall", "less", "ln", "ls", "lsof", "make", "man", "mkdir", "mkfs", "mount", "mv",
    "mysql", "nano", "nc", "netstat", "nginx", "nohup", "nslookup", "openssl", "passwd", "paste", "perl", "ping", "ping6", "pkill", "ps", "pwd", "python", "python2",
    "python3", "rm", "rmdir", "route", "rsync", "scp", "sed", "service", "sftp", "sha256sum", "sleep", "sort", "source", "ssh", "stat", "strings", "sudo", "systemctl",
    "tail", "tar", "tee", "top", "touch", "tr", "traceroute", "true", "uname", "uniq", "unzip", "uptime", "useradd", "vim", "vmstat", "wc", "wget", "which", "whoami",
    "xargs", "yum", "zip",
];

pub fn filter_cmd_names(prefix: &str, extra: &[String]) -> Vec<String> {
    let p = prefix.trim().to_ascii_lowercase();
    let mut set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for c in COMMON_COMMANDS {
        if p.is_empty() || c.starts_with(&p) {
            set.insert(c.to_string());
        }
    }
    for c in extra {
        let cl = c.to_ascii_lowercase();
        if !cl.is_empty() && (p.is_empty() || cl.starts_with(&p)) {
            set.insert(c.clone());
        }
    }
    set.into_iter().take(48).collect()
}

// ---------------------------------------------------------------------------
// 历史存储（无限 + 字段分词）
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct HostHistory {
    /// 按时间先后追加（最新的在末尾），重复命令移动到末尾，不做 200 条截断。
    pub cmds: Vec<String>,
    /// 常用路径，最近访问的在最前。
    pub paths: Vec<String>,
}

pub type HistoryMap = HashMap<String, HostHistory>;

pub fn load_history_map(path: &Path) -> HistoryMap {
    std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save_history_map(path: &Path, map: &HistoryMap) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_vec_pretty(map).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, data)?;
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    std::fs::rename(&tmp, path)
}

pub fn add_history_cmd(h: &mut HostHistory, cmd: &str) {
    let cmd = cmd.trim();
    if cmd.is_empty() || cmd.starts_with("exit ") {
        return;
    }
    h.cmds.retain(|c| c != cmd);
    h.cmds.push(cmd.to_string());
}

pub fn add_history_path(h: &mut HostHistory, path: &str) {
    let path = path.trim();
    if path.is_empty() || !path.starts_with('/') && !path.starts_with('~') {
        return;
    }
    h.paths.retain(|p| p != path);
    h.paths.insert(0, path.to_string());
    h.paths.truncate(2000);
}

/// 按 shell 规则切分字段（去掉外层引号、处理转义），用于左右键选择字段输入。
pub fn split_shell_fields(cmd: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut started = false;
    let mut chars = cmd.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                if let Some(&n) = chars.peek() {
                    if matches!(n, '"' | '\\' | '$' | '`') {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push(ch);
                    }
                }
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                started = true;
            }
            '"' => {
                in_double = true;
                started = true;
            }
            '\\' => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    started = true;
                }
            }
            c if c.is_whitespace() => {
                if started {
                    fields.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            _ => {
                cur.push(ch);
                started = true;
            }
        }
    }
    if started {
        fields.push(cur);
    }
    fields
}

// ---------------------------------------------------------------------------
// 本地打包与安全解包
// ---------------------------------------------------------------------------

struct PackEntry {
    src: PathBuf,
    tar_rel: String,
    size: u64,
    is_dir: bool,
}

fn tar_name(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn collect_pack_entries(items: &[PathBuf]) -> (Vec<PackEntry>, u64, u32) {
    let mut out = Vec::new();
    let mut total = 0u64;
    let mut skipped_links = 0u32;
    for item in items {
        let Some(base) = item.file_name() else { continue };
        collect_one(item, PathBuf::from(base), &mut out, &mut total, &mut skipped_links, 0);
    }
    (out, total, skipped_links)
}

fn collect_one(path: &Path, rel: PathBuf, out: &mut Vec<PackEntry>, total: &mut u64, skipped: &mut u32, depth: usize) {
    if depth > 128 {
        return;
    }
    let Ok(md) = std::fs::symlink_metadata(path) else { return };
    let ft = md.file_type();
    if ft.is_symlink() {
        *skipped += 1;
        return;
    }
    if ft.is_dir() {
        let rel_slash = format!("{}/", tar_name(&rel));
        out.push(PackEntry { src: path.to_path_buf(), tar_rel: rel_slash, size: 0, is_dir: true });
        let mut children: Vec<PathBuf> = std::fs::read_dir(path).ok().into_iter().flatten().filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort();
        for child in children {
            if let Some(name) = child.file_name() {
                collect_one(&child, rel.join(name), out, total, skipped, depth + 1);
            }
        }
    } else if ft.is_file() {
        let size = md.len();
        *total = total.saturating_add(size);
        out.push(PackEntry { src: path.to_path_buf(), tar_rel: tar_name(&rel), size, is_dir: false });
    }
}

struct ProgressReader<'a, R> {
    inner: R,
    done_total: u64,
    total: u64,
    progress: &'a (dyn Fn(u64, u64) + 'a),
    stop: &'a (dyn Fn() -> bool + 'a),
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.stop)() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "pack stopped by user"));
        }
        let n = self.inner.read(buf)?;
        self.done_total = self.done_total.saturating_add(n as u64);
        (self.progress)(self.done_total, self.total);
        Ok(n)
    }
}

pub fn pack_local_tar_gz(
    items: &[PathBuf],
    out: &Path,
    log: &dyn Fn(String),
    progress: &dyn Fn(u64, u64),
    stop: &dyn Fn() -> bool,
) -> io::Result<u64> {
    let (entries, total, skipped) = collect_pack_entries(items);
    if entries.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "没有可打包的普通文件（空目录或无权限）"));
    }
    log(format!("开始本地打包：{} 个文件/目录项，总计约 {} MB", entries.len(), total / 1024 / 1024));
    if skipped > 0 {
        log(format!("跳过 {} 个符号链接（避免跨平台链接权限问题）", skipped));
    }
    if let Some(p) = out.parent() {
        std::fs::create_dir_all(p)?;
    }
    let file = std::fs::File::create(out)?;
    let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut builder = tar::Builder::new(gz);
    let mut done_bytes = 0u64;
    for e in &entries {
        if stop() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "打包已取消"));
        }
        let parts: Vec<&str> = e.tar_rel.trim_end_matches('/').split('/').collect();
        if parts.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
            log(format!("跳过不安全路径名：{}", e.tar_rel));
            continue;
        }
        let mut header = tar::Header::new_gnu();
        header.set_path(&e.tar_rel)?;
        if e.is_dir {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
        } else {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(e.size);
            header.set_mode(0o644);
        }
        header.set_cksum();
        if e.is_dir {
            builder.append(&header, std::io::empty())?;
        } else {
            log(format!("压缩 {}", e.tar_rel));
            let f = std::fs::File::open(&e.src)?;
            let mut reader = ProgressReader { inner: f, done_total: done_bytes, total, progress, stop };
            builder.append(&header, &mut reader)?;
            done_bytes = reader.done_total;
        }
    }
    let gz = builder.into_inner()?;
    let file = gz.finish()?;
    drop(file);
    let out_size = std::fs::metadata(out)?.len();
    log(format!("本地压缩完成 {} KB", out_size / 1024));
    Ok(out_size)
}

/// 直接覆盖写入指定主机的历史（用于「清空列表」等权威删除，避免并集合并把已清数据从磁盘恢复）。
pub fn overwrite_history_host(path: &Path, key: &str, entry: &HostHistory) -> io::Result<()> {
    let mut map = load_history_map(path);
    map.insert(key.to_string(), entry.clone());
    save_history_map(path, &map)
}

/// 路径补全插入：把输入末尾未闭合的当前 token 替换为转义后的完整路径（含空格等字符保持单个 shell 参数）。
pub fn replace_last_token_with_path(input: &str, full_path: &str) -> String {
    let head = if input.is_empty() || input.ends_with(char::is_whitespace) {
        input.to_string()
    } else if let Some((head, _last)) = input.rsplit_once(char::is_whitespace) {
        format!("{head} ")
    } else {
        String::new()
    };
    format!("{head}{} ", shell_quote(full_path))
}

/// 相对路径必须在目标目录内部：不允许绝对路径、`..`、盘符前缀或空路径。
pub fn is_safe_archive_rel(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return false;
    }
    for c in path.components() {
        match c {
            Component::Normal(_) | Component::CurDir => {}
            _ => return false,
        }
    }
    true
}

/// 符号链接 / 硬链接目标相对于链接所在目录解析后不得跳出打包根目录，且不能是绝对路径。
pub fn is_safe_link_target(entry_rel: &Path, target: &Path) -> bool {
    if target.as_os_str().is_empty() || target.is_absolute() {
        return false;
    }
    let mut depth: i32 = entry_rel.parent().map(|p| p.components().count() as i32).unwrap_or(0);
    for c in target.components() {
        match c {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

pub fn unpack_local_tar_gz(archive: &Path, dest_dir: &Path, log: &dyn Fn(String), stop: &dyn Fn() -> bool) -> io::Result<(usize, u64)> {
    std::fs::create_dir_all(dest_dir)?;
    let file = std::fs::File::open(archive)?;
    let gz = flate2::read::GzDecoder::new(file);
    let mut ar = tar::Archive::new(gz);
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in ar.entries()? {
        if stop() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "解压已取消"));
        }
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        if !is_safe_archive_rel(&rel) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("压缩包包含越界路径，已中止解包：{}", rel.display())));
        }
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_hard_link() {
            // 与本地打包上传一致：跨平台解包不创建符号/硬链接（非提权 Windows 创建软链必失败），
            // 跳过链接条目并继续解其余普通文件，绝不因链接目标或权限中止整包。
            log(format!("跳过链接项（跨平台解压不创建链接）：{}", rel.display()));
            continue;
        }
        let size = entry.header().size().unwrap_or(0);
        if entry.unpack_in(dest_dir)? {
            bytes = bytes.saturating_add(size);
            if entry.header().entry_type().is_file() {
                count += 1;
                if count % 50 == 0 || count <= 20 {
                    log(format!("解压 {} ({} KB)", rel.display(), size / 1024));
                }
            }
        }
    }
    log(format!("本地解压完成：{} 个文件，{} KB", count, bytes / 1024));
    Ok((count, bytes))
}

// ---------------------------------------------------------------------------
// 单测
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_handles_spaces_and_quotes() {
        assert_eq!(shell_quote("/etc/nginx"), "/etc/nginx");
        assert_eq!(shell_quote("/tmp/a b"), "'/tmp/a b'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn netdev_and_nic_rates() {
        let s = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  eth0: 2000 20 0 0 0 0 0 0 5000 30 0 0 0 0 0 0\n";
        let parsed = parse_netdev(s);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1], ("eth0".to_string(), 2000, 5000));
        let mut tracker = NetRateTracker::default();
        let first = tracker.rates(parsed.clone(), 1000);
        assert_eq!(first[1].rx_bps, 0.0);
        let second = tracker.rates(vec![("eth0".into(), 3000, 8000), ("lo".into(), 1000, 1000)], 2000);
        assert!((second[0].rx_bps - 1000.0).abs() < 1e-6);
        assert!((second[0].tx_bps - 3000.0).abs() < 1e-6);
    }

    #[test]
    fn parse_listen_and_conns_ss_and_netstat() {
        let ss_listen = "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=412,fd=13))\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\ntcp LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=910,fd=6))\n";
        let ls = parse_listen_sockets(ss_listen);
        assert_eq!(ls.len(), 3);
        assert_eq!(ls[1], ListenSocket { proto: "tcp".into(), state: "LISTEN".into(), ip: "0.0.0.0".into(), port: 22, pid: 812, name: "sshd".into() });
        assert_eq!(ls[2].port, 443);
        assert_eq!(ls[2].name, "nginx");

        let ns_listen = "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd\n";
        let ls2 = parse_listen_sockets(ns_listen);
        assert_eq!(ls2.len(), 1);
        assert_eq!(ls2[0].pid, 812);

        let ss_conns = "ESTAB 0 0 127.0.0.1:22 127.0.0.1:50000 users:((\"sshd\",pid=812,fd=4))\n\t cubic wscale:7,7 bytes_sent:4096 bytes_received:2048\n";
        let mut conns = parse_tcp_conns(ss_conns);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].bytes_tx, 4096);
        assert_eq!(conns[0].bytes_rx, 2048);
        let mut prev = ConnRateMap::new();
        prev.insert((conns[0].local_ip.clone(), conns[0].local_port, conns[0].remote_ip.clone(), conns[0].remote_port, conns[0].pid), (1024, 2048, 1000));
        let _next = apply_conn_rates(&mut conns, &prev, 2000);
        assert!((conns[0].rx_bps - 1024.0).abs() < 1e-6);
        assert!((conns[0].tx_bps - 2048.0).abs() < 1e-6);

        let sum = summarize_net(&ls, &conns);
        let ssh_row = sum.iter().find(|r| r.port == 22).unwrap();
        assert_eq!(ssh_row.name, "sshd");
    }

    #[test]
    fn proc_details_and_env() {
        let s = "1234\u{1f}3.2\u{1f}5120\u{1f}root\u{1f}sshd\u{1f}/usr/sbin/sshd\u{1f}/\u{1f}/usr/sbin/sshd -D -p 2222\nbad line\n";
        let rows = parse_proc_details(s);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pid, 1234);
        assert_eq!(rows[0].mem_bytes, 5120 * 1024);
        assert_eq!(rows[0].cwd, "/");
        assert!(rows[0].cmdline.contains("-p 2222"));
        let env = parse_environ("PATH=/usr/bin\nHOME=/root\nBAD_LINE\nLANG=zh_CN.UTF-8\n");
        assert_eq!(env.len(), 3);
        assert_eq!(env[0].0, "HOME");
    }

    #[test]
    fn sysinfo_breakdown_and_tables() {
        let p1 = parse_cpu_stat_line("cpu  100 10 50 200 10 5 2 1 0 0").unwrap();
        // sum1=378; c: user+40, nice+5, sys+10, idle+45, io+0, irq+0, softirq+0, steal+0 -> total +100
        let p2 = parse_cpu_stat_line("cpu  140 15 60 245 10 5 2 1 0 0").unwrap();
        let brk = cpu_breakdown(&Some(p1), &Some(p2));
        assert!((brk.user - 40.0).abs() < 1e-6);
        assert!((brk.sys - 10.0).abs() < 1e-6);
        assert!((brk.idle - 45.0).abs() < 1e-6);
        assert!((brk.nice - 5.0).abs() < 1e-6);

        let text = "@OS\nUbuntu 22.04.5 LTS\nLinux\n5.15.146.1\nx86_64\nwsl-box\n@CPU\nmodel name\t: Intel Core i7\ncpu MHz\t\t: 2800.000\ncache size\t: 8192 KB\nbogomips\t: 5600.00\n8\n@STAT1\ncpu  100 10 50 200 10 5 2 1 0 0\n@STAT2\ncpu  140 15 60 245 10 5 2 1 0 0\n@MEM\nMemTotal:       8000000 kB\nMemFree:        2000000 kB\nMemAvailable:   3000000 kB\nBuffers:         100000 kB\nCached:          500000 kB\nSwapTotal:      1000000 kB\nSwapFree:        900000 kB\n@NET\n  eth0: 12345 10 0 0 0 0 0 0 67890 20 0 0 0 0 0 0\n@DF\nFilesystem     1B-blocks       Used Available Use% Mounted on\n/dev/sda1 10737418240 5368709120 5368709120  50% /\n";
        let (r, next_stat) = parse_sysinfo(text, None);
        assert_eq!(r.os.pretty_name, "Ubuntu 22.04.5 LTS");
        assert_eq!(r.os.arch, "x86_64");
        assert_eq!(r.cpu_model.cores, 8);
        assert_eq!(r.cpu_model.model_name, "Intel Core i7");
        assert!((r.cpu_brk.user - 40.0).abs() < 1e-6);
        assert_eq!(r.mem.total, 8_000_000u64 * 1024);
        assert_eq!(r.mem.used, 5_000_000u64 * 1024);
        assert_eq!(r.mem.swap_used, 100_000u64 * 1024);
        assert_eq!(r.nics.len(), 1);
        assert_eq!(r.fs.len(), 1);
        assert_eq!(r.fs[0].used_pct, 50.0);
        assert_eq!(next_stat, r_stat_helper());
    }

    fn r_stat_helper() -> Option<Vec<u64>> {
        parse_cpu_stat_line("cpu  140 15 60 245 10 5 2 1 0 0")
    }

    #[test]
    fn paths_and_cmd_completion() {
        let entries = parse_path_entries("host.conf\nssh/\n.\n..\nssl/\nresolv.conf\n");
        assert_eq!(entries.len(), 4);
        assert!(entries[0].is_dir && entries[0].name == "ssh");
        assert_eq!(entries[2].name, "host.conf");
        assert_eq!(parent_remote_path("/etc/ssh"), "/etc");
        assert_eq!(parent_remote_path("/etc"), "/");
        assert_eq!(parent_remote_path("/"), "/");
        assert_eq!(join_remote_path("/", "etc"), "/etc");
        assert_eq!(join_remote_path("/etc", "hosts"), "/etc/hosts");
        let cmds = filter_cmd_names("p", &[]);
        assert!(cmds.contains(&"ping".to_string()) && cmds.contains(&"pkill".to_string()));
        assert!(!cmds.iter().any(|c| c.starts_with("ls")));
    }

    #[test]
    fn shell_fields_respect_quotes() {
        assert_eq!(split_shell_fields("yum -y install epel-release"), vec!["yum", "-y", "install", "epel-release"]);
        assert_eq!(split_shell_fields("echo 'a b' \"c d\" e\\ f"), vec!["echo", "a b", "c d", "e f"]);
        assert_eq!(split_shell_fields(""), Vec::<String>::new());
    }

    #[test]
    fn history_no_200_cap_dedup_and_persist() {
        let mut h = HostHistory::default();
        for i in 0..350 {
            add_history_cmd(&mut h, &format!("echo {i}"));
        }
        assert_eq!(h.cmds.len(), 350);
        add_history_cmd(&mut h, "echo 0");
        assert_eq!(h.cmds.len(), 350);
        assert_eq!(h.cmds.last().map(String::as_str), Some("echo 0"));
        add_history_path(&mut h, "/var/log");
        add_history_path(&mut h, "/etc");
        add_history_path(&mut h, "/var/log");
        assert_eq!(h.paths[0], "/var/log");
        assert_eq!(h.paths.len(), 2);

        let dir = std::env::temp_dir().join(format!("rf-ssh-hist-test-{}", std::process::id()));
        let file = dir.join("ssh_history.json");
        let mut map = HistoryMap::new();
        map.insert("tester@127.0.0.1:2222".into(), h.clone());
        save_history_map(&file, &map).unwrap();
        let loaded = load_history_map(&file);
        assert_eq!(loaded.get("tester@127.0.0.1:2222"), Some(&h));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_archive_paths() {
        assert!(is_safe_archive_rel(Path::new("dir/sub/a.txt")));
        assert!(is_safe_archive_rel(Path::new("a.txt")));
        assert!(!is_safe_archive_rel(Path::new("../escape")));
        assert!(!is_safe_archive_rel(Path::new("dir/../../escape")));
        assert!(!is_safe_archive_rel(Path::new("/abs/file")));
        assert!(!is_safe_archive_rel(Path::new("")));
        assert!(is_safe_link_target(Path::new("dir/link"), Path::new("../target")));
        assert!(!is_safe_link_target(Path::new("link"), Path::new("../outside")));
        assert!(!is_safe_link_target(Path::new("dir/link"), Path::new("/etc/passwd")));
    }

    #[test]
    fn pack_and_unpack_roundtrip_and_traversal_guard() {
        let root = std::env::temp_dir().join(format!("rf-pack-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src1 = root.join("proj").join("sub");
        let src2 = root.join("hello.txt");
        std::fs::create_dir_all(&src1).unwrap();
        std::fs::write(src1.join("a.txt"), b"hello world").unwrap();
        std::fs::write(&src2, b"root file").unwrap();

        let archive = root.join("out.tar.gz");
        let items = vec![root.join("proj"), src2.clone()];
        let log = |_: String| {};
        let progress = |_, _| {};
        let stop = || false;
        let packed_size = pack_local_tar_gz(&items, &archive, &log, &progress, &stop).unwrap();
        assert!(packed_size > 0);

        let dest = root.join("extracted");
        let (count, bytes) = unpack_local_tar_gz(&archive, &dest, &log, &stop).unwrap();
        assert_eq!(count, 2);
        assert_eq!(bytes, b"hello world".len() as u64 + b"root file".len() as u64);
        assert_eq!(std::fs::read(dest.join("proj/sub/a.txt")).unwrap(), b"hello world");
        assert_eq!(std::fs::read(dest.join("hello.txt")).unwrap(), b"root file");

        // 构造一个包含 ../evil.txt 的恶意压缩包，验证防穿越拦截
        let evil_tar = root.join("evil.tar");
        {
            let f = std::fs::File::create(&evil_tar).unwrap();
            let mut b = tar::Builder::new(f);
            let mut h = tar::Header::new_gnu();
            h.set_path("../evil.txt").ok();
            h.set_size(4);
            h.set_cksum();
            b.append(&h, &b"evil"[..]).unwrap();
            b.finish().unwrap();
        }
        let evil_gz = root.join("evil.tar.gz");
        {
            use flate2::write::GzEncoder;
            let mut enc = GzEncoder::new(std::fs::File::create(&evil_gz).unwrap(), flate2::Compression::default());
            enc.write_all(&std::fs::read(&evil_tar).unwrap()).unwrap();
            enc.finish().unwrap();
        }
        let err = unpack_local_tar_gz(&evil_gz, &root.join("evil_out"), &log, &stop).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!root.join("evil.txt").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn netstat_fallback_conns_and_detail_filter_consistency() {
        let ns = "Active Internet connections (servers and established)\n\
                  Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n\
                  tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      231/sshd\n\
                  tcp        0      0 :::443                  :::*                    LISTEN      910/nginx:\n\
                  tcp        0    264 172.28.109.125:36186     185.125.190.107:443     ESTABLISHED 199/snapd\n\
                  tcp6       0      0 ::ffff:127.0.0.1:22      ::ffff:127.0.0.1:50000   ESTABLISHED 812/sshd\n";
        let conns = parse_tcp_conns(ns);
        assert_eq!(conns.len(), 2, "netstat LISTEN 行不应计入连接明细: {conns:?}");
        assert_eq!(conns[0].state, "ESTABLISHED");
        assert_eq!(conns[0].local_ip, "172.28.109.125");
        assert_eq!(conns[0].local_port, 36186);
        assert_eq!(conns[0].remote_ip, "185.125.190.107");
        assert_eq!(conns[0].remote_port, 443);
        assert_eq!(conns[0].pid, 199);
        assert_eq!(conns[0].name, "snapd");
        assert_eq!(conns[1].local_port, 22);
        assert_eq!(conns[1].pid, 812);
        // 非 root 省略 PID 列时仍应解析地址与状态
        let nonroot = "tcp        0      0 10.0.0.2:55000           93.184.216.34:80        ESTABLISHED\n";
        let c2 = parse_tcp_conns(nonroot);
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].local_port, 55000);
        assert_eq!(c2[0].pid, 0);

        // 汇总计数与下表明细过滤必须使用同一口径
        let listen = vec![ListenSocket { proto: "tcp".into(), state: "LISTEN".into(), ip: "0.0.0.0".into(), port: 443, pid: 1, name: "nginx".into() }];
        let mk = |lp: u16, rp: u16, pid: u32, lname: &str| TcpConn {
            state: "ESTABLISHED".into(), local_ip: "10.0.0.5".into(), local_port: lp, remote_ip: "8.8.8.8".into(), remote_port: rp,
            pid, name: lname.into(), bytes_rx: 0, bytes_tx: 0, rx_bps: 0.0, tx_bps: 0.0,
        };
        let conns = vec![mk(443, 50001, 1, "nginx"), mk(55000, 443, 99, "curl")];
        let sum = summarize_net(&listen, &conns);
        let sr = sum.iter().find(|r| r.port == 443 && r.pid == 1).unwrap();
        let matched: Vec<&TcpConn> = conns.iter().filter(|c| net_detail_matches(sr, c)).collect();
        assert_eq!(sr.conns, matched.len());
        assert_eq!(sr.conns, 1);
        assert_eq!(matched[0].pid, 1);
    }

    #[test]
    fn remote_ls_script_tilde_stays_unquoted() {
        assert_eq!(remote_ls_script("~"), "ls -1Ap ~ 2>/dev/null");
        assert_eq!(remote_ls_script("~/"), "ls -1Ap ~/ 2>/dev/null");
        assert_eq!(remote_ls_script("~/.ssh"), "ls -1Ap ~/.ssh 2>/dev/null");
        assert_eq!(remote_ls_script("~/my dir"), "ls -1Ap ~/'my dir' 2>/dev/null");
        assert_eq!(remote_ls_script("/tmp/a b"), "ls -1Ap '/tmp/a b' 2>/dev/null");
    }

    #[test]
    fn overwrite_history_host_clears_persisted_history() {
        let dir = std::env::temp_dir().join(format!("rf-hist-clear-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
        let file = dir.join("ssh_history.json");
        let mut h = HostHistory::default();
        for c in ["ls", "cd /etc", "pwd"] {
            add_history_cmd(&mut h, c);
        }
        add_history_path(&mut h, "/etc");
        save_history_host_map_init(&file, "u@h:22", &h);

        // 清空命令但保留路径（对应路径/命令子页签分别清空）
        let mut after_cmd_clear = h.clone();
        after_cmd_clear.cmds.clear();
        overwrite_history_host(&file, "u@h:22", &after_cmd_clear).unwrap();
        let loaded = load_history_map(&file);
        let got = loaded.get("u@h:22").unwrap();
        assert!(got.cmds.is_empty());
        assert_eq!(got.paths, vec!["/etc".to_string()]);

        // 再清空路径
        overwrite_history_host(&file, "u@h:22", &HostHistory::default()).unwrap();
        let loaded2 = load_history_map(&file);
        assert_eq!(loaded2.get("u@h:22"), Some(&HostHistory::default()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn save_history_host_map_init(path: &Path, key: &str, h: &HostHistory) {
        let mut map = HistoryMap::new();
        map.insert(key.to_string(), h.clone());
        save_history_map(path, &map).unwrap();
    }

    #[test]
    fn replace_partial_path_token_and_keep_single_shell_arg() {
        assert_eq!(replace_last_token_with_path("cd /etc/ng", "/etc/nginx"), "cd /etc/nginx ");
        assert_eq!(replace_last_token_with_path("cat /var/log/", "/var/log/auth.log"), "cat /var/log/auth.log ");
        assert_eq!(replace_last_token_with_path("cd ", "/tmp/x"), "cd /tmp/x ");
        assert_eq!(replace_last_token_with_path("doc", "/home/u/doc"), "/home/u/doc ");
        let s = replace_last_token_with_path("tar -xzf /tmp/my", "/tmp/my backup.tar.gz");
        let fields = split_shell_fields(&s);
        assert_eq!(fields, vec!["tar", "-xzf", "/tmp/my backup.tar.gz"]);
    }

    #[test]
    fn unpack_skips_symlinks_and_never_aborts_regular_files() {
        let root = std::env::temp_dir().join(format!("rf-pack-lnk-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src/dir")).unwrap();
        std::fs::write(root.join("src/dir/a.txt"), b"hello link test").unwrap();

        let tgz = root.join("with_links.tar.gz");
        {
            let f = std::fs::File::create(&tgz).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut b = tar::Builder::new(gz);
            // 使用与远端 tar 相同语义：先放目录/普通文件，再放绝对软链与相对软链，再放后续普通文件
            b.append_dir("dir", root.join("src/dir")).unwrap();
            b.append_path_with_name(root.join("src/dir/a.txt"), "dir/a.txt").unwrap();

            let mut h1 = tar::Header::new_gnu();
            h1.set_entry_type(tar::EntryType::Symlink);
            h1.set_path("dir/link_abs").unwrap();
            h1.set_size(0);
            h1.set_mode(0o777);
            h1.set_link_name("/etc/passwd").unwrap();
            h1.set_cksum();
            b.append(&h1, std::io::empty()).unwrap();

            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(tar::EntryType::Symlink);
            h2.set_path("dir/link_rel").unwrap();
            h2.set_size(0);
            h2.set_mode(0o777);
            h2.set_link_name("a.txt").unwrap();
            h2.set_cksum();
            b.append(&h2, std::io::empty()).unwrap();

            std::fs::write(root.join("src/dir/b.txt"), b"second file").unwrap();
            b.append_path_with_name(root.join("src/dir/b.txt"), "dir/b.txt").unwrap();
            b.finish().unwrap();
        }
        let dest = root.join("out");
        let log = |_: String| {};
        let (count, _) = unpack_local_tar_gz(&tgz, &dest, &log, &|| false).unwrap();
        assert_eq!(count, 2);
        assert_eq!(std::fs::read_to_string(dest.join("dir/a.txt")).unwrap(), "hello link test");
        assert_eq!(std::fs::read_to_string(dest.join("dir/b.txt")).unwrap(), "second file");
        assert!(std::fs::symlink_metadata(dest.join("dir/link_abs")).is_err());
        assert!(std::fs::symlink_metadata(dest.join("dir/link_rel")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn remote_pack_scripts_escape_and_cleanup() {
        let cmd = pack_download_remote_cmd(&[shell_quote("my file.txt"), "dir".into()], "/home/u", "/tmp/.rf.tgz");
        assert_eq!(cmd, "cd /home/u && tar -czf /tmp/.rf.tgz -- 'my file.txt' dir");
        let un = pack_upload_remote_unpack_cmd("/tmp/.rf-u.tgz", "/opt/my app");
        assert!(un.contains("rm -f /tmp/.rf-u.tgz; exit $rc"));
        assert!(un.contains("'/opt/my app'"));
        assert_eq!(kill_cmd(42, false), "kill 42");
        assert_eq!(kill_cmd(42, true), "kill -9 42");
    }
}
