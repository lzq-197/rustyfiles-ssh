//! SSH 远程会话（二次开发新增，FinalShell 布局）：
//! - 顶部多标签连接栏；左栏系统监控（CPU/内存/交换、进程占用、网络速率、磁盘可用/大小）；
//! - 右上深色终端（非交互 PTY，但记忆工作目录 `cd`、翻历史、密码与服务器指纹确认）；
//! - 右下 SFTP 文件表（文件名/大小/类型/修改时间/权限/用户用户组），支持双击进入目录、拖拽上传、下载/新建/重命名/删除；
//! - 底部「文件 / 命令」页签可切到一键运维命令。
//!
//! 会话存在 `%LOCALAPPDATA%\rustyfiles\ssh_servers.json`。密码在 Windows 上用 DPAPI（`CryptProtectData`）加密为 `password_enc`
//! 后落盘，不写明文；留空密码则走 SSH 密钥（`~/.ssh` / ssh-agent）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures::StreamExt;
use futures::channel::mpsc;
use gpui::*;
use rf_core::{EntryKind, format};
use rf_ui::input::{InputEvent, InputState};
use rf_ui::{Icon, IconName as L, h_flex, v_flex};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::prompt::{Body, Button, Kind};
use crate::theme::{self, Palette};

const FILE: &str = "ssh_servers.json";

/// 一条服务器会话。内存里 `password` 是明文；写进 `ssh_servers.json` 的永远是加密后的 `password_enc`（旧版明文文件读到后会自动转存加密）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// 保存的密码；空的话走 SSH 密钥（agent / ~/.ssh），与 SFTP 浏览的规则一致。
    pub password: String,
}

impl Serialize for Server {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Stored<'a> {
            name: &'a str,
            host: &'a str,
            port: u16,
            user: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            password_enc: Option<String>,
        }
        let password_enc = secret::protect(&self.password).filter(|s| !s.is_empty());
        Stored { name: &self.name, host: &self.host, port: self.port, user: &self.user, password_enc }.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Server {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Stored {
            #[serde(default)]
            name: String,
            host: String,
            #[serde(default = "default_port")]
            port: u16,
            user: String,
            #[serde(default)]
            password_enc: Option<String>,
            /// 旧版文件里存过的明文密码，只为迁移兼容读它一次，保存时即转成密文。
            #[serde(default)]
            password: Option<String>,
        }
        let s = Stored::deserialize(deserializer)?;
        let password = s.password_enc.as_deref().and_then(secret::unprotect).or(s.password).unwrap_or_default();
        Ok(Self { name: s.name, host: s.host, port: s.port, user: s.user, password })
    }
}

mod secret {
    #[cfg(windows)]
    const MAGIC: &str = "dpapi:";

    fn hex(bytes: &[u8]) -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(H[(b >> 4) as usize] as char);
            s.push(H[(b & 0xf) as usize] as char);
        }
        s
    }

    fn unhex(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 {
            return None;
        }
        let v = s.as_bytes();
        let nib = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        (0..v.len()).step_by(2).map(|i| Some((nib(v[i])? << 4) | nib(v[i + 1])?)).collect()
    }

    #[cfg(windows)]
    pub fn protect(text: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Cryptography::{CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB, CryptProtectData};
        let bytes = text.as_bytes();
        let input = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB::default();
        let ok = unsafe { CryptProtectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out) }.is_ok();
        if !ok || out.pbData.is_null() {
            return None;
        }
        let enc = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            let _ = LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        }
        Some(format!("{MAGIC}{}", hex(&enc)))
    }

    #[cfg(windows)]
    pub fn unprotect(stored: &str) -> Option<String> {
        let hexpart = stored.strip_prefix(MAGIC)?;
        let bytes = unhex(hexpart)?;
        if bytes.is_empty() {
            return None;
        }
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Cryptography::{CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB, CryptUnprotectData};
        let mut input = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB::default();
        let ok = unsafe { CryptUnprotectData(&mut input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out) }.is_ok();
        if !ok || out.pbData.is_null() {
            return None;
        }
        let plain = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            let _ = LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        }
        String::from_utf8(plain).ok()
    }

    #[cfg(not(windows))]
    pub fn protect(_text: &str) -> Option<String> {
        // 非 Windows 平台暂不往磁盘写密码（会话照常用，连接时照常会问）
        None
    }

    #[cfg(not(windows))]
    pub fn unprotect(_stored: &str) -> Option<String> {
        None
    }

    #[cfg(all(test, windows))]
    #[test]
    fn password_is_dpapi_encrypted_in_json() {
        let s = super::Server { name: "测试".into(), host: "127.0.0.1".into(), port: 2222, user: "tester".into(), password: "P@ssw0rd!中文".into() };
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("P@ssw0rd"), "密文里不应出现明文密码: {json}");
        assert!(json.contains("password_enc"), "{json}");
        let back: super::Server = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
        // 旧版明文格式也能读进来
        let old: super::Server = serde_json::from_str(r#"{"name":"a","host":"h","port":22,"user":"u","password":"plainpw"}"#).unwrap();
        assert_eq!(old.password, "plainpw");
        assert_eq!(unhex("zz").is_none(), true);
        assert_eq!(hex(&[0x00, 0xaf]), "00af");
    }
}

fn default_port() -> u16 {
    22
}

impl Server {
    /// 连接按 `user@host:port` 记与问，和 SFTP 的连接池一致。
    fn target(&self) -> String {
        rf_win::sftp::target_of(&self.user, &self.host, self.port)
    }

    /// 主窗口里打开的地址：`/~` 是服务器上的家目录。
    pub fn url(&self) -> String {
        format!("sftp://{}@{}:{}/~", self.user, self.host, self.port)
    }

    fn dir_url(&self, remote_path: &str) -> String {
        let p = if remote_path.is_empty() { "/" } else { remote_path };
        format!("sftp://{}@{}:{}{}", self.user, self.host, self.port, p)
    }

    fn file_url(&self, remote_path: &str, name: &str) -> String {
        self.dir_url(&join_remote(remote_path, name))
    }

    pub fn title(&self) -> String {
        let name = self.name.trim();
        if name.is_empty() { format!("{}@{}", self.user, self.host) } else { name.to_string() }
    }

    fn check(&self) -> Result<(), String> {
        if self.host.trim().is_empty() {
            return Err("请填写服务器地址".to_string());
        }
        if self.user.trim().is_empty() {
            return Err("请填写用户名".to_string());
        }
        Ok(())
    }
}

fn join_remote(dir: &str, name: &str) -> String {
    if dir == "/" || dir.is_empty() { format!("/{name}") } else { format!("{}/{}", dir.trim_end_matches('/'), name) }
}

fn parent_remote(path: &str) -> String {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => p[..i].to_string(),
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn prime_password(server: &Server) {
    if !server.password.is_empty() {
        rf_win::sftp::set_password(&server.target(), server.password.clone());
    }
}

fn run_exec(server: &Server, script: &str) -> std::io::Result<rf_win::sftp::ExecOut> {
    prime_password(server);
    rf_win::sftp::exec(&server.user, &server.host, server.port, script)
}

fn store_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    crate::settings::local_data_dir().map(|d| d.join(FILE))
}

fn load() -> Vec<Server> {
    let Some(path) = store_path() else { return Vec::new() };
    let Ok(text) = std::fs::read_to_string(&path) else { return Vec::new() };
    let Ok(servers) = serde_json::from_str::<Vec<Server>>(&text) else { return Vec::new() };
    // 早期版本把密码写成了明文 password 字段：读进来后立刻按密文重写一遍
    if text.contains("\"password\"") {
        save(&servers);
    }
    servers
}

/// Counts the saves of the session list: the main window's sidebar reads `ssh_servers.json` again only when this moves (the way
/// `addons::CHANGES` tells it HyperDownload changed), so a server saved in this window is a row there before the next click.
pub static CHANGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The saved sessions for the sidebar's "cloud and Linux" group.
pub fn saved() -> Vec<Server> {
    let servers = load();
    for s in &servers {
        if !s.password.is_empty() {
            rf_win::sftp::set_password(&s.target(), s.password.clone());
        }
    }
    servers
}

fn save(servers: &[Server]) {
    let Some(path) = store_path() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    match serde_json::to_vec_pretty(servers) {
        Ok(bytes) => {
            if let Err(e) = std::fs::write(&path, bytes) {
                log::warn!("ssh servers: {path:?}: {e}");
            }
        }
        Err(e) => log::warn!("ssh servers: {e}"),
    }
    CHANGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

fn upsert_saved(server: &Server) {
    let mut all = load();
    if let Some(pos) = all.iter().position(|s| s.target() == server.target()) {
        all[pos] = server.clone();
    } else {
        all.push(server.clone());
    }
    save(&all);
}

/// 从已保存列表里移除指定条目：按目标（user@host:port）与名称匹配，不误删同机不同名的配置。
fn remove_from_list(all: &[Server], victim: &Server) -> Vec<Server> {
    all.iter()
        .filter(|s| !(s.target() == victim.target() && s.name == victim.name))
        .cloned()
        .collect()
}

fn remove_saved(server: &Server) {
    let all = load();
    let kept = remove_from_list(&all, server);
    if kept.len() != all.len() {
        save(&kept);
    }
}

/// 弹红色「删除」二次确认框；确认后删除本机保存的配置（不动远端文件、不强制断开已打开标签），并刷新界面。
fn ask_delete_saved_flow(server: Server, window: &mut Window, cx: &mut App) {
    let (tx, rx) = futures::channel::oneshot::channel::<bool>();
    let tx = std::rc::Rc::new(std::cell::Cell::new(Some(tx)));
    let answer = |yes: bool, slot: std::rc::Rc<std::cell::Cell<Option<futures::channel::oneshot::Sender<bool>>>>| {
        move |_: Option<String>, _: &mut Window, _: &mut App| -> Result<(), String> {
            if let Some(s) = slot.take() {
                let _ = s.send(yes);
            }
            Ok(())
        }
    };
    crate::prompt::show(
        "删除服务器会话",
        Some(format!(
            "确定删除已保存的「{}」（{}）吗？\n只会删除本机保存的连接地址和加密密码，不会删除远端服务器上的任何文件。",
            server.title(),
            server.target()
        )),
        None,
        vec![
            Button::new("删除", Kind::Danger, answer(true, tx.clone())),
            Button::new("取消", Kind::Normal, answer(false, tx)),
        ],
        window,
        cx,
    );
    cx.spawn(async move |cx| {
        if !rx.await.unwrap_or(false) {
            return;
        }
        remove_saved(&server);
        let _ = cx.update(|cx| {
            if let Some(h) = cx.try_global::<OpenWindow>().and_then(|w| w.0) {
                let _ = h.update(cx, |_, _, cx| cx.notify());
            }
        });
    })
    .detach();
}

/// 一条会话的表单（新建与编辑共用）：名称、地址、端口、用户名、密码。
struct ServerForm {
    fields: Vec<Entity<InputState>>,
    _subs: Vec<Subscription>,
}

impl ServerForm {
    const LABELS: [&'static str; 5] = ["名称（可留空）", "服务器地址（IP 或域名）", "端口", "用户名", "密码（本机加密保存；留空用 SSH 密钥）"];

    fn new(server: Option<&Server>, submit: std::rc::Rc<dyn Fn(&mut Window, &mut App)>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut fields = Vec::new();
        for label in Self::LABELS {
            let input = cx.new(|cx| InputState::new(window, cx).placeholder(label));
            fields.push(input);
        }
        if let Some(s) = server {
            let values = [s.name.clone(), s.host.clone(), s.port.to_string(), s.user.clone(), s.password.clone()];
            for (field, value) in fields.iter().zip(values) {
                field.update(cx, |f, cx| f.set_value(value, window, cx));
            }
        } else {
            fields[2].update(cx, |f, cx| f.set_value("22", window, cx));
        }
        let subs = fields
            .iter()
            .map(|i| {
                let submit = submit.clone();
                cx.subscribe_in(i, window, move |_: &mut Self, _, ev: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { .. } = ev {
                        submit(window, cx);
                    }
                })
            })
            .collect();
        Self { fields, _subs: subs }
    }

    fn values(&self, cx: &App) -> (String, String, u16, String, String) {
        let v: Vec<String> = self.fields.iter().map(|f| f.read(cx).value().to_string()).collect();
        let port = v.get(2).and_then(|p| p.trim().parse::<u16>().ok()).unwrap_or(22);
        (
            v.first().cloned().unwrap_or_default().trim().to_string(),
            v.get(1).cloned().unwrap_or_default().trim().to_string(),
            port,
            v.get(3).cloned().unwrap_or_default().trim().to_string(),
            v.get(4).cloned().unwrap_or_default(),
        )
    }
}

impl Render for ServerForm {
    fn render(&mut self, window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        v_flex().id("ssh-server-form").gap_2().children(
            self.fields
                .iter()
                .enumerate()
                .map(|(i, f)| crate::prompt::text_box(f, i == 4, None, p.border, &p)),
        )
    }
}

// =============================================================================================
// 纯解析与命令拼装（可单测）
// =============================================================================================

const C_TERM_BG: u32 = 0x15222d;
const C_TERM_BAR: u32 = 0x1b2a38;
const C_TERM_INPUT_BG: u32 = 0x111b24;
const C_TERM_TEXT: u32 = 0xd6e2ec;
const C_TERM_PROMPT: u32 = 0x5ed69b;
const C_TERM_INFO: u32 = 0x6cc5ff;
const C_TERM_ERR: u32 = 0xff8080;
const C_TERM_DIM: u32 = 0x7e93a6;

#[derive(Clone, PartialEq, Eq)]
enum PendingOp {
    Connect,
    Run(String),
    LoadDir(String),
}

#[derive(Clone, Debug, PartialEq)]
struct FsRow {
    name: String,
    is_dir: bool,
    size: u64,
    modified_ms: i64,
    perms: String,
    owner: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct ProcRow {
    rss_mb: f32,
    cpu: f32,
    cmd: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct DiskRow {
    mount: String,
    used_pct: f32,
    used_text: String,
    total_text: String,
    avail_text: String,
}

#[derive(Clone, Debug, Default)]
struct Metrics {
    ip: String,
    uptime_secs: u64,
    load: [f32; 3],
    cpu_pct: f32,
    mem_used_mb: u64,
    mem_total_mb: u64,
    swap_used_mb: u64,
    swap_total_mb: u64,
    procs: Vec<ProcRow>,
    net_rx_total: u64,
    net_tx_total: u64,
    net_rx_bps: f64,
    net_tx_bps: f64,
    disks: Vec<DiskRow>,
}

fn parse_cpu_sample(line: &str) -> Option<(u64, u64)> {
    let mut it = line.split_whitespace();
    if it.next()? != "cpu" {
        return None;
    }
    let vals: Vec<u64> = it.take(8).filter_map(|t| t.parse().ok()).collect();
    if vals.len() < 5 {
        return None;
    }
    let total: u64 = vals.iter().sum();
    let idle = vals[3] + vals[4];
    Some((total, idle))
}

fn section<'a>(text: &'a str, tag: &str) -> Vec<&'a str> {
    let marker = format!("{tag}\n");
    let Some(start) = text.find(&marker).map(|i| i + marker.len()) else { return Vec::new() };
    let rest = &text[start..];
    let end = rest.find("\n__M_").map(|i| i + 1).unwrap_or(rest.len());
    rest[..end].lines().filter(|l| !l.trim().is_empty()).collect()
}

fn fmt_rate(bps: f64) -> String {
    if bps >= 1024. * 1024. {
        format!("{:.1}M", bps / 1024. / 1024.)
    } else if bps >= 1024. {
        format!("{:.0}K", bps / 1024.)
    } else {
        format!("{bps:.0}B")
    }
}

fn fmt_duration_short(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    if h >= 24 {
        format!("{}天{}小时", h / 24, h % 24)
    } else {
        format!("{h}:{m:02}")
    }
}

/// 解析一次 SSH exec 返回的分段监控脚本输出（CPU 由脚本内两次 `/proc/stat` 的差值算得）。
fn parse_metrics(text: &str) -> Metrics {
    let mut m = Metrics::default();
    let up = section(text, "__M_UP__");
    m.uptime_secs = up.first().and_then(|l| l.split_whitespace().next()).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) as u64;
    m.load = up
        .get(1)
        .map(|l| {
            let v: Vec<f32> = l.split_whitespace().take(3).filter_map(|s| s.parse().ok()).collect();
            [v.first().copied().unwrap_or(0.0), v.get(1).copied().unwrap_or(0.0), v.get(2).copied().unwrap_or(0.0)]
        })
        .unwrap_or([0.0; 3]);

    for l in section(text, "__M_MEM__") {
        let it: Vec<&str> = l.split_whitespace().collect();
        if it.len() >= 3 {
            let total = it[1].parse::<u64>().unwrap_or(0);
            let used = it[2].parse::<u64>().unwrap_or(0);
            if it[0] == "Mem:" {
                m.mem_total_mb = total;
                m.mem_used_mb = used;
            } else if it[0] == "Swap:" {
                m.swap_total_mb = total;
                m.swap_used_mb = used;
            }
        }
    }

    if let (Some(a), Some(b)) = (section(text, "__M_STAT1__").first(), section(text, "__M_STAT2__").first()) {
        if let (Some((t1, i1)), Some((t2, i2))) = (parse_cpu_sample(a), parse_cpu_sample(b)) {
            let dt = t2.saturating_sub(t1);
            let di = i2.saturating_sub(i1);
            m.cpu_pct = if dt > 0 { ((dt.saturating_sub(di)) as f32 / dt as f32) * 100.0 } else { 0.0 }.clamp(0.0, 100.0);
        }
    }

    for (idx, l) in section(text, "__M_PS__").into_iter().enumerate() {
        if idx == 0 || l.trim_start().starts_with("RSS") {
            continue;
        }
        let it: Vec<&str> = l.split_whitespace().collect();
        if it.len() >= 3 {
            m.procs.push(ProcRow {
                rss_mb: it[0].parse::<f32>().unwrap_or(0.0) / 1024.0,
                cpu: it[1].parse::<f32>().unwrap_or(0.0),
                cmd: it[2].to_string(),
            });
        }
    }

    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for l in section(text, "__M_NET__") {
        let it: Vec<&str> = l.split_whitespace().collect();
        if it.len() >= 3 && it[0] != "lo" {
            rx_total += it[1].parse::<u64>().unwrap_or(0);
            tx_total += it[2].parse::<u64>().unwrap_or(0);
        }
    }
    m.net_rx_total = rx_total;
    m.net_tx_total = tx_total;

    let mut seen_mount = Vec::new();
    for l in section(text, "__M_DF__") {
        if l.starts_with("Filesystem") || l.starts_with("文件系统") {
            continue;
        }
        let it: Vec<&str> = l.split_whitespace().collect();
        if it.len() < 6 {
            continue;
        }
        if !it[0].starts_with("/dev/") && it[5] != "/" {
            continue;
        }
        let mount = it[5..].join(" ");
        if seen_mount.contains(&mount) || mount.starts_with("/sys") {
            continue;
        }
        seen_mount.push(mount.clone());
        m.disks.push(DiskRow {
            mount,
            used_pct: it[4].trim_end_matches('%').parse::<f32>().unwrap_or(0.0),
            used_text: it[2].to_string(),
            total_text: it[1].to_string(),
            avail_text: it[3].to_string(),
        });
    }
    m
}

/// `ls -la --time-style=long-iso` 的一行：权限、属主:组、大小（可选，若与 SFTP 列表合并则以 SFTP 为准）。
fn parse_ls_long_iso(text: &str) -> HashMap<String, (String, String, String, String, String)> {
    let mut map = HashMap::new();
    for l in text.lines() {
        let it: Vec<&str> = l.split_whitespace().collect();
        if it.len() < 8 || l.starts_with("total ") {
            continue;
        }
        let mode = it[0];
        if mode.len() != 10 || !matches!(mode.as_bytes()[0], b'-' | b'd' | b'l') {
            continue;
        }
        let name = it[7..].join(" ");
        if name.is_empty() {
            continue;
        }
        map.insert(name, (mode.to_string(), format!("{}/{}", it[2], it[3]), it[4].to_string(), it[5].to_string(), it[6].to_string()));
    }
    map
}

fn load_remote_dir(server: &Server, dir: &str) -> std::io::Result<Vec<FsRow>> {
    let url = server.dir_url(dir);
    let entries = rf_win::sftp::list(&url)?;
    let ls_cmd = format!("ls -la --time-style=long-iso -- {} 2>/dev/null || ls -la -- {}", shell_quote(dir), shell_quote(dir));
    let meta = run_exec(server, &ls_cmd).ok().map(|o| parse_ls_long_iso(&o.stdout)).unwrap_or_default();
    let mut rows: Vec<FsRow> = entries
        .into_iter()
        .map(|e| {
            let is_dir = matches!(e.kind, EntryKind::Dir);
            let (perms, owner) = meta.get(e.name.as_ref()).map(|(m, o, _, _, _)| (m.clone(), o.clone())).unwrap_or_else(|| {
                (if is_dir { "drwxr-xr-x" } else { "-rw-r--r--" }.to_string(), server.user.clone())
            });
            FsRow {
                name: e.name.to_string(),
                is_dir,
                size: if is_dir { 0 } else { e.size },
                modified_ms: e.modified_ms,
                perms,
                owner,
            }
        })
        .collect();
    rows.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(rows)
}

/// 把脚本包上「进入记忆目录 + 末尾打印退出码和 PWD 标记」，让普通 exec 也能像终端一样记住 `cd`。
fn wrap_cwd_script(cwd: &str, cmd: &str) -> String {
    format!(
        "cd {} 2>/dev/null || cd ~; {}\n__rf_rc=$?; printf '\\n__RF_RC__%s\\n__RF_CWD__%s\\n' \"$__rf_rc\" \"$PWD\"",
        shell_quote(cwd),
        cmd
    )
}

fn take_cwd_markers(stdout: &str, fallback_status: i32) -> (String, i32, Option<String>) {
    let Some(pos) = stdout.rfind("\n__RF_RC__") else { return (stdout.to_string(), fallback_status, None) };
    let tail = &stdout[pos + 10..];
    let Some((rc_s, rest)) = tail.split_once('\n') else { return (stdout.to_string(), fallback_status, None) };
    let Some(cwd_rest) = rest.strip_prefix("__RF_CWD__") else { return (stdout.to_string(), fallback_status, None) };
    let rc = rc_s.trim().parse::<i32>().unwrap_or(fallback_status);
    let new_cwd = cwd_rest.trim_end_matches('\n').to_string();
    (stdout[..pos].to_string(), rc, if new_cwd.is_empty() { None } else { Some(new_cwd) })
}

const METRICS_SCRIPT: &str = concat!(
    "echo __M_UP__; cat /proc/uptime 2>/dev/null; cat /proc/loadavg 2>/dev/null; hostname -I 2>/dev/null | awk '{print $1}'\n",
    "echo __M_MEM__; free -m 2>/dev/null | awk '/^Mem:|^Swap:/{print $1,$2,$3}'\n",
    "echo __M_STAT1__; head -n 1 /proc/stat 2>/dev/null\n",
    "sleep 0.4\n",
    "echo __M_STAT2__; head -n 1 /proc/stat 2>/dev/null\n",
    "echo __M_PS__; ps -eo rss,pcpu,comm --sort=-rss 2>/dev/null | head -n 9\n",
    "echo __M_NET__; awk '/:/{gsub(\":\",\"\"); print $1,$2,$10}' /proc/net/dev 2>/dev/null\n",
    "echo __M_DF__; df -hP 2>/dev/null\n"
);

const QUICK_COMMANDS: [(&str, &str, &str); 8] = [
    ("磁盘使用", "df -h", "查看各挂载点的容量与占用比例"),
    ("内存详情", "free -h", "查看内存与 Swap 使用情况"),
    ("运行时长与负载", "uptime", "系统连续运行时间与 1/5/15 分钟负载"),
    ("占用最高进程", "ps aux --sort=-%cpu | head -n 15", "按 CPU 占用排序前 15 个进程"),
    ("监听端口", "ss -tlnp 2>/dev/null || netstat -tlnp", "查看正在监听 TCP 的端口与进程"),
    ("失败的服务", "systemctl --failed --no-pager", "查看 systemd 中处于 failed 状态的服务"),
    ("系统信息", "uname -a; cat /etc/os-release | head -n 4", "内核版本与发行版信息"),
    ("家目录占用", "du -sh ~/* ~/.[!.]* 2>/dev/null | sort -h | tail -n 15", "家目录下各目录大小排行"),
];

// =============================================================================================
// FinalShell 风格会话页（一个连接一个 Entity，切换标签不丢状态）
// =============================================================================================

pub struct SessionPane {
    server: Server,
    connected: bool,
    connecting: bool,
    cwd: String,
    lines: Vec<(u32, String)>,
    term_scroll: ScrollHandle,
    input: Entity<InputState>,
    history: Vec<String>,
    hist_idx: Option<usize>,
    show_history: bool,
    busy_cmd: bool,
    retry_op: Option<PendingOp>,

    // 左栏监控
    metrics: Metrics,
    proc_sort_cpu: bool,
    prev_net: Option<(u64, u64, Instant)>,

    // 下方 SFTP 文件面板
    bottom_cmds_tab: bool,
    remote_dir: String,
    entries: Vec<FsRow>,
    sel_file: Option<usize>,
    fs_busy: bool,
    fs_status: String,
    fs_drop_over: bool,
    left_w: f32,
    bottom_h: f32,
    term_sel: Option<((usize, usize), (usize, usize))>,
    sel_dragging: bool,

    alive: Arc<AtomicBool>,
    _subs: Vec<Subscription>,
    _tasks: Vec<Task<()>>,
}

impl SessionPane {
    fn new(server: Server, initial_dir: Option<String>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        prime_password(&server);
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("输入 Linux 命令回车执行，↑/↓ 翻历史"));
        let subs = vec![cx.subscribe_in(&input, window, |this: &mut Self, input, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                let cmd = input.read(cx).value().to_string();
                input.update(cx, |s, cx| s.set_value("", window, cx));
                this.submit_command(cmd, window, cx);
            }
        })];

        let (m_tx, mut m_rx) = mpsc::unbounded::<Metrics>();
        let alive = Arc::new(AtomicBool::new(true));
        let alive_bg = alive.clone();
        let server_bg = server.clone();
        // 独立监控线程：每 4 秒采一次指标，连接未就绪时静默跳过，不向 UI 弹密码框。
        std::thread::Builder::new()
            .name("rf-ssh-metrics".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(800));
                while alive_bg.load(Ordering::Relaxed) {
                    if let Ok(out) = run_exec(&server_bg, METRICS_SCRIPT) {
                        if m_tx.unbounded_send(parse_metrics(&out.stdout)).is_err() {
                            break;
                        }
                    }
                    for _ in 0..16 {
                        if !alive_bg.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            })
            .ok();

        let mut me = Self {
            server,
            connected: false,
            connecting: false,
            cwd: initial_dir.clone().unwrap_or_else(|| "~".to_string()),
            lines: Vec::new(),
            term_scroll: ScrollHandle::default(),
            input,
            history: Vec::new(),
            hist_idx: None,
            show_history: false,
            busy_cmd: false,
            retry_op: None,
            metrics: Metrics::default(),
            proc_sort_cpu: false,
            prev_net: None,
            bottom_cmds_tab: false,
            remote_dir: initial_dir.unwrap_or_else(|| "~".to_string()),
            entries: Vec::new(),
            sel_file: None,
            fs_busy: false,
            fs_status: String::new(),
            fs_drop_over: false,
            left_w: 212.0,
            bottom_h: 320.0,
            term_sel: None,
            sel_dragging: false,
            alive,
            _subs: subs,
            _tasks: Vec::new(),
        };
        me.metrics.ip = me.server.host.clone();

        // GPUI 会先匹配 Input 自身的 ctrl-a/c/v action（命中后 stop_propagation），
        // 普通 capture_key_down/on_key_down 收不到，因此用 keystroke interceptor 在 action 匹配前接管。
        let pane_weak = cx.entity().downgrade();
        let ssh_win_id = window.window_handle().window_id();
        me._subs.push(cx.intercept_keystrokes(move |ev, window, cx| {
            if window.window_handle().window_id() != ssh_win_id {
                return;
            }
            let ks = &ev.keystroke;
            if !ks.modifiers.control || ks.modifiers.alt || !matches!(ks.key.as_str(), "a" | "c" | "v") {
                return;
            }
            if let Some(h) = pane_weak.upgrade() {
                h.update(cx, |this, cx| {
                    if !this.input.read(cx).focus_handle(cx).is_focused(window) {
                        return;
                    }
                    match ks.key.as_str() {
                        "a" if !this.lines.is_empty() => {
                            let last = this.lines.len() - 1;
                            let end_c = this.lines[last].1.chars().count();
                            this.term_sel = Some(((0, 0), (last, end_c)));
                            window.prevent_default();
                            cx.stop_propagation();
                            cx.notify();
                        }
                        "c" => {
                            if let Some(sel) = this.term_sel {
                                let text = selection_text(&this.lines, sel);
                                if !text.is_empty() {
                                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                                    window.prevent_default();
                                    cx.stop_propagation();
                                }
                            }
                        }
                        "v" => {
                            if let Some(raw) = cx.read_from_clipboard().and_then(|it| it.text()) {
                                let pasted = paste_command_text(&raw);
                                if !pasted.is_empty() {
                                    this.input.update(cx, |s, cx| s.insert(pasted, window, cx));
                                    this.input.read(cx).focus_handle(cx).focus(window, cx);
                                    this.term_sel = None;
                                    window.prevent_default();
                                    cx.stop_propagation();
                                    cx.notify();
                                }
                            }
                        }
                        _ => {}
                    }
                });
            }
        }));

        let task = cx.spawn_in(window, async move |this, cx| {
            while let Some(m) = m_rx.next().await {
                let ok = this
                    .update_in(cx, |v, _, cx| {
                        v.apply_metrics(m);
                        cx.notify();
                    })
                    .is_ok();
                if !ok {
                    break;
                }
            }
        });
        me._tasks.push(task);
        me.start_connect(window, cx);
        me
    }

    fn apply_metrics(&mut self, mut m: Metrics) {
        if !self.connected && self.connecting {
            return;
        }
        let now = Instant::now();
        if let Some((prx, ptx, pt)) = self.prev_net {
            let secs = now.duration_since(pt).as_secs_f64().max(0.5);
            m.net_rx_bps = m.net_rx_total.saturating_sub(prx) as f64 / secs;
            m.net_tx_bps = m.net_tx_total.saturating_sub(ptx) as f64 / secs;
        }
        self.prev_net = Some((m.net_rx_total, m.net_tx_total, now));
        self.metrics = m;
    }

    fn say(&mut self, color: u32, text: impl AsRef<str>) {
        for line in text.as_ref().lines() {
            self.lines.push((color, line.to_string()));
        }
        if self.lines.len() > 4000 {
            let drop_n = self.lines.len() - 3000;
            self.lines.drain(..drop_n);
        }
        self.term_scroll.scroll_to_bottom();
    }

    fn prompt_str(&self) -> String {
        let short = if self.cwd == self.home_dir_hint() { "~".to_string() } else { self.cwd.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("/").to_string() };
        let mark = if self.server.user == "root" { "#" } else { "$" };
        format!("[{}@{} {}]{} ", self.server.user, self.server.host, short, mark)
    }

    /// 当前等宽终端字符宽度（取 Cascadia Mono '0' 精确 advance）。
    fn term_char_w(&self, cx: &App) -> f32 {
        let font = Font { family: "Cascadia Mono".into(), ..Font::default() };
        let ts = cx.text_system();
        let fid = ts.resolve_font(&font);
        ts.ch_advance(fid, px(13.)).map(|p| f32::from(p)).unwrap_or(7.8).max(1.0)
    }

    /// 把窗口坐标映射为终端输出行号 + 字符列。clamp=false 时点在输入行或空白下方返回 None。
    fn term_hit(&self, pos: Point<Pixels>, cx: &App, clamp: bool) -> Option<(usize, usize)> {
        if self.lines.is_empty() {
            return None;
        }
        let b = self.term_scroll.bounds();
        let off = self.term_scroll.offset();
        let content_top = f32::from(b.origin.y + off.y) + 8.0;
        let left_x = f32::from(b.origin.x) + 12.0;
        let raw_idx = ((f32::from(pos.y) - content_top) / TERM_LINE_H).floor() as isize;
        if !clamp && (raw_idx < 0 || raw_idx >= self.lines.len() as isize) {
            return None;
        }
        let idx = raw_idx.clamp(0, self.lines.len() as isize - 1) as usize;
        let col = col_at_x(&self.lines[idx].1, f32::from(pos.x) - left_x, self.term_char_w(cx));
        Some((idx, col))
    }

    fn home_dir_hint(&self) -> String {
        if self.server.user == "root" { "/root".to_string() } else { format!("/home/{}", self.server.user) }
    }

    // ---------------------------------------------------------------- 连接与密码/指纹询问

    fn start_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.connecting = true;
        self.connected = false;
        self.retry_op = Some(PendingOp::Connect);
        self.say(C_TERM_INFO, "连接主机...");
        cx.notify();
        let server = self.server.clone();
        let cwd = if self.cwd.starts_with('/') { self.cwd.clone() } else { "~".to_string() };
        let (tx, mut rx) = mpsc::unbounded::<std::io::Result<rf_win::sftp::ExecOut>>();
        let srv_connect = server.clone();
        std::thread::Builder::new()
            .name("rf-ssh-connect".into())
            .spawn(move || {
                // 通过后台 shell 拿家目录绝对路径和系统版本
                let script = format!("cd {} 2>/dev/null || cd ~; printf '__HOME__%s\\n' \"$PWD\"; uname -srm; . /etc/os-release 2>/dev/null; echo \"$PRETTY_NAME\"", shell_quote(&cwd));
                let r = run_exec(&srv_connect, &script);
                let _ = tx.unbounded_send(r);
            })
            .ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(r) = rx.next().await {
                let _ = this.update_in(cx, |v, window, cx| {
                    v.connecting = false;
                    match r {
                        Ok(out) => {
                            let home = out
                                .stdout
                                .lines()
                                .find_map(|l| l.strip_prefix("__HOME__"))
                                .map(str::to_string)
                                .filter(|h| !h.is_empty())
                                .unwrap_or_else(|| format!("/home/{}", v.server.user));
                            let rest: Vec<&str> = out.stdout.lines().filter(|l| !l.starts_with("__HOME__")).collect();
                            v.cwd = canonical_dir_str(&v.cwd, &home);
                            v.connected = true;
                            v.retry_op = None;
                            v.say(C_TERM_PROMPT, "连接主机成功");
                            if !rest.is_empty() {
                                v.say(C_TERM_DIM, format!("{}  ·  {}", rest.join("  "), v.server.target()));
                            }
                            v.remote_dir = canonical_dir_str(&v.remote_dir, &home);
                            v.load_dir(v.remote_dir.clone(), window, cx);
                            v.input.read(cx).focus_handle(cx).focus(window, cx);
                        }
                        Err(e) => v.on_error(&server, e, window, cx),
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    fn reconnect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.say(C_TERM_DIM, "\n正在重新连接...");
        self.retry_op = Some(PendingOp::Connect);
        self.start_connect(window, cx);
    }

    fn on_error(&mut self, server: &Server, e: std::io::Error, window: &mut Window, cx: &mut Context<Self>) {
        let msg = e.to_string();
        if let Some(q) = rf_win::sftp::Question::decode(&msg) {
            match q {
                rf_win::sftp::Question::Password { wrong, .. } => self.ask_password(server, wrong, window, cx),
                rf_win::sftp::Question::UnknownKey { target, algorithm, fingerprint } => self.ask_trust(target, algorithm, fingerprint, window, cx),
            }
        } else {
            self.say(C_TERM_ERR, format!("连接/执行失败：{msg}"));
        }
    }

    fn ask_password(&mut self, server: &Server, wrong: bool, window: &mut Window, cx: &mut Context<Self>) {
        let target = server.target();
        let msg = if wrong { "密码不对，请重新输入。" } else { "请输入登录密码（用 SSH 密钥可留空），将使用 Windows DPAPI 加密保存。" };
        let this = cx.entity();
        let srv = server.clone();
        crate::prompt::show_secret(
            format!("SSH 密码 — {target}"),
            Some(msg.to_string()),
            "密码".to_string(),
            vec![
                Button::new("连接", Kind::Primary, move |text, window, cx| {
                    let typed = text.unwrap_or_default();
                    let mut updated = srv.clone();
                    updated.password = typed.clone();
                    upsert_saved(&updated);
                    prime_password(&updated);
                    this.update(cx, |v, cx| {
                        v.server.password = typed;
                        v.retry_pending(window, cx);
                    });
                    Ok(())
                }),
                Button::cancel(),
            ],
            window,
            cx,
        );
    }

    fn ask_trust(&mut self, target: String, algorithm: String, fingerprint: String, window: &mut Window, cx: &mut Context<Self>) {
        let msg = format!("之前没有连过 {target}，请核对它的服务器密钥指纹：\n\n{algorithm}\n{fingerprint}\n\n信任后会写入 known_hosts，和 ssh 一样。");
        let answer = crate::prompt::ask("信任这台服务器？", msg, window, cx);
        let this = cx.entity();
        let task = cx.spawn_in(window, async move |_, cx| {
            if !answer.await.unwrap_or(false) {
                return;
            }
            let trusted = cx.background_spawn(async move { rf_win::sftp::trust(&target, &fingerprint) }).await;
            let _ = this.update_in(cx, |v, window, cx| match trusted {
                Ok(()) => v.retry_pending(window, cx),
                Err(e) => {
                    v.say(C_TERM_ERR, format!("[known_hosts] {e}"));
                    cx.notify();
                }
            });
        });
        self._tasks.push(task);
    }

    fn retry_pending(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.retry_op.clone() {
            Some(PendingOp::Connect) => self.start_connect(window, cx),
            Some(PendingOp::Run(cmd)) => self.exec_cmd(cmd, window, cx),
            Some(PendingOp::LoadDir(dir)) => self.load_dir(dir, window, cx),
            None => self.start_connect(window, cx),
        }
    }

    // ---------------------------------------------------------------- 终端命令

    fn submit_command(&mut self, cmd: String, window: &mut Window, cx: &mut Context<Self>) {
        let cmd = cmd.trim().to_string();
        if cmd.is_empty() {
            return;
        }
        self.term_sel = None;
        self.sel_dragging = false;
        self.show_history = false;
        self.hist_idx = None;
        if cmd == "clear" || cmd == "cls" {
            self.lines.clear();
            cx.notify();
            return;
        }
        self.history.push(cmd.clone());
        if self.history.len() > 200 {
            self.history.remove(0);
        }
        self.say(C_TERM_PROMPT, format!("{}{}", self.prompt_str(), cmd));
        self.exec_cmd(cmd, window, cx);
    }

    fn exec_cmd(&mut self, cmd: String, window: &mut Window, cx: &mut Context<Self>) {
        self.busy_cmd = true;
        self.retry_op = Some(PendingOp::Run(cmd.clone()));
        cx.notify();
        let server = self.server.clone();
        let cwd = if self.cwd.starts_with('/') { self.cwd.clone() } else { "$HOME".to_string() };
        let script = wrap_cwd_script(&cwd, &cmd);
        let (tx, mut rx) = mpsc::unbounded::<std::io::Result<rf_win::sftp::ExecOut>>();
        let srv_exec = server.clone();
        std::thread::Builder::new()
            .name("rf-ssh-cmd".into())
            .spawn(move || {
                let r = run_exec(&srv_exec, &script);
                let _ = tx.unbounded_send(r);
            })
            .ok();
        let srv = self.server.clone();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(r) = rx.next().await {
                let _ = this.update_in(cx, |v, window, cx| {
                    v.busy_cmd = false;
                    match r {
                        Ok(out) => {
                            v.retry_op = None;
                            let (clean, rc, new_cwd) = take_cwd_markers(&out.stdout, out.status as i32);
                            if !clean.is_empty() {
                                v.say(C_TERM_TEXT, &clean);
                            }
                            if !out.stderr.trim().is_empty() {
                                v.say(C_TERM_ERR, out.stderr.trim_end());
                            }
                            if rc != 0 {
                                v.say(C_TERM_DIM, format!("[退出码 {rc}]"));
                            }
                            if let Some(nc) = new_cwd {
                                let changed = nc != v.cwd;
                                v.cwd = nc.clone();
                                if changed {
                                    v.remote_dir = nc.clone();
                                    v.load_dir(nc, window, cx);
                                }
                            }
                        }
                        Err(e) => v.on_error(&srv, e, window, cx),
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    // ---------------------------------------------------------------- SFTP 文件操作

    fn dir_url_of(&self, path: &str) -> String {
        self.server.dir_url(path)
    }

    fn load_dir(&mut self, dir: String, window: &mut Window, cx: &mut Context<Self>) {
        self.remote_dir = dir.clone();
        self.fs_busy = true;
        self.sel_file = None;
        self.retry_op = Some(PendingOp::LoadDir(dir.clone()));
        cx.notify();
        let server = self.server.clone();
        let dir_bg = dir.clone();
        let (tx, mut rx) = mpsc::unbounded::<std::io::Result<Vec<FsRow>>>();
        std::thread::Builder::new()
            .name("rf-sftp-list".into())
            .spawn(move || {
                let r = load_remote_dir(&server, &dir_bg);
                let _ = tx.unbounded_send(r);
            })
            .ok();
        let srv = self.server.clone();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(r) = rx.next().await {
                let _ = this.update_in(cx, |v, window, cx| {
                    v.fs_busy = false;
                    match r {
                        Ok(rows) => {
                            if v.retry_op == Some(PendingOp::LoadDir(dir.clone())) {
                                v.retry_op = None;
                            }
                            v.entries = rows;
                            v.fs_status = String::new();
                        }
                        Err(e) => {
                            v.fs_status = e.to_string();
                            v.on_error(&srv, e, window, cx);
                        }
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    fn enter_subdir(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let next = join_remote(&self.remote_dir, name);
        self.remote_dir = next.clone();
        self.cwd = next.clone();
        self.load_dir(next, window, cx);
    }

    fn go_parent(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let parent = parent_remote(&self.remote_dir);
        self.remote_dir = parent.clone();
        self.cwd = parent.clone();
        self.load_dir(parent, window, cx);
    }

    fn refresh_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dir = self.remote_dir.clone();
        self.load_dir(dir, window, cx);
    }

    fn jump_to(&mut self, path: &str, window: &mut Window, cx: &mut Context<Self>) {
        let dir = if path == "~" { "~".to_string() } else if path.starts_with('/') { path.to_string() } else { join_remote(&self.remote_dir, path) };
        self.cwd = dir.clone();
        self.load_dir(dir, window, cx);
    }

    fn selected_row(&self) -> Option<&FsRow> {
        self.sel_file.and_then(|i| self.entries.get(i))
    }

    fn upload_locals(&mut self, locals: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) {
        if locals.is_empty() {
            return;
        }
        let dir_url = self.dir_url_of(&self.remote_dir);
        let server = self.server.clone();
        self.fs_busy = true;
        self.say(C_TERM_INFO, format!("开始上传 {} 项到 {} ...", locals.len(), self.remote_dir));
        let (tx, mut rx) = mpsc::unbounded::<Vec<(PathBuf, std::io::Result<()>)>>();
        std::thread::Builder::new()
            .name("rf-sftp-upload".into())
            .spawn(move || {
                prime_password(&server);
                let mut out = Vec::new();
                for l in locals {
                    let r = rf_win::sftp::upload_tree(&l, &dir_url);
                    out.push((l, r));
                }
                let _ = tx.unbounded_send(out);
            })
            .ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(results) = rx.next().await {
                let _ = this.update_in(cx, |v, window, cx| {
                    v.fs_busy = false;
                    for (p, r) in results {
                        match r {
                            Ok(()) => v.say(C_TERM_PROMPT, format!("上传完成：{}", p.display())),
                            Err(e) => v.say(C_TERM_ERR, format!("上传失败 {}：{e}", p.display())),
                        }
                    }
                    v.refresh_files(window, cx);
                });
            }
        });
        self._tasks.push(task);
    }

    fn pick_and_upload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: true,
            multiple: true,
            prompt: Some("选择要上传到当前目录的文件或文件夹".into()),
        });
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                let _ = this.update_in(cx, |v, window, cx| v.upload_locals(paths, window, cx));
            }
        });
        self._tasks.push(task);
    }

    fn download_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(row) = self.selected_row().cloned() else {
            self.say(C_TERM_INFO, "请先在下方文件列表选中一个文件或文件夹。");
            cx.notify();
            return;
        };
        let local_dir = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("C:\\")).join("Downloads");
        let local_dir = if local_dir.exists() { local_dir } else { PathBuf::from("C:\\") };
        let rx = cx.prompt_for_new_path(&local_dir, Some(&row.name));
        let server = self.server.clone();
        let file_url = self.server.file_url(&self.remote_dir, &row.name);
        let name = row.name.clone();
        self.fs_busy = true;
        self.say(C_TERM_INFO, format!("开始下载 {name} ..."));
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(target))) = rx.await {
                let (tx, mut res_rx) = mpsc::unbounded::<std::io::Result<PathBuf>>();
                std::thread::Builder::new()
                    .name("rf-sftp-download".into())
                    .spawn(move || {
                        prime_password(&server);
                        let r = if row.is_dir {
                            let base = target.parent().map(Path::to_path_buf).unwrap_or_else(|| target.clone());
                            rf_win::sftp::download_into(&file_url, true, &base)
                        } else {
                            rf_win::sftp::download(&file_url, &target).map(|_| target.clone())
                        };
                        let _ = tx.unbounded_send(r);
                    })
                    .ok();
                if let Some(r) = res_rx.next().await {
                    let _ = this.update_in(cx, |v, _, cx| {
                        v.fs_busy = false;
                        match r {
                            Ok(p) => v.say(C_TERM_PROMPT, format!("下载完成：{}", p.display())),
                            Err(e) => v.say(C_TERM_ERR, format!("下载失败：{e}")),
                        }
                        cx.notify();
                    });
                }
            }
        });
        self._tasks.push(task);
    }

    fn mkdir_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dir_url = self.dir_url_of(&self.remote_dir);
        let this = cx.entity();
        let server = self.server.clone();
        crate::prompt::show(
            "新建远程文件夹",
            None,
            Some((String::new(), "文件夹名称".to_string())),
            vec![
                Button::new("新建", Kind::Primary, move |text, window, cx| {
                    let name = text.unwrap_or_default().trim().to_string();
                    if name.is_empty() || name.contains('/') {
                        return Err("名称不能为空，也不能包含 /".to_string());
                    }
                    prime_password(&server);
                    rf_win::sftp::make_dir(&dir_url, &name).map_err(|e| e.to_string())?;
                    this.update(cx, |v, cx| v.refresh_files(window, cx));
                    Ok(())
                }),
                Button::cancel(),
            ],
            window,
            cx,
        );
    }

    fn rename_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(row) = self.selected_row().cloned() else {
            self.say(C_TERM_INFO, "请先选中要重命名的项目。");
            cx.notify();
            return;
        };
        let item_url = self.server.file_url(&self.remote_dir, &row.name);
        let this = cx.entity();
        let server = self.server.clone();
        crate::prompt::show(
            "重命名",
            None,
            Some((row.name.clone(), "新名称".to_string())),
            vec![
                Button::new("确定", Kind::Primary, move |text, window, cx| {
                    let new_name = text.unwrap_or_default().trim().to_string();
                    if new_name.is_empty() || new_name.contains('/') {
                        return Err("名称不能为空，也不能包含 /".to_string());
                    }
                    prime_password(&server);
                    rf_win::sftp::rename(&item_url, &new_name).map_err(|e| e.to_string())?;
                    this.update(cx, |v, cx| v.refresh_files(window, cx));
                    Ok(())
                }),
                Button::cancel(),
            ],
            window,
            cx,
        );
    }

    fn delete_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(row) = self.selected_row().cloned() else {
            self.say(C_TERM_INFO, "请先选中要删除的项目。");
            cx.notify();
            return;
        };
        let item_url = self.server.file_url(&self.remote_dir, &row.name);
        let server = self.server.clone();
        let answer = crate::prompt::ask("删除远程项目", format!("确定删除「{}」{}？此操作在服务器上直接执行。", row.name, if row.is_dir { "（含内部内容）" } else { "" }), window, cx);
        let this = cx.entity();
        let task = cx.spawn_in(window, async move |_, cx| {
            if !answer.await.unwrap_or(false) {
                return;
            }
            let r = cx.background_spawn(async move {
                prime_password(&server);
                rf_win::sftp::delete(&item_url, row.is_dir)
            }).await;
            let _ = this.update_in(cx, |v, window, cx| match r {
                Ok(()) => v.refresh_files(window, cx),
                Err(e) => {
                    v.say(C_TERM_ERR, format!("删除失败：{e}"));
                    cx.notify();
                }
            });
        });
        self._tasks.push(task);
    }

    fn open_in_main_window(&self, cx: &mut App) {
        let url = self.dir_url_of(&self.remote_dir);
        cx.defer(move |cx| {
            crate::workspace::open_location_in_existing_window(rf_core::Location::Path(PathBuf::from(url)), cx);
        });
    }
}

impl Drop for SessionPane {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
    }
}

const TERM_LINE_H: f32 = 22.0;

fn is_wide_char(ch: char) -> bool {
    let u = ch as u32;
    u >= 0x1100
        && (u <= 0x115F
            || u == 0x2329
            || u == 0x232A
            || (u >= 0x2E80 && u <= 0xA4CF)
            || (u >= 0xAC00 && u <= 0xD7A3)
            || (u >= 0xF900 && u <= 0xFAFF)
            || (u >= 0xFE30 && u <= 0xFE4F)
            || (u >= 0xFF00 && u <= 0xFF60)
            || (u >= 0xFFE0 && u <= 0xFFE6)
            || (u >= 0x20000 && u <= 0x3FFFD))
}

/// 按像素横坐标（相对文本左缘）计算字符列号（UTF-8 安全，宽字符按两倍字宽计）。
fn col_at_x(line: &str, rel_x: f32, ascii_w: f32) -> usize {
    if rel_x <= 0.0 || ascii_w <= 0.0 {
        return 0;
    }
    let mut x = 0.0;
    for (i, ch) in line.chars().enumerate() {
        let w = if is_wide_char(ch) { ascii_w * 2.0 } else { ascii_w };
        if x + w * 0.5 > rel_x {
            return i;
        }
        x += w;
    }
    line.chars().count()
}

fn char_slice(s: &str, start: usize, end: usize) -> String {
    s.chars().skip(start).take(end.saturating_sub(start)).collect()
}

fn sel_ordered(a: (usize, usize), b: (usize, usize)) -> ((usize, usize), (usize, usize)) {
    if a <= b { (a, b) } else { (b, a) }
}

/// 一行在选区中被选中的字符列范围（供高亮分段渲染）。
fn line_sel_cols(text: &str, line_idx: usize, sel: ((usize, usize), (usize, usize))) -> Option<(usize, usize)> {
    let ((l1, c1), (l2, c2)) = sel_ordered(sel.0, sel.1);
    if line_idx < l1 || line_idx > l2 || (l1 == l2 && c1 == c2) {
        return None;
    }
    let total = text.chars().count();
    let s = if line_idx == l1 { c1.min(total) } else { 0 };
    let e = if line_idx == l2 { c2.min(total) } else { total };
    if s < e { Some((s, e)) } else { None }
}

/// 提取选区文本（支持反向拖拽），跨行用 \n 连接。
fn selection_text(lines: &[(u32, String)], sel: ((usize, usize), (usize, usize))) -> String {
    let ((l1, c1), (l2, c2)) = sel_ordered(sel.0, sel.1);
    if l1 > l2 || l2 >= lines.len() || (l1 == l2 && c1 == c2) {
        return String::new();
    }
    let mut out = String::new();
    for i in l1..=l2 {
        if i > l1 {
            out.push('\n');
        }
        let s = &lines[i].1;
        if l1 == l2 {
            out.push_str(&char_slice(s, c1, c2));
        } else if i == l1 {
            out.push_str(&char_slice(s, c1, s.chars().count()));
        } else if i == l2 {
            out.push_str(&char_slice(s, 0, c2));
        } else {
            out.push_str(s);
        }
    }
    out
}

/// 单行输入框粘贴多行文本时，用 `; ` 串联成一条可执行的 shell 命令序列，避免换行被静默拼接错位。
fn paste_command_text(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .split('\n')
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// ↑/↓ 历史导航：up=true 往回翻（最早一条停住），up=false 往下翻（越过最新一条清空输入框）。
fn history_nav(history: &[String], cur: &mut Option<usize>, up: bool) -> Option<String> {
    if history.is_empty() {
        return None;
    }
    if up {
        let next = match *cur {
            None => history.len() - 1,
            Some(0) => 0,
            Some(i) => (i - 1).min(history.len() - 1),
        };
        *cur = Some(next);
        Some(history[next].clone())
    } else {
        let i = (*cur)?;
        if i + 1 >= history.len() {
            *cur = None;
            Some(String::new())
        } else {
            *cur = Some(i + 1);
            Some(history[i + 1].clone())
        }
    }
}

fn canonical_dir_str(s: &str, home: &str) -> String {
    let p = if s == "~" {
        home.to_string()
    } else if let Some(rest) = s.strip_prefix("~/") {
        join_remote(home, rest)
    } else if s.starts_with('/') {
        s.trim_end_matches('/').to_string()
    } else {
        join_remote(home, s)
    };
    if p.is_empty() { "/".to_string() } else { p }
}

// ---------------------------------------------------------------------------------------------
// 渲染：左侧监控栏 + 右上终端 + 右下文件管理
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct LeftSplitDrag;
#[derive(Clone)]
struct BottomSplitDrag;
struct SplitGhost;
impl Render for SplitGhost {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
    }
}

fn bar_meter(id: &str, label: &str, pct: f32, right_text: String, bar_color: u32, p: &Palette) -> AnyElement {
    let w_ratio = (pct / 100.0).clamp(0.0, 1.0);
    v_flex()
        .id(id.to_string())
        .gap_0p5()
        .w_full()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_xs().text_color(p.text_secondary).child(label.to_string()))
                .child(div().text_xs().text_color(p.text).child(right_text)),
        )
        .child(
            div()
                .w_full()
                .h(px(6.))
                .rounded_full()
                .bg(if p.dark { rgb(0x334155) } else { rgb(0xdce3ec) })
                .child(div().h_full().w(relative(w_ratio)).rounded_full().bg(rgb(bar_color))),
        )
        .into_any_element()
}

fn icon_btn(id: impl Into<ElementId>, icon: L, tip: &'static str, p: &Palette) -> Stateful<Div> {
    div()
        .id(id)
        .size(px(26.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded(theme::RADIUS_SM)
        .text_color(p.text_secondary)
        .cursor_pointer()
        .tooltip(move |_, cx| rf_ui::tooltip::label(tip, cx))
        .hover(|s| s.bg(p.hover))
        .child(Icon::new(icon).size(px(14.)).text_color(p.text_secondary))
}

fn dark_term_btn(id: &'static str, label: &str, primary: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px_2()
        .h(px(24.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(4.))
        .bg(if primary { rgb(0x1d7fe0) } else { rgb(0x2c3e50) })
        .text_xs()
        .text_color(rgb(0xe6eef5))
        .cursor_pointer()
        .hover(|s| s.opacity(0.88))
        .child(label.to_string())
}

impl Render for SessionPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let m = &self.metrics;

        // ---------------- 左栏：系统监控 ----------------
        let green_dot = self.connected;
        let dot_color: Hsla = if green_dot { rgb(0x22c55e) } else if self.connecting { rgb(0xeab308) } else { rgb(0x94a3b8) }.into();
        let sys_btn = div()
            .id("ssh-sysinfo-btn")
            .px_2()
            .py_0p5()
            .rounded(px(3.))
            .border_1()
            .border_color(p.border)
            .bg(p.card_bg)
            .text_xs()
            .text_color(p.text_secondary)
            .cursor_pointer()
            .hover(|s| s.bg(p.hover))
            .child("系统信息")
            .on_click(cx.listener(|this, _, window, cx| {
                this.submit_command("uname -a; cat /etc/os-release 2>/dev/null | head -n 3".to_string(), window, cx);
            }));
        let host_for_copy = self.server.host.clone();
        let cpu_pct = m.cpu_pct;
        let mem_pct = if m.mem_total_mb > 0 { (m.mem_used_mb as f32 / m.mem_total_mb as f32) * 100.0 } else { 0.0 };
        let swap_pct = if m.swap_total_mb > 0 { (m.swap_used_mb as f32 / m.swap_total_mb as f32) * 100.0 } else { 0.0 };

        let monitor_top = v_flex()
            .gap_2()
            .p_2()
            .border_b_1()
            .border_color(p.divider)
            .child(
                h_flex()
                    .items_center()
                    .gap_1()
                    .child(div().size(px(8.)).rounded_full().bg(dot_color))
                    .child(div().text_xs().text_color(p.text).child("同步状态"))
                    .child(div().flex_1())
                    .child(sys_btn),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_1()
                    .text_xs()
                    .text_color(p.text_secondary)
                    .child("IP")
                    .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().whitespace_nowrap().text_color(p.text).child(self.server.host.clone()))
                    .child(
                        div()
                            .id("ssh-copy-ip")
                            .px_1()
                            .text_xs()
                            .text_color(p.accent)
                            .cursor_pointer()
                            .child("复制")
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(host_for_copy.clone()));
                            })),
                    ),
            )
            .child(
                h_flex()
                    .text_xs()
                    .text_color(p.text_secondary)
                    .child("运行")
                    .child(div().ml_2().text_color(p.text).child(if m.uptime_secs > 0 { fmt_duration_short(m.uptime_secs) } else { "—".to_string() })),
            )
            .child(
                h_flex()
                    .text_xs()
                    .text_color(p.text_secondary)
                    .child("负载")
                    .child(div().ml_2().text_color(p.text).child(format!("{:.2}, {:.2}, {:.2}", m.load[0], m.load[1], m.load[2]))),
            )
            .child(bar_meter("m-cpu", "CPU", cpu_pct, format!("{cpu_pct:.0}%"), 0x4aa3df, &p))
            .child(bar_meter(
                "m-mem",
                "内存",
                mem_pct,
                format!("{mem_pct:.0}%  {}M/{}M", m.mem_used_mb, m.mem_total_mb),
                0x53b8b0,
                &p,
            ))
            .child(bar_meter(
                "m-swap",
                "交换",
                swap_pct,
                if m.swap_total_mb > 0 { format!("{swap_pct:.0}%  {}M/{}M", m.swap_used_mb, m.swap_total_mb) } else { "0%  0/0".to_string() },
                0x9b8cf0,
                &p,
            ));

        let mut proc_rows = m.procs.clone();
        if self.proc_sort_cpu {
            proc_rows.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal));
        }
        let proc_tab = |id: &str, label: &str, on: bool| {
            div()
                .id(id.to_string())
                .px_2()
                .py_0p5()
                .text_xs()
                .bg(if on { rgb(0x2f88e8).into() } else { p.hover })
                .text_color(if on { rgb(0xffffff).into() } else { p.text_secondary })
                .cursor_pointer()
                .child(label.to_string())
        };

        let mut proc_list = v_flex().gap_0p5();
        for (i, pr) in proc_rows.iter().take(6).enumerate() {
            proc_list = proc_list.child(
                h_flex()
                    .id(format!("proc-row-{i}"))
                    .px_2()
                    .py_0p5()
                    .rounded(px(2.))
                    .text_xs()
                    .text_color(p.text_secondary)
                    .bg(if i % 2 == 0 { p.hover.opacity(0.4) } else { p.hover.opacity(0.0) })
                    .child(div().w(px(46.)).flex_shrink_0().child(format!("{:.1}M", pr.rss_mb)))
                    .child(div().w(px(34.)).flex_shrink_0().child(format!("{:.1}", pr.cpu)))
                    .child(div().flex_1().min_w_0().overflow_hidden().whitespace_nowrap().text_ellipsis().text_color(p.text).child(pr.cmd.clone())),
            );
        }

        let disk_header = h_flex()
            .px_2()
            .py_1()
            .justify_between()
            .items_center()
            .bg(p.hover.opacity(0.5))
            .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child("路径"))
            .child(div().text_xs().text_color(p.text_tertiary).child("已用/大小"));

        let mut disk_list = v_flex().id("ssh-disk-list").p_1().gap_1().overflow_y_scroll();
        for (i, d) in m.disks.iter().enumerate() {
            let ratio = (d.used_pct / 100.0).clamp(0.0, 1.0);
            let bar_c: Hsla = if d.used_pct >= 85.0 { rgb(0xf59e0b).into() } else { rgb(0x5ab0e8).into() };
            disk_list = disk_list.child(
                v_flex()
                    .id(format!("disk-{i}"))
                    .px_1()
                    .py_0p5()
                    .gap_0p5()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.text)
                                    .max_w(px(96.))
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .child(d.mount.clone()),
                            )
                            .child(div().text_xs().text_color(p.text_secondary).child(format!("{}/{}", d.used_text, d.total_text))),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(5.))
                            .rounded_full()
                            .bg(if p.dark { rgb(0x334155) } else { rgb(0xdce3ec) })
                            .child(div().h_full().w(relative(ratio)).rounded_full().bg(bar_c)),
                    ),
            );
        }

        let left_panel = v_flex()
            .w(px(self.left_w))
            .h_full()
            .flex_shrink_0()
            .bg(p.sidebar_bg)
            .border_r_1()
            .border_color(p.divider)
            .child(monitor_top)
            .child(
                v_flex()
                    .gap_1()
                    .p_1()
                    .border_b_1()
                    .border_color(p.divider)
                    .child(
                        h_flex()
                            .child(
                                proc_tab("proc-tab-mem", "内存", !self.proc_sort_cpu)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.proc_sort_cpu = false;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                proc_tab("proc-tab-cpu", "CPU", self.proc_sort_cpu)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.proc_sort_cpu = true;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(proc_list),
            )
            .child(
                h_flex()
                    .px_2()
                    .py_1()
                    .gap_2()
                    .border_b_1()
                    .border_color(p.divider)
                    .text_xs()
                    .child(div().text_color(rgb(0xe08a2b)).child(format!("↑ {}", fmt_rate(m.net_tx_bps))))
                    .child(div().text_color(rgb(0x2ba86f)).child(format!("↓ {}", fmt_rate(m.net_rx_bps))))
                    .child(div().flex_1())
                    .child(div().text_color(p.text_tertiary).child("网络")),
            )
            .child(disk_header)
            .child(div().flex_1().min_h_0().child(disk_list));

        // ---------------- 右上：深色终端（输入行内嵌在输出流末尾，像真实终端） ----------------
        let mut term_lines = v_flex().w_full().font_family("Cascadia Mono").text_size(px(13.)).gap_0();
        if self.lines.is_empty() && self.connecting {
            term_lines = term_lines.child(div().h(px(TERM_LINE_H)).text_color(rgb(C_TERM_DIM)).child("正在连接远程主机…"));
        }
        for (i, (color, line)) in self.lines.iter().enumerate() {
            let mut row_el = h_flex().w_full().h(px(TERM_LINE_H)).line_height(px(TERM_LINE_H)).whitespace_nowrap().text_color(rgb(*color));
            if let Some(sel) = self.term_sel {
                if let Some((sc, ec)) = line_sel_cols(line, i, sel) {
                    let chars: Vec<char> = line.chars().collect();
                    let before: String = chars[..sc].iter().collect();
                    let mid: String = chars[sc..ec].iter().collect();
                    let after: String = chars[ec..].iter().collect();
                    if !before.is_empty() {
                        row_el = row_el.child(div().flex_shrink_0().whitespace_nowrap().child(before));
                    }
                    row_el = row_el.child(div().flex_shrink_0().whitespace_nowrap().bg(rgb(0x33557d)).text_color(rgb(0xffffff)).child(mid));
                    if !after.is_empty() {
                        row_el = row_el.child(div().flex_shrink_0().whitespace_nowrap().child(after));
                    }
                    term_lines = term_lines.child(row_el);
                    continue;
                }
            }
            let shown = if line.is_empty() { " ".to_string() } else { line.clone() };
            term_lines = term_lines.child(row_el.child(shown));
        }

        // 历史建议 chips 也放在终端内容流里、紧贴当前提示符上方，不挤占底部固定栏
        if self.show_history && !self.history.is_empty() {
            let start = self.history.len().saturating_sub(10);
            let mut chips = h_flex().w_full().flex_wrap().gap_1().py_1();
            for (offset, h) in self.history[start..].iter().enumerate() {
                let idx = start + offset;
                let text = h.clone();
                chips = chips.child(
                    div()
                        .id(format!("hist-chip-{idx}"))
                        .px_2()
                        .py_0p5()
                        .rounded(px(4.))
                        .bg(rgb(0x243647))
                        .text_xs()
                        .text_color(rgb(0x9fd3ff))
                        .cursor_pointer()
                        .hover(|s| s.opacity(0.85))
                        .child(text.clone())
                        .on_click(cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.input.update(cx, |s, cx| s.set_value(text.clone(), window, cx));
                            this.input.read(cx).focus_handle(cx).focus(window, cx);
                            cx.notify();
                        })),
                );
            }
            term_lines = term_lines.child(chips);
        }

        // 当前提示符行：提示符 + 透明背景内联输入框 + 执行中提示
        let prompt_row = h_flex()
            .w_full()
            .min_h(px(24.))
            .items_center()
            .child(div().flex_shrink_0().text_color(rgb(0x5ed69b)).child(self.prompt_str()))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(crate::text_menu::input(&self.input).appearance(false).font_family("Cascadia Mono").text_size(px(13.)).text_color(rgb(0xe2ecf4))),
            );
        term_lines = term_lines.child(if self.busy_cmd {
            prompt_row.child(div().flex_shrink_0().text_xs().text_color(rgb(C_TERM_DIM)).child(" 执行中…"))
        } else {
            prompt_row
        });

        let term_toolbar = h_flex()
            .w_full()
            .h(px(30.))
            .flex_shrink_0()
            .px_2()
            .gap_2()
            .items_center()
            .bg(rgb(C_TERM_BAR))
            .border_b_1()
            .border_color(rgb(0x2b3c4d))
            .child(div().size(px(7.)).rounded_full().bg(if self.connected { rgb(0x22c55e) } else { rgb(0xeab308) }))
            .child(div().text_xs().text_color(rgb(0xd5e3ee)).child("终端"))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_xs()
                    .text_color(rgb(C_TERM_DIM))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(format!("{}@{}:{}  {}", self.server.user, self.server.host, self.server.port, self.cwd)),
            )
            .child(dark_term_btn("ssh-hist-btn", "历史", false).on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.show_history = !this.show_history;
                this.input.read(cx).focus_handle(cx).focus(window, cx);
                cx.notify();
            })))
            .child(dark_term_btn("ssh-clear-btn", "清屏", false).on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.lines.clear();
                this.term_sel = None;
                this.input.read(cx).focus_handle(cx).focus(window, cx);
                cx.notify();
            })))
            .child(dark_term_btn("ssh-exec-btn", "执行", true).on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                let cmd = this.input.read(cx).value().to_string();
                this.input.update(cx, |s, cx| s.set_value("", window, cx));
                this.submit_command(cmd, window, cx);
                this.input.read(cx).focus_handle(cx).focus(window, cx);
            })));

        let terminal = v_flex()
            .id("ssh-terminal-area")
            .flex_1()
            .min_h_0()
            .bg(rgb(C_TERM_BG))
            .border_b_1()
            .border_color(rgb(0x2b3c4d))
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                if !this.sel_dragging {
                    return;
                }
                if ev.pressed_button != Some(MouseButton::Left) {
                    this.sel_dragging = false;
                    cx.notify();
                    return;
                }
                if let Some(pos) = this.term_hit(ev.position, cx, true) {
                    if let Some((anchor, focus)) = this.term_sel {
                        if focus != pos {
                            this.term_sel = Some((anchor, pos));
                            cx.notify();
                        }
                    }
                }
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, cx| {
                if this.sel_dragging {
                    this.sel_dragging = false;
                    cx.notify();
                }
            }))
            .child(term_toolbar)
            .child(
                div()
                    .id("ssh-term-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.term_scroll)
                    .cursor_text()
                    .px_3()
                    .py_2()
                    .on_mouse_down(MouseButton::Left, cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                        if let Some(pos) = this.term_hit(ev.position, cx, false) {
                            this.sel_dragging = true;
                            this.term_sel = Some((pos, pos));
                        } else {
                            this.sel_dragging = false;
                            this.term_sel = None;
                        }
                        this.input.read(cx).focus_handle(cx).focus(window, cx);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                        let k = ev.keystroke.key.as_str();
                        if k == "up" || k == "down" {
                            if let Some(val) = history_nav(&this.history, &mut this.hist_idx, k == "up") {
                                this.input.update(cx, |s, cx| s.set_value(val, window, cx));
                                this.input.read(cx).focus_handle(cx).focus(window, cx);
                                cx.notify();
                            }
                        } else if k == "l" && ev.keystroke.modifiers.control {
                            this.lines.clear();
                            this.term_sel = None;
                            cx.notify();
                        } else if k == "escape" {
                            this.term_sel = None;
                            cx.notify();
                        }
                    }))
                    .child(term_lines),
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.input.read(cx).focus_handle(cx).focus(window, cx);
                cx.notify();
            }));

        // ---------------- 右下：SFTP 文件 / 命令面板 ----------------
        let files_tab_btn = div()
            .id("bottom-tab-files")
            .px_3()
            .py_1()
            .text_xs()
            .cursor_pointer()
            .border_b_2()
            .border_color(if !self.bottom_cmds_tab { p.accent } else { p.content_bg })
            .text_color(if !self.bottom_cmds_tab { p.text } else { p.text_secondary })
            .font_weight(if !self.bottom_cmds_tab { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
            .child("文件")
            .on_click(cx.listener(|this, _, _, cx| {
                this.bottom_cmds_tab = false;
                cx.notify();
            }));
        let cmds_tab_btn = div()
            .id("bottom-tab-cmds")
            .px_3()
            .py_1()
            .text_xs()
            .cursor_pointer()
            .border_b_2()
            .border_color(if self.bottom_cmds_tab { p.accent } else { p.content_bg })
            .text_color(if self.bottom_cmds_tab { p.text } else { p.text_secondary })
            .font_weight(if self.bottom_cmds_tab { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
            .child("命令")
            .on_click(cx.listener(|this, _, _, cx| {
                this.bottom_cmds_tab = true;
                cx.notify();
            }));

        let tab_bar = h_flex()
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .border_b_1()
            .border_color(p.divider)
            .child(h_flex().child(files_tab_btn).child(cmds_tab_btn))
            .child(
                h_flex()
                    .items_center()
                    .gap_1()
                    .pr_2()
                    .child(
                        icon_btn("fs-mainwin-btn", L::FolderOpen, "在主窗口文件管理器中打开当前目录", &p)
                            .on_click(cx.listener(|this, _, _, cx| this.open_in_main_window(cx))),
                    ),
            );

        let mut bottom_body = v_flex().w_full().min_h_0();
        if self.bottom_cmds_tab {
            let mut qlist = v_flex().id("ssh-quick-list").p_2().gap_1().overflow_y_scroll();
            for (i, (label, cmd, desc)) in QUICK_COMMANDS.iter().enumerate() {
                let cmd_s = cmd.to_string();
                qlist = qlist.child(
                    h_flex()
                        .id(format!("quick-cmd-{i}"))
                        .items_center()
                        .gap_3()
                        .px_3()
                        .py_1()
                        .rounded(theme::RADIUS_SM)
                        .cursor_pointer()
                        .hover(|s| s.bg(p.hover))
                        .child(
                            div()
                                .w(px(120.))
                                .flex_shrink_0()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(p.accent)
                                .child(label.to_string()),
                        )
                        .child(
                            div()
                                .w(px(300.))
                                .flex_shrink_0()
                                .font_family("Cascadia Mono")
                                .text_xs()
                                .text_color(p.text)
                                .child(cmd.to_string()),
                        )
                        .child(div().flex_1().min_w_0().text_xs().text_color(p.text_tertiary).child(desc.to_string()))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.submit_command(cmd_s.clone(), window, cx);
                        })),
                );
            }
            bottom_body = bottom_body.child(tab_bar).child(div().flex_1().min_h_0().child(qlist));
        } else {
            // 路径栏 + 工具按钮
            let mut crumbs = h_flex().flex_1().min_w_0().items_center().gap_0p5().px_1().overflow_hidden();
            let root_btn = div()
                .id("crumb-root")
                .px_1()
                .text_xs()
                .text_color(p.accent)
                .cursor_pointer()
                .child("/")
                .on_click(cx.listener(|this, _, window, cx| this.jump_to("/", window, cx)));
            crumbs = crumbs.child(root_btn);
            if self.remote_dir != "/" {
                let parts: Vec<&str> = self.remote_dir.split('/').filter(|s| !s.is_empty()).collect();
                let mut acc = String::new();
                for (idx, part) in parts.iter().enumerate() {
                    acc.push('/');
                    acc.push_str(part);
                    let target_path = acc.clone();
                    crumbs = crumbs.child(
                        div()
                            .id(format!("crumb-{idx}"))
                            .px_1()
                            .text_xs()
                            .text_color(p.text)
                            .cursor_pointer()
                            .hover(|s| s.text_color(p.accent))
                            .child(part.to_string())
                            .on_click(cx.listener(move |this, _, window, cx| this.jump_to(&target_path, window, cx))),
                    );
                    crumbs = crumbs.child(div().text_xs().text_color(p.text_tertiary).child("/"));
                }
            }

            let path_bar = h_flex()
                .flex_shrink_0()
                .items_center()
                .gap_1()
                .px_2()
                .py_1()
                .border_b_1()
                .border_color(p.divider)
                .child(icon_btn("fs-up", L::ArrowUp, "上一级目录", &p).on_click(cx.listener(|this, _, window, cx| this.go_parent(window, cx))))
                .child(crumbs)
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_tertiary)
                        .mr_1()
                        .child(if self.fs_busy { "加载中…" } else { "" }),
                )
                .child(icon_btn("fs-refresh", L::RefreshCw, "刷新", &p).on_click(cx.listener(|this, _, window, cx| this.refresh_files(window, cx))))
                .child(icon_btn("fs-upload", L::Upload, "上传本机文件/文件夹到当前目录（也可直接拖入下方）", &p).on_click(cx.listener(|this, _, window, cx| this.pick_and_upload(window, cx))))
                .child(icon_btn("fs-download", L::Download, "下载选中项到本机", &p).on_click(cx.listener(|this, _, window, cx| this.download_selected(window, cx))))
                .child(icon_btn("fs-mkdir", L::FolderPlus, "新建远程文件夹", &p).on_click(cx.listener(|this, _, window, cx| this.mkdir_prompt(window, cx))))
                .child(icon_btn("fs-rename", L::Pencil, "重命名选中项", &p).on_click(cx.listener(|this, _, window, cx| this.rename_selected(window, cx))))
                .child(icon_btn("fs-del", L::Trash, "删除选中项", &p).on_click(cx.listener(|this, _, window, cx| this.delete_selected(window, cx))));

            // 左侧目录树（常用路径 + 当前目录子文件夹）
            let mut tree = v_flex().id("ssh-dir-tree").flex_1().min_h_0().p_1().gap_0p5().overflow_y_scroll();
            let quick_dirs = [("~ 家目录", "~"), ("/ 根目录", "/"), ("/etc", "/etc"), ("/usr", "/usr"), ("/var", "/var"), ("/var/log", "/var/log"), ("/tmp", "/tmp"), ("/opt", "/opt")];
            for (label, path) in quick_dirs {
                let active = self.remote_dir == path || (path == "~" && false);
                tree = tree.child(
                    h_flex()
                        .id(format!("qdir-{}", path.replace('/', "_")))
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_0p5()
                        .rounded(px(3.))
                        .bg(if active { p.selection } else { p.content_bg })
                        .cursor_pointer()
                        .hover(|s| s.bg(p.hover))
                        .child(Icon::new(L::Folder).size(px(12.)).text_color(rgb(0xe3a72f)))
                        .child(div().text_xs().text_color(p.text).child(label.to_string()))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if path == "~" {
                                let home = format!("/home/{}", this.server.user);
                                this.jump_to(&home, window, cx);
                            } else {
                                this.jump_to(path, window, cx);
                            }
                        })),
                );
            }
            tree = tree.child(div().h(px(1.)).my_1().bg(p.divider));
            for row in self.entries.iter().filter(|e| e.is_dir).take(40) {
                let name = row.name.clone();
                tree = tree.child(
                    h_flex()
                        .id(format!("treedir-{}", name.replace(' ', "_")))
                        .items_center()
                        .gap_1()
                        .px_2()
                        .py_0p5()
                        .rounded(px(3.))
                        .cursor_pointer()
                        .hover(|s| s.bg(p.hover))
                        .child(Icon::new(L::Folder).size(px(12.)).text_color(rgb(0xe3a72f)))
                        .child(div().text_xs().text_color(p.text_secondary).max_w(px(112.)).overflow_hidden().whitespace_nowrap().text_ellipsis().child(name.clone()))
                        .on_click(cx.listener(move |this, _, window, cx| this.enter_subdir(&name, window, cx))),
                );
            }

            // 右侧文件表格
            let header = h_flex()
                .px_2()
                .py_1()
                .bg(p.hover.opacity(0.5))
                .border_b_1()
                .border_color(p.divider)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_secondary)
                .child(div().flex_1().min_w_0().child("文件名"))
                .child(div().w(px(82.)).flex_shrink_0().child("大小"))
                .child(div().w(px(78.)).flex_shrink_0().child("类型"))
                .child(div().w(px(146.)).flex_shrink_0().child("修改时间"))
                .child(div().w(px(96.)).flex_shrink_0().child("权限"))
                .child(div().w(px(120.)).flex_shrink_0().child("用户/用户组"));

            let mut rows_el = v_flex().gap_0p5();
            for (i, row) in self.entries.iter().enumerate() {
                let selected = self.sel_file == Some(i);
                let is_dir = row.is_dir;
                let name = row.name.clone();
                let size_txt = if is_dir { String::new() } else { format::size(row.size) };
                let type_txt = if is_dir {
                    "文件夹".to_string()
                } else {
                    let ext = name.rsplit_once('.').map(|(_, e)| e.to_string()).filter(|e| e.len() <= 12).unwrap_or_default();
                    if ext.is_empty() { "文件".to_string() } else { ext }
                };
                let mtime_txt = if row.modified_ms > 0 { format::datetime(row.modified_ms) } else { "-".to_string() };
                rows_el = rows_el.child(
                    div()
                        .id(("fs-row", i))
                        .role(Role::ListItem)
                        .aria_label(row.name.clone())
                        .h(px(25.))
                        .px_2()
                        .flex()
                        .items_center()
                        .rounded(px(3.))
                        .cursor_pointer()
                        .bg(if selected { p.selection } else if i % 2 == 1 { p.hover.opacity(0.25) } else { p.content_bg })
                        .hover(|s| s.bg(if selected { p.selection } else { p.hover }))
                        .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                            this.sel_file = Some(i);
                            if ev.click_count() >= 2 {
                                if is_dir {
                                    this.enter_subdir(&name, window, cx);
                                } else {
                                    this.download_selected(window, cx);
                                }
                            }
                            cx.notify();
                        }))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .items_center()
                                .gap_2()
                                .child(Icon::new(if is_dir { L::Folder } else { L::FileText }).size(px(13.)).text_color(if is_dir { rgb(0xe3a72f).into() } else { p.text_tertiary }))
                                .child(div().min_w_0().text_xs().text_color(p.text).overflow_hidden().whitespace_nowrap().text_ellipsis().child(row.name.clone())),
                        )
                        .child(div().w(px(82.)).flex_shrink_0().text_xs().text_color(p.text_secondary).child(size_txt))
                        .child(div().w(px(78.)).flex_shrink_0().text_xs().text_color(p.text_secondary).child(type_txt))
                        .child(div().w(px(146.)).flex_shrink_0().text_xs().text_color(p.text_secondary).child(mtime_txt))
                        .child(div().w(px(96.)).flex_shrink_0().font_family("Cascadia Mono").text_xs().text_color(p.text_secondary).child(row.perms.clone()))
                        .child(div().w(px(120.)).flex_shrink_0().text_xs().text_color(p.text_secondary).overflow_hidden().whitespace_nowrap().child(row.owner.clone())),
                );
            }
            if self.entries.is_empty() && !self.fs_busy {
                rows_el = rows_el.child(div().p_4().text_xs().text_color(p.text_tertiary).child(if self.fs_status.is_empty() { "（空目录）".to_string() } else { self.fs_status.clone() }));
            }

            let table_area = div()
                .id("ssh-file-table")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .drag_over::<ExternalPaths>(move |s, _, _, _| s.bg(rgb(0xdbeafe)))
                .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                    this.fs_drop_over = false;
                    let paths: Vec<PathBuf> = paths.paths().to_vec();
                    this.upload_locals(paths, window, cx);
                }))
                .child(rows_el);

            bottom_body = bottom_body.child(tab_bar).child(path_bar).child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .child(
                        v_flex()
                            .w(px(150.))
                            .h_full()
                            .flex_shrink_0()
                            .border_r_1()
                            .border_color(p.divider)
                            .bg(p.sidebar_bg)
                            .child(tree),
                    )
                    .child(v_flex().flex_1().min_w_0().h_full().child(header).child(table_area)),
            );
        }

        let right_side = v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .on_drag_move(cx.listener(|v, e: &DragMoveEvent<BottomSplitDrag>, _, cx| {
                let total_h = f32::from(e.bounds.size.height);
                let wanted = f32::from(e.bounds.bottom() - e.event.position.y);
                let h = wanted.clamp(180.0, (total_h - 200.0).max(180.0)).round();
                if (v.bottom_h - h).abs() > 0.5 {
                    v.bottom_h = h;
                    cx.notify();
                }
            }))
            .child(terminal)
            .child(
                div()
                    .id("ssh-bottom-split")
                    .w_full()
                    .h(px(6.))
                    .flex_shrink_0()
                    .cursor_row_resize()
                    .bg(p.divider)
                    .hover(|s| s.bg(p.accent))
                    .on_drag(BottomSplitDrag, |_, _, _, cx| cx.new(|_| SplitGhost)),
            )
            .child(bottom_body.h(px(self.bottom_h)).flex_shrink_0());

        h_flex()
            .size_full()
            .bg(p.content_bg)
            .on_drag_move(cx.listener(|v, e: &DragMoveEvent<LeftSplitDrag>, _, cx| {
                let total_w = f32::from(e.bounds.size.width);
                let wanted = f32::from(e.event.position.x - e.bounds.left());
                let w = wanted.clamp(170.0, (total_w - 520.0).max(170.0)).round();
                if (v.left_w - w).abs() > 0.5 {
                    v.left_w = w;
                    cx.notify();
                }
            }))
            .child(left_panel)
            .child(
                div()
                    .id("ssh-left-split")
                    .w(px(6.))
                    .ml(px(-3.))
                    .flex_shrink_0()
                    .h_full()
                    .cursor_col_resize()
                    .hover(|s| s.bg(p.accent))
                    .on_drag(LeftSplitDrag, |_, _, _, cx| cx.new(|_| SplitGhost)),
            )
            .child(right_side)
    }
}

// ---------------------------------------------------------------------------------------------
// 顶层窗口：顶部多标签 + 下拉选服务器 + 弹窗层（唯一一份）
// ---------------------------------------------------------------------------------------------

pub struct SshWindow {
    tabs: Vec<Entity<SessionPane>>,
    active: Option<usize>,
    picker_open: bool,
}

impl SshWindow {
    fn new_with(preselect: Option<(Server, Option<String>)>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut w = Self { tabs: Vec::new(), active: None, picker_open: false };
        if let Some((srv, dir)) = preselect {
            w.connect_in_tab(srv, dir, window, cx);
        }
        w
    }

    fn connect_in_tab(&mut self, server: Server, initial_dir: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        self.picker_open = false;
        upsert_saved(&server);
        prime_password(&server);
        let target = server.target();
        if let Some(pos) = self.tabs.iter().position(|t| t.read(cx).server.target() == target) {
            self.active = Some(pos);
            self.tabs[pos].update(cx, |v, cx| {
                if let Some(dir) = initial_dir {
                    v.jump_to(&dir, window, cx);
                }
                v.input.read(cx).focus_handle(cx).focus(window, cx);
            });
            self.sync_title(window, cx);
            cx.notify();
            return;
        }
        let view = cx.new(|cx| SessionPane::new(server, initial_dir, window, cx));
        self.tabs.push(view);
        self.active = Some(self.tabs.len() - 1);
        self.sync_title(window, cx);
        cx.notify();
    }

    fn sync_title(&self, window: &mut Window, cx: &App) {
        let title = match self.active.and_then(|i| self.tabs.get(i)) {
            Some(t) => format!("{}  ·  SSH 远程会话", t.read(cx).server.target()),
            None => "SSH 远程会话".to_string(),
        };
        window.set_window_title(&title);
    }

    fn close_tab(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if idx >= self.tabs.len() {
            return;
        }
        self.tabs.remove(idx);
        self.active = if self.tabs.is_empty() {
            None
        } else {
            Some(idx.min(self.tabs.len() - 1))
        };
        self.sync_title(window, cx);
        cx.notify();
    }

    fn new_server_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.picker_open = false;
        let form: std::rc::Rc<std::cell::RefCell<Option<Entity<ServerForm>>>> = Default::default();
        let made = form.clone();
        let body: crate::prompt::MakeBody = Box::new(move |submit, window, cx| {
            let view = cx.new(|cx| ServerForm::new(None, submit, window, cx));
            *made.borrow_mut() = Some(view.clone());
            Body {
                view: view.into(),
                has_keys: std::rc::Rc::new(|_: &Window, _: &App| true),
                enter: std::rc::Rc::new(|_: bool, _: &mut Window, _: &mut App| {}),
            }
        });
        let this = cx.entity();
        let ok = Button::new("保存并连接", Kind::Primary, move |_, window, cx| {
            let Some(form) = form.borrow().clone() else { return Err("表单未就绪".to_string()) };
            let (name, host, port, user, password) = form.read(cx).values(cx);
            let server = Server { name, host, port, user, password };
            server.check()?;
            this.update(cx, |w, cx| w.connect_in_tab(server, None, window, cx));
            Ok(())
        });
        crate::prompt::show_form("新建 SSH 连接", Some("密码在本机用 DPAPI 加密保存；留空则优先使用 SSH 密钥".to_string()), body, vec![ok, Button::cancel()], window, cx);
    }

    fn edit_saved_dialog(&mut self, server: Server, window: &mut Window, cx: &mut Context<Self>) {
        self.picker_open = false;
        let form: std::rc::Rc<std::cell::RefCell<Option<Entity<ServerForm>>>> = Default::default();
        let made = form.clone();
        let existing = server.clone();
        let body: crate::prompt::MakeBody = Box::new(move |submit, window, cx| {
            let view = cx.new(|cx| ServerForm::new(Some(&existing), submit, window, cx));
            *made.borrow_mut() = Some(view.clone());
            Body {
                view: view.into(),
                has_keys: std::rc::Rc::new(|_: &Window, _: &App| true),
                enter: std::rc::Rc::new(|_: bool, _: &mut Window, _: &mut App| {}),
            }
        });
        crate::prompt::show_form(
            "编辑服务器会话",
            None,
            body,
            vec![
                Button::new("保存", Kind::Primary, move |_, _, cx| {
                    let Some(form) = form.borrow().clone() else { return Ok(()) };
                    let (name, host, port, user, password) = form.read(cx).values(cx);
                    let updated = Server { name, host, port, user, password };
                    updated.check()?;
                    upsert_saved(&updated);
                    Ok(())
                }),
                Button::new("删除", Kind::Danger, {
                    let victim = server.clone();
                    move |_, window, cx| {
                        // press() 返回 Ok(()) 后会关闭当前弹窗；延迟一拍再弹确认框，避免新弹窗被连带关闭
                        let wh = window.window_handle();
                        let victim = victim.clone();
                        cx.spawn(async move |cx| {
                            cx.background_executor().timer(Duration::from_millis(60)).await;
                            let _ = cx.update_window(wh, |_, window, cx| ask_delete_saved_flow(victim, window, cx));
                        })
                        .detach();
                        Ok(())
                    }
                }),
                Button::cancel(),
            ],
            window,
            cx,
        );
    }
}

impl Render for SshWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let saved_servers = load();

        // 顶部 FinalShell 风格标签栏
        let left_btns = h_flex()
            .items_center()
            .gap_1()
            .px_2()
            .child(
                div()
                    .id("ssh-picker-btn")
                    .h(px(28.))
                    .px_2()
                    .rounded(theme::RADIUS_SM)
                    .flex()
                    .items_center()
                    .gap_1()
                    .cursor_pointer()
                    .bg(if self.picker_open { p.selection } else { p.hover })
                    .hover(|s| s.bg(p.selection))
                    .child(Icon::new(L::FolderOpen).size(px(14.)).text_color(p.accent))
                    .child(div().text_xs().text_color(p.text).child("服务器 ▾"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.picker_open = !this.picker_open;
                        cx.notify();
                    })),
            );

        let mut strip = h_flex().flex_1().min_w_0().items_center().gap_1().px_1().overflow_x_hidden();
        for (i, tab) in self.tabs.iter().enumerate() {
            let active = self.active == Some(i);
            let title = tab.read(cx).server.title();
            let connected = tab.read(cx).connected;
            let dot_c: Hsla = if connected { rgb(0x22c55e).into() } else { rgb(0xeab308).into() };
            strip = strip.child(
                h_flex()
                    .id(("ssh-tab", i))
                    .items_center()
                    .gap_2()
                    .h(px(28.))
                    .px_2()
                    .max_w(px(240.))
                    .rounded(px(5.))
                    .border_1()
                    .border_color(if active { p.accent } else { p.border.opacity(0.0) })
                    .bg(if active { p.tab_active } else { p.content_bg })
                    .cursor_pointer()
                    .child(div().size(px(7.)).rounded_full().bg(dot_c))
                    .child(
                        div()
                            .max_w(px(160.))
                            .text_xs()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_color(p.text)
                            .child(title),
                    )
                    .child(
                        div()
                            .id(("ssh-tab-close", i))
                            .w(px(18.))
                            .h(px(18.))
                            .rounded(px(3.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .text_color(p.text_tertiary)
                            .hover(|s| s.bg(p.pressed))
                            .child("×")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.close_tab(i, window, cx);
                            })),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.active = Some(i);
                        this.sync_title(window, cx);
                        this.tabs[i].update(cx, |v, cx| v.input.read(cx).focus_handle(cx).focus(window, cx));
                        cx.notify();
                    })),
            );
        }
        strip = strip.child(
            div()
                .id("ssh-tab-plus")
                .size(px(26.))
                .rounded(px(5.))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover(|s| s.bg(p.hover))
                .child(Icon::new(L::Plus).size(px(14.)).text_color(p.text_secondary))
                .on_click(cx.listener(|this, _, window, cx| this.new_server_dialog(window, cx))),
        );

        let top_bar = h_flex()
            .w_full()
            .h(px(38.))
            .items_center()
            .bg(p.sidebar_bg)
            .border_b_1()
            .border_color(p.divider)
            .child(left_btns)
            .child(strip);

        let mut body = v_flex().flex_1().min_w_0().size_full();
        match self.active.and_then(|i| self.tabs.get(i)) {
            Some(tab) => {
                body = body.child(div().flex_1().min_h_0().child(tab.clone()));
            }
            None => {
                // 欢迎/会话列表页：列出已保存服务器，点击连接即进入 FinalShell 界面
                let mut cards = v_flex().id("ssh-welcome-list").gap_2().p_4().max_w(px(720.)).overflow_y_scroll();
                if saved_servers.is_empty() {
                    cards = cards.child(
                        div()
                            .text_sm()
                            .text_color(p.text_secondary)
                            .child("还没有保存的 SSH 服务器。点右上角「新建服务器」填地址、端口、用户名和密码即可连接。"),
                    );
                }
                for (i, s) in saved_servers.iter().enumerate() {
                    let srv = s.clone();
                    let srv_edit = s.clone();
                    let srv_del = s.clone();
                    cards = cards.child(
                        h_flex()
                            .id(format!("welcome-srv-{i}"))
                            .items_center()
                            .gap_3()
                            .p_3()
                            .rounded(theme::RADIUS)
                            .bg(p.card_bg)
                            .border_1()
                            .border_color(p.border)
                            .child(Icon::new(L::Server).size(px(20.)).text_color(p.accent))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_0p5()
                                    .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child(s.title()))
                                    .child(div().text_xs().text_color(p.text_tertiary).child(s.target())),
                            )
                            .child(
                                tool_btn(format!("welcome-edit-{i}"), "编辑", false, &p)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.edit_saved_dialog(srv_edit.clone(), window, cx);
                                    })),
                            )
                            .child(
                                tool_btn(format!("welcome-delete-{i}"), "删除", false, &p)
                                    .text_color(p.danger)
                                    .on_click(cx.listener(move |_, _, window, cx| {
                                        cx.stop_propagation();
                                        ask_delete_saved_flow(srv_del.clone(), window, cx);
                                    })),
                            )
                            .child(
                                tool_btn(format!("welcome-connect-{i}"), "连接", true, &p)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.connect_in_tab(srv.clone(), None, window, cx);
                                    })),
                            ),
                    );
                }
                body = body.child(
                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .items_center()
                        .justify_center()
                        .child(
                            v_flex()
                                .w_full()
                                .max_w(px(760.))
                                .gap_4()
                                .child(
                                    h_flex()
                                        .items_center()
                                        .justify_between()
                                        .child(div().text_lg().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child("连接 Linux 服务器"))
                                        .child(
                                            tool_btn("welcome-new", "+ 新建服务器", true, &p)
                                                .on_click(cx.listener(|this, _, window, cx| this.new_server_dialog(window, cx))),
                                        ),
                                )
                                .child(cards),
                        ),
                );
            }
        }

        let mut root = v_flex()
            .size_full()
            .bg(p.content_bg)
            .child(
                p.title_bar(
                    theme::TITLEBAR_H,
                    rf_ui::tokens::typography::CAPTION.apply(div().text_color(p.text_secondary).child("SSH 远程会话")),
                ),
            )
            .child(top_bar)
            .child(body);

        // 下拉面板（选已有服务器立即连接）
        if self.picker_open {
            let mut menu = v_flex().id("ssh-picker-panel").gap_1().p_2().w(px(320.)).max_h(px(420.)).rounded(theme::RADIUS).bg(p.card_bg).border_1().border_color(p.border).shadow_lg();
            menu = menu.child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .px_2()
                    .py_1()
                    .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child("已保存的服务器（点击连接）"))
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id("picker-new")
                                    .px_2()
                                    .py_0p5()
                                    .rounded(theme::RADIUS_SM)
                                    .bg(p.accent)
                                    .text_xs()
                                    .text_color(p.accent_text)
                                    .cursor_pointer()
                                    .child("+ 新建")
                                    .on_click(cx.listener(|this, _, window, cx| this.new_server_dialog(window, cx))),
                            )
                            .child(
                                div()
                                    .id("picker-close-btn")
                                    .px_1()
                                    .text_sm()
                                    .text_color(p.text_secondary)
                                    .cursor_pointer()
                                    .child("×")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.picker_open = false;
                                        cx.notify();
                                    })),
                            ),
                    ),
            );
            if saved_servers.is_empty() {
                menu = menu.child(div().p_2().text_xs().text_color(p.text_tertiary).child("暂无保存的服务器"));
            }
            let mut menu_items = v_flex().id("ssh-picker-items").gap_1().overflow_y_scroll();
            for (i, s) in saved_servers.iter().enumerate() {
                let srv = s.clone();
                let srv_del = s.clone();
                menu_items = menu_items.child(
                    h_flex()
                        .id(format!("picker-srv-{i}"))
                        .items_center()
                        .gap_2()
                        .px_2()
                        .py_1()
                        .rounded(theme::RADIUS_SM)
                        .cursor_pointer()
                        .hover(|s| s.bg(p.hover))
                        .child(Icon::new(L::Server).size(px(14.)).text_color(p.accent))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(div().text_xs().text_color(p.text).child(s.title()))
                                .child(div().text_xs().text_color(p.text_tertiary).child(s.target())),
                        )
                        .child(
                            div()
                                .id(format!("picker-del-{i}"))
                                .px_1p5()
                                .py_0p5()
                                .rounded(theme::RADIUS_SM)
                                .text_xs()
                                .text_color(p.danger)
                                .cursor_pointer()
                                .hover(|s| s.bg(p.pressed))
                                .child("删除")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.picker_open = false;
                                    ask_delete_saved_flow(srv_del.clone(), window, cx);
                                })),
                        )
                        .on_click(cx.listener(move |this, _, window, cx| this.connect_in_tab(srv.clone(), None, window, cx))),
                );
            }
            menu = menu.child(div().flex_1().min_h_0().child(menu_items));
            root = root.child(div().absolute().top(theme::TITLEBAR_H + px(38.)).left(px(8.)).child(menu));
        }

        root.children(crate::prompt::current(window, cx))
    }
}

fn tool_btn(id: impl Into<ElementId>, label: &str, primary: bool, p: &Palette) -> Stateful<Div> {
    let (bg, fg) = if primary { (p.accent, p.accent_text) } else { (p.hover, p.text) };
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded(theme::RADIUS_SM)
        .bg(bg)
        .text_xs()
        .text_color(fg)
        .cursor_pointer()
        .hover(|s| s.opacity(0.85))
        .child(label.to_string())
}

struct OpenWindow(Option<WindowHandle<SshWindow>>);
impl Global for OpenWindow {}

fn bring_window_to_front(window: &mut Window) {
    let hwnd = crate::look::window::hwnd_of(window);
    rf_win::window::reveal_workspace(hwnd);
    if hwnd == 0 || rf_win::switcher::activate::activate(&mut rf_win::switcher::activate::Win32Ops, hwnd) == rf_win::switcher::activate::Outcome::Gone {
        window.activate_window();
    }
}

/// 打开 FinalShell 布局的「SSH 远程会话」窗口（不指定服务器时显示已保存服务器列表）。
pub fn open_window(cx: &mut App) {
    open_window_inner(None, cx);
}

/// 打开会话窗口并连接某个已保存会话（侧边栏服务器行点击走这里）。
pub fn connect_saved(index: usize, cx: &mut App) {
    if let Some(server) = load().get(index).cloned() {
        connect_server(server, cx);
    }
}

/// 打开会话窗口并连接一条服务器会话（没有则新建标签）。
pub fn connect_server(server: Server, cx: &mut App) {
    open_window_inner(Some((server, None)), cx);
}

/// 打开会话窗口并连接与某个 `sftp://` 路径对应的服务器（主窗口工具栏「终端」按钮走这里）。
pub fn open_for_path(path: &std::path::Path, cx: &mut App) {
    let Some(u) = rf_win::sftp::SftpUrl::parse(&path.to_string_lossy()) else {
        open_window(cx);
        return;
    };
    let user = u.user.clone().unwrap_or_default();
    let all = load();
    let matched = all
        .iter()
        .find(|s| s.host.eq_ignore_ascii_case(&u.host) && s.port == u.port && (!user.is_empty() && s.user == user || user.is_empty()))
        .cloned();
    let server = matched.unwrap_or_else(|| {
        let label = if user.is_empty() { format!("{}:{}", u.host, u.port) } else { format!("{user}@{}:{}", u.host, u.port) };
        let srv = Server { name: label, host: u.host.clone(), port: u.port, user, password: String::new() };
        upsert_saved(&srv);
        srv
    });
    let init_dir = if u.path.is_empty() || u.path == "/" || u.path.starts_with("/~") { None } else { Some(u.path.clone()) };
    open_window_inner(Some((server, init_dir)), cx);
}

fn open_window_inner(preselect: Option<(Server, Option<String>)>, cx: &mut App) {
    if let Some(h) = cx.try_global::<OpenWindow>().and_then(|w| w.0)
        && h.update(cx, |w, window, cx| {
            if let Some((srv, dir)) = preselect.clone() {
                w.connect_in_tab(srv, dir, window, cx);
            }
            bring_window_to_front(window);
        }).is_ok()
    {
        return;
    }
    let bounds = WindowBounds::centered(None, size(px(1240.), px(800.)), cx);
    let options = gpui::WindowOptions {
        window_bounds: Some(bounds),
        window_min_size: Some(size(px(940.), px(620.))),
        window_background: WindowBackgroundAppearance::Opaque,
        ..rf_ui::title_bar::window_options()
    };
    static OPENING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if OPENING.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let opened = cx.open_window(options, move |window, cx| {
        cx.new(|cx| SshWindow::new_with(preselect, window, cx))
    });
    cx.spawn(async move |cx| {
        let result = opened.await;
        OPENING.store(false, std::sync::atomic::Ordering::Release);
        match result {
            Ok(h) => {
                let _ = cx.update(|cx| cx.set_global(OpenWindow(Some(h))));
            }
            Err(e) => log::warn!("ssh window: {e:#}"),
        }
    })
    .detach();
}

#[cfg(test)]
mod tests {
    use super::{
        canonical_dir_str, col_at_x, history_nav, parent_remote, parse_ls_long_iso, parse_metrics,
        paste_command_text, remove_from_list, selection_text, take_cwd_markers, wrap_cwd_script, Server,
    };

    #[test]
    fn terminal_selection_columns_and_multiline_copy() {
        assert_eq!(col_at_x("abcd", 0.0, 8.0), 0);
        assert_eq!(col_at_x("abcd", 6.0, 8.0), 1);
        assert_eq!(col_at_x("中a", 10.0, 8.0), 1);
        let lines = vec![
            (0x111, "第一行输出 abc".to_string()),
            (0x111, "second line".to_string()),
            (0x111, "第三行".to_string()),
        ];
        // 正向：第0行第4列到第1行第6列
        let t = selection_text(&lines, ((0, 3), (1, 6)));
        assert_eq!(t, "输出 abc\nsecond");
        // 反向拖拽结果相同
        assert_eq!(selection_text(&lines, ((1, 6), (0, 3))), t);
        assert_eq!(paste_command_text("ls -la\r\n\ncd /tmp\n"), "ls -la; cd /tmp");
    }

    #[test]
    fn remove_from_list_deletes_only_matching_profile() {
        let a = Server { name: "测试机A".into(), host: "127.0.0.1".into(), port: 2222, user: "tester".into(), password: "x".into() };
        let b = Server { name: "另一台".into(), host: "10.0.0.2".into(), port: 22, user: "root".into(), password: String::new() };
        let out = remove_from_list(&[a.clone(), b.clone()], &a);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "10.0.0.2");
        assert_eq!(remove_from_list(&[a], &b).len(), 1);
    }

    #[test]
    fn history_nav_moves_back_and_forward_with_reset() {
        let h = vec!["ls".to_string(), "pwd".to_string(), "cd /etc".to_string()];
        let mut cur = None;
        assert_eq!(history_nav(&h, &mut cur, true), Some("cd /etc".into()));
        assert_eq!(history_nav(&h, &mut cur, true), Some("pwd".into()));
        assert_eq!(history_nav(&h, &mut cur, true), Some("ls".into()));
        assert_eq!(history_nav(&h, &mut cur, true), Some("ls".into()));
        assert_eq!(history_nav(&h, &mut cur, false), Some("pwd".into()));
        assert_eq!(history_nav(&h, &mut cur, false), Some("cd /etc".into()));
        assert_eq!(history_nav(&h, &mut cur, false), Some(String::new()));
        assert_eq!(cur, None);
    }

    fn check_metrics_sample() {
        let sample = concat!(
            "__M_UP__\n3605.5 7200.1\n0.12 0.08 0.05 1/200 1234\n10.0.0.5\n",
            "__M_MEM__\nMem: 15600 900\nSwap: 2048 0\n",
            "__M_STAT1__\ncpu  100 0 50 800 50 0 0 0\n",
            "__M_STAT2__\ncpu  140 0 70 980 60 0 0 0\n",
            "__M_PS__\nRSS %CPU COMMAND\n12000 0.5 sshd\n24000 1.2 python3\n",
            "__M_NET__\neth0 1000 200 0 0 0 0 0 3000\n",
            "__M_DF__\nFilesystem Size Used Avail Use% Mounted on\n/dev/sda1 100G 25G 75G 25% /\n",
        );
        let m = parse_metrics(sample);
        assert_eq!(m.uptime_secs, 3605);
        assert_eq!((m.mem_total_mb, m.mem_used_mb), (15600, 900));
        assert_eq!((m.swap_total_mb, m.swap_used_mb), (2048, 0));
        assert!((m.cpu_pct - 24.0).abs() < 0.01, "{}", m.cpu_pct);
        assert_eq!(m.procs.len(), 2);
        assert_eq!(m.disks.len(), 1);
        assert_eq!(m.disks[0].mount, "/");
        assert_eq!(m.disks[0].used_pct, 25.0);
    }

    #[test]
    fn metrics_sections_parse_cpu_mem_and_disks() {
        check_metrics_sample();
    }

    #[test]
    fn ls_long_iso_parses_modes_and_owners() {
        let out = "total 16\ndrwxr-xr-x 2 tester tester 4096 2026-12-26 15:06 logs\n-rw-r--r-- 1 root root 248 2026-09-04 16:51 my file.txt\n";
        let map = parse_ls_long_iso(out);
        assert_eq!(map.get("logs").map(|v| v.0.as_str()), Some("drwxr-xr-x"));
        assert_eq!(map.get("my file.txt").map(|v| v.1.as_str()), Some("root/root"));
        assert!(!map.contains_key("total"));
    }

    #[test]
    fn cwd_markers_restore_exit_code_and_dir() {
        let raw = "hello\nworld\n__RF_RC__7\n__RF_CWD__/etc/nginx\n";
        let (clean, rc, cwd) = take_cwd_markers(raw, 0);
        assert_eq!(clean, "hello\nworld");
        assert_eq!(rc, 7);
        assert_eq!(cwd.as_deref(), Some("/etc/nginx"));

        let script = wrap_cwd_script("/home/tester", "ls -la");
        assert!(script.contains("cd '/home/tester'"));
        assert!(script.contains("__RF_CWD__"));
        assert_eq!(canonical_dir_str("~", "/home/tester"), "/home/tester");
        assert_eq!(parent_remote("/home/tester"), "/home");
        assert_eq!(parent_remote("/"), "/");
    }
}

