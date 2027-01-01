//! SSH 远程会话（二次开发新增，FinalShell 布局）：
//! - 顶部多标签连接栏；左栏系统监控（CPU/内存/交换、进程占用、网络速率、磁盘可用/大小）；
//! - 右上深色终端（非交互 PTY，但记忆工作目录 `cd`、翻历史、密码与服务器指纹确认）；
//! - 右下 SFTP 文件表（文件名/大小/类型/修改时间/权限/用户用户组），支持双击进入目录、拖拽上传、下载/新建/重命名/删除；
//! - 底部「文件 / 命令」页签：命令页支持 FinalShell 风格自定义名称、参数模板与参数值代入（参数化运维命令）。
//!
//! 会话存在 `%LOCALAPPDATA%\rustyfiles\ssh_servers.json`。密码在 Windows 上用 DPAPI（`CryptProtectData`）加密为 `password_enc`
//! 后落盘，不写明文；留空密码则走 SSH 密钥（`~/.ssh` / ssh-agent）。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures::StreamExt;
use futures::channel::mpsc;
use gpui::*;
use rf_core::{EntryKind, format};
use rf_ui::input::{InputEvent, InputState};
use rf_ui::{FluentBuilder as _, Icon, IconName as L, h_flex, v_flex};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::prompt::{Body, Button, Kind};
use crate::theme::{self, Palette};

mod ssh_adv_views;
mod ssh_quick;
use ssh_adv_views::{AdvState, BottomTab};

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
// 权限与属主可视化编辑弹窗（chmod / chown）
// =============================================================================================

fn perm_chk(
    id: impl Into<ElementId>,
    text: &str,
    on: bool,
    enabled: bool,
    p: &Palette,
    handler: impl Fn(&mut PermForm, &mut Window, &mut Context<PermForm>) + 'static,
    cx: &mut Context<PermForm>,
) -> Stateful<Div> {
    let mut box_el = div()
        .size(px(16.))
        .flex_shrink_0()
        .rounded(px(4.))
        .border_1()
        .border_color(if on { p.accent } else { p.border });
    if on {
        box_el = box_el.bg(p.accent).flex().items_center().justify_center().child(Icon::new(L::Check).size(px(11.)).text_color(p.accent_text));
    } else {
        box_el = box_el.bg(p.content_bg);
    }
    let row = h_flex()
        .id(id)
        .items_center()
        .gap_1p5()
        .px_1()
        .py_0p5()
        .rounded(px(4.))
        .child(box_el);
    let row = if text.is_empty() { row } else { row.child(div().text_xs().text_color(if enabled { p.text } else { p.text_tertiary }).child(text.to_string())) };
    if enabled {
        row.cursor_pointer().hover(|s| s.bg(p.hover)).on_click(cx.listener(move |this, _, window, cx| {
            handler(this, window, cx);
            cx.notify();
        }))
    } else {
        row.opacity(0.55).cursor_default()
    }
}

fn perm_btn(
    id: impl Into<ElementId>,
    label: &str,
    primary: bool,
    enabled: bool,
    p: &Palette,
    handler: impl Fn(&mut PermForm, &mut Window, &mut Context<PermForm>) + 'static,
    cx: &mut Context<PermForm>,
) -> Stateful<Div> {
    let base = div()
        .id(id)
        .h(px(32.))
        .px_4()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded(theme::RADIUS_SM)
        .text_sm()
        .font_weight(FontWeight::MEDIUM)
        .border_1()
        .when(primary, |d| d.bg(if enabled { p.accent } else { p.hover }).border_color(if enabled { p.accent } else { p.border }).text_color(if enabled { p.accent_text } else { p.text_tertiary }))
        .when(!primary, |d| d.bg(p.content_bg).border_color(p.border).text_color(p.text))
        .child(label.to_string());
    if enabled {
        base.cursor_pointer()
            .when(primary, |d| d.hover(|s| s.opacity(0.9)))
            .when(!primary, |d| d.hover(|s| s.bg(p.hover)))
            .on_click(cx.listener(move |this, _, window, cx| {
                handler(this, window, cx);
                cx.notify();
            }))
    } else {
        base.opacity(0.5).cursor_default()
    }
}

struct PermForm {
    server: Server,
    pane: WeakEntity<SessionPane>,
    file_name: String,
    path: String,
    type_char: char,
    is_dir: bool,
    is_link: bool,

    bits: PermBits,
    init_bits: PermBits,
    octal_input: Entity<InputState>,
    owner_input: Entity<InputState>,
    group_input: Entity<InputState>,
    init_owner: String,
    init_group: String,

    users: Vec<AccountItem>,
    groups: Vec<AccountItem>,
    accounts_loading: bool,
    accounts_err: bool,
    owner_open: bool,
    group_open: bool,

    recursive: bool,
    confirm_recursive: bool,
    applying: bool,
    error: Option<(String, String, String)>,
    dirty_perms: bool,
    dirty_owner: bool,
    dirty_group: bool,
    syncing: bool,
    focus: PermFocus,

    _subs: Vec<Subscription>,
    _tasks: Vec<Task<()>>,
}

impl PermForm {
    fn new(server: Server, path: String, row: &FsRow, focus: PermFocus, pane: WeakEntity<SessionPane>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let type_char = row.perms.chars().next().unwrap_or(if row.is_dir { 'd' } else { '-' });
        let init_bits = PermBits::from_ls_mode(&row.perms).unwrap_or_default();
        let octal_input = cx.new(|cx| InputState::new(window, cx).placeholder("0755").default_value(init_bits.octal_str()));
        let owner_input = cx.new(|cx| InputState::new(window, cx).placeholder("输入或选择用户名 / UID").default_value(row.owner.clone()));
        let group_input = cx.new(|cx| InputState::new(window, cx).placeholder("输入或选择用户组 / GID").default_value(row.group.clone()));

        let subs = vec![
            cx.subscribe_in(&octal_input, window, |this: &mut Self, input, ev: &InputEvent, window, cx| {
                if this.syncing || this.is_link {
                    return;
                }
                match ev {
                    InputEvent::Change => {
                        let v = input.read(cx).value().to_string();
                        if let Ok(b) = PermBits::from_octal(&v) {
                            this.bits = b;
                            this.dirty_perms = true;
                        }
                        this.confirm_recursive = false;
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        let v = input.read(cx).value().to_string();
                        if let Ok(b) = PermBits::from_octal(&v) {
                            this.bits = b;
                            let s = b.octal_str();
                            this.set_octal_text(&s, window, cx);
                        }
                    }
                    _ => {}
                }
            }),
            cx.subscribe_in(&owner_input, window, |this: &mut Self, _, ev: &InputEvent, _, cx| {
                if this.syncing {
                    return;
                }
                match ev {
                    InputEvent::Change => {
                        this.dirty_owner = true;
                        this.confirm_recursive = false;
                        this.owner_open = true;
                        this.error = None;
                        cx.notify();
                    }
                    InputEvent::Focus => {
                        if !this.applying {
                            this.owner_open = true;
                            this.group_open = false;
                            cx.notify();
                        }
                    }
                    InputEvent::PressEnter { .. } => {
                        this.owner_open = false;
                        cx.notify();
                    }
                    _ => {}
                }
            }),
            cx.subscribe_in(&group_input, window, |this: &mut Self, _, ev: &InputEvent, _, cx| {
                if this.syncing {
                    return;
                }
                match ev {
                    InputEvent::Change => {
                        this.dirty_group = true;
                        this.confirm_recursive = false;
                        this.group_open = true;
                        this.error = None;
                        cx.notify();
                    }
                    InputEvent::Focus => {
                        if !this.applying {
                            this.group_open = true;
                            this.owner_open = false;
                            cx.notify();
                        }
                    }
                    InputEvent::PressEnter { .. } => {
                        this.group_open = false;
                        cx.notify();
                    }
                    _ => {}
                }
            }),
        ];

        let mut me = Self {
            server,
            pane,
            file_name: row.name.clone(),
            path,
            type_char,
            is_dir: row.is_dir && !row.is_symlink,
            is_link: row.is_symlink || type_char == 'l',
            bits: init_bits,
            init_bits,
            octal_input,
            owner_input,
            group_input,
            init_owner: row.owner.clone(),
            init_group: row.group.clone(),
            users: Vec::new(),
            groups: Vec::new(),
            accounts_loading: true,
            accounts_err: false,
            owner_open: false,
            group_open: false,
            recursive: false,
            confirm_recursive: false,
            applying: false,
            error: None,
            dirty_perms: false,
            dirty_owner: false,
            dirty_group: false,
            syncing: false,
            focus,
            _subs: subs,
            _tasks: Vec::new(),
        };
        me.fetch_meta(window, cx);
        me
    }

    fn set_octal_text(&mut self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.syncing = true;
        self.octal_input.update(cx, |s, cx| s.set_value(text.to_string(), window, cx));
        self.syncing = false;
    }

    fn set_account_text(&mut self, is_owner: bool, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.syncing = true;
        let field = if is_owner { self.owner_input.clone() } else { self.group_input.clone() };
        field.update(cx, |s, cx| s.set_value(text.to_string(), window, cx));
        self.syncing = false;
    }

    fn focus_primary_field(&self, window: &mut Window, cx: &mut App) {
        if self.focus == PermFocus::Owner {
            self.owner_input.update(cx, |s, cx| s.focus(window, cx));
        } else {
            self.octal_input.update(cx, |s, cx| s.focus(window, cx));
        }
    }

    fn any_input_focused(&self, window: &Window, cx: &App) -> bool {
        self.octal_input.read(cx).focus_handle(cx).is_focused(window)
            || self.owner_input.read(cx).focus_handle(cx).is_focused(window)
            || self.group_input.read(cx).focus_handle(cx).is_focused(window)
    }

    fn fetch_meta(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let server = self.server.clone();
        let script = perm_meta_script(&self.path);
        let (tx, mut rx) = mpsc::unbounded::<Option<PermContext>>();
        std::thread::Builder::new()
            .name("rf-ssh-perm-meta".into())
            .spawn(move || {
                let res = run_exec(&server, &script).ok().and_then(|o| parse_perm_context(&o.stdout));
                let _ = tx.unbounded_send(res);
            })
            .ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(res) = rx.next().await {
                let _ = this.update_in(cx, |f, window, cx| {
                    f.accounts_loading = false;
                    match res {
                        Some(ctx) => f.apply_meta(ctx, window, cx),
                        None => f.accounts_err = true,
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    fn apply_meta(&mut self, ctx: PermContext, window: &mut Window, cx: &mut Context<Self>) {
        self.users = ctx.users;
        self.groups = ctx.groups;
        if !self.dirty_perms && !self.is_link {
            self.bits = ctx.bits;
            self.init_bits = ctx.bits;
            let s = self.bits.octal_str();
            self.set_octal_text(&s, window, cx);
        }
        if !self.dirty_owner {
            self.init_owner = ctx.owner.clone();
            self.set_account_text(true, &ctx.owner, window, cx);
        }
        if !self.dirty_group {
            self.init_group = ctx.group.clone();
            self.set_account_text(false, &ctx.group, window, cx);
        }
        self.accounts_err = false;
    }

    fn toggle_bit(&mut self, which: usize, window: &mut Window, cx: &mut Context<Self>) {
        if self.applying || self.is_link {
            return;
        }
        match which {
            0 => self.bits.u_r = !self.bits.u_r,
            1 => self.bits.u_w = !self.bits.u_w,
            2 => self.bits.u_x = !self.bits.u_x,
            3 => self.bits.g_r = !self.bits.g_r,
            4 => self.bits.g_w = !self.bits.g_w,
            5 => self.bits.g_x = !self.bits.g_x,
            6 => self.bits.o_r = !self.bits.o_r,
            7 => self.bits.o_w = !self.bits.o_w,
            8 => self.bits.o_x = !self.bits.o_x,
            9 => self.bits.suid = !self.bits.suid,
            10 => self.bits.sgid = !self.bits.sgid,
            _ => self.bits.sticky = !self.bits.sticky,
        }
        let s = self.bits.octal_str();
        self.set_octal_text(&s, window, cx);
        self.dirty_perms = true;
        self.confirm_recursive = false;
        self.error = None;
    }

    fn apply_preset(&mut self, preset: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.applying || self.is_link {
            return;
        }
        if let Ok(b) = PermBits::from_octal(preset) {
            self.bits = b;
            self.set_octal_text(&b.octal_str(), window, cx);
            self.dirty_perms = true;
            self.confirm_recursive = false;
            self.error = None;
        }
    }

    fn reset_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.applying {
            return;
        }
        self.bits = self.init_bits;
        self.set_octal_text(&self.init_bits.octal_str(), window, cx);
        self.set_account_text(true, &self.init_owner.clone(), window, cx);
        self.set_account_text(false, &self.init_group.clone(), window, cx);
        self.owner_open = false;
        self.group_open = false;
        self.recursive = false;
        self.confirm_recursive = false;
        self.error = None;
        self.dirty_perms = false;
        self.dirty_owner = false;
        self.dirty_group = false;
    }

    fn current_plan(&self, cx: &App) -> Vec<(PermStepKind, String, String)> {
        let new_octal = PermBits::from_octal(&self.octal_input.read(cx).value()).map(|b| b.octal_num()).unwrap_or(self.init_bits.octal_num());
        let owner = self.owner_input.read(cx).value().to_string();
        let group = self.group_input.read(cx).value().to_string();
        build_apply_commands(&self.path, new_octal, self.init_bits.octal_num(), self.is_link, &owner, &group, &self.init_owner, &self.init_group, self.recursive)
    }

    fn validation_errors(&self, cx: &App) -> Vec<String> {
        let mut errs = Vec::new();
        if !self.is_link && PermBits::from_octal(&self.octal_input.read(cx).value()).is_err() {
            errs.push("八进制权限格式不对，请输入 3-4 位 0-7 的数字（如 755、0755）。".to_string());
        }
        let owner = self.owner_input.read(cx).value().trim().to_string();
        let group = self.group_input.read(cx).value().trim().to_string();
        if !valid_account_name(&owner) {
            errs.push("用户名不合法或为空：仅限字母/数字/_ . - @ 或数字 UID，不能以 - 开头，不能含空格或冒号。".to_string());
        }
        if !valid_account_name(&group) {
            errs.push("用户组不合法或为空：仅限字母/数字/_ . - @ 或数字 GID，不能以 - 开头，不能含空格或冒号。".to_string());
        }
        errs
    }

    fn can_apply(&self, cx: &App) -> bool {
        !self.applying && self.validation_errors(cx).is_empty() && !self.current_plan(cx).is_empty()
    }

    fn try_apply(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.can_apply(cx) {
            return;
        }
        if self.recursive && !self.confirm_recursive {
            self.confirm_recursive = true;
            self.error = None;
            cx.notify();
            return;
        }
        self.start_apply(window, cx);
    }

    fn start_apply(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.can_apply(cx) {
            return;
        }
        let cmds: Vec<(PermStepKind, String)> = self.current_plan(cx).into_iter().map(|(k, _, cmd)| (k, cmd)).collect();
        self.applying = true;
        self.confirm_recursive = false;
        self.error = None;
        self.owner_open = false;
        self.group_open = false;
        cx.notify();

        let server = self.server.clone();
        let (tx, mut rx) = mpsc::unbounded::<Vec<StepOutcome>>();
        std::thread::Builder::new()
            .name("rf-ssh-chmod".into())
            .spawn(move || {
                let mut out = Vec::new();
                for (kind, cmd) in cmds {
                    match run_exec(&server, &cmd) {
                        Ok(o) => {
                            let ok = o.status == 0;
                            let detail = if ok {
                                String::new()
                            } else if o.stderr.trim().is_empty() {
                                format!("命令退出码 {}（服务器无 stderr 输出）", o.status)
                            } else {
                                o.stderr.trim().to_string()
                            };
                            out.push(StepOutcome { kind, cmd, ok, detail });
                            // If the first step was denied, running the next one would likely fail or leave a half-applied state.
                            if !ok {
                                break;
                            }
                        }
                        Err(e) => {
                            out.push(StepOutcome { kind, cmd, ok: false, detail: format!("SSH 执行失败：{e}") });
                            break;
                        }
                    }
                }
                let _ = tx.unbounded_send(out);
            })
            .ok();

        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(results) = rx.next().await {
                let _ = this.update_in(cx, |f, window, cx| f.on_apply_done(results, window, cx));
            }
        });
        self._tasks.push(task);
    }

    fn on_apply_done(&mut self, results: Vec<StepOutcome>, window: &mut Window, cx: &mut Context<Self>) {
        let all_ok = !results.is_empty() && results.iter().all(|r| r.ok);
        let any_ok = results.iter().any(|r| r.ok);
        if let Some(pane) = self.pane.upgrade() {
            pane.update(cx, |v, cx| {
                for r in &results {
                    v.say(C_TERM_PROMPT, format!("$ {}", r.cmd));
                    if r.ok {
                        v.say(C_TERM_DIM, "  [退出码 0] 执行成功");
                    } else {
                        v.say(C_TERM_ERR, &r.detail);
                    }
                }
                if all_ok {
                    v.say(C_TERM_PROMPT, format!("已更新「{}」的权限/属主。", self.file_name));
                } else {
                    v.say(C_TERM_ERR, format!("「{}」权限/属主修改未全部成功（详见上方输出）。", self.file_name));
                }
                if all_ok || any_ok {
                    v.refresh_files(window, cx);
                }
            });
        }

        if all_ok {
            crate::prompt::close(window, cx);
            return;
        }

        self.applying = false;
        self.confirm_recursive = false;
        let failed_titles: Vec<&str> = results
            .iter()
            .filter(|r| !r.ok)
            .map(|r| match r.kind { PermStepKind::Chmod => "权限修改（chmod）", PermStepKind::Chown => "属主修改（chown）" })
            .collect();
        let title = if any_ok {
            format!("部分成功：{} 失败（已刷新的列表反映服务器真实状态）", failed_titles.join("、"))
        } else {
            format!("{}失败，服务器未接受修改", failed_titles.join("、"))
        };
        let mut detail = results.iter().filter(|r| !r.ok).map(|r| r.detail.as_str()).collect::<Vec<_>>().join("\n");
        if detail.chars().count() > 900 {
            detail = format!("{}…\n（完整错误输出已打印到上方终端）", detail.chars().take(900).collect::<String>());
        }
        let low = detail.to_lowercase();
        let mut hint = String::new();
        if low.contains("operation not permitted") || low.contains("permission denied") {
            hint.push_str(&format!(
                "原因判断：当前 SSH 登录用户是「{}」。修改属主（chown）通常需要 root；修改权限（chmod）需是文件属主或 root。请换 root 会话重试。\n",
                self.server.user
            ));
        } else if low.contains("invalid user") || low.contains("invalid group") || low.contains("unknown user") {
            hint.push_str("原因判断：服务器上不存在你填写的用户名或用户组，请核对名称（也可直接填数字 UID/GID）。\n");
        }
        hint.push_str("你可以直接修改上方选项后再次点击「应用到服务器」，或点「重置」恢复初始值。");
        self.error = Some((title, detail, hint));
        cx.notify();
    }

    fn render_drop_list(&self, is_owner: bool, p: &Palette, cx: &mut Context<Self>) -> Stateful<Div> {
        let (id, items, cur_val): (&str, &[AccountItem], String) = if is_owner {
            ("perm-owner-dd", &self.users, self.owner_input.read(cx).value().to_string())
        } else {
            ("perm-group-dd", &self.groups, self.group_input.read(cx).value().to_string())
        };
        let q = cur_val.trim().to_lowercase();
        let filtered: Vec<&AccountItem> = items
            .iter()
            .filter(|u| q.is_empty() || u.name.to_lowercase().contains(&q) || u.id.to_string().contains(&q))
            .take(50)
            .collect();

        let mut list = v_flex().id(id).mt_1().max_h(px(152.)).overflow_y_scroll().border_1().border_color(p.border).rounded(theme::RADIUS_SM).bg(p.content_bg);
        if self.accounts_loading {
            list = list.child(div().px_2().py_1().text_xs().text_color(p.text_tertiary).child("正在从服务器读取账户列表…（也可直接输入）"));
        } else if self.accounts_err || items.is_empty() {
            list = list.child(div().px_2().py_1().text_xs().text_color(p.text_tertiary).child("未获取到账户列表，可直接在上方输入用户名 / 数字 ID"));
        } else {
            list = list.child(
                h_flex()
                    .id(if is_owner { "pick-restore-owner" } else { "pick-restore-group" })
                    .h(px(26.))
                    .px_2()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .hover(|s| s.bg(p.hover))
                    .child(div().text_xs().text_color(p.accent).child(format!("↩ 恢复初始值：{}", if is_owner { &self.init_owner } else { &self.init_group })))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if is_owner {
                            let v = this.init_owner.clone();
                            this.set_account_text(true, &v, window, cx);
                            this.dirty_owner = false;
                            this.owner_open = false;
                        } else {
                            let v = this.init_group.clone();
                            this.set_account_text(false, &v, window, cx);
                            this.dirty_group = false;
                            this.group_open = false;
                        }
                        this.error = None;
                        cx.notify();
                    })),
            );
            for (idx, item) in filtered.iter().enumerate() {
                let name = item.name.clone();
                let selected = cur_val.trim() == name;
                list = list.child(
                    h_flex()
                        .id((if is_owner { "dd-user" } else { "dd-group" }, idx))
                        .h(px(26.))
                        .px_2()
                        .flex_shrink_0()
                        .items_center()
                        .justify_between()
                        .cursor_pointer()
                        .bg(if selected { p.selection } else { p.content_bg })
                        .hover(|s| s.bg(p.hover))
                        .child(div().text_xs().font_family("Cascadia Mono").text_color(p.text).child(name.clone()))
                        .child(div().text_xs().text_color(p.text_tertiary).child(if name == self.server.user { format!("{} · 登录用户", item.id) } else { format!("ID {}", item.id) }))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.set_account_text(is_owner, &name, window, cx);
                            if is_owner {
                                this.dirty_owner = true;
                                this.owner_open = false;
                            } else {
                                this.dirty_group = true;
                                this.group_open = false;
                            }
                            this.confirm_recursive = false;
                            this.error = None;
                            cx.notify();
                        })),
                );
            }
        }
        list
    }

    fn render_permissions_card(&self, p: &Palette, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let b = self.bits;
        let octal_val = self.octal_input.read(cx).value().to_string();
        let octal_ok = self.is_link || PermBits::from_octal(&octal_val).is_ok();

        // Header row with live symbolic & numeric badges
        let hdr = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child("权限（chmod）"))
                    .when(b != self.init_bits, |d| d.child(div().text_xs().text_color(p.accent).child("已修改"))),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_1p5()
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded(px(4.))
                            .bg(p.selection)
                            .font_family("Cascadia Mono")
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.accent)
                            .child(b.to_ls_mode(self.type_char)),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded(px(4.))
                            .bg(p.hover)
                            .font_family("Cascadia Mono")
                            .text_xs()
                            .text_color(p.text)
                            .child(b.octal_str()),
                    ),
            );
        let mut card = v_flex()
            .w_full()
            .p_3()
            .gap_2()
            .rounded(theme::RADIUS_SM)
            .border_1()
            .border_color(if self.focus == PermFocus::Perm { p.accent } else { p.border })
            .bg(p.content_bg);
        if self.is_link {
            return card
                .child(hdr)
                .child(div().text_xs().text_color(p.text_secondary).child("符号链接（symlink）在 Linux 下的权限由目标文件决定（chmod 会作用于目标），这里只读；如需修改链接自身的属主，请在下方设置（自动带 -h）。"));
        }

        let mut matrix = v_flex().flex_1().min_w_0().gap_1();
        matrix = matrix.child(
            h_flex()
                .items_center()
                .child(div().w(px(88.)).text_xs().text_color(p.text_tertiary).child("角色"))
                .child(div().w(px(62.)).text_xs().text_color(p.text_secondary).child("读 r (4)"))
                .child(div().w(px(62.)).text_xs().text_color(p.text_secondary).child("写 w (2)"))
                .child(div().w(px(62.)).text_xs().text_color(p.text_secondary).child("执行 x")),
        );
        let rows_def = [("所有者", 0), ("所属组", 3), ("其他用户", 6)];
        for (ri, (label, base)) in rows_def.iter().enumerate() {
            let mut r_el = h_flex().items_center().child(div().w(px(88.)).text_xs().font_weight(FontWeight::MEDIUM).child(label.to_string()));
            for c in 0..3 {
                let bit_idx = base + c;
                let on = [b.u_r, b.u_w, b.u_x, b.g_r, b.g_w, b.g_x, b.o_r, b.o_w, b.o_x][bit_idx];
                r_el = r_el.child(perm_chk(("perm-cell", bit_idx), "", on, !self.applying, p, move |this, w, cx| this.toggle_bit(bit_idx, w, cx), cx).w(px(62.)).justify_center());
            }
            let _ = ri;
            matrix = matrix.child(r_el);
        }

        let cur_oct4 = PermBits::from_octal(&octal_val).map(|x| x.octal_str()).unwrap_or_default();
        let presets = [("0755", "755 常用"), ("0644", "644 文件"), ("0700", "700 私有"), ("0600", "600 私钥"), ("1777", "1777 共享"), ("0777", "777 慎用")];
        let mut preset_grid = div().w_full().mt_1().flex().flex_wrap().gap_1();
        for (po, plabel) in presets {
            let active = cur_oct4 == po;
            let risk = po == "0777";
            preset_grid = preset_grid.child(
                div()
                    .id(SharedString::from(format!("preset-{po}")))
                    .h(px(23.))
                    .px_1p5()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(4.))
                    .border_1()
                    .border_color(if active { p.accent } else { p.border })
                    .bg(if active { p.accent } else { p.content_bg })
                    .text_xs()
                    .text_color(if active { p.accent_text } else if risk { rgb(0xd97706).into() } else { p.text })
                    .cursor_pointer()
                    .hover(|s| s.border_color(p.accent))
                    .child(plabel.to_string())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.apply_preset(po, window, cx);
                        cx.notify();
                    })),
            );
        }

        let oct_col = v_flex()
            .w(px(182.))
            .flex_shrink_0()
            .pl_2()
            .border_l_1()
            .border_color(p.divider)
            .gap_1()
            .child(div().text_xs().text_color(p.text_secondary).child("八进制权限（3-4 位）"))
            .child(crate::prompt::text_box(&self.octal_input, false, None, if octal_ok { p.accent } else { p.danger }, p))
            .child(if octal_ok { div().text_xs().text_color(p.text_tertiary).child("与左侧勾选实时同步") } else { div().text_xs().text_color(p.danger).child("格式错误：0-7 数字") })
            .child(preset_grid);

        card = card.child(h_flex().w_full().items_start().gap_3().child(matrix).child(oct_col));

        // Special bits row
        let mut sp_row = h_flex().w_full().items_center().gap_2().flex_wrap().mt_1().child(div().text_xs().text_color(p.text_secondary).mr_1().child("特殊权限"));
        for (idx, label, on) in [(9usize, "SUID (4)", b.suid), (10, "SGID (2)", b.sgid), (11, "Sticky (1)", b.sticky)] {
            sp_row = sp_row.child(perm_chk(("perm-sp", idx), label, on, !self.applying, p, move |this, w, cx| this.toggle_bit(idx, w, cx), cx));
        }
        card = card.child(sp_row);

        let is777 = PermBits::from_octal(&octal_val).map(|x| x.octal_num() == 0o777).unwrap_or(false);
        card = card.child(div().text_xs().text_color(p.text_secondary).child(describe_perms_zh(b, self.is_dir)));
        if is777 {
            let amber: Hsla = rgb(0xd97706).into();
            card = card.child(div().p_2().rounded(px(5.)).bg(amber.opacity(0.1)).text_xs().text_color(amber).child("提醒：0777 允许任何人读写执行，生产环境慎用（如仅为临时测试，改完建议恢复 755/644）。"));
        }
        let _ = window;
        card
    }

    fn render_owner_field(&self, is_owner: bool, p: &Palette, cx: &mut Context<Self>) -> Div {
        let input = if is_owner { &self.owner_input } else { &self.group_input };
        let val = input.read(cx).value().to_string();
        let invalid = !val.trim().is_empty() && !valid_account_name(&val);
        let open = if is_owner { self.owner_open } else { self.group_open };
        let toggle_id = if is_owner { "owner-dd-toggle" } else { "group-dd-toggle" };
        let suffix = div()
            .id(toggle_id)
            .w(px(24.))
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .text_color(p.text_secondary)
            .hover(|s| s.text_color(p.accent))
            .child(if open { "▴" } else { "▾" })
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.applying {
                    return;
                }
                if is_owner {
                    this.owner_open = !this.owner_open;
                    this.group_open = false;
                } else {
                    this.group_open = !this.group_open;
                    this.owner_open = false;
                }
                cx.notify();
            }))
            .into_any_element();
        let mut col = v_flex()
            .flex_1()
            .min_w_0()
            .gap_1()
            .child(div().text_xs().text_color(p.text_secondary).child(if is_owner { "用户（Owner）" } else { "用户组（Group）" }))
            .child(crate::prompt::text_box(input, false, Some(suffix), if invalid { p.danger } else { p.border }, p));
        if open {
            col = col.child(self.render_drop_list(is_owner, p, cx));
        }
        col
    }
}

impl Render for PermForm {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let plan = self.current_plan(cx);
        let errs = self.validation_errors(cx);

        let mut root = v_flex().w_full().gap_3();

        // 权限卡
        root = root.child(self.render_permissions_card(&p, window, cx));

        // 属主卡
        let owner_dirty = self.owner_input.read(cx).value().trim() != self.init_owner || self.group_input.read(cx).value().trim() != self.init_group;
        let owner_title = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child("属主与归属（chown）"))
                    .when(owner_dirty, |d| d.child(div().text_xs().text_color(p.accent).child("属主将变更"))),
            )
            .child(
                div()
                    .id("owner-use-login")
                    .cursor_pointer()
                    .text_xs()
                    .text_color(p.accent)
                    .hover(|s| s.underline())
                    .child(format!("设为当前登录用户（{}）", self.server.user))
                    .on_click(cx.listener(|this, _, window, cx| {
                        if this.applying {
                            return;
                        }
                        let u = this.server.user.clone();
                        this.set_account_text(true, &u, window, cx);
                        this.set_account_text(false, &u.clone(), window, cx);
                        this.dirty_owner = true;
                        this.dirty_group = true;
                        this.owner_open = false;
                        this.group_open = false;
                        this.confirm_recursive = false;
                        this.error = None;
                        cx.notify();
                    })),
            );
        let mut owner_card = v_flex()
            .w_full()
            .p_3()
            .gap_2()
            .rounded(theme::RADIUS_SM)
            .border_1()
            .border_color(if self.focus == PermFocus::Owner { p.accent } else { p.border })
            .bg(p.content_bg)
            .child(owner_title)
            .child(h_flex().w_full().items_start().gap_3().child(self.render_owner_field(true, &p, cx)).child(self.render_owner_field(false, &p, cx)));

        if self.accounts_err && !self.accounts_loading {
            owner_card = owner_card.child(div().text_xs().text_color(p.text_tertiary).child("提示：未能自动读取服务器账户列表（不影响手动输入名称或数字 UID/GID）。"));
        }
        if !errs.iter().any(|e| e.starts_with("用户名") || e.starts_with("用户组")) && !self.validation_errors(cx).iter().any(|e| e.starts_with("用户名") || e.starts_with("用户组")) {
            owner_card = owner_card.child(
                div()
                    .text_xs()
                    .text_color(p.text_tertiary)
                    .child(format!("初始属主：{}:{} · 只下发发生变化的项，未改的一侧保持原值。", self.init_owner, self.init_group)),
            );
        }
        for e in errs.iter().filter(|e| e.starts_with("用户名") || e.starts_with("用户组")) {
            owner_card = owner_card.child(div().text_xs().text_color(p.danger).child(e.clone()));
        }
        root = root.child(owner_card);

        // 递归区（仅目录显示）
        if self.is_dir {
            let amber: Hsla = rgb(0xd97706).into();
            let mut rec = v_flex()
                .w_full()
                .p_2p5()
                .rounded(theme::RADIUS_SM)
                .border_1()
                .border_color(p.border)
                .bg(p.sidebar_bg)
                .gap_1()
                .child(perm_chk("perm-recursive", "递归应用到所有子目录和文件（-R）", self.recursive, !self.applying, &p, |this, _, _| {
                    this.recursive = !this.recursive;
                    this.confirm_recursive = false;
                    this.error = None;
                }, cx));
            if self.recursive {
                rec = rec.child(div().p_1p5().rounded(px(4.)).bg(amber.opacity(0.1)).text_xs().text_color(amber).child(format!("递归将批量修改 {} 下全部文件与子目录，应用前需二次确认。", self.path)));
            }
            root = root.child(rec);
        }

        // 命令预览
        let pv_lines: AnyElement = if plan.is_empty() {
            div().text_xs().text_color(rgb(C_TERM_DIM)).child(if !self.is_link && octal_invalid(&self.octal_input.read(cx).value()) { "（权限输入格式有误，修正后显示命令）" } else { "（尚未修改任何项；变更后这里会列出将自动下发的命令）" }).into_any_element()
        } else {
            v_flex()
                .gap_1()
                .children(plan.iter().map(|(_, _, cmd)| {
                    h_flex().items_start().gap_2().child(div().text_xs().text_color(rgb(C_TERM_PROMPT)).child("$")).child(div().flex_1().min_w_0().text_xs().font_family("Cascadia Mono").text_color(rgb(C_TERM_TEXT)).child(cmd.clone()))
                }))
                .into_any_element()
        };
        root = root.child(
            v_flex()
                .w_full()
                .gap_1()
                .child(div().text_xs().text_color(p.text_tertiary).child("将自动执行的 SSH 命令预览（只读，程序自动下发，无需手动敲命令）"))
                .child(div().w_full().p_2p5().rounded(theme::RADIUS_SM).bg(rgb(C_TERM_BG)).child(pv_lines)),
        );

        // 错误回显
        if let Some((title, detail, hint)) = &self.error {
            let mut box_el = v_flex().w_full().p_2p5().gap_1().rounded(theme::RADIUS_SM).border_1().border_color(p.danger).bg(p.danger.opacity(0.08)).child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.danger).child(title.clone()));
            for line in detail.lines() {
                box_el = box_el.child(div().text_xs().font_family("Cascadia Mono").text_color(p.text).child(line.to_string()));
            }
            for hint_line in hint.lines() {
                box_el = box_el.child(div().text_xs().text_color(p.text_secondary).child(hint_line.to_string()));
            }
            root = root.child(box_el);
        }

        // 二次确认条（在弹窗内完成，不叠第二个 prompt）
        if self.confirm_recursive && !self.applying {
            let amber: Hsla = rgb(0xd97706).into();
            root = root.child(
                v_flex()
                    .w_full()
                    .p_2p5()
                    .gap_2()
                    .rounded(theme::RADIUS_SM)
                    .border_1()
                    .border_color(amber)
                    .bg(amber.opacity(0.08))
                    .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child(format!("请确认：对目录 {} 及其全部子内容递归执行上面列出的命令？", self.path)))
                    .child(div().text_xs().text_color(p.text_secondary).child("递归修改系统目录权限可能导致服务异常，且没有一键撤销。"))
                    .child(
                        h_flex()
                            .w_full()
                            .justify_end()
                            .gap_2()
                            .child(perm_btn("rec-cancel", "返回修改", false, true, &p, |this, _, cx| {
                                this.confirm_recursive = false;
                                cx.notify();
                            }, cx))
                            .child(perm_btn("rec-ok", "我已了解，确认递归执行", true, true, &p, |this, window, cx| this.start_apply(window, cx), cx)),
                    ),
            );
        }

        // 底部操作行（重置 + 状态 + 应用到服务器）
        let can_go = self.can_apply(cx);
        let status_text = if self.applying {
            "正在通过 SSH 后台线程执行命令，请稍候…".to_string()
        } else if !plan.is_empty() {
            format!("将执行 {} 条命令（未改动的项自动跳过）", plan.len())
        } else {
            "未做修改".to_string()
        };
        let action_row = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .pt_1()
            .child(div().text_xs().text_color(if !plan.is_empty() && !self.applying { p.accent } else { p.text_tertiary }).child(status_text))
            .child(
                h_flex()
                    .gap_2()
                    .child(perm_btn("perm-reset", "重置", false, !self.applying, &p, |this, window, cx| this.reset_form(window, cx), cx))
                    .child(perm_btn("perm-apply", if self.applying { "正在应用…" } else if self.recursive && !self.confirm_recursive { "应用到服务器…" } else { "应用到服务器" }, true, can_go && !self.confirm_recursive, &p, |this, window, cx| this.try_apply(window, cx), cx)),
            );
        root = root.child(action_row);

        let _ = errs;
        root
    }
}

fn octal_invalid(s: &str) -> bool {
    parse_octal_u16(s).is_none()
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
    group: String,
    is_symlink: bool,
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
        // ls prints symlinks as "link -> target"; strip the arrow part so the name matches the SFTP entry
        let raw_name = it[7..].join(" ");
        let name = if mode.starts_with('l') { raw_name.split(" -> ").next().unwrap_or("").to_string() } else { raw_name };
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
            let (perms, owner_full) = meta.get(e.name.as_ref()).map(|(m, o, _, _, _)| (m.clone(), o.clone())).unwrap_or_else(|| {
                (if is_dir { "drwxr-xr-x" } else { "-rw-r--r--" }.to_string(), format!("{}/{}", server.user, server.user))
            });
            let (owner, group) = owner_full.rsplit_once('/').map(|(u, g)| (u.to_string(), g.to_string())).unwrap_or((owner_full, server.user.clone()));
            let is_symlink = perms.starts_with('l');
            FsRow {
                name: e.name.to_string(),
                is_dir: is_dir && !is_symlink,
                size: if is_dir { 0 } else { e.size },
                modified_ms: e.modified_ms,
                perms,
                owner,
                group,
                is_symlink,
            }
        })
        .collect();
    rows.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(rows)
}

// ---------------------------------------------------------------------------------------------
// 可视化权限（chmod）与属主（chown）：纯解析与命令拼装，不依赖 GPUI，便于单元测试
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PermBits {
    u_r: bool,
    u_w: bool,
    u_x: bool,
    g_r: bool,
    g_w: bool,
    g_x: bool,
    o_r: bool,
    o_w: bool,
    o_x: bool,
    suid: bool,
    sgid: bool,
    sticky: bool,
}

fn parse_octal_u16(s: &str) -> Option<u16> {
    let t = s.trim();
    if !(t.len() == 3 || t.len() == 4) || !t.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u16::from_str_radix(t, 8).ok()
}

impl PermBits {
    /// 解析 ls/stat 的 10 位权限串（如 drwxr-xr-x、-rwsr-xr-t），兼容 s/S 与 t/T 特殊位。
    fn from_ls_mode(mode10: &str) -> Option<Self> {
        let c: Vec<char> = mode10.trim().chars().collect();
        if c.len() != 10 {
            return None;
        }
        Some(Self {
            u_r: c[1] == 'r',
            u_w: c[2] == 'w',
            u_x: c[3] == 'x' || c[3] == 's',
            g_r: c[4] == 'r',
            g_w: c[5] == 'w',
            g_x: c[6] == 'x' || c[6] == 's',
            o_r: c[7] == 'r',
            o_w: c[8] == 'w',
            o_x: c[9] == 'x' || c[9] == 't',
            suid: c[3] == 's' || c[3] == 'S',
            sgid: c[6] == 's' || c[6] == 'S',
            sticky: c[9] == 't' || c[9] == 'T',
        })
    }

    /// 接受 3 位（755）或 4 位（0755/4755）八进制输入。
    fn from_octal(s: &str) -> Result<Self, String> {
        let n = parse_octal_u16(s).ok_or_else(|| "需为 3-4 位八进制数字（0-7）".to_string())?;
        let d_u = ((n >> 6) & 7) as u8;
        let d_g = ((n >> 3) & 7) as u8;
        let d_o = (n & 7) as u8;
        let sp = (n >> 9) as u8;
        Ok(Self {
            u_r: d_u & 4 != 0, u_w: d_u & 2 != 0, u_x: d_u & 1 != 0,
            g_r: d_g & 4 != 0, g_w: d_g & 2 != 0, g_x: d_g & 1 != 0,
            o_r: d_o & 4 != 0, o_w: d_o & 2 != 0, o_x: d_o & 1 != 0,
            suid: sp & 4 != 0, sgid: sp & 2 != 0, sticky: sp & 1 != 0,
        })
    }

    fn octal_num(self) -> u16 {
        let d = |r: bool, w: bool, x: bool| ((r as u16) * 4) | ((w as u16) * 2) | (x as u16);
        ((self.suid as u16) * 4 | (self.sgid as u16) * 2 | (self.sticky as u16)) << 9
            | (d(self.u_r, self.u_w, self.u_x) << 6)
            | (d(self.g_r, self.g_w, self.g_x) << 3)
            | d(self.o_r, self.o_w, self.o_x)
    }

    fn octal_str(self) -> String {
        format!("{:04o}", self.octal_num())
    }

    fn to_ls_mode(self, type_char: char) -> String {
        let ux = if self.u_x { if self.suid { 's' } else { 'x' } } else if self.suid { 'S' } else { '-' };
        let gx = if self.g_x { if self.sgid { 's' } else { 'x' } } else if self.sgid { 'S' } else { '-' };
        let ox = if self.o_x { if self.sticky { 't' } else { 'x' } } else if self.sticky { 'T' } else { '-' };
        format!(
            "{type_char}{}{}{ux}{}{}{gx}{}{}{ox}",
            if self.u_r { 'r' } else { '-' },
            if self.u_w { 'w' } else { '-' },
            if self.g_r { 'r' } else { '-' },
            if self.g_w { 'w' } else { '-' },
            if self.o_r { 'r' } else { '-' },
            if self.o_w { 'w' } else { '-' },
        )
    }
}

fn describe_perms_zh(bits: PermBits, is_dir: bool) -> String {
    let x_word = if is_dir { "进入" } else { "执行" };
    let desc = |r: bool, w: bool, x: bool| {
        let mut v = Vec::new();
        if r { v.push("读"); }
        if w { v.push("写"); }
        if x { v.push(x_word); }
        if v.is_empty() { "无权限".to_string() } else { format!("可{}", v.join("/")) }
    };
    let mut extra = String::new();
    if bits.suid { extra.push_str(" 已开启 SUID（运行程序时以文件属主身份执行）。"); }
    if bits.sgid { extra.push_str(" 已开启 SGID（目录内新建文件继承所属组）。"); }
    if bits.sticky { extra.push_str(" 已开启 Sticky 粘滞位（目录内仅文件属主可删除自己的文件）。"); }
    format!(
        "所有者：{}；所属组：{}；其他用户：{}。{}",
        desc(bits.u_r, bits.u_w, bits.u_x),
        desc(bits.g_r, bits.g_w, bits.g_x),
        desc(bits.o_r, bits.o_w, bits.o_x),
        extra
    )
}

/// 账户名或数字 UID/GID 白名单：拒绝冒号、空格、引号和 shell 元字符，且不允许以 '-' 开头。
fn valid_account_name(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 32 || t.starts_with('-') {
        return false;
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let mut it = t.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphanumeric() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '@'))
}

fn build_chmod_cmd(path: &str, octal: u16, recursive: bool) -> String {
    let flag = if recursive { "-R " } else { "" };
    format!("chmod {flag}{octal:04o} -- {}", shell_quote(path))
}

fn build_chown_cmd(path: &str, owner: &str, group: &str, owner_changed: bool, group_changed: bool, recursive: bool, is_symlink: bool) -> Option<String> {
    if !owner_changed && !group_changed {
        return None;
    }
    // Always pass both user and group as one single-quoted token (works on GNU and BusyBox alike); -h keeps symlink targets untouched.
    let target = shell_quote(&format!("{}:{}", owner.trim(), group.trim()));
    let mut flags = String::new();
    if is_symlink {
        flags.push_str("-h ");
    }
    if recursive {
        flags.push_str("-R ");
    }
    Some(format!("chown {flags}{target} -- {}", shell_quote(path)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PermStepKind {
    Chmod,
    Chown,
}

/// 仅对发生变化的项生成命令；返回 (步骤类型, 中文简短描述, 完整 shell 命令)。
#[allow(clippy::too_many_arguments)]
fn build_apply_commands(
    path: &str,
    new_octal: u16,
    init_octal: u16,
    is_link: bool,
    owner_cur: &str,
    group_cur: &str,
    init_owner: &str,
    init_group: &str,
    recursive: bool,
) -> Vec<(PermStepKind, String, String)> {
    let mut out = Vec::new();
    if !is_link && new_octal != init_octal {
        out.push((PermStepKind::Chmod, format!("权限 {new_octal:04o}"), build_chmod_cmd(path, new_octal, recursive)));
    }
    let oc = owner_cur.trim() != init_owner;
    let gc = group_cur.trim() != init_group;
    if let Some(cmd) = build_chown_cmd(path, owner_cur, group_cur, oc, gc, recursive, is_link) {
        let label = format!("属主 {}:{}", owner_cur.trim(), group_cur.trim());
        out.push((PermStepKind::Chown, label, cmd));
    }
    out
}

struct StepOutcome {
    kind: PermStepKind,
    cmd: String,
    ok: bool,
    detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PermFocus {
    All,
    Perm,
    Owner,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AccountItem {
    name: String,
    id: u32,
}

struct PermContext {
    bits: PermBits,
    owner: String,
    group: String,
    users: Vec<AccountItem>,
    groups: Vec<AccountItem>,
}

fn perm_section<'a>(norm_text: &'a str, tag: &str) -> Vec<&'a str> {
    let marker = format!("{tag}\n");
    let Some(start) = norm_text.find(&marker).map(|i| i + marker.len()) else { return Vec::new() };
    let rest = &norm_text[start..];
    let end = rest.find("\n__P_").map(|i| i + 1).unwrap_or(rest.len());
    rest[..end].lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect()
}

/// 一次性拉取精确 stat（避免 ls 解析文件名/链接偏差）与服务器用户、用户组列表。
fn perm_meta_script(path: &str) -> String {
    format!(
        "printf '__P_STAT__\\n'\nstat -c '%A|%U|%G' -- {} 2>/dev/null\nprintf '__P_PASSWD__\\n'\n(getent passwd 2>/dev/null || cat /etc/passwd 2>/dev/null) | cut -d: -f1,3\nprintf '__P_GROUP__\\n'\n(getent group 2>/dev/null || cat /etc/group 2>/dev/null) | cut -d: -f1,3\n",
        shell_quote(path)
    )
}

fn parse_perm_context(text: &str) -> Option<PermContext> {
    let norm = text.replace("\r\n", "\n");
    let stat_first = perm_section(&norm, "__P_STAT__").into_iter().next()?;
    let (mode_s, rest) = stat_first.split_once('|')?;
    let (owner, group) = rest.split_once('|')?;
    let bits = PermBits::from_ls_mode(mode_s)?;

    let mut users: Vec<AccountItem> = Vec::new();
    for l in perm_section(&norm, "__P_PASSWD__") {
        if let Some((n, id_s)) = l.split_once(':') {
            let n = n.trim();
            if let Ok(id) = id_s.trim().parse::<u32>() && !n.is_empty() && !users.iter().any(|u| u.name == n) {
                users.push(AccountItem { name: n.to_string(), id });
            }
        }
    }
    users.sort_by_key(|u| (u.name != "root", u.id));

    let mut groups: Vec<AccountItem> = Vec::new();
    for l in perm_section(&norm, "__P_GROUP__") {
        if let Some((n, id_s)) = l.split_once(':') {
            let n = n.trim();
            if let Ok(id) = id_s.trim().parse::<u32>() && !n.is_empty() && !groups.iter().any(|g| g.name == n) {
                groups.push(AccountItem { name: n.to_string(), id });
            }
        }
    }
    groups.sort_by_key(|g| (g.name != "root", g.id));

    Some(PermContext { bits, owner: owner.trim().to_string(), group: group.trim().to_string(), users, groups })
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
    bottom_tab: BottomTab,
    adv: AdvState,
    qc: ssh_quick::QuickState,
    remote_dir: String,
    entries: Vec<FsRow>,
    sel_file: Option<usize>,
    fs_busy: bool,
    fs_status: String,
    fs_drop_over: bool,
    tree_children: HashMap<String, Vec<(String, String)>>,
    tree_expanded: HashSet<String>,
    tree_loading: HashSet<String>,
    tree_w: f32,
    fav_open: bool,
    pending_select_name: Option<String>,
    fav_is_dir: HashMap<String, bool>,
    fav_kinds_probing: bool,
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
            bottom_tab: BottomTab::Files,
            adv: AdvState::new(window, cx),
            qc: ssh_quick::QuickState::new(window, cx),
            remote_dir: initial_dir.unwrap_or_else(|| "~".to_string()),
            entries: Vec::new(),
            sel_file: None,
            fs_busy: false,
            fs_status: String::new(),
            fs_drop_over: false,
            tree_children: HashMap::new(),
            tree_expanded: HashSet::new(),
            tree_loading: HashSet::new(),
            tree_w: 210.0,
            fav_open: true,
            pending_select_name: None,
            fav_is_dir: HashMap::new(),
            fav_kinds_probing: false,
            left_w: 212.0,
            bottom_h: 320.0,
            term_sel: None,
            sel_dragging: false,
            alive,
            _subs: subs,
            _tasks: Vec::new(),
        };
        me.metrics.ip = me.server.host.clone();
        me.qc_init_param_inputs(window, cx);
        let home0 = me.home_dir_hint();
        me.tree_expanded.insert(home0.clone());
        me.tree_expanded.insert("/".to_string());
        let init_dir = canonical_dir_str(&me.remote_dir.clone(), &home0);
        me.tree_reveal_path(&init_dir, window, cx);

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
        me.adv_init();
        me._subs.push(ssh_adv_views::install_adv_keystroke(cx.entity().downgrade(), window, cx));

        let task = cx.spawn_in(window, async move |this, cx| {
            while let Some(m) = m_rx.next().await {
                let ok = this
                    .update_in(cx, |v, window, cx| {
                        v.apply_metrics(m);
                        v.adv_on_metrics_tick(window, cx);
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
        self.record_history_cmd_adv(&cmd);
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
                                if rc != 0 {
                                    v.pending_select_name = None;
                                }
                                if changed || v.pending_select_name.is_some() {
                                    v.load_dir(nc, window, cx);
                                }
                            } else if rc != 0 {
                                v.pending_select_name = None;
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
        self.record_history_path_adv(&dir);
        self.remote_dir = dir.clone();
        let home_hint = self.home_dir_hint();
        let norm_dir = canonical_dir_str(&dir, &home_hint);
        self.tree_reveal_path(&norm_dir, window, cx);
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
                            let subdirs: Vec<(String, String)> = rows
                                .iter()
                                .filter(|r| r.is_dir)
                                .map(|r| {
                                    let full = join_remote(&norm_dir, &r.name);
                                    (r.name.clone(), full)
                                })
                                .collect();
                            v.tree_children.insert(norm_dir.clone(), subdirs);
                            v.entries = rows;
                            v.fs_status = String::new();
                            if let Some(want) = v.pending_select_name.take() {
                                if let Some(idx) = v.entries.iter().position(|r| !r.is_dir && r.name == want) {
                                    v.sel_file = Some(idx);
                                } else {
                                    v.fs_status = format!("未找到目标文件：{want}");
                                }
                            }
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

    /// 异步拉取某个目录的直接子文件夹（仅走 SFTP 列表，排除符号链接避免目录树成环）。
    fn tree_load_children(&mut self, path: &str, force: bool, window: &mut Window, cx: &mut Context<Self>) {
        let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
        if self.tree_loading.contains(&path) || (!force && self.tree_children.contains_key(&path)) {
            return;
        }
        self.tree_loading.insert(path.clone());
        cx.notify();
        let server = self.server.clone();
        let dir_bg = path.clone();
        let (tx, mut rx) = mpsc::unbounded::<std::io::Result<Vec<(String, String)>>>();
        std::thread::Builder::new()
            .name("rf-ssh-tree".into())
            .spawn(move || {
                prime_password(&server);
                let _ = tx.unbounded_send(fetch_tree_subdirs(&server, &dir_bg));
            })
            .ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(res) = rx.next().await {
                let _ = this.update_in(cx, |v, _, cx| {
                    v.tree_loading.remove(&path);
                    if let Ok(rows) = res {
                        v.tree_children.insert(path.clone(), rows);
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    /// 展开目标目录及其所有祖先节点，确保左侧树中能看到当前目录所在链路。
    fn tree_reveal_path(&mut self, path: &str, window: &mut Window, cx: &mut Context<Self>) {
        for anc in tree_ancestors(path) {
            self.tree_expanded.insert(anc.clone());
            self.tree_load_children(&anc, false, window, cx);
        }
        cx.notify();
    }

    fn tree_toggle_node(&mut self, path: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.tree_expanded.contains(path) {
            self.tree_expanded.remove(path);
        } else {
            self.tree_expanded.insert(path.to_string());
            self.tree_load_children(path, false, window, cx);
        }
        cx.notify();
    }

    fn tree_open_node(&mut self, path: &str, window: &mut Window, cx: &mut Context<Self>) {
        if !self.tree_expanded.contains(path) {
            self.tree_expanded.insert(path.to_string());
            self.tree_load_children(path, false, window, cx);
        }
        self.jump_to(path, window, cx);
    }

    fn fav_norm(&self, path: &str) -> String {
        fav_clean_path(path, &self.home_dir_hint())
    }

    fn toggle_favorite_kind(&mut self, path: &str, is_dir: bool, cx: &mut Context<Self>) {
        let norm = self.fav_norm(path);
        let key = fav_server_key(&self.server);
        let added = {
            let mut guard = fav_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
            let added = fav_toggle_in_map(&mut guard, &key, &norm);
            fav_persist_locked(&guard);
            added
        };
        if added {
            self.fav_is_dir.insert(norm, is_dir);
        } else {
            self.fav_is_dir.remove(&norm);
        }
        cx.notify();
    }

    fn toggle_favorite_path(&mut self, path: &str, cx: &mut Context<Self>) {
        self.toggle_favorite_kind(path, true, cx);
    }

    fn add_favorite_path(&mut self, path: &str, cx: &mut Context<Self>) {
        let norm = self.fav_norm(path);
        let key = fav_server_key(&self.server);
        {
            let mut guard = fav_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
            fav_add_in_map(&mut guard, &key, &norm);
            fav_persist_locked(&guard);
        }
        self.fav_is_dir.insert(norm, true);
        cx.notify();
    }

    /// 点击树内虚拟收藏夹的子项：目录直接 cd；文件 cd 到其父目录并在列表加载后选中该文件。
    fn open_favorite_item(&mut self, path: &str, is_dir: bool, window: &mut Window, cx: &mut Context<Self>) {
        let norm = self.fav_norm(path);
        let (cmd, sel) = fav_cd_plan(&norm, is_dir, &self.cwd);
        self.pending_select_name = sel;
        self.submit_command(cmd, window, cx);
    }

    /// 对从磁盘恢复、尚未判别类型的收藏路径，一次后台命令批量探测是否目录（老数据兼容）。
    fn ensure_fav_kinds(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.fav_kinds_probing {
            return;
        }
        let missing: Vec<String> = self.current_favorites().into_iter().filter(|p| !self.fav_is_dir.contains_key(p)).collect();
        if missing.is_empty() {
            return;
        }
        self.fav_kinds_probing = true;
        let script = fav_kinds_script(&missing);
        let server = self.server.clone();
        let (tx, mut rx) = mpsc::unbounded::<String>();
        std::thread::Builder::new()
            .name("rf-ssh-fav-kinds".into())
            .spawn(move || {
                let out = run_exec(&server, &script).map(|o| o.stdout).unwrap_or_default();
                let _ = tx.unbounded_send(out);
            })
            .ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(out) = rx.next().await {
                let _ = this.update_in(cx, |v, _, cx| {
                    v.fav_kinds_probing = false;
                    let flags = parse_fav_dir_flags(&out, missing.len());
                    for (p, f) in missing.iter().zip(flags) {
                        if let Some(is_d) = f {
                            v.fav_is_dir.entry(p.clone()).or_insert(is_d);
                        }
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    fn current_favorites(&self) -> Vec<String> {
        let key = fav_server_key(&self.server);
        let guard = fav_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&key).cloned().unwrap_or_default()
    }

    fn fav_context_menu(&mut self, path: &str, is_dir: bool, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity().downgrade();
        let mut items = Vec::new();
        let me_open = me.clone();
        let p_open = path.to_string();
        items.push(crate::fluent_menu::Item::action(if is_dir { "cd 到此目录" } else { "进入所在目录并选中该文件" }, crate::fluent_menu::MenuIcon::Lucide(L::FolderOpen), move |window, cx| {
            let _ = me_open.update(cx, |v, cx| v.open_favorite_item(&p_open, is_dir, window, cx));
        }));
        let me_del = me;
        let p_del = path.to_string();
        items.push(crate::fluent_menu::Item::action("取消收藏", crate::fluent_menu::MenuIcon::Lucide(L::Star), move |_, cx| {
            let _ = me_del.update(cx, |v, cx| v.toggle_favorite_kind(&p_del, is_dir, cx));
        }));
        crate::fluent_menu::show(crate::fluent_menu::Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    fn fav_root_context_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity().downgrade();
        let mut items = Vec::new();
        let me_add = me.clone();
        let cur = self.fav_norm(&self.remote_dir);
        items.push(crate::fluent_menu::Item::action("收藏当前所在目录", crate::fluent_menu::MenuIcon::Lucide(L::Star), move |_, cx| {
            let _ = me_add.update(cx, |v, cx| v.add_favorite_path(&cur, cx));
        }));
        items.push(crate::fluent_menu::Item::action("清空本服务器收藏夹", crate::fluent_menu::MenuIcon::Lucide(L::Trash), move |_, cx| {
            let _ = me.update(cx, |v, cx| {
                let key = fav_server_key(&v.server);
                let old = {
                    let mut guard = fav_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
                    let old = guard.remove(&key).unwrap_or_default();
                    fav_persist_locked(&guard);
                    old
                };
                for p in old {
                    v.fav_is_dir.remove(&p);
                }
                cx.notify();
            });
        }));
        crate::fluent_menu::show(crate::fluent_menu::Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    fn tree_context_menu(&mut self, path: &str, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity().downgrade();
        let mut items = Vec::new();
        let is_fav = {
            let favs = self.current_favorites();
            favs.iter().any(|p| p == path)
        };
        let me_fav = me.clone();
        let p_fav = path.to_string();
        items.push(crate::fluent_menu::Item::action(if is_fav { "取消收藏" } else { "收藏此目录" }, crate::fluent_menu::MenuIcon::Lucide(L::Star), move |_, cx| {
            let _ = me_fav.update(cx, |v, cx| v.toggle_favorite_path(&p_fav, cx));
        }));
        items.push(crate::fluent_menu::Item::Separator);
        let me_open = me.clone();
        let p_open = path.to_string();
        items.push(crate::fluent_menu::Item::action("进入此目录", crate::fluent_menu::MenuIcon::Lucide(L::FolderOpen), move |window, cx| {
            let _ = me_open.update(cx, |v, cx| v.tree_open_node(&p_open, window, cx));
        }));
        let me_ref = me.clone();
        let p_ref = path.to_string();
        items.push(crate::fluent_menu::Item::action("展开并刷新子目录", crate::fluent_menu::MenuIcon::Lucide(L::RefreshCw), move |window, cx| {
            let _ = me_ref.update(cx, |v, cx| {
                v.tree_expanded.insert(p_ref.clone());
                v.tree_load_children(&p_ref, true, window, cx);
                cx.notify();
            });
        }));
        items.push(crate::fluent_menu::Item::Separator);
        let p_copy = path.to_string();
        items.push(crate::fluent_menu::Item::action("复制目录路径", crate::fluent_menu::MenuIcon::Lucide(L::Pencil), move |_, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(p_copy.clone()));
        }));
        crate::fluent_menu::show(crate::fluent_menu::Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    /// 终端右上角按钮组的右键菜单替代：路径、补全、背景、历史、清屏、执行。
    fn term_context_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.input.read(cx).focus_handle(cx).focus(window, cx);
        let me = cx.entity().downgrade();
        let mut items = Vec::new();
        let me_path = me.clone();
        items.push(crate::fluent_menu::Item::action("路径", crate::fluent_menu::MenuIcon::Lucide(L::FolderTree), move |window, cx| {
            let _ = me_path.update(cx, |v, cx| v.open_path_picker(window, cx));
        }));
        let me_cmd = me.clone();
        items.push(crate::fluent_menu::Item::action("补全", crate::fluent_menu::MenuIcon::Lucide(L::WandSparkles), move |window, cx| {
            let _ = me_cmd.update(cx, |v, cx| v.open_cmd_picker(window, cx));
        }));
        items.push(crate::fluent_menu::Item::Separator);

        let has_bg = !self.adv.bg_path.is_empty();
        let me_bg = me.clone();
        let bg_pick = crate::fluent_menu::Item::action("选择背景图片…", crate::fluent_menu::MenuIcon::Lucide(L::Image), move |window, cx| {
            let _ = me_bg.update(cx, |v, cx| v.pick_terminal_bg_image(window, cx));
        });
        let me_dim = me.clone();
        let bg_dim = crate::fluent_menu::Item::action("背景淡（降低不透明度）", crate::fluent_menu::MenuIcon::None, move |_, cx| {
            let _ = me_dim.update(cx, |v, cx| {
                v.adv.bg_opacity = (v.adv.bg_opacity - 0.05).max(0.05);
                v.persist_bg_pref();
                cx.notify();
            });
        })
        .enabled(has_bg);
        let me_bright = me.clone();
        let bg_bright = crate::fluent_menu::Item::action("背景浓（提高不透明度）", crate::fluent_menu::MenuIcon::None, move |_, cx| {
            let _ = me_bright.update(cx, |v, cx| {
                v.adv.bg_opacity = (v.adv.bg_opacity + 0.05).min(0.85);
                v.persist_bg_pref();
                cx.notify();
            });
        })
        .enabled(has_bg);
        let me_clear_bg = me.clone();
        let bg_clear = crate::fluent_menu::Item::action("去背景（恢复纯色）", crate::fluent_menu::MenuIcon::None, move |_, cx| {
            let _ = me_clear_bg.update(cx, |v, cx| {
                v.adv.bg_path.clear();
                v.persist_bg_pref();
                cx.notify();
            });
        })
        .enabled(has_bg);
        items.push(crate::fluent_menu::Item::sub("背景", crate::fluent_menu::MenuIcon::Lucide(L::Image), vec![bg_pick, bg_dim, bg_bright, bg_clear]));

        let me_hist = me.clone();
        items.push(crate::fluent_menu::Item::action("历史", crate::fluent_menu::MenuIcon::Lucide(L::Clock), move |window, cx| {
            let _ = me_hist.update(cx, |v, cx| {
                v.show_history = !v.show_history;
                v.input.read(cx).focus_handle(cx).focus(window, cx);
                cx.notify();
            });
        })
        .checked(self.show_history));

        items.push(crate::fluent_menu::Item::Separator);
        let me_clear = me.clone();
        items.push(crate::fluent_menu::Item::action("清屏", crate::fluent_menu::MenuIcon::Lucide(L::Eraser), move |window, cx| {
            let _ = me_clear.update(cx, |v, cx| {
                v.lines.clear();
                v.term_sel = None;
                v.input.read(cx).focus_handle(cx).focus(window, cx);
                cx.notify();
            });
        })
        .hint("Ctrl+L"));

        let me_exec = me;
        items.push(crate::fluent_menu::Item::action("执行", crate::fluent_menu::MenuIcon::Lucide(L::Play), move |window, cx| {
            let _ = me_exec.update(cx, |v, cx| {
                let cmd = v.input.read(cx).value().to_string();
                v.input.update(cx, |s, cx| s.set_value("", window, cx));
                v.submit_command(cmd, window, cx);
                v.input.read(cx).focus_handle(cx).focus(window, cx);
            });
        })
        .hint("Enter"));

        crate::fluent_menu::show(crate::fluent_menu::Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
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

    fn open_perm_dialog(&mut self, focus: PermFocus, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(row) = self.entries.get(idx).cloned() else { return };
        self.sel_file = Some(idx);
        cx.notify();
        // Shell commands need an absolute path (single-quoted '~' is not expanded by sh).
        let dir = if self.remote_dir.starts_with('/') {
            self.remote_dir.clone()
        } else if self.cwd.starts_with('/') {
            self.cwd.clone()
        } else {
            self.home_dir_hint()
        };
        let path = join_remote(&dir, &row.name);
        let msg_path = path.clone();
        let pane = cx.entity().downgrade();
        let server = self.server.clone();
        let body: crate::prompt::MakeBody = Box::new(move |_, window, cx| {
            let view = cx.new(|cx| PermForm::new(server, path, &row, focus, pane, window, cx));
            let view_keys = view.clone();
            let view_enter = view.clone();
            Body {
                view: view.into(),
                has_keys: std::rc::Rc::new(move |window, cx| view_keys.read(cx).any_input_focused(window, cx)),
                enter: std::rc::Rc::new(move |_, window, cx| {
                    view_enter.update(cx, |f, cx| f.focus_primary_field(window, cx));
                }),
            }
        });
        crate::prompt::show_form_sized("权限与属主", Some(msg_path), 590.0, body, vec![Button::cancel()], window, cx);
    }

    fn open_perm_for_selected(&mut self, focus: PermFocus, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(i) = self.sel_file {
            self.open_perm_dialog(focus, i, window, cx);
        } else {
            self.say(C_TERM_INFO, "请先在下方文件列表选中一个文件或文件夹（也可直接点击该行的权限或用户/用户组）。");
            cx.notify();
        }
    }

    fn file_context_menu(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if idx >= self.entries.len() {
            return;
        }
        self.sel_file = Some(idx);
        let is_dir = self.entries[idx].is_dir && !self.entries[idx].is_symlink;
        let name = self.entries[idx].name.clone();
        cx.notify();
        let me = cx.entity().downgrade();

        let mut items = Vec::new();
        let me_all = me.clone();
        items.push(crate::fluent_menu::Item::action("权限与属主…", crate::fluent_menu::MenuIcon::Lucide(L::ShieldCheck), move |window, cx| {
            let _ = me_all.update(cx, |v, cx| v.open_perm_dialog(PermFocus::All, idx, window, cx));
        }));
        let me_perm = me.clone();
        items.push(crate::fluent_menu::Item::action("修改权限（chmod）", crate::fluent_menu::MenuIcon::Lucide(L::Lock), move |window, cx| {
            let _ = me_perm.update(cx, |v, cx| v.open_perm_dialog(PermFocus::Perm, idx, window, cx));
        }));
        let me_own = me.clone();
        items.push(crate::fluent_menu::Item::action("修改用户/用户组（chown）", crate::fluent_menu::MenuIcon::Lucide(L::Pencil), move |window, cx| {
            let _ = me_own.update(cx, |v, cx| v.open_perm_dialog(PermFocus::Owner, idx, window, cx));
        }));
        items.push(crate::fluent_menu::Item::Separator);
        let me_act = me.clone();
        if is_dir {
            let name_open = name.clone();
            items.push(crate::fluent_menu::Item::action("进入目录", crate::fluent_menu::MenuIcon::Lucide(L::FolderOpen), move |window, cx| {
                let _ = me_act.update(cx, |v, cx| v.enter_subdir(&name_open, window, cx));
            }));
        }
        {
            let full_path = self.fav_norm(&join_remote(&self.remote_dir, &name));
            let fav_is_dir = self.entries[idx].is_dir;
            let already_fav = self.current_favorites().iter().any(|p| p == &full_path);
            let me_fav = me.clone();
            let p_fav = full_path.clone();
            items.push(crate::fluent_menu::Item::action(if already_fav { "取消收藏" } else if fav_is_dir { "收藏此目录" } else { "收藏此文件" }, crate::fluent_menu::MenuIcon::Lucide(L::Star), move |_, cx| {
                let _ = me_fav.update(cx, |v, cx| v.toggle_favorite_kind(&p_fav, fav_is_dir, cx));
            }));
        }
        let me_dl = me.clone();
        items.push(crate::fluent_menu::Item::action("下载", crate::fluent_menu::MenuIcon::Lucide(L::Download), move |window, cx| {
            let _ = me_dl.update(cx, |v, cx| v.download_selected(window, cx));
        }));
        let me_pack_dl = me.clone();
        let pack_target = name.clone();
        items.push(crate::fluent_menu::Item::action("打包下载（自动压缩解压）…", crate::fluent_menu::MenuIcon::Lucide(L::Package), move |window, cx| {
            let _ = me_pack_dl.update(cx, |v, cx| v.start_pack_download_item(pack_target.clone(), false, window, cx));
        }));
        let me_pack_dir = me.clone();
        items.push(crate::fluent_menu::Item::action("打包当前目录并下载…", crate::fluent_menu::MenuIcon::Lucide(L::Archive), move |window, cx| {
            let _ = me_pack_dir.update(cx, |v, cx| v.start_pack_download_item(String::new(), true, window, cx));
        }));
        let me_ren = me.clone();
        items.push(crate::fluent_menu::Item::action("重命名", crate::fluent_menu::MenuIcon::Lucide(L::Pencil), move |window, cx| {
            let _ = me_ren.update(cx, |v, cx| v.rename_selected(window, cx));
        }));
        items.push(crate::fluent_menu::Item::Separator);
        items.push(crate::fluent_menu::Item::action("删除", crate::fluent_menu::MenuIcon::Lucide(L::Trash), move |window, cx| {
            let _ = me.update(cx, |v, cx| v.delete_selected(window, cx));
        }));
        crate::fluent_menu::show(crate::fluent_menu::Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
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
        self.save_history_now();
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

/// 拉取远程目录的直接子文件夹列表（仅目录，按名称不区分大小写排序）。
fn fetch_tree_subdirs(server: &Server, path: &str) -> std::io::Result<Vec<(String, String)>> {
    let url = server.dir_url(path);
    let entries = rf_win::sftp::list(&url)?;
    let mut out: Vec<(String, String)> = entries
        .into_iter()
        .filter(|e| matches!(e.kind, EntryKind::Dir))
        .map(|e| {
            let name = e.name.to_string();
            let full = join_remote(path, &name);
            (name, full)
        })
        .collect();
    out.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    Ok(out)
}

/// 从根 "/" 到目标路径的全部祖先及自身路径（用于自动展开当前目录链路）。
fn tree_ancestors(path: &str) -> Vec<String> {
    let clean = path.trim().trim_end_matches('/');
    if clean.is_empty() {
        return vec!["/".to_string()];
    }
    let mut out = vec!["/".to_string()];
    let mut acc = String::new();
    for part in clean.split('/').filter(|s| !s.is_empty()) {
        acc.push('/');
        acc.push_str(part);
        out.push(acc.clone());
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TreeFlatRow {
    path: String,
    label: String,
    depth: usize,
    expanded: bool,
    loaded: bool,
    has_kids: bool,
    loading: bool,
}

/// 将「已展开」部分的多根目录树拍平成带缩进深度的可见行序列（不递归调用自身，避免栈/类型膨胀）。
fn flatten_tree_nodes(
    roots: &[(String, String)],
    expanded: &HashSet<String>,
    children: &HashMap<String, Vec<(String, String)>>,
    loading: &HashSet<String>,
) -> Vec<TreeFlatRow> {
    let mut out = Vec::new();
    let mut stack: Vec<(String, String, usize)> = roots.iter().rev().map(|(p, l)| (p.clone(), l.clone(), 0)).collect();
    while let Some((path, label, depth)) = stack.pop() {
        let is_exp = expanded.contains(&path);
        let kids = children.get(&path);
        let has_kids = kids.map(|k| !k.is_empty()).unwrap_or(false);
        out.push(TreeFlatRow {
            path: path.clone(),
            label,
            depth,
            expanded: is_exp,
            loaded: kids.is_some(),
            has_kids,
            loading: loading.contains(&path),
        });
        if is_exp {
            if let Some(kids) = kids {
                for (name, child_path) in kids.iter().rev() {
                    stack.push((child_path.clone(), name.clone(), depth + 1));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- 收藏夹（按服务器隔离，落盘持久化）

const FAV_FILE_NAME: &str = "ssh_favorites.json";

fn fav_server_key(server: &Server) -> String {
    format!("{}@{}:{}", server.user, server.host, server.port)
}

fn fav_label_for_path(path: &str) -> String {
    let t = path.trim_end_matches('/');
    if t.is_empty() {
        return "/".to_string();
    }
    t.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(t).to_string()
}

/// 收藏夹路径规范化：展开 ~ 与相对路径、去掉末尾斜杠（根目录 "/" 保留）。
fn fav_clean_path(path: &str, home: &str) -> String {
    let c = canonical_dir_str(path, home);
    let mut parts: Vec<&str> = Vec::new();
    for seg in c.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

/// 计算点击收藏项时发给终端的 cd 命令，以及需要额外选中的文件名（文件项）。
fn fav_cd_plan(path: &str, is_dir: bool, cwd: &str) -> (String, Option<String>) {
    let clean = if path.len() > 1 { path.trim_end_matches('/') } else { path };
    if is_dir {
        return (format!("cd {}", shell_quote(clean)), None);
    }
    let (parent, name) = match clean.rfind('/') {
        Some(0) => ("/", &clean[1..]),
        Some(i) => (&clean[..i], &clean[i + 1..]),
        None => (if cwd.starts_with('/') { cwd } else { "/root" }, clean),
    };
    (format!("cd {}", shell_quote(parent)), Some(name.to_string()))
}

/// 批量探测收藏路径是否目录的 shell 脚本：每个路径输出一行 1 或 0。
fn fav_kinds_script(paths: &[String]) -> String {
    paths
        .iter()
        .map(|p| format!("if [ -d {} ]; then echo 1; else echo 0; fi", shell_quote(p)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// 解析 fav_kinds_script 的输出，逐位置对齐（非 0/1 行忽略，数量不足补 None）。
fn parse_fav_dir_flags(stdout: &str, count: usize) -> Vec<Option<bool>> {
    let parsed: Vec<Option<bool>> = stdout
        .lines()
        .filter_map(|l| match l.trim() {
            "1" => Some(Some(true)),
            "0" => Some(Some(false)),
            _ => None,
        })
        .collect();
    (0..count).map(|i| parsed.get(i).copied().flatten()).collect()
}

/// 切换收藏状态：原本已收藏则移除并返回 false；原本未收藏则加入并返回 true。
fn fav_toggle_in_map(map: &mut BTreeMap<String, Vec<String>>, key: &str, path: &str) -> bool {
    if path.trim().is_empty() {
        return false;
    }
    let list = map.entry(key.to_string()).or_default();
    if let Some(idx) = list.iter().position(|p| p == path) {
        list.remove(idx);
        let became_empty = list.is_empty();
        if became_empty {
            map.remove(key);
        }
        false
    } else {
        list.push(path.to_string());
        true
    }
}

/// 幂等加入收藏（收藏夹右上角 "+" 用：已收藏当前目录时不误删）。
fn fav_add_in_map(map: &mut BTreeMap<String, Vec<String>>, key: &str, path: &str) {
    if path.trim().is_empty() {
        return;
    }
    let list = map.entry(key.to_string()).or_default();
    if !list.iter().any(|p| p == path) {
        list.push(path.to_string());
    }
}

fn fav_file_path() -> Option<PathBuf> {
    // 单测环境绝不读写用户真实配置目录。
    if cfg!(test) {
        return None;
    }
    crate::settings::local_data_dir().map(|d| d.join(FAV_FILE_NAME))
}

fn fav_store_mutex() -> &'static Mutex<BTreeMap<String, Vec<String>>> {
    static FAV_STORE: OnceLock<Mutex<BTreeMap<String, Vec<String>>>> = OnceLock::new();
    FAV_STORE.get_or_init(|| {
        let loaded = fav_file_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|text| serde_json::from_str::<BTreeMap<String, Vec<String>>>(&text).ok());
        if let Some(p) = fav_file_path() {
            if p.exists() && loaded.is_none() {
                log::warn!("ssh favorites file unreadable: {}", p.display());
            }
        }
        Mutex::new(loaded.unwrap_or_default())
    })
}

fn fav_persist_locked(map: &BTreeMap<String, Vec<String>>) {
    let Some(path) = fav_file_path() else { return };
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            log::warn!("create ssh favorites dir failed: {e}");
            return;
        }
    }
    match serde_json::to_string_pretty(map) {
        Ok(json) => {
            if let Err(e) = std::fs::write(&path, json) {
                log::warn!("write ssh favorites failed: {e}");
            }
        }
        Err(e) => log::warn!("serialize ssh favorites failed: {e}"),
    }
}

// ---------------------------------------------------------------------------------------------
// 渲染：左侧监控栏 + 右上终端 + 右下文件管理
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct LeftSplitDrag;
#[derive(Clone)]
struct BottomSplitDrag;
#[derive(Clone)]
struct TreeSplitDrag;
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
                    .child(
                        div()
                            .id("left-net-open-btn")
                            .text_color(p.accent)
                            .cursor_pointer()
                            .tooltip(|_, cx| rf_ui::tooltip::text("打开多网卡速率与高级端口监控", cx))
                            .child("多网卡/端口")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.adv.net_ports_view = false;
                                this.set_bottom_tab_adv(BottomTab::Net, window, cx);
                            })),
                    ),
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
            .child(div().text_xs().text_color(rgb(C_TERM_DIM)).child("右键菜单"));

        let terminal = v_flex()
            .id("ssh-terminal-area")
            .relative()
            .flex_1()
            .min_h_0()
            .bg(rgb(C_TERM_BG))
            .border_b_1()
            .border_color(rgb(0x2b3c4d))
            .on_mouse_down(MouseButton::Right, cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.term_context_menu(window, cx);
            }))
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
            .when_some(self.adv_render_terminal_bg(), |d, bg| d.child(bg))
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
            .when_some(self.adv_render_popup_overlay(&p, cx), |d, ov| d.child(ov))
            .on_click(cx.listener(|this, _, window, cx| {
                this.input.read(cx).focus_handle(cx).focus(window, cx);
                cx.notify();
            }));

        // ---------------- 右下：文件 / 命令 / 进程 / 网络 / 系统 / 历史 六页签面板 ----------------
        let tab_bar = self.adv_render_tab_bar(&p, cx);

        let mut bottom_body = v_flex().w_full().min_h_0();
        if self.bottom_tab == BottomTab::Quick {
            bottom_body = bottom_body.child(tab_bar).child(self.render_quick_body(&p, window, cx));
        } else if self.bottom_tab == BottomTab::Files {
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

            let favs_now = self.current_favorites();
            let cur_norm_for_fav = canonical_dir_str(&self.remote_dir, &self.home_dir_hint());
            let cur_fav_on = favs_now.iter().any(|p| p == &cur_norm_for_fav);
            let fav_btn_target = cur_norm_for_fav.clone();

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
                .child(
                    div()
                        .id("fs-fav-current-btn")
                        .size(px(26.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(theme::RADIUS_SM)
                        .cursor_pointer()
                        .tooltip(move |_, cx| rf_ui::tooltip::label(if cur_fav_on { "取消收藏当前目录" } else { "收藏当前目录到左侧收藏夹" }, cx))
                        .hover(|s| s.bg(p.hover))
                        .child(Icon::new(L::Star).size(px(15.)).text_color(if cur_fav_on { rgb(0xe3a72f).into() } else { p.text_secondary }))
                        .on_click(cx.listener(move |this, _, _, cx| this.toggle_favorite_path(&fav_btn_target, cx))),
                )
                .child(icon_btn("fs-upload", L::Upload, "上传本机文件/文件夹到当前目录（也可直接拖入下方）", &p).on_click(cx.listener(|this, _, window, cx| this.pick_and_upload(window, cx))))
                .child(icon_btn("fs-download", L::Download, "下载选中项到本机", &p).on_click(cx.listener(|this, _, window, cx| this.download_selected(window, cx))))
                .child(icon_btn("fs-pack-up", L::Package, "打包上传：本地压缩 → SFTP 上传 → 远端自动解压（适合大量小文件/文件夹）", &p).on_click(cx.listener(|this, _, window, cx| this.start_pack_upload_dialog(window, cx))))
                .child(icon_btn("fs-pack-dl", L::Archive, "打包下载选中项：远端压缩 → 下载 → 本地自动解压", &p).on_click(cx.listener(|this, _, window, cx| this.start_pack_download_selected(window, cx))))
                .child(
                    div()
                        .id("fs-pack-curdir-btn")
                        .px_1p5()
                        .py_0p5()
                        .rounded(theme::RADIUS_SM)
                        .text_xs()
                        .text_color(p.accent)
                        .cursor_pointer()
                        .hover(|s| s.bg(p.accent.opacity(0.1)))
                        .tooltip(|_, cx| rf_ui::tooltip::text("打包下载当前远程目录全部内容并本地解压", cx))
                        .child("打包目录")
                        .on_click(cx.listener(|this, _, window, cx| this.start_pack_download_item(String::new(), true, window, cx))),
                )
                .child(icon_btn("fs-mkdir", L::FolderPlus, "新建远程文件夹", &p).on_click(cx.listener(|this, _, window, cx| this.mkdir_prompt(window, cx))))
                .child(icon_btn("fs-rename", L::Pencil, "重命名选中项", &p).on_click(cx.listener(|this, _, window, cx| this.rename_selected(window, cx))))
                .child(icon_btn("fs-perm", L::ShieldCheck, "可视化修改选中项权限与属主", &p).on_click(cx.listener(|this, _, window, cx| this.open_perm_for_selected(PermFocus::All, window, cx))))
                .child(icon_btn("fs-del", L::Trash, "删除选中项", &p).on_click(cx.listener(|this, _, window, cx| this.delete_selected(window, cx))));

            // 左侧递归目录树（家目录 + 根目录，按箭头逐级展开加载子文件夹）
            let home_path = self.home_dir_hint();
            let current_norm = canonical_dir_str(&self.remote_dir, &home_path);
            let roots: Vec<(String, String)> = vec![(home_path, "家目录".to_string()), ("/".to_string(), "/ 根目录".to_string())];
            let flat_nodes = flatten_tree_nodes(&roots, &self.tree_expanded, &self.tree_children, &self.tree_loading);

            // 虚拟「收藏夹」根节点：置于目录树内部、「家目录」上方；展开只显示当前服务器收藏的条目，不发 SFTP 请求。
            self.ensure_fav_kinds(window, cx);
            let fav_open = self.fav_open;
            let fav_count = favs_now.len();

            let tree_header = h_flex()
                .h(px(30.))
                .flex_shrink_0()
                .px_2()
                .items_center()
                .justify_between()
                .border_b_1()
                .border_color(p.divider)
                .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child("目录树"))
                .child(
                    h_flex()
                        .gap_1()
                        .child(icon_btn("ssh-tree-reload", L::RefreshCw, "刷新已展开的目录节点", &p).on_click(cx.listener(|this, _, window, cx| {
                            let expanded: Vec<String> = this.tree_expanded.iter().cloned().collect();
                            for p in expanded {
                                this.tree_load_children(&p, true, window, cx);
                            }
                        })))
                        .child(icon_btn("ssh-tree-collapse-all", L::ChevronsDownUp, "收起全部目录", &p).on_click(cx.listener(|this, _, _, cx| {
                            this.tree_expanded.clear();
                            cx.notify();
                        }))),
                );

            let mut tree = v_flex().id("ssh-dir-tree").flex_1().min_h_0().px_1().py_1().gap(px(1.)).overflow_y_scroll();
            // 虚拟收藏夹根行（家目录上方）
            tree = tree.child(
                h_flex()
                    .id("ssh-tree-fav-root")
                    .w_full()
                    .h(px(25.))
                    .pl(px(2.))
                    .pr(px(6.))
                    .items_center()
                    .gap(px(4.))
                    .rounded(px(3.))
                    .cursor_pointer()
                    .bg(p.hover.opacity(0.35))
                    .hover(|s| s.bg(p.hover))
                    .tooltip(|_, cx| rf_ui::tooltip::text("虚拟收藏夹：点击目录自动 cd 并同步文件列表，点击文件进入所在目录并选中（每台服务器独立）", cx))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.fav_open = !this.fav_open;
                        cx.notify();
                    }))
                    .on_mouse_down(MouseButton::Right, cx.listener(|this, _, window, cx| {
                        cx.stop_propagation();
                        this.fav_root_context_menu(window, cx);
                    }))
                    .child(
                        div()
                            .id("ssh-tree-fav-root-tw")
                            .size(px(16.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.fav_open = !this.fav_open;
                                cx.notify();
                            }))
                            .child(Icon::new(if fav_open { L::ChevronDown } else { L::ChevronRight }).size(px(11.)).text_color(p.text_tertiary)),
                    )
                    .child(Icon::new(L::Star).size(px(13.)).text_color(rgb(0xd9a020)))
                    .child(div().flex_1().min_w_0().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child("收藏夹"))
                    .child(div().text_xs().text_color(p.text_tertiary).child(format!("({fav_count})"))),
            );
            if fav_open {
                if favs_now.is_empty() {
                    tree = tree.child(
                        div()
                            .pl(px(26.))
                            .pr(px(6.))
                            .py(px(3.))
                            .text_xs()
                            .text_color(p.text_tertiary)
                            .child("右键目录/文件可收藏"),
                    );
                } else {
                    for (fidx, fpath) in favs_now.iter().enumerate() {
                        let is_dir = self.fav_is_dir.get(fpath).copied().unwrap_or(true);
                        let active = is_dir && fpath == &current_norm;
                        let p_go = fpath.clone();
                        let p_rm = fpath.clone();
                        let p_ctx = fpath.clone();
                        let p_tip = fpath.clone();
                        let label = fav_label_for_path(fpath);
                        tree = tree.child(
                            h_flex()
                                .id(("ssh-tree-fav-child", fidx))
                                .w_full()
                                .h(px(25.))
                                .pl(px(18.))
                                .pr(px(6.))
                                .items_center()
                                .gap(px(4.))
                                .rounded(px(3.))
                                .cursor_pointer()
                                .bg(if active { p.selection } else { p.content_bg })
                                .hover(move |s| s.bg(if active { p.selection } else { p.hover }))
                                .tooltip(move |_, cx| rf_ui::tooltip::text(p_tip.clone(), cx))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_favorite_item(&p_go, is_dir, window, cx);
                                }))
                                .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.fav_context_menu(&p_ctx, is_dir, window, cx);
                                }))
                                .child(Icon::new(if is_dir { if active { L::FolderOpen } else { L::Folder } } else { L::FileText }).size(px(13.)).text_color(if is_dir { rgb(0xe3a72f).into() } else { p.text_tertiary }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                                        .text_color(p.text)
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_ellipsis()
                                        .child(label),
                                )
                                .child(
                                    div()
                                        .id(("ssh-tree-fav-rm", fidx))
                                        .size(px(18.))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .rounded(theme::RADIUS_SM)
                                        .cursor_pointer()
                                        .tooltip(|_, cx| rf_ui::tooltip::label("取消收藏", cx))
                                        .hover(|s| s.bg(p.hover))
                                        .child(Icon::new(L::Star).size(px(10.)).text_color(rgb(0xe3a72f)))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.toggle_favorite_kind(&p_rm, is_dir, cx);
                                        })),
                                ),
                        );
                    }
                }
            }
            for (idx, row) in flat_nodes.iter().enumerate() {
                let active = row.path == current_norm;
                let p_toggle = row.path.clone();
                let p_open = row.path.clone();
                let p_ctx = row.path.clone();
                let tip_path = row.path.clone();
                let leaf_loaded = row.loaded && !row.has_kids;
                let label_col = if active { p.text } else { p.text_secondary };
                tree = tree.child(
                    h_flex()
                        .id(("ssh-tree-row", idx))
                        .w_full()
                        .h(px(25.))
                        .pl(px(2. + row.depth as f32 * 14.))
                        .pr(px(6.))
                        .items_center()
                        .gap(px(4.))
                        .rounded(px(3.))
                        .cursor_pointer()
                        .bg(if active { p.selection } else { p.content_bg })
                        .hover(move |s| s.bg(if active { p.selection } else { p.hover }))
                        .tooltip(move |_, cx| rf_ui::tooltip::text(tip_path.clone(), cx))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.tree_open_node(&p_open, window, cx);
                        }))
                        .on_mouse_down(MouseButton::Right, cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                            cx.stop_propagation();
                            let _ = ev;
                            this.tree_context_menu(&p_ctx, window, cx);
                        }))
                        .child(
                            div()
                                .id(("ssh-tree-tw", idx))
                                .size(px(16.))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.tree_toggle_node(&p_toggle, window, cx);
                                }))
                                .child(
                                    Icon::new(if row.expanded { L::ChevronDown } else { L::ChevronRight })
                                        .size(px(11.))
                                        .text_color(if leaf_loaded || row.loading { p.text_tertiary.opacity(0.6) } else { p.text_tertiary }),
                                ),
                        )
                        .child(div().flex_shrink_0().child(Icon::new(if row.expanded { L::FolderOpen } else { L::Folder }).size(px(13.)).text_color(rgb(0xe3a72f))))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                                .text_color(label_col)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(row.label.clone()),
                        ),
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
                .child(div().w(px(116.)).flex_shrink_0().child("权限"))
                .child(div().w(px(146.)).flex_shrink_0().child("用户/用户组"));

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
                let perms_txt = row.perms.clone();
                let is_symlink = row.is_symlink;
                let owner_txt = if row.group.is_empty() { row.owner.clone() } else { format!("{}:{}", row.owner, row.group) };
                let owner_tip = owner_txt.clone();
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
                        .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, window, cx| this.file_context_menu(i, window, cx)))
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
                        .child(
                            div().w(px(116.)).flex_shrink_0().flex().items_center().child(
                                if is_symlink {
                                    div()
                                        .id(("fs-perm", i))
                                        .px_1p5()
                                        .py(px(1.))
                                        .font_family("Cascadia Mono")
                                        .text_xs()
                                        .text_color(p.text_tertiary)
                                        .tooltip(move |_, cx| rf_ui::tooltip::text("符号链接权限由目标文件决定，不可直接修改；可点击右侧属主格修改属主", cx))
                                        .child(perms_txt)
                                } else {
                                    div()
                                        .id(("fs-perm", i))
                                        .px_1p5()
                                        .py(px(1.))
                                        .rounded(px(4.))
                                        .font_family("Cascadia Mono")
                                        .text_xs()
                                        .bg(p.accent.opacity(0.1))
                                        .text_color(p.accent)
                                        .cursor_pointer()
                                        .hover(|s| s.bg(p.accent.opacity(0.2)))
                                        .tooltip(move |_, cx| rf_ui::tooltip::text("点击可视化修改权限（chmod）", cx))
                                        .child(perms_txt)
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            cx.stop_propagation();
                                            this.open_perm_dialog(PermFocus::Perm, i, window, cx);
                                        }))
                                },
                            ),
                        )
                        .child(
                            div().w(px(146.)).flex_shrink_0().min_w_0().flex().items_center().child(
                                div()
                                    .id(("fs-owner", i))
                                    .px_1p5()
                                    .py(px(1.))
                                    .max_w_full()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .rounded(px(4.))
                                    .text_xs()
                                    .bg(p.accent.opacity(0.1))
                                    .text_color(p.accent)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(p.accent.opacity(0.2)))
                                    .tooltip(move |_, cx| rf_ui::tooltip::text(format!("{owner_tip} · 点击可视化修改用户/用户组（chown）"), cx))
                                    .child(owner_txt)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.open_perm_dialog(PermFocus::Owner, i, window, cx);
                                    })),
                            ),
                        ),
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
                    .on_drag_move(cx.listener(|v, e: &DragMoveEvent<TreeSplitDrag>, _, cx| {
                        let total_w = f32::from(e.bounds.size.width);
                        let wanted = f32::from(e.event.position.x - e.bounds.left());
                        let max_w = (total_w - 420.0).max(150.0).min(520.0);
                        let w = wanted.clamp(150.0, max_w).round();
                        if (v.tree_w - w).abs() > 0.5 {
                            v.tree_w = w;
                            cx.notify();
                        }
                    }))
                    .child(
                        v_flex()
                            .w(px(self.tree_w))
                            .h_full()
                            .flex_shrink_0()
                            .bg(p.sidebar_bg)
                            .child(tree_header)
                            .child(tree),
                    )
                    .child(
                        div()
                            .id("ssh-tree-split")
                            .w(px(4.))
                            .flex_shrink_0()
                            .h_full()
                            .cursor_col_resize()
                            .bg(p.divider)
                            .hover(|s| s.bg(p.accent))
                            .on_drag(TreeSplitDrag, |_, _, _, cx| cx.new(|_| SplitGhost)),
                    )
                    .child(v_flex().flex_1().min_w_0().h_full().child(header).child(table_area)),
            );
        } else {
            bottom_body = bottom_body.child(tab_bar).child(self.adv_render_tab_body(&p, cx));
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
                    let srv_open = s.clone();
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
                            .cursor_pointer()
                            .hover(|s| s.bg(p.hover))
                            .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                                if ev.click_count() >= 2 {
                                    cx.stop_propagation();
                                    this.connect_in_tab(srv_open.clone(), None, window, cx);
                                }
                            }))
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

        root.children(crate::fluent_menu::current(window, cx)).children(crate::prompt::current(window, cx))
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
                let _ = cx.update(|cx| {
                    // Apply a chosen app icon to this window too (previously only main windows triggered it).
                    crate::app_icon::on_window_opened(cx);
                    cx.set_global(OpenWindow(Some(h)));
                });
            }
            Err(e) => log::warn!("ssh window: {e:#}"),
        }
    })
    .detach();
}

#[cfg(test)]
mod tests {
    use super::{
        canonical_dir_str, col_at_x, fav_add_in_map, fav_cd_plan, fav_clean_path, fav_kinds_script, fav_label_for_path,
        fav_toggle_in_map, flatten_tree_nodes, history_nav, parent_remote, parse_fav_dir_flags, parse_ls_long_iso, parse_metrics,
        paste_command_text, remove_from_list, selection_text, take_cwd_markers, tree_ancestors, wrap_cwd_script, Server,
    };
    use std::collections::{BTreeMap, HashMap, HashSet};

    #[test]
    fn favorites_toggle_add_dedup_and_labels() {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let key = "root@10.0.0.1:22";
        assert!(fav_toggle_in_map(&mut map, key, "/opt/application"));
        assert!(fav_toggle_in_map(&mut map, key, "/opt"));
        assert!(map.get(key).unwrap().contains(&"/opt".to_string()));
        // 幂等添加不重复、不误删
        fav_add_in_map(&mut map, key, "/opt/application");
        assert_eq!(map.get(key).unwrap().len(), 2);
        // 切换已收藏项则移除，最后一项移除后清理空 key
        assert!(!fav_toggle_in_map(&mut map, key, "/opt"));
        assert!(!fav_toggle_in_map(&mut map, key, "/opt/application"));
        assert!(!map.contains_key(key));
        // 不触碰其他服务器分组
        fav_add_in_map(&mut map, "root@10.0.0.2:22", "/data");
        fav_toggle_in_map(&mut map, key, "/var");
        assert_eq!(map.get("root@10.0.0.2:22").unwrap(), &vec!["/data".to_string()]);
        assert_eq!(fav_label_for_path("/opt/application"), "application");
        assert_eq!(fav_label_for_path("/opt/"), "opt");
        assert_eq!(fav_label_for_path("/"), "/");
        // JSON 序列化结构兼容
        let json = serde_json::to_string(&map).unwrap();
        let back: BTreeMap<String, Vec<String>> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, map);
    }

    #[test]
    fn tree_ancestors_builds_root_to_self_chain() {
        assert_eq!(tree_ancestors("/"), vec!["/".to_string()]);
        assert_eq!(tree_ancestors("/opt/"), vec!["/".to_string(), "/opt".to_string()]);
        assert_eq!(
            tree_ancestors("/opt/redger/application"),
            vec!["/".to_string(), "/opt".to_string(), "/opt/redger".to_string(), "/opt/redger/application".to_string()]
        );
        assert_eq!(canonical_dir_str("~", "/root"), "/root");
        assert_eq!(canonical_dir_str("~/logs", "/root"), "/root/logs");
    }

    #[test]
    fn flatten_tree_nodes_only_expands_visible_branches() {
        let roots = vec![("/root".to_string(), "家目录".to_string()), ("/".to_string(), "/ 根目录".to_string())];
        let mut children: HashMap<String, Vec<(String, String)>> = HashMap::new();
        children.insert(
            "/".to_string(),
            vec![("etc".to_string(), "/etc".to_string()), ("opt".to_string(), "/opt".to_string())],
        );
        children.insert("/opt".to_string(), vec![("redger".to_string(), "/opt/redger".to_string())]);
        children.insert(
            "/root".to_string(),
            vec![(".ssh".to_string(), "/root/.ssh".to_string()), ("logs".to_string(), "/root/logs".to_string())],
        );
        // 仅展开 "/"：家目录折叠不显示其子节点；"/" 展开显示 etc、opt，但 opt 未展开所以不显示 redger
        let expanded: HashSet<String> = ["/".to_string()].into_iter().collect();
        let rows = flatten_tree_nodes(&roots, &expanded, &children, &HashSet::new());
        let paths: Vec<&str> = rows.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, vec!["/root", "/", "/etc", "/opt"]);
        assert_eq!(rows.iter().map(|r| r.depth).collect::<Vec<_>>(), vec![0, 0, 1, 1]);

        // 展开家目录与 /opt 后按层级递归显示
        let expanded2: HashSet<String> = ["/".to_string(), "/opt".to_string(), "/root".to_string()].into_iter().collect();
        let rows2 = flatten_tree_nodes(&roots, &expanded2, &children, &HashSet::new());
        let paths2: Vec<&str> = rows2.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths2, vec!["/root", "/root/.ssh", "/root/logs", "/", "/etc", "/opt", "/opt/redger"]);
        assert_eq!(rows2[6].depth, 2);
        assert!(rows2[6].has_kids == false);
        assert_eq!(tree_ancestors(&rows2[6].path), vec!["/".to_string(), "/opt".to_string(), "/opt/redger".to_string()]);
    }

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

    use super::{PermBits, build_apply_commands, build_chmod_cmd, build_chown_cmd, parse_perm_context, shell_quote, valid_account_name};
    use super::PermStepKind;

    #[test]
    fn perm_bits_roundtrip_including_special_bits() {
        for s in ["drwxr-xr-x", "-rwsr-xr-x", "-rwxr-sr-x", "-rwxr-xr-t", "-rwSr--r--", "drwxrwxrwt", "drwxrwxrwT", "----------"] {
            let b = PermBits::from_ls_mode(s).unwrap_or_else(|| panic!("parse failed: {s}"));
            assert_eq!(b.to_ls_mode(s.chars().next().unwrap()), s, "roundtrip failed for {s}");
        }
        let b = PermBits::from_ls_mode("-rwsr-sr-t").unwrap();
        assert_eq!(b.octal_str(), "7755");
    }

    #[test]
    fn perm_octal_accepts_three_or_four_digits_only() {
        assert_eq!(PermBits::from_octal("755").unwrap(), PermBits::from_octal("0755").unwrap());
        assert_eq!(PermBits::from_octal(" 4755 ").unwrap().octal_num(), 0o4755);
        for bad in ["999", "88", "8888", "12345", "abc", "", "755 ", "-1"] {
            if bad == "755 " {
                assert!(PermBits::from_octal(bad).is_ok(), "trailing space is trimmed");
            } else {
                assert!(PermBits::from_octal(bad).is_err(), "should reject {bad}");
            }
        }
    }

    #[test]
    fn account_name_validation_blocks_injection() {
        for ok in ["root", "www-data", "test.user", "1001", "a@b_c", "_daemon"] {
            assert!(valid_account_name(ok), "should accept {ok}");
        }
        for bad in ["", " ", "root:x", "a b", "a;b", "a'b", "-R", "$(id)", "user|sh"] {
            assert!(!valid_account_name(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn permission_command_building_quotes_paths_and_flags() {
        let p = "/tmp/my app'x";
        let q = shell_quote(p);
        assert_eq!(q, "'/tmp/my app'\\''x'");
        assert_eq!(build_chmod_cmd(p, 0o755, false), format!("chmod 0755 -- {q}"));
        assert_eq!(build_chmod_cmd(p, 0o4755, true), format!("chmod -R 4755 -- {q}"));
        // symlink chown must carry -h so target file ownership is untouched
        let ch = build_chown_cmd(p, "www-data", "nginx", true, true, false, true).unwrap();
        assert_eq!(ch, format!("chown -h 'www-data:nginx' -- {q}"));
        assert!(build_chown_cmd(p, "root", "root", false, false, false, false).is_none());

        // only changed sides emit commands
        let none = build_apply_commands(p, 0o755, 0o755, false, "root", "root", "root", "root", false);
        assert!(none.is_empty());
        let perm_only = build_apply_commands(p, 0o700, 0o755, false, "root", "root", "root", "root", false);
        assert_eq!(perm_only.len(), 1);
        assert_eq!(perm_only[0].0, PermStepKind::Chmod);
        let group_only = build_apply_commands(p, 0o755, 0o755, false, "root", "www-data", "root", "root", false);
        assert_eq!(group_only.len(), 1);
        assert_eq!(group_only[0].0, PermStepKind::Chown);
        assert!(group_only[0].2.contains("'root:www-data'"));

        // symlinks never emit chmod
        let link_only = build_apply_commands(p, 0o777, 0o777, true, "root", "root", "tester", "tester", false);
        assert_eq!(link_only.len(), 1);
        assert_eq!(link_only[0].0, PermStepKind::Chown);
        assert!(link_only[0].2.starts_with("chown -h "));
    }

    #[test]
    fn parse_perm_context_reads_sections_with_crlf() {
        let text = "__P_STAT__\r\ndrwxr-xr-x|root|root\r\n__P_PASSWD__\r\ndaemon:1\r\nroot:0\r\ntester:1000\r\nroot:0\r\nwww-data:33\r\n__P_GROUP__\r\nroot:0\r\nwww-data:33\r\ntester:1000\r\n";
        let ctx = parse_perm_context(text).unwrap();
        assert_eq!(ctx.owner, "root");
        assert_eq!(ctx.group, "root");
        assert_eq!(ctx.bits.octal_str(), "0755");
        assert_eq!(ctx.users.len(), 4);
        assert_eq!(ctx.users[0].name, "root");
        assert_eq!(ctx.groups.len(), 3);
        assert!(parse_perm_context("__P_PASSWD__\nroot:0\n").is_none());
    }

    #[test]
    fn ls_long_iso_strips_symlink_arrow_target() {
        let out = "lrwxrwxrwx 1 root root 4 2026-01-01 00:00 latest -> .ssh\n";
        let map = parse_ls_long_iso(out);
        assert!(map.get("latest").is_some(), "symlink name must not include '-> target'");
        assert_eq!(map.get("latest").unwrap().0, "lrwxrwxrwx");
    }

    #[test]
    fn ssh_fav_clean_path_handles_root_trailing_and_home() {
        assert_eq!(fav_clean_path("/", "/root"), "/");
        assert_eq!(fav_clean_path("/opt/redger/", "/root"), "/opt/redger");
        assert_eq!(fav_clean_path("~/logs/", "/root"), "/root/logs");
        assert_eq!(fav_clean_path("/etc//nginx///", "/root"), "/etc/nginx");
    }

    #[test]
    fn ssh_fav_cd_plan_dir_cd_directly_and_file_cds_parent() {
        let (cmd, sel) = fav_cd_plan("/opt/redger", true, "/root");
        assert_eq!(cmd, "cd '/opt/redger'");
        assert_eq!(sel, None);

        let (cmd, sel) = fav_cd_plan("/etc/nginx/nginx.conf", false, "/opt");
        assert_eq!(cmd, "cd '/etc/nginx'");
        assert_eq!(sel.as_deref(), Some("nginx.conf"));

        let (cmd, sel) = fav_cd_plan("/nginx.conf", false, "/opt");
        assert_eq!(cmd, "cd '/'");
        assert_eq!(sel.as_deref(), Some("nginx.conf"));

        let (cmd, sel) = fav_cd_plan("/opt/my apps/it's.txt", false, "/");
        assert_eq!(cmd, "cd '/opt/my apps'");
        assert_eq!(sel.as_deref(), Some("it's.txt"));
        assert_eq!(super::shell_quote("it's"), "'it'\\''s'");
        let (cmd, sel) = fav_cd_plan("/opt/it's/app.sh", false, "/");
        assert_eq!(cmd, "cd '/opt/it'\\''s'");
        assert_eq!(sel.as_deref(), Some("app.sh"));
    }

    #[test]
    fn ssh_fav_kinds_script_and_flags_align() {
        let paths = vec!["/opt/redger".to_string(), "/etc/nginx/nginx.conf".to_string(), "/it's dir".to_string()];
        let script = fav_kinds_script(&paths);
        assert_eq!(script.lines().count(), 3);
        assert!(script.contains("[ -d '/it'\\''s dir' ]"));
        let flags = parse_fav_dir_flags("1\n0\n1\n", 3);
        assert_eq!(flags, vec![Some(true), Some(false), Some(true)]);
        let padded = parse_fav_dir_flags("0\n", 2);
        assert_eq!(padded, vec![Some(false), None]);
    }
}

