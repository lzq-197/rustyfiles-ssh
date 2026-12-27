//! SSH 高级版 + 专业版 UI 集成（作为 `ssh_servers` 的子模块直接扩展 `SessionPane`）。
//!
//! 覆盖功能：
//! - 高级版：多网卡勾选速率与曲线、打包传输自动压缩解压（进度弹窗/滚动日志/取消与临时文件清理）、
//!   高级端口连接监控（上汇总下明细）、高级进程管理（命令行/位置/工作目录/环境变量 + 结束进程确认）、
//!   无限历史命令与路径（本地持久化、取消 200 条截断）；
//! - 专业版：终端背景图（深浅度可调并持久化）、服务器系统信息大表、快速输入路径面板（上级目录/插入）、
//!   历史左右键选字段（及点击胶囊拼参）、命令名前缀多列补全浮层。

use super::*;
use crate::ssh_adv as adv;
use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BottomTab {
    Files,
    Quick,
    Proc,
    Net,
    Sys,
    Hist,
}

impl BottomTab {
    pub const ALL: [BottomTab; 6] = [BottomTab::Files, BottomTab::Quick, BottomTab::Proc, BottomTab::Net, BottomTab::Sys, BottomTab::Hist];
    pub fn label(self) -> &'static str {
        match self {
            BottomTab::Files => "文件",
            BottomTab::Quick => "命令",
            BottomTab::Proc => "进程",
            BottomTab::Net => "网络",
            BottomTab::Sys => "系统",
            BottomTab::Hist => "历史",
        }
    }
    fn icon(self) -> L {
        match self {
            BottomTab::Files => L::Folder,
            BottomTab::Quick => L::Terminal,
            BottomTab::Proc => L::Cpu,
            BottomTab::Net => L::Network,
            BottomTab::Sys => L::Activity,
            BottomTab::Hist => L::Clock,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvPopup {
    Path,
    Cmd,
}

#[derive(Clone, Serialize, Deserialize)]
struct BgPref {
    path: String,
    opacity: f32,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn hist_store_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    crate::settings::local_data_dir().map(|d| d.join("ssh_history.json"))
}

fn bg_store_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    crate::settings::local_data_dir().map(|d| d.join("ssh_terminal_bg.json"))
}

fn load_bg_map() -> HashMap<String, BgPref> {
    bg_store_path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub struct AdvState {
    // 多网卡速率
    pub nic_checked: HashMap<String, bool>,
    pub nic_rates: Vec<adv::NicRate>,
    pub nic_hist: HashMap<String, Vec<(f64, f64)>>,
    pub net_tracker: adv::NetRateTracker,
    pub nic_loading: bool,
    pub net_ports_view: bool,
    // 高级端口与连接
    pub net_search: Entity<InputState>,
    pub conn_rows: Vec<adv::TcpConn>,
    pub summary_rows: Vec<adv::ProcNetSummary>,
    pub conn_prev: adv::ConnRateMap,
    pub sel_net_row: Option<usize>,
    pub net_loading: bool,
    pub last_net_at: Option<Instant>,
    // 高级进程
    pub procs: Vec<adv::ProcDetail>,
    pub proc_search: Entity<InputState>,
    pub proc_env_search: Entity<InputState>,
    pub sel_proc: Option<u32>,
    pub procs_loading: bool,
    pub env_rows: Vec<(String, String)>,
    pub env_note: String,
    pub env_loading: bool,
    // 系统信息
    pub sys_report: adv::SysInfoReport,
    pub sys_cpu_prev: Option<Vec<u64>>,
    pub sys_net_prev: HashMap<String, (u64, u64, i64)>,
    pub sys_nic_bps: HashMap<String, (f64, f64)>,
    pub sys_loading: bool,
    pub sys_loaded_once: bool,
    pub last_sys_at: Option<Instant>,
    // 无限历史与字段选择
    pub hist_book: adv::HostHistory,
    pub hist_dirty: bool,
    pub hist_sub: usize,
    pub hist_search: Entity<InputState>,
    pub hist_sel: usize,
    pub hist_field: usize,
    pub hist_focus: FocusHandle,
    pub hist_confirm_clear: bool,
    // 快速路径 / 命令名补全浮层
    pub popup: Option<AdvPopup>,
    pub popup_paths: Vec<adv::PathEntry>,
    pub popup_texts: Vec<String>,
    pub extra_cmds: Vec<String>,
    pub extra_cmds_loaded: bool,
    pub popup_sel: usize,
    pub popup_dir: String,
    pub popup_loading: bool,
    pub popup_focus: FocusHandle,
    // 终端背景图
    pub bg_path: String,
    pub bg_opacity: f32,
    // 打包传输
    pub pack_busy: bool,
    _subs: Vec<Subscription>,
}

fn make_search_box(window: &mut Window, cx: &mut Context<SessionPane>, placeholder: &str) -> (Entity<InputState>, Subscription) {
    let inp = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
    let sub = cx.subscribe_in(&inp, window, |_: &mut SessionPane, _, ev: &InputEvent, _, cx| {
        if matches!(ev, InputEvent::Change) {
            cx.notify();
        }
    });
    (inp, sub)
}

impl AdvState {
    pub fn new(window: &mut Window, cx: &mut Context<SessionPane>) -> Self {
        let (net_search, s1) = make_search_box(window, cx, "筛选 IP / 端口 / 进程名…");
        let (proc_search, s2) = make_search_box(window, cx, "按名称 / 命令行 / 用户筛选进程…");
        let (proc_env_search, s3) = make_search_box(window, cx, "筛选环境变量…");
        let hist_search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索历史…"));
        let s4 = cx.subscribe_in(&hist_search, window, |this: &mut SessionPane, _, ev: &InputEvent, _, cx| {
            if matches!(ev, InputEvent::Change) {
                this.adv.hist_sel = 0;
                this.adv.hist_field = 0;
                cx.notify();
            }
        });
        Self {
            nic_checked: HashMap::new(),
            nic_rates: Vec::new(),
            nic_hist: HashMap::new(),
            net_tracker: adv::NetRateTracker::default(),
            nic_loading: false,
            net_ports_view: false,
            net_search,
            conn_rows: Vec::new(),
            summary_rows: Vec::new(),
            conn_prev: adv::ConnRateMap::new(),
            sel_net_row: None,
            net_loading: false,
            last_net_at: None,
            procs: Vec::new(),
            proc_search,
            proc_env_search,
            sel_proc: None,
            procs_loading: false,
            env_rows: Vec::new(),
            env_note: String::new(),
            env_loading: false,
            sys_report: adv::SysInfoReport::default(),
            sys_cpu_prev: None,
            sys_net_prev: HashMap::new(),
            sys_nic_bps: HashMap::new(),
            sys_loading: false,
            sys_loaded_once: false,
            last_sys_at: None,
            hist_book: adv::HostHistory::default(),
            hist_dirty: false,
            hist_sub: 0,
            hist_search,
            hist_sel: 0,
            hist_field: 0,
            hist_focus: cx.focus_handle(),
            hist_confirm_clear: false,
            popup: None,
            popup_paths: Vec::new(),
            popup_texts: Vec::new(),
            extra_cmds: Vec::new(),
            extra_cmds_loaded: false,
            popup_sel: 0,
            popup_dir: "/".to_string(),
            popup_loading: false,
            popup_focus: cx.focus_handle(),
            bg_path: String::new(),
            bg_opacity: 0.22,
            pack_busy: false,
            _subs: vec![s1, s2, s3, s4],
        }
    }
}

fn ip_scope_label(ip: &str) -> String {
    if ip == "0.0.0.0" || ip == "::" || ip == "*" {
        return "全部网卡".to_string();
    }
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        if v4.is_loopback() {
            return "本机回环".to_string();
        }
        if v4.is_private() {
            return format!("内网 {}", v4.octets()[0..2].iter().map(|o| o.to_string()).collect::<Vec<_>>().join("."));
        }
        if v4.is_link_local() {
            return "链路本地".to_string();
        }
        return "公网地址".to_string();
    }
    if ip == "::1" {
        "本机回环".to_string()
    } else {
        "IPv6 地址".to_string()
    }
}

impl SessionPane {
    pub fn adv_host_key(&self) -> String {
        format!("{}@{}:{}", self.server.user, self.server.host, self.server.port)
    }

    pub fn adv_init(&mut self) {
        if let Some(p) = hist_store_path() {
            let map = adv::load_history_map(&p);
            if let Some(h) = map.get(&self.adv_host_key()) {
                self.adv.hist_book = h.clone();
                self.history = h.cmds.clone();
            }
        }
        if let Some(bg) = load_bg_map().get(&self.adv_host_key()) {
            self.adv.bg_path = bg.path.clone();
            self.adv.bg_opacity = bg.opacity.clamp(0.05, 0.85);
        }
    }

    pub fn persist_bg_pref(&self) {
        if let Some(p) = bg_store_path() {
            let mut map = load_bg_map();
            if self.adv.bg_path.is_empty() {
                map.remove(&self.adv_host_key());
            } else {
                map.insert(self.adv_host_key(), BgPref { path: self.adv.bg_path.clone(), opacity: self.adv.bg_opacity });
            }
            if let Ok(s) = serde_json::to_string_pretty(&map) {
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(p, s);
            }
        }
    }

    pub fn record_history_cmd_adv(&mut self, cmd: &str) {
        adv::add_history_cmd(&mut self.adv.hist_book, cmd);
        self.history = self.adv.hist_book.cmds.clone();
        self.adv.hist_dirty = true;
    }

    pub fn record_history_path_adv(&mut self, path: &str) {
        adv::add_history_path(&mut self.adv.hist_book, path);
        self.adv.hist_dirty = true;
    }

    pub fn save_history_now(&mut self) {
        if !self.adv.hist_dirty {
            return;
        }
        if let Some(p) = hist_store_path() {
            let mut map = adv::load_history_map(&p);
            let key = self.adv_host_key();
            if let Some(other) = map.get(&key).cloned() {
                let mut merged = other.cmds.clone();
                let set: HashSet<String> = merged.iter().cloned().collect();
                for c in &self.adv.hist_book.cmds {
                    if !set.contains(c) {
                        merged.push(c.clone());
                    }
                }
                self.adv.hist_book.cmds = merged;
                let mut merged_paths: Vec<String> = other.paths;
                for pth in &self.adv.hist_book.paths {
                    if !merged_paths.contains(pth) {
                        merged_paths.push(pth.clone());
                    }
                }
                merged_paths.truncate(2000);
                self.adv.hist_book.paths = merged_paths;
            }
            map.insert(key, self.adv.hist_book.clone());
            if adv::save_history_map(&p, &map).is_ok() {
                self.adv.hist_dirty = false;
                self.history = self.adv.hist_book.cmds.clone();
            }
        }
    }

    pub fn set_bottom_tab_adv(&mut self, tab: BottomTab, window: &mut Window, cx: &mut Context<Self>) {
        self.bottom_tab = tab;
        self.adv.popup = None;
        self.adv.hist_confirm_clear = false;
        match tab {
            BottomTab::Net => {
                if self.adv.net_ports_view {
                    self.refresh_net_ports(window, cx);
                } else {
                    self.refresh_nic_rates(window, cx);
                }
            }
            BottomTab::Proc => {
                if self.adv.procs.is_empty() && !self.adv.procs_loading {
                    self.refresh_procs(window, cx);
                }
            }
            BottomTab::Sys => {
                if !self.adv.sys_loaded_once && !self.adv.sys_loading {
                    self.refresh_sys_info(window, cx);
                }
            }
            BottomTab::Hist => {
                self.adv.hist_focus.focus(window, cx);
            }
            _ => {}
        }
        cx.notify();
    }

    pub fn adv_on_metrics_tick(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.connected || self.connecting {
            return;
        }
        match self.bottom_tab {
            BottomTab::Net => {
                if self.adv.net_ports_view {
                    let due = self.adv.last_net_at.map(|t| t.elapsed() >= Duration::from_secs(6)).unwrap_or(true);
                    if due {
                        self.refresh_net_ports(window, cx);
                    }
                } else {
                    self.refresh_nic_rates(window, cx);
                }
            }
            BottomTab::Sys => {
                let due = self.adv.last_sys_at.map(|t| t.elapsed() >= Duration::from_secs(8)).unwrap_or(false);
                if due {
                    self.refresh_sys_info(window, cx);
                }
            }
            _ => {}
        }
        if self.adv.hist_dirty {
            self.save_history_now();
        }
    }

    // ---------------- 多网卡速率 ----------------
    pub fn refresh_nic_rates(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.adv.nic_loading || !self.connected {
            return;
        }
        self.adv.nic_loading = true;
        let server = self.server.clone();
        let (tx, mut rx) = mpsc::unbounded::<std::io::Result<Vec<(String, u64, u64)>>>() ;
        std::thread::Builder::new().name("rf-nic-rates".into()).spawn(move || {
            let r = run_exec(&server, "cat /proc/net/dev 2>/dev/null").map(|o| adv::parse_netdev(&o.stdout));
            let _ = tx.unbounded_send(r);
        }).ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(r) = rx.next().await {
                let _ = this.update_in(cx, |v, _, cx| {
                    v.adv.nic_loading = false;
                    if let Ok(list) = r {
                        let rates = v.adv.net_tracker.rates(list, now_ms());
                        for r in &rates {
                            v.adv.nic_checked.entry(r.name.clone()).or_insert(r.name != "lo");
                            let h = v.adv.nic_hist.entry(r.name.clone()).or_default();
                            h.push((r.rx_bps, r.tx_bps));
                            if h.len() > 60 {
                                h.remove(0);
                            }
                        }
                        v.adv.nic_rates = rates;
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    // ---------------- 高级端口与连接 ----------------
    pub fn refresh_net_ports(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.adv.net_loading || !self.connected {
            return;
        }
        self.adv.net_loading = true;
        self.adv.last_net_at = Some(Instant::now());
        let s1 = self.server.clone();
        let s2 = self.server.clone();
        let (tx, mut rx) = mpsc::unbounded::<(Vec<adv::ListenSocket>, Vec<adv::TcpConn>, i64)>() ;
        std::thread::Builder::new().name("rf-net-ports".into()).spawn(move || {
            let l = run_exec(&s1, adv::listen_script()).map(|o| adv::parse_listen_sockets(&o.stdout)).unwrap_or_default();
            let c = run_exec(&s2, adv::conns_script()).map(|o| adv::parse_tcp_conns(&o.stdout)).unwrap_or_default();
            let _ = tx.unbounded_send((l, c, now_ms()));
        }).ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some((l, mut c, t)) = rx.next().await {
                let _ = this.update_in(cx, |v, _, cx| {
                    let prev = std::mem::take(&mut v.adv.conn_prev);
                    v.adv.conn_prev = adv::apply_conn_rates(&mut c, &prev, t);
                    let prev_sel_key = v
                        .adv
                        .sel_net_row
                        .and_then(|i| v.adv.summary_rows.get(i))
                        .map(|r| (r.pid, r.listen_ip.clone(), r.port, r.proto.clone()));
                    v.adv.summary_rows = adv::summarize_net(&l, &c);
                    v.adv.conn_rows = c;
                    v.adv.net_loading = false;
                    // 自动刷新重排后按稳定标识找回原选中行，避免索引不变但选中了另一个进程/端口
                    v.adv.sel_net_row = prev_sel_key
                        .and_then(|k| {
                            v.adv.summary_rows.iter().position(|r| (r.pid, r.listen_ip.as_str(), r.port, r.proto.as_str()) == (k.0, k.1.as_str(), k.2, k.3.as_str()))
                        })
                        .or_else(|| if v.adv.summary_rows.is_empty() { None } else { Some(0) });
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    // ---------------- 高级进程 ----------------
    pub fn refresh_procs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.adv.procs_loading || !self.connected {
            return;
        }
        self.adv.procs_loading = true;
        let server = self.server.clone();
        let (tx, mut rx) = mpsc::unbounded::<Vec<adv::ProcDetail>>() ;
        std::thread::Builder::new().name("rf-proc-list".into()).spawn(move || {
            let rows = run_exec(&server, adv::proc_detail_script()).map(|o| adv::parse_proc_details(&o.stdout)).unwrap_or_default();
            let _ = tx.unbounded_send(rows);
        }).ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(rows) = rx.next().await {
                let _ = this.update_in(cx, |v, window, cx| {
                    v.adv.procs_loading = false;
                    v.adv.procs = rows;
                    let valid_sel = v.adv.sel_proc.filter(|pid| v.adv.procs.iter().any(|p| p.pid == *pid));
                    let next_sel = valid_sel.or_else(|| v.adv.procs.first().map(|p| p.pid));
                    let changed = next_sel != v.adv.sel_proc;
                    v.adv.sel_proc = next_sel;
                    if let Some(pid) = next_sel {
                        if changed || v.adv.env_rows.is_empty() {
                            v.load_proc_env(pid, window, cx);
                        }
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    pub fn load_proc_env(&mut self, pid: u32, window: &mut Window, cx: &mut Context<Self>) {
        self.adv.sel_proc = Some(pid);
        self.adv.env_loading = true;
        self.adv.env_note.clear();
        let server = self.server.clone();
        let (tx, mut rx) = mpsc::unbounded::<String>() ;
        std::thread::Builder::new().name("rf-proc-env".into()).spawn(move || {
            let out = run_exec(&server, &adv::env_script(pid)).map(|o| o.stdout).unwrap_or_else(|e| format!("__RF_ERR__:{e}"));
            let _ = tx.unbounded_send(out);
        }).ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(out) = rx.next().await {
                let _ = this.update_in(cx, |v, _, cx| {
                    if v.adv.sel_proc != Some(pid) {
                        return;
                    }
                    v.adv.env_loading = false;
                    if out.contains("__RF_NO_PERM__") {
                        v.adv.env_rows.clear();
                        v.adv.env_note = "当前用户无权读取该进程环境变量（仅限进程属主或 root）。".to_string();
                    } else if let Some(err) = out.strip_prefix("__RF_ERR__:") {
                        v.adv.env_rows.clear();
                        v.adv.env_note = format!("读取失败：{err}");
                    } else {
                        v.adv.env_rows = adv::parse_environ(&out);
                        v.adv.env_note = if v.adv.env_rows.is_empty() { "环境变量为空或进程已退出".to_string() } else { format!("共 {} 个环境变量", v.adv.env_rows.len()) };
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    pub fn show_kill_confirm(&mut self, pid: u32, name: String, extra_note: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        let pane = cx.entity().downgrade();
        let body: crate::prompt::MakeBody = Box::new(move |_submit, _w, cx| {
            let view = cx.new(|_| KillConfirmView { pid, name, extra_note, pane });
            Body {
                view: view.into(),
                has_keys: std::rc::Rc::new(|_: &Window, _: &App| false),
                enter: std::rc::Rc::new(|_: bool, _: &mut Window, _: &mut App| {}),
            }
        });
        crate::prompt::show_form_sized(format!("结束进程 — PID {pid}"), None, 520.0, body, vec![Button::cancel()], window, cx);
    }

    pub fn exec_kill_proc(&mut self, pid: u32, force: bool, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let server = self.server.clone();
        self.say(C_TERM_INFO, format!("执行 {} ({}) ...", adv::kill_cmd(pid, force), name));
        let (tx, mut rx) = mpsc::unbounded::<std::io::Result<rf_win::sftp::ExecOut>>() ;
        std::thread::Builder::new().name("rf-kill".into()).spawn(move || {
            let _ = tx.unbounded_send(run_exec(&server, &adv::kill_cmd(pid, force)));
        }).ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(r) = rx.next().await {
                let _ = this.update_in(cx, |v, window, cx| {
                    match r {
                        Ok(out) if out.status == 0 => {
                            v.say(C_TERM_PROMPT, format!("已向 {} (PID {pid}) 发送 {} 信号", name, if force { "SIGKILL" } else { "SIGTERM" }));
                            v.refresh_procs(window, cx);
                        }
                        Ok(out) => {
                            let msg = out.stderr.trim().to_string();
                            v.say(C_TERM_ERR, format!("结束 {name} ({pid}) 失败：{}", if msg.is_empty() { format!("退出码 {}", out.status) } else { msg.clone() }));
                            if !force {
                                v.show_kill_confirm(pid, name, Some(format!("SIGTERM 未成功（{msg}）。可以直接使用强制结束（kill -9），或检查权限是否足够。")), window, cx);
                            }
                        }
                        Err(e) => v.say(C_TERM_ERR, format!("结束进程出错：{e}")),
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    // ---------------- 系统信息 ----------------
    pub fn refresh_sys_info(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.adv.sys_loading || !self.connected {
            return;
        }
        self.adv.sys_loading = true;
        let server = self.server.clone();
        let prev_cpu = self.adv.sys_cpu_prev.clone();
        let prev_net = self.adv.sys_net_prev.clone();
        let (tx, mut rx) = mpsc::unbounded::<std::io::Result<(adv::SysInfoReport, Option<Vec<u64>>)>>() ;
        std::thread::Builder::new().name("rf-sysinfo".into()).spawn(move || {
            let r = run_exec(&server, adv::sysinfo_script()).map(|o| adv::parse_sysinfo(&o.stdout, prev_cpu.as_ref()));
            let _ = tx.unbounded_send(r);
        }).ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some(r) = rx.next().await {
                let _ = this.update_in(cx, |v, _, cx| {
                    v.adv.sys_loading = false;
                    if let Ok((rep, next_cpu)) = r {
                        let mut bps = HashMap::new();
                        let now = now_ms();
                        for (name, rx_b, tx_b) in &rep.nics {
                            if let Some((prx, ptx, pt)) = v.adv.sys_net_prev.get(name).copied() {
                                let dt = (now - pt) as f64 / 1000.0;
                                if dt > 0.05 {
                                    bps.insert(name.clone(), (rx_b.saturating_sub(prx) as f64 / dt, tx_b.saturating_sub(ptx) as f64 / dt));
                                }
                            }
                            v.adv.sys_net_prev.insert(name.clone(), (*rx_b, *tx_b, now));
                        }
                        v.adv.sys_report = rep;
                        v.adv.sys_cpu_prev = next_cpu;
                        v.adv.sys_nic_bps = bps;
                        v.adv.sys_loaded_once = true;
                        v.adv.last_sys_at = Some(Instant::now());
                    } else if let Err(e) = r {
                        v.say(C_TERM_ERR, format!("读取系统信息失败：{e}"));
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    // ---------------- 快速输入路径 / 命令浮层 ----------------
    fn smart_picker_is_path(&self, cx: &App) -> bool {
        let val = self.input.read(cx).value().to_string();
        let last = if val.ends_with(char::is_whitespace) { "" } else { val.split_whitespace().last().unwrap_or("") };
        if last.starts_with('/') || last.starts_with("~/") || last.starts_with("./") || last.starts_with("../") || last == "." || last == ".." {
            return true;
        }
        if val.contains(' ') {
            let first = val.split_whitespace().next().unwrap_or("");
            return matches!(first, "cd" | "ls" | "ll" | "cat" | "less" | "more" | "tail" | "head" | "vim" | "vi" | "nano" | "cp" | "mv" | "rm" | "chmod" | "chown" | "du");
        }
        false
    }

    pub fn toggle_smart_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.adv.popup.is_none() {
            if self.smart_picker_is_path(cx) {
                self.open_path_picker(window, cx);
            } else {
                self.open_cmd_picker(window, cx);
            }
        } else {
            match self.adv.popup {
                Some(AdvPopup::Path) => {
                    self.adv.popup = None;
                    self.open_cmd_picker(window, cx);
                }
                Some(AdvPopup::Cmd) => {
                    self.adv.popup = None;
                    self.open_path_picker(window, cx);
                }
                None => {}
            }
        }
    }

    pub fn open_path_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let val = self.input.read(cx).value().to_string();
        let last = if val.ends_with(char::is_whitespace) { String::new() } else { val.split_whitespace().last().unwrap_or("").to_string() };
        let dir = if last.starts_with('/') || last.starts_with('~') {
            if last.ends_with('/') { last.clone() } else { adv::parent_remote_path(&last) }
        } else if self.cwd.starts_with('/') {
            self.cwd.clone()
        } else {
            format!("/home/{}", self.server.user)
        };
        self.adv.popup = Some(AdvPopup::Path);
        self.load_path_picker_dir(dir, window, cx);
        self.adv.popup_focus.focus(window, cx);
        cx.notify();
    }

    pub fn load_path_picker_dir(&mut self, dir: String, window: &mut Window, cx: &mut Context<Self>) {
        self.adv.popup_loading = true;
        self.adv.popup_dir = dir.clone();
        self.adv.popup_sel = 0;
        let server = self.server.clone();
        let (tx, mut rx) = mpsc::unbounded::<(String, Vec<adv::PathEntry>)>() ;
        std::thread::Builder::new().name("rf-path-pick".into()).spawn(move || {
            let items = run_exec(&server, &adv::remote_ls_script(&dir)).map(|o| adv::parse_path_entries(&o.stdout)).unwrap_or_default();
            let _ = tx.unbounded_send((dir, items));
        }).ok();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Some((d, items)) = rx.next().await {
                let _ = this.update_in(cx, |v, _, cx| {
                    if v.adv.popup == Some(AdvPopup::Path) && v.adv.popup_dir == d {
                        v.adv.popup_paths = items;
                        v.adv.popup_loading = false;
                    }
                    cx.notify();
                });
            }
        });
        self._tasks.push(task);
    }

    pub fn open_cmd_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.adv.popup = Some(AdvPopup::Cmd);
        self.adv.popup_sel = 0;
        self.refresh_cmd_picker_items(cx);
        if !self.adv.extra_cmds_loaded {
            self.adv.extra_cmds_loaded = true;
            let server = self.server.clone();
            let (tx, mut rx) = mpsc::unbounded::<Vec<String>>() ;
            std::thread::Builder::new().name("rf-cmd-dict".into()).spawn(move || {
                let list = run_exec(&server, "ls /usr/bin /usr/local/bin /bin /sbin /usr/sbin 2>/dev/null | sort -u").map(|o| {
                    o.stdout.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).take(4000).collect()
                }).unwrap_or_default();
                let _ = tx.unbounded_send(list);
            }).ok();
            let task = cx.spawn_in(window, async move |this, cx| {
                if let Some(list) = rx.next().await {
                    let _ = this.update_in(cx, |v, _, cx| {
                        v.adv.extra_cmds = list;
                        if v.adv.popup == Some(AdvPopup::Cmd) {
                            v.refresh_cmd_picker_items(cx);
                            cx.notify();
                        }
                    });
                }
            });
            self._tasks.push(task);
        }
        self.adv.popup_focus.focus(window, cx);
        cx.notify();
    }

    pub fn refresh_cmd_picker_items(&mut self, cx: &mut App) {
        let val = self.input.read(cx).value().to_string();
        let prefix = if val.ends_with(char::is_whitespace) { "" } else { val.split_whitespace().last().unwrap_or("") };
        let prefix_clean = prefix.rsplit('/').next().unwrap_or(prefix);
        self.adv.popup_texts = adv::filter_cmd_names(prefix_clean, &self.adv.extra_cmds);
        self.adv.popup_sel = self.adv.popup_sel.min(self.adv.popup_texts.len().saturating_sub(1));
    }

    pub fn insert_into_command_input(&mut self, text: &str, close_popup: bool, window: &mut Window, cx: &mut Context<Self>) {
        let piece = format!("{text} ");
        self.input.update(cx, |s, cx| s.insert(piece, window, cx));
        if close_popup {
            self.adv.popup = None;
        }
        self.input.read(cx).focus_handle(cx).focus(window, cx);
        cx.notify();
    }

    fn insert_full_path_into_input(&mut self, full: &str, window: &mut Window, cx: &mut Context<Self>) {
        let cur = self.input.read(cx).value().to_string();
        let next = adv::replace_last_token_with_path(&cur, full);
        self.input.update(cx, |s, cx| s.set_value(next, window, cx));
        self.adv.popup = None;
        self.input.read(cx).focus_handle(cx).focus(window, cx);
        cx.notify();
    }

    pub fn pick_path_entry(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(entry) = self.adv.popup_paths.get(idx).cloned() else { return };
        self.adv.popup_sel = idx;
        if entry.is_dir {
            let dir = adv::join_remote_path(&self.adv.popup_dir, &entry.name);
            self.load_path_picker_dir(dir, window, cx);
        } else {
            let full = adv::join_remote_path(&self.adv.popup_dir, &entry.name);
            self.insert_full_path_into_input(&full, window, cx);
        }
    }

    pub fn insert_selected_popup(&mut self, shift: bool, window: &mut Window, cx: &mut Context<Self>) {
        match self.adv.popup {
            Some(AdvPopup::Path) => {
                if let Some(e) = self.adv.popup_paths.get(self.adv.popup_sel).cloned() {
                    let full = adv::join_remote_path(&self.adv.popup_dir, &e.name);
                    if e.is_dir && !shift {
                        self.load_path_picker_dir(full, window, cx);
                    } else {
                        self.insert_full_path_into_input(&full, window, cx);
                    }
                }
            }
            Some(AdvPopup::Cmd) => {
                if let Some(name) = self.adv.popup_texts.get(self.adv.popup_sel).cloned() {
                    let cur = self.input.read(cx).value().to_string();
                    if !cur.ends_with(char::is_whitespace) {
                        if let Some((head, _)) = cur.rsplit_once(char::is_whitespace) {
                            self.input.update(cx, |s, cx| s.set_value(format!("{head} "), window, cx));
                        } else {
                            self.input.update(cx, |s, cx| s.set_value(String::new(), window, cx));
                        }
                    }
                    self.insert_into_command_input(&name, true, window, cx);
                }
            }
            None => {}
        }
    }

    pub fn handle_popup_key(&mut self, key: &str, shift: bool, window: &mut Window, cx: &mut Context<Self>) -> bool {
        match key {
            "escape" => {
                self.adv.popup = None;
                self.input.read(cx).focus_handle(cx).focus(window, cx);
                cx.notify();
                true
            }
            "up" | "down" => {
                let len = match self.adv.popup {
                    Some(AdvPopup::Path) => self.adv.popup_paths.len(),
                    Some(AdvPopup::Cmd) => self.adv.popup_texts.len(),
                    None => 0,
                };
                if len > 0 {
                    if key == "up" {
                        self.adv.popup_sel = if self.adv.popup_sel == 0 { len - 1 } else { self.adv.popup_sel - 1 };
                    } else {
                        self.adv.popup_sel = (self.adv.popup_sel + 1) % len;
                    }
                    cx.notify();
                }
                true
            }
            "enter" => {
                self.insert_selected_popup(shift, window, cx);
                true
            }
            "backspace" if self.adv.popup == Some(AdvPopup::Path) => {
                let parent = adv::parent_remote_path(&self.adv.popup_dir);
                self.load_path_picker_dir(parent, window, cx);
                cx.notify();
                true
            }
            _ => false,
        }
    }

    // ---------------- 历史选择与字段插入 ----------------
    pub fn hist_filtered_cmds(&self, cx: &App) -> Vec<String> {
        let q = self.adv.hist_search.read(cx).value().trim().to_lowercase();
        self.adv.hist_book.cmds.iter().rev().filter(|c| q.is_empty() || c.to_lowercase().contains(&q)).take(1000).cloned().collect()
    }

    pub fn hist_filtered_paths(&self, cx: &App) -> Vec<String> {
        let q = self.adv.hist_search.read(cx).value().trim().to_lowercase();
        self.adv.hist_book.paths.iter().filter(|p| q.is_empty() || p.to_lowercase().contains(&q)).take(1000).cloned().collect()
    }

    pub fn hist_current_text(&self, cx: &App) -> String {
        if self.adv.hist_sub == 0 {
            let list = self.hist_filtered_cmds(cx);
            if list.is_empty() { return String::new(); }
            list.get(self.adv.hist_sel.min(list.len() - 1)).cloned().unwrap_or_default()
        } else {
            let list = self.hist_filtered_paths(cx);
            if list.is_empty() { return String::new(); }
            list.get(self.adv.hist_sel.min(list.len() - 1)).cloned().unwrap_or_default()
        }
    }

    pub fn move_hist_field(&mut self, left: bool, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.hist_current_text(cx);
        let fields = adv::split_shell_fields(&text);
        if fields.is_empty() {
            return;
        }
        if left {
            self.adv.hist_field = if self.adv.hist_field == 0 { fields.len() - 1 } else { self.adv.hist_field - 1 };
        } else {
            self.adv.hist_field = (self.adv.hist_field + 1) % fields.len();
        }
        self.adv.hist_focus.focus(window, cx);
        cx.notify();
    }

    pub fn insert_hist_field_or_row(&mut self, whole_row: bool, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.hist_current_text(cx);
        if text.is_empty() {
            return;
        }
        if whole_row || self.adv.hist_sub == 1 {
            self.input.update(cx, |s, cx| s.set_value(text, window, cx));
            self.input.read(cx).focus_handle(cx).focus(window, cx);
            self.adv.popup = None;
            cx.notify();
        } else {
            let fields = adv::split_shell_fields(&text);
            if let Some(f) = fields.get(self.adv.hist_field.min(fields.len().saturating_sub(1))) {
                // 分词时引号已被剥离，插回 shell 输入行前需重新转义，确保仍是单个参数且不发生意外展开
                self.insert_into_command_input(&adv::shell_quote(f), false, window, cx);
            }
        }
    }

    pub fn clear_adv_history(&mut self, cx: &mut Context<Self>) {
        if self.adv.hist_sub == 0 {
            self.adv.hist_book.cmds.clear();
            self.history.clear();
        } else {
            self.adv.hist_book.paths.clear();
        }
        self.adv.hist_sel = 0;
        self.adv.hist_field = 0;
        self.adv.hist_confirm_clear = false;
        // 清空属于权威删除，直接覆盖写磁盘该 host 项；不能走 save_history_now 的并集合并（否则会把旧记录立刻恢复）。
        if let Some(p) = hist_store_path() {
            self.adv.hist_dirty = adv::overwrite_history_host(&p, &self.adv_host_key(), &self.adv.hist_book).is_err();
        } else {
            self.adv.hist_dirty = false;
        }
        self.history = self.adv.hist_book.cmds.clone();
        cx.notify();
    }

    // ---------------- 终端背景图 ----------------
    pub fn pick_terminal_bg_image(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions { files: true, directories: false, multiple: false, prompt: Some("选择一张本机图片作为当前服务器终端背景".into()) });
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(p) = paths.into_iter().next() {
                    let _ = this.update_in(cx, |v, _, cx| {
                        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                        if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "bmp" | "webp" | "gif") {
                            v.say(C_TERM_ERR, "请选择常见图片格式（png/jpg/jpeg/bmp/webp/gif）。");
                        } else {
                            v.adv.bg_path = p.to_string_lossy().to_string();
                            v.persist_bg_pref();
                            v.say(C_TERM_PROMPT, format!("已设置终端背景图：{}（工具栏「背景-」「背景+」可调深浅，「清背景」移除）", p.display()));
                        }
                        cx.notify();
                    });
                }
            }
        });
        self._tasks.push(task);
    }

    // ---------------- 打包传输入口 ----------------
    pub fn start_pack_upload_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.adv.pack_busy {
            self.say(C_TERM_INFO, "当前会话已有打包任务在进行中，请稍候。");
            cx.notify();
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: true,
            multiple: true,
            prompt: Some("选择要打包上传到当前远程目录的本机文件/文件夹".into()),
        });
        let dest_remote = self.remote_dir.clone();
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if !paths.is_empty() {
                    let _ = this.update_in(cx, |v, window, cx| v.run_pack_upload_job(paths, dest_remote.clone(), window, cx));
                }
            }
        });
        self._tasks.push(task);
    }

    pub fn start_pack_download_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.selected_row().map(|r| (r.name.clone(), r.is_dir)) {
            Some((name, _)) => self.start_pack_download_item(name, false, window, cx),
            None => {
                self.say(C_TERM_INFO, "请先选中要打包下载的文件/文件夹，或点「打包当前目录」。");
                cx.notify();
            }
        }
    }

    pub fn start_pack_download_item(&mut self, name: String, whole_dir: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.adv.pack_busy {
            self.say(C_TERM_INFO, "当前会话已有打包任务在进行中，请稍候。");
            cx.notify();
            return;
        }
        let cwd = self.remote_dir.clone();
        let prompt_msg = if whole_dir {
            format!("选择把远程当前目录（{cwd}）的打包内容解压到哪个本地文件夹：")
        } else {
            format!("选择把 {name} 打包后的内容解压到哪个本地文件夹（同名文件会覆盖）：")
        };
        let rx = cx.prompt_for_paths(PathPromptOptions { files: false, directories: true, multiple: false, prompt: Some(prompt_msg.into()) });
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(dirs))) = rx.await {
                if let Some(dest) = dirs.into_iter().next() {
                    let _ = this.update_in(cx, |v, window, cx| v.run_pack_download_job(name, cwd, whole_dir, dest, window, cx));
                }
            }
        });
        self._tasks.push(task);
    }

    fn run_pack_upload_job(&mut self, locals: Vec<PathBuf>, remote_dest: String, window: &mut Window, cx: &mut Context<Self>) {
        self.adv.pack_busy = true;
        let shared = Arc::new(Mutex::new(PackShared::new("打包上传")));
        let cancel = Arc::new(AtomicBool::new(false));
        let server = self.server.clone();
        let sh_worker = shared.clone();
        let cancel_worker = cancel.clone();

        std::thread::Builder::new().name("rf-pack-up".into()).spawn(move || {
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let file_name = format!(".rf-pack-up-{}-{}.tar.gz", std::process::id(), nanos);
            let local_tmp = std::env::temp_dir().join(&file_name);
            let remote_tmp = format!("/tmp/{file_name}");
            let t_start = Instant::now();
            let res: Result<(), String> = (|| {
                push_pack_log(&sh_worker, format!("开始本地压缩 {} 个项目…", locals.len()));
                adv::pack_local_tar_gz(
                    &locals,
                    &local_tmp,
                    &|s| push_pack_log(&sh_worker, s),
                    &|done, total| set_pack_progress(&sh_worker, done, total, "本地压缩中"),
                    &|| cancel_worker.load(Ordering::Relaxed),
                ).map_err(|e| format!("本地打包失败：{e}"))?;
                if cancel_worker.load(Ordering::Relaxed) {
                    return Err("已取消".to_string());
                }
                let local_size = std::fs::metadata(&local_tmp).map(|m| m.len()).unwrap_or(0);
                push_pack_log(&sh_worker, format!("本地压缩完成 {} KB，开始上传 SFTP…", local_size / 1024));
                prime_password(&server);
                let dir_url = server.dir_url("/tmp");
                rf_win::sftp::upload_file_progress(
                    &local_tmp,
                    &dir_url,
                    &file_name,
                    &|done, total| set_pack_progress(&sh_worker, done, total, "上传压缩包中"),
                    &|| cancel_worker.load(Ordering::Relaxed),
                ).map_err(|e| format!("上传压缩包失败：{e}"))?;
                if cancel_worker.load(Ordering::Relaxed) {
                    return Err("已取消，已清理远端临时包".to_string());
                }
                push_pack_log(&sh_worker, format!("上传完成，远端自动解压到 {} 并删除临时包…", remote_dest));
                set_pack_stage(&sh_worker, "远端解压中…", 97.0);
                let cmd = adv::pack_upload_remote_unpack_cmd(&remote_tmp, &remote_dest);
                let out = run_exec(&server, &cmd).map_err(|e| format!("远端解压执行失败：{e}"))?;
                if out.status != 0 {
                    return Err(format!("远端解压失败（退出码 {}）：{}", out.status, out.stderr.trim()));
                }
                Ok(())
            })();
            // 统一兜底清理本地与远端临时压缩包（覆盖压缩失败/取消、上传失败/取消等所有提前返回出口）
            let _ = std::fs::remove_file(&local_tmp);
            let _ = run_exec(&server, &adv::remote_cleanup_cmd(std::slice::from_ref(&remote_tmp)));
            match res {
                Ok(()) => {
                    push_pack_log(&sh_worker, format!("打包上传全部完成！总耗时 {:.1} 秒", t_start.elapsed().as_secs_f64()));
                    finish_pack(&sh_worker, true, "打包上传完成");
                }
                Err(e) => {
                    let ok = e.contains("已取消");
                    push_pack_log(&sh_worker, format!("结果：{e}"));
                    finish_pack(&sh_worker, ok, if ok { "已取消" } else { "打包上传失败" });
                }
            }
        }).ok();

        self.open_pack_modal("打包上传 — 本地压缩 + 上传 + 远端解压", shared, cancel, window, cx);
    }

    fn run_pack_download_job(&mut self, name: String, cwd: String, whole_dir: bool, dest_dir: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        self.adv.pack_busy = true;
        let label = if whole_dir { "打包当前目录".to_string() } else { name.clone() };
        let shared = Arc::new(Mutex::new(PackShared::new("打包下载")));
        let cancel = Arc::new(AtomicBool::new(false));
        let server = self.server.clone();
        let sh_worker = shared.clone();
        let cancel_worker = cancel.clone();

        std::thread::Builder::new().name("rf-pack-dl".into()).spawn(move || {
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let file_name = format!(".rf-pack-dl-{}-{}.tar.gz", std::process::id(), nanos);
            let remote_tmp = format!("/tmp/{file_name}");
            let local_tmp = std::env::temp_dir().join(&file_name);
            let t_start = Instant::now();
            let res: Result<(), String> = (|| {
                let quoted_list: Vec<String> = if whole_dir { vec![".".to_string()] } else { vec![adv::shell_quote(&name)] };
                push_pack_log(&sh_worker, format!("远端压缩 {}（{}）…", if whole_dir { "当前目录全部内容" } else { name.as_str() }, cwd));
                set_pack_stage(&sh_worker, "远端 tar 压缩中…", 4.0);
                let pack_cmd = adv::pack_download_remote_cmd(&quoted_list, &cwd, &remote_tmp);
                let out = run_exec(&server, &pack_cmd).map_err(|e| format!("远端压缩执行失败：{e}"))?;
                if out.status != 0 {
                    return Err(format!("远端压缩失败（退出码 {}）：{}", out.status, out.stderr.trim()));
                }
                if cancel_worker.load(Ordering::Relaxed) {
                    return Err("已取消".to_string());
                }
                push_pack_log(&sh_worker, "远端压缩完成，开始 SFTP 下载…");
                prime_password(&server);
                let file_url = server.file_url("/tmp", &file_name);
                rf_win::sftp::download_file_progress(
                    &file_url,
                    &local_tmp,
                    &|done, total| set_pack_progress(&sh_worker, done, total, "下载压缩包中"),
                    &|| cancel_worker.load(Ordering::Relaxed),
                ).map_err(|e| format!("下载压缩包失败：{e}"))?;
                if cancel_worker.load(Ordering::Relaxed) {
                    return Err("已取消".to_string());
                }
                push_pack_log(&sh_worker, format!("开始本地解压到 {} …", dest_dir.display()));
                adv::unpack_local_tar_gz(
                    &local_tmp,
                    &dest_dir,
                    &|s| push_pack_log(&sh_worker, s),
                    &|| cancel_worker.load(Ordering::Relaxed),
                ).map_err(|e| format!("本地解压失败：{e}"))?;
                push_pack_log(&sh_worker, format!("本地解压完成 → {}", dest_dir.display()));
                Ok(())
            })();
            // 统一兜底清理远端临时包与本地临时下载包（覆盖远端压缩、下载失败/取消、本地解压失败/取消等全部出口）
            let _ = run_exec(&server, &adv::remote_cleanup_cmd(std::slice::from_ref(&remote_tmp)));
            let _ = std::fs::remove_file(&local_tmp);
            match res {
                Ok(()) => {
                    push_pack_log(&sh_worker, format!("打包下载全部完成！总耗时 {:.1} 秒", t_start.elapsed().as_secs_f64()));
                    finish_pack(&sh_worker, true, "打包下载完成");
                }
                Err(e) => {
                    let ok = e.contains("已取消");
                    push_pack_log(&sh_worker, format!("结果：{e}"));
                    finish_pack(&sh_worker, ok, if ok { "已取消" } else { "打包下载失败" });
                }
            }
        }).ok();

        self.open_pack_modal(&format!("打包下载 — {label}"), shared, cancel, window, cx);
    }

    fn open_pack_modal(&mut self, title: &str, shared: Arc<Mutex<PackShared>>, cancel: Arc<AtomicBool>, window: &mut Window, cx: &mut Context<Self>) {
        let title_s = title.to_string();
        let shared_for_body = shared.clone();
        let cancel_for_body = cancel.clone();
        let body: crate::prompt::MakeBody = Box::new(move |_submit, window, cx| {
            let view = cx.new(|cx| PackProgressView::new(shared_for_body, cancel_for_body, window, cx));
            Body {
                view: view.into(),
                has_keys: std::rc::Rc::new(|_: &Window, _: &App| false),
                enter: std::rc::Rc::new(|_: bool, _: &mut Window, _: &mut App| {}),
            }
        });
        let shared_btn = shared.clone();
        crate::prompt::show_form_sized(title_s, None, 620.0, body, vec![Button::new("关闭", Kind::Primary, move |_t, _window, _cx| {
            let running = shared_btn.lock().map(|s| !s.done).unwrap_or(false);
            if running {
                Err("任务仍在进行中。可点击窗口内的「取消任务」，或直接按 Esc / 右上角关闭自动取消。".to_string())
            } else {
                Ok(())
            }
        })], window, cx);

        let shared_poll = shared.clone();
        let cancel_poll = cancel.clone();
        let task = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(500)).await;
                let (done, closed_early) = shared_poll.lock().map(|s| (s.done, !s.modal_open && !s.done)).unwrap_or((true, false));
                if closed_early {
                    // 提前关闭只发取消信号并继续轮询至 worker 收尾完成，绝不提前释放 pack_busy
                    cancel_poll.store(true, Ordering::Relaxed);
                }
                if done {
                    let modal_was_open = shared_poll.lock().map(|s| s.modal_open).unwrap_or(false);
                    let summary: Vec<String> = shared_poll.lock().map(|s| {
                        let n = s.logs.len();
                        let start = n.saturating_sub(5);
                        s.logs[start..].to_vec()
                    }).unwrap_or_default();
                    let _ = this.update_in(cx, |v, window, cx| {
                        v.adv.pack_busy = false;
                        if modal_was_open {
                            v.refresh_files(window, cx);
                            for l in summary {
                                v.say(C_TERM_INFO, format!("[打包] {l}"));
                            }
                        }
                        cx.notify();
                    });
                    break;
                }
            }
        });
        self._tasks.push(task);
    }
}

fn push_pack_log(sh: &Arc<Mutex<PackShared>>, line: impl Into<String>) {
    if let Ok(mut s) = sh.lock() {
        s.logs.push(line.into());
        if s.logs.len() > 2000 {
            s.logs.remove(0);
        }
    }
}

fn set_pack_progress(sh: &Arc<Mutex<PackShared>>, done: u64, total: u64, stage: &str) {
    if let Ok(mut s) = sh.lock() {
        s.done_bytes = done;
        s.total_bytes = total;
        s.stage = stage.to_string();
        if total > 0 {
            s.pct = (done as f32 * 100.0 / total as f32).clamp(0.0, 100.0);
        }
    }
}

fn set_pack_stage(sh: &Arc<Mutex<PackShared>>, stage: &str, pct: f32) {
    if let Ok(mut s) = sh.lock() {
        s.stage = stage.to_string();
        s.pct = pct;
    }
}

fn finish_pack(sh: &Arc<Mutex<PackShared>>, ok: bool, status: &str) {
    if let Ok(mut s) = sh.lock() {
        s.done = true;
        s.ok = ok;
        s.stage = status.to_string();
        s.pct = 100.0;
    }
}

struct PackShared {
    stage: String,
    logs: Vec<String>,
    done_bytes: u64,
    total_bytes: u64,
    pct: f32,
    done: bool,
    ok: bool,
    modal_open: bool,
}

impl PackShared {
    fn new(stage: &str) -> Self {
        Self { stage: stage.to_string(), logs: Vec::new(), done_bytes: 0, total_bytes: 0, pct: 0.0, done: false, ok: false, modal_open: true }
    }
}

struct PackProgressView {
    shared: Arc<Mutex<PackShared>>,
    cancel: Arc<AtomicBool>,
    scroll: ScrollHandle,
    _task: Task<()>,
}

impl Drop for PackProgressView {
    fn drop(&mut self) {
        if let Ok(mut s) = self.shared.lock() {
            s.modal_open = false;
        }
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl PackProgressView {
    fn new(shared: Arc<Mutex<PackShared>>, cancel: Arc<AtomicBool>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let task = cx.spawn_in(window, async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_millis(200)).await;
            let ok = this.update_in(cx, |v, _, cx| {
                v.scroll.scroll_to_bottom();
                cx.notify();
            });
            if ok.is_err() {
                break;
            }
        });
        Self { shared, cancel, scroll: ScrollHandle::default(), _task: task }
    }
}

impl Render for PackProgressView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let (stage, logs, pct, done, ok, bytes_txt) = {
            let s = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let bt = if s.total_bytes > 0 { format!("{} / {}", format::size(s.done_bytes), format::size(s.total_bytes)) } else { String::new() };
            (s.stage.clone(), s.logs.clone(), s.pct, s.done, s.ok, bt)
        };
        let status_color: Hsla = if !done { p.accent } else if ok { rgb(0x16a34a).into() } else { p.danger };
        let mut log_list = v_flex().gap_0p5();
        for l in &logs {
            log_list = log_list.child(div().w_full().font_family("Cascadia Mono").text_size(px(12.)).text_color(p.text).child(l.clone()));
        }
        v_flex()
            .w_full()
            .gap_2()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_xs().text_color(status_color).font_weight(FontWeight::SEMIBOLD).child(stage))
                    .child(div().text_xs().text_color(p.text_tertiary).child(format!("{}  {:.0}%", bytes_txt, pct))),
            )
            .child(
                div()
                    .w_full()
                    .h(px(8.))
                    .rounded_full()
                    .bg(p.hover)
                    .child(div().h_full().rounded_full().bg(status_color).w(relative((pct / 100.0).clamp(0.0, 1.0)))),
            )
            .child(
                div()
                    .id("pack-progress-logs")
                    .w_full()
                    .h(px(320.))
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll)
                    .rounded(theme::RADIUS_SM)
                    .border_1()
                    .border_color(p.border)
                    .bg(p.sidebar_bg)
                    .p_2()
                    .child(log_list),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .child(div().text_xs().text_color(p.text_tertiary).child("关闭弹窗会自动取消未完成的任务并清理临时文件"))
                    .when(!done, |row| {
                        row.child(
                            div()
                                .id("pack-cancel-btn")
                                .px_3()
                                .py_1()
                                .rounded(theme::RADIUS_SM)
                                .bg(p.danger.opacity(0.12))
                                .text_color(p.danger)
                                .text_xs()
                                .cursor_pointer()
                                .hover(|s| s.bg(p.danger.opacity(0.22)))
                                .child("取消任务")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel.store(true, Ordering::Relaxed);
                                    push_pack_log(&this.shared, "正在取消任务并清理临时文件…".to_string());
                                    cx.notify();
                                })),
                        )
                    }),
            )
    }
}

// ---------------------------------------------------------------------------
// 结束进程二次确认弹窗视图（含 SIGTERM / SIGKILL 两种明确选项）
// ---------------------------------------------------------------------------

struct KillConfirmView {
    pid: u32,
    name: String,
    extra_note: Option<String>,
    pane: gpui::WeakEntity<SessionPane>,
}

impl Render for KillConfirmView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let pane1 = self.pane.clone();
        let pane2 = self.pane.clone();
        let pid = self.pid;
        let name1 = self.name.clone();
        let name2 = self.name.clone();
        let note = self.extra_note.clone();
        v_flex()
            .w_full()
            .gap_3()
            .child(div().text_sm().text_color(p.text).child(format!("目标进程：{name1}  ·  PID {pid}")))
            .when_some(note, |col, n| {
                col.child(div().w_full().p_2().rounded(theme::RADIUS_SM).bg(p.danger.opacity(0.08)).text_xs().text_color(p.danger).child(n))
            })
            .child(
                div()
                    .text_xs()
                    .text_color(p.text_secondary)
                    .child("「正常结束」发送 SIGTERM（推荐，允许进程保存数据后退出）；「强制结束」发送 kill -9（SIGKILL，进程无法捕获，可能丢失未保存数据）。"),
            )
            .child(
                h_flex()
                    .w_full()
                    .justify_end()
                    .gap_2()
                    .pt_1()
                    .child(
                        div()
                            .id("kill-sigkill-btn")
                            .px_3()
                            .py_1()
                            .rounded(theme::RADIUS_SM)
                            .bg(p.danger)
                            .text_color(rgb(0xffffff))
                            .text_xs()
                            .cursor_pointer()
                            .child("强制结束 (kill -9)")
                            .on_click(cx.listener(move |_, _, window, cx| {
                                let _ = pane2.update(cx, |v, cx| v.exec_kill_proc(pid, true, name2.clone(), window, cx));
                                crate::prompt::close(window, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("kill-sigterm-btn")
                            .px_3()
                            .py_1()
                            .rounded(theme::RADIUS_SM)
                            .bg(p.accent)
                            .text_color(rgb(0xffffff))
                            .text_xs()
                            .cursor_pointer()
                            .child("正常结束 (SIGTERM)")
                            .on_click(cx.listener(move |_, _, window, cx| {
                                let _ = pane1.update(cx, |v, cx| v.exec_kill_proc(pid, false, name1.clone(), window, cx));
                                crate::prompt::close(window, cx);
                            })),
                    ),
            )
    }
}

// ---------------------------------------------------------------------------
// 全局按键拦截器（在 Input 自身快捷键 action 匹配前处理 Tab / Alt 组合键）
// ---------------------------------------------------------------------------

pub fn install_adv_keystroke(pane_weak: gpui::WeakEntity<SessionPane>, window: &Window, cx: &mut Context<SessionPane>) -> Subscription {
    let win_id = window.window_handle().window_id();
    cx.intercept_keystrokes(move |ev, window, cx| {
        if window.window_handle().window_id() != win_id {
            return;
        }
        let ks = &ev.keystroke;
        let key = ks.key.clone();
        let ctrl = ks.modifiers.control;
        let alt = ks.modifiers.alt;
        let shift = ks.modifiers.shift;
        let meta = ks.modifiers.platform;
        if ctrl || meta {
            return;
        }
        let Some(h) = pane_weak.upgrade() else { return };
        h.update(cx, |this, cx| {
            let input_focused = this.input.read(cx).focus_handle(cx).is_focused(window);
            // Alt+快捷键：页签切换与历史字段左右切换
            if alt {
                let handled = match key.as_str() {
                    "p" => { this.set_bottom_tab_adv(BottomTab::Proc, window, cx); true }
                    "n" => { this.set_bottom_tab_adv(BottomTab::Net, window, cx); true }
                    "i" => { this.set_bottom_tab_adv(BottomTab::Sys, window, cx); true }
                    "h" => {
                        if this.bottom_tab == BottomTab::Hist { this.set_bottom_tab_adv(BottomTab::Files, window, cx); } else { this.set_bottom_tab_adv(BottomTab::Hist, window, cx); }
                        true
                    }
                    "f" => { this.set_bottom_tab_adv(BottomTab::Files, window, cx); true }
                    "left" => { this.set_bottom_tab_adv(BottomTab::Hist, window, cx); this.move_hist_field(true, window, cx); true }
                    "right" => { this.set_bottom_tab_adv(BottomTab::Hist, window, cx); this.move_hist_field(false, window, cx); true }
                    "backspace" if this.adv.popup == Some(AdvPopup::Path) => {
                        let parent = adv::parent_remote_path(&this.adv.popup_dir);
                        this.load_path_picker_dir(parent, window, cx);
                        true
                    }
                    _ => false,
                };
                if handled {
                    window.prevent_default();
                    cx.stop_propagation();
                }
                return;
            }
            // 输入框聚焦时：Tab 打开/切换路径与命令补全，浮层打开时 Esc / ↑↓ 接管
            if input_focused {
                if key == "tab" {
                    this.toggle_smart_picker(window, cx);
                    window.prevent_default();
                    cx.stop_propagation();
                    return;
                }
                if this.adv.popup.is_some() && matches!(key.as_str(), "escape" | "up" | "down" | "enter") {
                    // Enter 在浮层聚焦外（仍在 input 中打字）只关闭浮层并把焦点留给 input，正常 Enter 执行命令交给 input 处理
                    if key == "enter" {
                        this.insert_selected_popup(shift, window, cx);
                    } else {
                        this.handle_popup_key(&key, shift, window, cx);
                    }
                    window.prevent_default();
                    cx.stop_propagation();
                }
            }
        });
    })
}

fn stroke_poly(points: &[Point<Pixels>], width: f32) -> Option<gpui::Path> {
    let mut b = PathBuilder::stroke(px(width));
    b.add_polygon(points, false);
    b.build().ok()
}

fn small_btn(id: impl Into<ElementId>, label: impl Into<SharedString>, primary: bool, p: &Palette) -> Stateful<Div> {
    div()
        .id(id)
        .px_2()
        .py_0p5()
        .rounded(theme::RADIUS_SM)
        .text_xs()
        .cursor_pointer()
        .bg(if primary { p.accent } else { p.accent.opacity(0.1) })
        .text_color(if primary { rgb(0xffffff).into() } else { p.accent })
        .hover(|s| s.opacity(0.85))
        .child(label.into())
}

fn cell_flex(txt: impl Into<SharedString>, color: Hsla) -> Div {
    div().flex_1().min_w_0().text_xs().text_color(color).overflow_hidden().whitespace_nowrap().text_ellipsis().child(txt.into())
}

fn cell_w(w: f32, txt: impl Into<SharedString>, color: Hsla) -> Div {
    div().w(px(w)).flex_shrink_0().text_xs().text_color(color).overflow_hidden().whitespace_nowrap().text_ellipsis().child(txt.into())
}

fn section_card(title: &str, p: &Palette) -> Div {
    v_flex()
        .w_full()
        .p_2p5()
        .gap_2()
        .rounded(theme::RADIUS_SM)
        .border_1()
        .border_color(p.border)
        .bg(p.content_bg)
        .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child(title.to_string()))
}

fn sub_tab_btn(id: &str, label: impl Into<SharedString>, active: bool, p: &Palette) -> Stateful<Div> {
    div()
        .id(id.to_string())
        .px_3()
        .py_1()
        .rounded(theme::RADIUS_SM)
        .text_xs()
        .cursor_pointer()
        .bg(if active { p.selection } else { p.content_bg })
        .text_color(if active { p.accent } else { p.text_secondary })
        .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
        .border_1()
        .border_color(if active { p.accent.opacity(0.4) } else { p.border })
        .child(label.into())
}

impl SessionPane {
    pub fn adv_render_tab_bar(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let mut left = h_flex().items_center().gap_0p5().pl_1();
        for tab in BottomTab::ALL {
            let active = self.bottom_tab == tab;
            left = left.child(
                div()
                    .id(("bottom-tab-v2", tab as usize))
                    .px_2p5()
                    .h(px(31.))
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .cursor_pointer()
                    .border_b_2()
                    .border_color(if active { p.accent } else { p.content_bg })
                    .text_color(if active { p.accent } else { p.text_secondary })
                    .font_weight(if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL })
                    .child(Icon::new(tab.icon()).size(px(12.)).text_color(if active { p.accent } else { p.text_tertiary }))
                    .child(div().text_xs().child(tab.label()))
                    .on_click(cx.listener(move |this, _, window, cx| this.set_bottom_tab_adv(tab, window, cx))),
            );
        }
        h_flex()
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .border_b_1()
            .border_color(p.divider)
            .child(left)
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .pr_2()
                    .when(self.adv.pack_busy, |row| row.child(div().text_xs().text_color(p.accent).child("打包任务进行中…")))
                    .when(self.bottom_tab == BottomTab::Files, |row| {
                        row.child(icon_btn("fs-mainwin-btn", L::FolderOpen, "在主窗口文件管理器中打开当前目录", p).on_click(cx.listener(|this, _, _, cx| this.open_in_main_window(cx))))
                    }),
            )
    }

    pub fn adv_render_tab_body(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        match self.bottom_tab {
            BottomTab::Proc => self.adv_proc_view(p, cx),
            BottomTab::Net => self.adv_net_view(p, cx),
            BottomTab::Sys => self.adv_sys_view(p, cx),
            BottomTab::Hist => self.adv_hist_view(p, cx),
            _ => v_flex(),
        }
    }

    pub fn adv_render_terminal_bg(&self) -> Option<AnyElement> {
        if self.adv.bg_path.is_empty() || !Path::new(&self.adv.bg_path).exists() {
            return None;
        }
        Some(
            div()
                .absolute()
                .top(px(30.))
                .left_0()
                .right_0()
                .bottom_0()
                .opacity(self.adv.bg_opacity)
                .child(img(PathBuf::from(&self.adv.bg_path)).size_full().object_fit(ObjectFit::Cover))
                .into_any_element(),
        )
    }

    // ---------------- 高级进程管理视图 ----------------
    fn adv_proc_view(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let q = self.adv.proc_search.read(cx).value().trim().to_lowercase();
        let filtered: Vec<(usize, adv::ProcDetail)> = self
            .adv
            .procs
            .iter()
            .cloned()
            .enumerate()
            .filter(|(_, pr)| {
                q.is_empty()
                    || pr.name.to_lowercase().contains(&q)
                    || pr.cmdline.to_lowercase().contains(&q)
                    || pr.user.to_lowercase().contains(&q)
                    || pr.pid.to_string().contains(&q)
            })
            .collect();
        let sel_proc = self.adv.sel_proc.and_then(|pid| self.adv.procs.iter().find(|p| p.pid == pid).cloned());

        let toolbar = h_flex()
            .w_full()
            .flex_shrink_0()
            .px_2()
            .py_1()
            .items_center()
            .gap_2()
            .border_b_1()
            .border_color(p.divider)
            .child(div().w(px(250.)).child(crate::prompt::text_box(&self.adv.proc_search, false, None, p.border, p)))
            .child(small_btn("proc-refresh", if self.adv.procs_loading { "加载中…" } else { "刷新进程" }, false, p).on_click(cx.listener(|this, _, window, cx| this.refresh_procs(window, cx))))
            .child(small_btn("proc-kill", "结束选中进程…", false, p).on_click(cx.listener(|this, _, window, cx| {
                if let Some(pid) = this.adv.sel_proc {
                    let name = this.adv.procs.iter().find(|pr| pr.pid == pid).map(|pr| pr.name.clone()).unwrap_or_default();
                    this.show_kill_confirm(pid, name, None, window, cx);
                } else {
                    this.say(C_TERM_INFO, "请先点击上方进程表选中一个进程。");
                    cx.notify();
                }
            })))
            .child(div().flex_1().text_right().text_xs().text_color(p.text_tertiary).child(format!("显示 {} / {} 个进程（CPU 占用前 120）", filtered.len(), self.adv.procs.len())));

        let header = h_flex()
            .w_full()
            .flex_shrink_0()
            .px_2()
            .py_1()
            .bg(p.hover.opacity(0.5))
            .border_b_1()
            .border_color(p.divider)
            .child(cell_w(64., "PID", p.text_secondary))
            .child(cell_w(86., "用户", p.text_secondary))
            .child(cell_w(64., "CPU", p.text_secondary))
            .child(cell_w(86., "内存", p.text_secondary))
            .child(cell_flex("名称", p.text_secondary));

        let mut rows = v_flex().gap_0p5().p_1();
        for (orig_idx, pr) in filtered.iter() {
            let i = *orig_idx;
            let pid = pr.pid;
            let sel = self.adv.sel_proc == Some(pid);
            let cmd_tip = if pr.cmdline.is_empty() { pr.name.clone() } else { pr.cmdline.clone() };
            rows = rows.child(
                h_flex()
                    .id(("proc-row", i))
                    .w_full()
                    .px_2()
                    .py_1()
                    .items_center()
                    .rounded(px(3.))
                    .cursor_pointer()
                    .bg(if sel { p.selection } else { p.content_bg })
                    .hover(|s| s.bg(p.hover))
                    .child(cell_w(64., pid.to_string(), p.text))
                    .child(cell_w(86., pr.user.clone(), p.text_secondary))
                    .child(cell_w(64., format!("{:.1}%", pr.cpu_pct), if pr.cpu_pct > 50.0 { rgb(0xd97706).into() } else { p.text_secondary }))
                    .child(cell_w(86., format::size(pr.mem_bytes), p.text_secondary))
                    .child(
                        h_flex()
                            .id(("proc-cmd-tip", i))
                            .flex_1()
                            .min_w_0()
                            .items_center()
                            .gap_1()
                            .tooltip(move |_, cx| rf_ui::tooltip::text(cmd_tip.clone(), cx))
                            .child(Icon::new(L::Cpu).size(px(12.)).text_color(p.text_tertiary))
                            .child(cell_flex(if pr.cmdline.is_empty() { pr.name.clone() } else { format!("{}  —  {}", pr.name, pr.cmdline) }, p.text)),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| this.load_proc_env(pid, window, cx))),
            );
        }
        if filtered.is_empty() {
            rows = rows.child(div().p_3().text_xs().text_color(p.text_tertiary).child(if self.adv.procs_loading { "正在读取进程列表…" } else { "暂无进程数据，点击上方「刷新进程」。" }));
        }

        let upper = v_flex().flex_1().min_h_0().border_b_1().border_color(p.divider).child(header).child(div().id("ssh-proc-scroll").flex_1().min_h_0().overflow_y_scroll().child(rows));

        // 下半部分：左详情（命令行/位置/工作目录），右环境变量表
        let left_detail = if let Some(pr) = &sel_proc {
            let sel_pid = pr.pid;
            v_flex()
                .w(px(390.))
                .h_full()
                .flex_shrink_0()
                .p_2()
                .gap_1()
                .border_r_1()
                .border_color(p.divider)
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.accent).child(format!("PID {}  ·  {}", pr.pid, pr.name)))
                        .child(
                            div()
                                .id("proc-kill-inline")
                                .px_2()
                                .py_0p5()
                                .rounded(px(4.))
                                .text_xs()
                                .text_color(p.danger)
                                .cursor_pointer()
                                .hover(|s| s.bg(p.danger.opacity(0.12)))
                                .child("结束进程")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    let name = this.adv.procs.iter().find(|x| x.pid == sel_pid).map(|x| x.name.clone()).unwrap_or_default();
                                    this.show_kill_confirm(sel_pid, name, None, window, cx);
                                })),
                        ),
                )
                .child(info_kv("命令行", &pr.cmdline, p))
                .child(info_kv("位置", &pr.exe, p))
                .child(info_kv("工作目录", &pr.cwd, p))
        } else {
            v_flex().w(px(390.)).h_full().flex_shrink_0().p_3().text_xs().text_color(p.text_tertiary).child("点击上方进程查看命令行、路径与环境变量")
        };

        let eq = self.adv.proc_env_search.read(cx).value().trim().to_lowercase();
        let mut env_list = v_flex().gap_0p5();
        let mut env_shown = 0usize;
        for (k, v) in &self.adv.env_rows {
            if !eq.is_empty() && !k.to_lowercase().contains(&eq) && !v.to_lowercase().contains(&eq) {
                continue;
            }
            env_shown += 1;
            env_list = env_list.child(
                h_flex()
                    .w_full()
                    .px_1p5()
                    .py_0p5()
                    .gap_2()
                    .items_center()
                    .child(div().w(px(170.)).flex_shrink_0().font_family("Cascadia Mono").text_xs().text_color(p.accent).overflow_hidden().whitespace_nowrap().text_ellipsis().child(k.clone()))
                    .child(div().flex_1().min_w_0().font_family("Cascadia Mono").text_xs().text_color(p.text).overflow_hidden().whitespace_nowrap().text_ellipsis().child(v.clone())),
            );
        }
        if env_shown == 0 && self.adv.env_note.is_empty() {
            env_list = env_list.child(div().text_xs().text_color(p.text_tertiary).child("无匹配的环境变量"));
        }
        let right_env = v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .child(
                h_flex()
                    .px_2()
                    .py_1()
                    .gap_2()
                    .items_center()
                    .border_b_1()
                    .border_color(p.divider)
                    .child(div().w(px(180.)).flex_shrink_0().child(crate::prompt::text_box(&self.adv.proc_env_search, false, None, p.border, p)))
                    .child(div().flex_1().min_w_0().text_xs().text_color(p.text_tertiary).overflow_hidden().whitespace_nowrap().text_ellipsis().child(if self.adv.env_loading { "读取环境变量中…".to_string() } else { self.adv.env_note.clone() })),
            )
            .child(div().id("ssh-env-scroll").flex_1().min_h_0().overflow_y_scroll().p_1().child(env_list));

        v_flex().w_full().flex_1().min_h_0().child(toolbar).child(upper).child(h_flex().w_full().h(px(168.)).flex_shrink_0().child(left_detail).child(right_env))
    }

    // ---------------- 网络页（多网卡速率 + 高级端口监控） ----------------
    fn adv_net_view(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let mut toolbar = h_flex()
            .w_full()
            .flex_shrink_0()
            .px_2()
            .py_1()
            .items_center()
            .gap_2()
            .border_b_1()
            .border_color(p.divider)
            .child(
                sub_tab_btn("net-sub-rates", "多网卡速率", !self.adv.net_ports_view, p).on_click(cx.listener(|this, _, window, cx| {
                    this.adv.net_ports_view = false;
                    this.refresh_nic_rates(window, cx);
                    cx.notify();
                })),
            )
            .child(
                sub_tab_btn("net-sub-ports", "端口与连接（高级网络监控）", self.adv.net_ports_view, p).on_click(cx.listener(|this, _, window, cx| {
                    this.adv.net_ports_view = true;
                    this.refresh_net_ports(window, cx);
                    cx.notify();
                })),
            );

        if !self.adv.net_ports_view {
            let mut chips = h_flex().flex_wrap().gap_1p5();
            for r in &self.adv.nic_rates {
                let name = r.name.clone();
                let checked = self.adv.nic_checked.get(&name).copied().unwrap_or(false);
                chips = chips.child(
                    div()
                        .id(format!("nic-chip-{}", name.replace('/', "_")))
                        .px_2()
                        .py_1()
                        .rounded(theme::RADIUS_SM)
                        .text_xs()
                        .cursor_pointer()
                        .border_1()
                        .border_color(if checked { p.accent } else { p.border })
                        .bg(if checked { p.accent.opacity(0.12) } else { p.content_bg })
                        .text_color(if checked { p.accent } else { p.text_tertiary })
                        .child(format!("{} {} {}", if checked { "☑" } else { "☐" }, r.name, fmt_bps_short(r.rx_bps + r.tx_bps)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let cur = this.adv.nic_checked.get(&name).copied().unwrap_or(false);
                            this.adv.nic_checked.insert(name.clone(), !cur);
                            cx.notify();
                        })),
                );
            }
            if self.adv.nic_rates.is_empty() {
                chips = chips.child(div().text_xs().text_color(p.text_tertiary).child(if self.adv.nic_loading { "读取网卡中…" } else { "点击右侧刷新读取网卡列表" }));
            }
            toolbar = toolbar.child(div().flex_1()).child(small_btn("nic-refresh", "刷新网卡", false, p).on_click(cx.listener(|this, _, window, cx| this.refresh_nic_rates(window, cx))));

            // 勾选网卡曲线
            let active_names: Vec<String> = self.adv.nic_rates.iter().map(|r| r.name.clone()).filter(|n| self.adv.nic_checked.get(n).copied().unwrap_or(false)).collect();
            let series: Vec<(Vec<f64>, u32)> = active_names
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let vals: Vec<f64> = self.adv.nic_hist.get(n).map(|h| h.iter().map(|(rx, tx)| rx + tx).collect()).unwrap_or_default();
                    (vals, [0x2ba86f, 0x3b82f6, 0xf59e0b, 0xa855f7, 0xec4899, 0x14b8a6][i % 6])
                })
                .collect();
            let grid_color: Hsla = p.divider;
            let max_val: f64 = series.iter().flat_map(|(v, _)| v.iter().copied()).fold(4096.0_f64, f64::max);
            let chart = canvas(
                move |_, _, _| {},
                move |bounds, _, window, _| {
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);
                    let w = f32::from(bounds.size.width);
                    let h = f32::from(bounds.size.height);
                    for frac in [0.25, 0.5, 0.75, 1.0] {
                        let y = oy + h * (1.0 - frac);
                        let pts = [point(px(ox), px(y)), point(px(ox + w), px(y))];
                        if let Some(path) = stroke_poly(&pts, 1.0) {
                            window.paint_path(path, grid_color);
                        }
                    }
                    for (vals, col) in &series {
                        if vals.len() < 2 {
                            continue;
                        }
                        let n = vals.len();
                        let pts: Vec<Point<Pixels>> = vals.iter().enumerate().map(|(idx, v)| {
                            let x = ox + w * (idx as f32 / (n.saturating_sub(1).max(1)) as f32);
                            let y = oy + h * (1.0 - (v / max_val).min(1.0) as f32);
                            point(px(x), px(y))
                        }).collect();
                        if let Some(path) = stroke_poly(&pts, 1.8) {
                            window.paint_path(path, rgb(*col));
                        }
                    }
                },
            )
            .w_full()
            .h(px(110.));

            let mut cards = h_flex().flex_wrap().gap_2().mt_2();
            for r in &self.adv.nic_rates {
                if !self.adv.nic_checked.get(&r.name).copied().unwrap_or(false) {
                    continue;
                }
                cards = cards.child(
                    v_flex()
                        .w(px(220.))
                        .p_2p5()
                        .gap_1()
                        .rounded(theme::RADIUS_SM)
                        .border_1()
                        .border_color(p.border)
                        .bg(p.content_bg)
                        .child(
                            h_flex()
                                .items_center()
                                .justify_between()
                                .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child(Icon::new(L::Network).size(px(12.)).text_color(p.accent)))
                                .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child(r.name.clone())),
                        )
                        .child(div().text_xs().text_color(rgb(0x2ba86f)).child(format!("↓ 下载 {}", fmt_bps_short(r.rx_bps))))
                        .child(div().text_xs().text_color(rgb(0xe08a2b)).child(format!("↑ 上传 {}", fmt_bps_short(r.tx_bps)))),
                );
            }

            let body = v_flex()
                .id("nic-rates-body")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_2p5()
                .gap_2()
                .child(chips)
                .child(
                    section_card("多接口实时速度曲线（蓝绿橙等多色线，支持同时勾选多块网卡）", p)
                        .child(div().relative().w_full().child(chart))
                        .child(
                            h_flex()
                                .gap_3()
                                .text_xs()
                                .text_color(p.text_tertiary)
                                .child(div().text_color(rgb(0x2ba86f)).child("默认蓝/绿/橙线依次对应勾选网卡"))
                                .child(div().child(format!("纵轴峰值参考：{}", fmt_bps_short(max_val))))
                                .child(div().child("每 4 秒自动采样")),
                        ),
                )
                .child(cards);

            v_flex().w_full().flex_1().min_h_0().child(toolbar).child(body)
        } else {
            let q = self.adv.net_search.read(cx).value().trim().to_lowercase();
            toolbar = toolbar
                .child(div().w(px(220.)).ml_2().child(crate::prompt::text_box(&self.adv.net_search, false, None, p.border, p)))
                .child(small_btn("net-ports-refresh", if self.adv.net_loading { "读取中…" } else { "刷新" }, false, p).on_click(cx.listener(|this, _, window, cx| this.refresh_net_ports(window, cx))))
                .child(div().flex_1())
                .child(div().text_xs().text_color(p.text_tertiary).child("端口每 6 秒自动刷新 · 点击上方行查看连接明细"));

            let header = h_flex()
                .w_full()
                .flex_shrink_0()
                .px_2()
                .py_1()
                .bg(p.hover.opacity(0.5))
                .border_b_1()
                .border_color(p.divider)
                .child(cell_w(60., "PID", p.text_secondary))
                .child(cell_flex("名称", p.text_secondary))
                .child(cell_w(110., "监听IP", p.text_secondary))
                .child(cell_w(64., "端口", p.text_secondary))
                .child(cell_w(56., "协议", p.text_secondary))
                .child(cell_w(64., "连接数", p.text_secondary))
                .child(cell_w(92., "上传", p.text_secondary))
                .child(cell_w(92., "下载", p.text_secondary));

            let mut rows = v_flex().gap_0p5().p_1();
            let mut shown_sum = 0usize;
            for (i, row) in self.adv.summary_rows.iter().enumerate() {
                let hay = format!("{} {} {} {}", row.pid, row.name, row.listen_ip, row.port).to_lowercase();
                if !q.is_empty() && !hay.contains(&q) {
                    continue;
                }
                shown_sum += 1;
                let sel = self.adv.sel_net_row == Some(i);
                rows = rows.child(
                    h_flex()
                        .id(("net-sum-row", i))
                        .w_full()
                        .px_2()
                        .py_1()
                        .items_center()
                        .rounded(px(3.))
                        .cursor_pointer()
                        .bg(if sel { p.selection } else { p.content_bg })
                        .hover(|s| s.bg(p.hover))
                        .child(cell_w(60., row.pid.to_string(), p.text))
                        .child(cell_flex(row.name.clone(), p.text))
                        .child(cell_w(110., row.listen_ip.clone(), p.text_secondary))
                        .child(cell_w(64., row.port.to_string(), p.accent))
                        .child(cell_w(56., row.proto.clone(), p.text_tertiary))
                        .child(cell_w(64., row.conns.to_string(), p.text))
                        .child(cell_w(92., fmt_bps_short(row.upload_bps), rgb(0xe08a2b).into()))
                        .child(cell_w(92., fmt_bps_short(row.download_bps), rgb(0x2ba86f).into()))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.adv.sel_net_row = Some(i);
                            cx.notify();
                        })),
                );
            }
            if shown_sum == 0 {
                rows = rows.child(div().p_3().text_xs().text_color(p.text_tertiary).child(if self.adv.net_loading { "正在读取端口与连接…" } else { "未获取到端口数据（远端需支持 ss 或 netstat）。" }));
            }

            // 下半：选中行的连接明细
            let sel_row = self.adv.sel_net_row.and_then(|i| self.adv.summary_rows.get(i)).cloned();
            let mut detail_rows = v_flex().gap_0p5().p_1();
            let mut shown_d = 0usize;
            if let Some(sr) = &sel_row {
                for (ci, c) in self.adv.conn_rows.iter().enumerate() {
                    let matched = adv::net_detail_matches(sr, c);
                    if !matched {
                        continue;
                    }
                    let scope = ip_scope_label(&c.remote_ip);
                    let hay = format!("{} {} {} {} {}", c.remote_ip, c.local_ip, c.remote_port, c.name, scope).to_lowercase();
                    if !q.is_empty() && !hay.contains(&q) {
                        continue;
                    }
                    shown_d += 1;
                    detail_rows = detail_rows.child(
                        h_flex()
                            .id(("net-conn-row", ci))
                            .w_full()
                            .px_2()
                            .py_1()
                            .items_center()
                            .bg(if ci % 2 == 1 { p.hover.opacity(0.2) } else { p.content_bg })
                            .child(cell_w(130., format!("{}:{}", c.local_ip, c.local_port), p.text_secondary))
                            .child(cell_w(130., c.remote_ip.clone(), p.text))
                            .child(cell_w(64., c.remote_port.to_string(), p.accent))
                            .child(cell_w(108., scope, p.text_tertiary))
                            .child(cell_w(86., c.state.clone(), p.text_secondary))
                            .child(cell_flex(c.name.clone(), p.text))
                            .child(cell_w(80., fmt_bps_short(c.tx_bps), rgb(0xe08a2b).into()))
                            .child(cell_w(80., fmt_bps_short(c.rx_bps), rgb(0x2ba86f).into())),
                    );
                }
            }
            if shown_d == 0 {
                detail_rows = detail_rows.child(div().p_3().text_xs().text_color(p.text_tertiary).child("当前选中行暂无匹配的连接明细（归属地默认本地判定内外网/回环，不外传 IP）。"));
            }

            let upper = v_flex().flex_1().min_h_0().border_b_1().border_color(p.divider).child(header).child(div().id("ssh-net-sum-scroll").flex_1().min_h_0().overflow_y_scroll().child(rows));
            let detail_header = h_flex()
                .w_full()
                .flex_shrink_0()
                .px_2()
                .py_1()
                .bg(p.hover.opacity(0.4))
                .border_b_1()
                .border_color(p.divider)
                .child(cell_w(130., "本地地址:端口", p.text_secondary))
                .child(cell_w(130., "远程 IP", p.text_secondary))
                .child(cell_w(64., "远程端口", p.text_secondary))
                .child(cell_w(108., "归属/网段", p.text_secondary))
                .child(cell_w(86., "连接状态", p.text_secondary))
                .child(cell_flex("进程", p.text_secondary))
                .child(cell_w(80., "上传", p.text_secondary))
                .child(cell_w(80., "下载", p.text_secondary));
            let lower = v_flex()
                .flex_1()
                .min_h_0()
                .child(div().px_2().py_1().text_xs().text_color(p.text_tertiary).border_b_1().border_color(p.divider).child(sel_row.map(|r| format!("连接明细 — {} ({})  端口 {}", r.name, r.pid, r.port)).unwrap_or_else(|| "连接明细（请先选中上方行）".to_string())))
                .child(detail_header)
                .child(div().id("ssh-net-detail-scroll").flex_1().min_h_0().overflow_y_scroll().child(detail_rows));

            v_flex().w_full().flex_1().min_h_0().child(toolbar).child(upper).child(lower)
        }
    }

    // ---------------- 专业版系统信息大表 ----------------
    fn adv_sys_view(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let toolbar = h_flex()
            .w_full()
            .flex_shrink_0()
            .px_2()
            .py_1()
            .items_center()
            .gap_2()
            .border_b_1()
            .border_color(p.divider)
            .child(small_btn("sys-refresh", if self.adv.sys_loading { "刷新中…" } else { "刷新系统信息" }, false, p).on_click(cx.listener(|this, _, window, cx| this.refresh_sys_info(window, cx))))
            .child(div().text_xs().text_color(p.text_tertiary).child("本页打开时自动定时刷新；CPU 细分为两次采样差值（Jiffies）"));

        let r = &self.adv.sys_report;
        let os_card = section_card("操作系统与内核", p).child(
            v_flex()
                .w_full()
                .gap_1()
                .child(info_kv("操作系统", &r.os.pretty_name, p))
                .child(info_kv("内核类型", &r.os.kernel_name, p))
                .child(info_kv("内核版本", &r.os.kernel_release, p))
                .child(info_kv("硬件架构", &r.os.arch, p))
                .child(info_kv("主机名", &r.os.hostname, p)),
        );
        let cpu_model = section_card("CPU 型号与规格", p).child(
            v_flex()
                .w_full()
                .gap_1()
                .child(info_kv("型号", &r.cpu_model.model_name, p))
                .child(info_kv("厂商", &r.cpu_model.vendor_id, p))
                .child(info_kv("逻辑核心数", &r.cpu_model.cores.to_string(), p))
                .child(info_kv("当前频率 (MHz)", &format!("{:.1}", r.cpu_model.mhz), p))
                .child(info_kv("缓存", &r.cpu_model.cache_size, p))
                .child(info_kv("BogoMips", &r.cpu_model.bogomips, p)),
        );

        let b = &r.cpu_brk;
        let brk_items: [(&str, f64); 8] = [
            ("用户 user", b.user),
            ("系统 system", b.sys),
            ("Nice", b.nice),
            ("空闲 idle", b.idle),
            ("IO 等待", b.io),
            ("硬件中断 irq", b.irq),
            ("软件中断 softirq", b.softirq),
            ("Steal", b.steal),
        ];
        let mut brk_cols = h_flex().w_full().gap_1p5();
        for (label, val) in brk_items {
            let w_frac: f32 = (val as f32 / 100.0).clamp(0.0, 1.0);
            brk_cols = brk_cols.child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .p_1p5()
                    .gap_1()
                    .rounded(theme::RADIUS_SM)
                    .bg(p.sidebar_bg)
                    .child(div().text_xs().text_color(p.text_secondary).child(label.to_string()))
                    .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.accent).child(format!("{val:.1}%")))
                    .child(div().w_full().h(px(5.)).bg(p.hover).rounded_full().child(div().h_full().w(relative(w_frac)).bg(p.accent))),
            );
        }
        let cpu_brk_card = section_card("CPU 占用细分", p).child(brk_cols);

        let mem = &r.mem;
        let mem_bar = meter_row("内存使用", mem.used, mem.total, format!("{} / {} ({:.1}%)", format::size(mem.used), format::size(mem.total), mem.mem_pct()), p.accent, p);
        let swap_bar = meter_row("交换空间 (Swap)", mem.swap_used, mem.swap_total, format!("{} / {} ({:.1}%)", format::size(mem.swap_used), format::size(mem.swap_total), mem.swap_pct()), rgb(0xf59e0b).into(), p);
        let mem_card = section_card("内存与交换分区", p).child(mem_bar).child(swap_bar).child(info_kv("可用 (MemAvailable)", &format::size(mem.avail), p)).child(info_kv("缓存/缓冲 (Buff+Cache)", &format::size(mem.buff_cache), p));

        let mut nic_rows = v_flex().gap_0p5();
        for (name, rx_b, tx_b) in &r.nics {
            let (rb, tb) = self.adv.sys_nic_bps.get(name).copied().unwrap_or((0.0, 0.0));
            nic_rows = nic_rows.child(
                h_flex()
                    .w_full()
                    .py_1()
                    .border_b_1()
                    .border_color(p.divider.opacity(0.5))
                    .child(cell_w(130., name.clone(), p.text))
                    .child(cell_w(120., fmt_bps_short(tb), rgb(0xe08a2b).into()))
                    .child(cell_w(120., fmt_bps_short(rb), rgb(0x2ba86f).into()))
                    .child(cell_flex(format!("累计发送 {} · 累计接收 {}", format::size(*tx_b), format::size(*rx_b)), p.text_tertiary)),
            );
        }
        let nic_card = section_card("网络接口", p).child(
            h_flex().w_full().pb_1().text_xs().font_weight(FontWeight::SEMIBOLD).child(cell_w(130., "名称", p.text_secondary)).child(cell_w(120., "发送速度", p.text_secondary)).child(cell_w(120., "接收速度", p.text_secondary)).child(cell_flex("累计收发", p.text_secondary)),
        ).child(nic_rows);

        let mut fs_rows = v_flex().gap_0p5();
        for fs in &r.fs {
            fs_rows = fs_rows.child(
                h_flex()
                    .w_full()
                    .py_1()
                    .border_b_1()
                    .border_color(p.divider.opacity(0.5))
                    .child(cell_flex(fs.fs.clone(), p.text))
                    .child(cell_w(96., format::size(fs.size), p.text_secondary))
                    .child(cell_w(96., format::size(fs.used), p.text_secondary))
                    .child(cell_w(70., format!("{:.0}%", fs.used_pct), if fs.used_pct > 85.0 { rgb(0xdc2626).into() } else { p.accent }))
                    .child(cell_w(96., format::size(fs.avail), p.text_secondary))
                    .child(cell_w(130., fs.mount.clone(), p.text)),
            );
        }
        let fs_card = section_card("文件系统", p).child(
            h_flex().w_full().pb_1().text_xs().font_weight(FontWeight::SEMIBOLD).child(cell_flex("名称", p.text_secondary)).child(cell_w(96., "大小", p.text_secondary)).child(cell_w(96., "已用", p.text_secondary)).child(cell_w(70., "已用%", p.text_secondary)).child(cell_w(96., "可用", p.text_secondary)).child(cell_w(130., "挂载点", p.text_secondary)),
        ).child(fs_rows);

        let scroll = div()
            .id("ssh-sys-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_2p5()
            .child(
                v_flex()
                    .w_full()
                    .gap_2p5()
                    .child(os_card)
                    .child(cpu_model)
                    .child(cpu_brk_card)
                    .child(mem_card)
                    .child(nic_card)
                    .child(fs_card),
            );
        v_flex().w_full().flex_1().min_h_0().child(toolbar).child(scroll)
    }

    // ---------------- 历史命令 / 路径历史页 ----------------
    fn adv_hist_view(&self, p: &Palette, cx: &mut Context<Self>) -> Div {
        let is_cmd = self.adv.hist_sub == 0;
        let toolbar = h_flex()
            .w_full()
            .flex_shrink_0()
            .px_2()
            .py_1()
            .items_center()
            .gap_2()
            .border_b_1()
            .border_color(p.divider)
            .child(sub_tab_btn("hist-sub-cmd", format!("命令历史 ({})", self.adv.hist_book.cmds.len()), is_cmd, p).on_click(cx.listener(|this, _, window, cx| {
                this.adv.hist_sub = 0;
                this.adv.hist_sel = 0;
                this.adv.hist_field = 0;
                this.adv.hist_confirm_clear = false;
                this.adv.hist_focus.focus(window, cx);
                cx.notify();
            })))
            .child(sub_tab_btn("hist-sub-path", format!("路径历史 ({})", self.adv.hist_book.paths.len()), !is_cmd, p).on_click(cx.listener(|this, _, window, cx| {
                this.adv.hist_sub = 1;
                this.adv.hist_sel = 0;
                this.adv.hist_field = 0;
                this.adv.hist_confirm_clear = false;
                this.adv.hist_focus.focus(window, cx);
                cx.notify();
            })))
            .child(div().w(px(200.)).child(crate::prompt::text_box(&self.adv.hist_search, false, None, p.border, p)))
            .child(small_btn("hist-insert-row", if is_cmd { "整条填入输入框" } else { "填入路径" }, true, p).on_click(cx.listener(|this, _, window, cx| this.insert_hist_field_or_row(true, window, cx))))
            .child(small_btn("hist-insert-field", "仅插入选中字段", false, p).when(is_cmd, |b| {
                b.on_click(cx.listener(|this, _, window, cx| this.insert_hist_field_or_row(false, window, cx)))
            }))
            .child(small_btn("hist-clear", if self.adv.hist_confirm_clear { "再点一次确认清空" } else { "清空列表" }, false, p).on_click(cx.listener(|this, _, _, cx| {
                if this.adv.hist_confirm_clear {
                    this.clear_adv_history(cx);
                } else {
                    this.adv.hist_confirm_clear = true;
                    cx.notify();
                }
            })))
            .child(div().flex_1())
            .child(div().text_xs().text_color(p.text_tertiary).child("Alt+H 快速打开"));

        let list_items: Vec<String> = if is_cmd { self.hist_filtered_cmds(cx) } else { self.hist_filtered_paths(cx) };
        let sel_idx = self.adv.hist_sel.min(list_items.len().saturating_sub(1));
        let sel_text = list_items.get(sel_idx).cloned().unwrap_or_default();

        let mut rows = v_flex().gap_0p5().p_1();
        for (i, item) in list_items.iter().enumerate() {
            let sel = i == sel_idx;
            let item_s = item.clone();
            rows = rows.child(
                h_flex()
                    .id(("hist-row", i))
                    .w_full()
                    .px_2()
                    .py_1()
                    .items_center()
                    .gap_2()
                    .rounded(px(3.))
                    .cursor_pointer()
                    .bg(if sel { p.selection } else { p.content_bg })
                    .hover(|s| s.bg(p.hover))
                    .child(cell_w(36., format!("{}", i + 1), p.text_tertiary))
                    .child(cell_flex(item_s.clone(), p.text))
                    .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                        this.adv.hist_sel = i;
                        this.adv.hist_field = 0;
                        this.adv.hist_focus.focus(window, cx);
                        if ev.click_count() >= 2 {
                            this.input.update(cx, |s, cx| s.set_value(item_s.clone(), window, cx));
                            this.input.read(cx).focus_handle(cx).focus(window, cx);
                        }
                        cx.notify();
                    })),
            );
        }
        if list_items.is_empty() {
            rows = rows.child(div().p_4().text_xs().text_color(p.text_tertiary).child(if is_cmd { "暂无历史命令（已取消 200 条上限，执行的命令会自动持久化保存）" } else { "暂无路径历史（终端 cd 切换目录时自动记录）" }));
        }

        let list_el = div()
            .id("ssh-hist-list")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_focus(&self.adv.hist_focus)
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, window, cx| {
                let k = ev.keystroke.key.as_str();
                match k {
                    "left" => { this.move_hist_field(true, window, cx); cx.stop_propagation(); }
                    "right" => { this.move_hist_field(false, window, cx); cx.stop_propagation(); }
                    "up" | "down" => {
                        let len = if this.adv.hist_sub == 0 { this.hist_filtered_cmds(cx).len() } else { this.hist_filtered_paths(cx).len() };
                        if len > 0 {
                            if k == "up" {
                                this.adv.hist_sel = if this.adv.hist_sel == 0 { len - 1 } else { this.adv.hist_sel - 1 };
                            } else {
                                this.adv.hist_sel = (this.adv.hist_sel + 1) % len;
                            }
                            this.adv.hist_field = 0;
                            cx.notify();
                        }
                        cx.stop_propagation();
                    }
                    "enter" => {
                        let whole = ev.keystroke.modifiers.alt || this.adv.hist_sub == 1;
                        this.insert_hist_field_or_row(whole, window, cx);
                        cx.stop_propagation();
                    }
                    "backspace" if this.adv.hist_sub == 1 => {
                        let cur = this.hist_current_text(cx);
                        let parent = adv::parent_remote_path(&cur);
                        if !parent.is_empty() {
                            this.input.update(cx, |s, cx| s.set_value(parent, window, cx));
                        }
                        cx.stop_propagation();
                    }
                    "escape" => {
                        this.set_bottom_tab_adv(BottomTab::Files, window, cx);
                        cx.stop_propagation();
                    }
                    _ => {}
                }
            }))
            .child(rows);

        // 底部字段胶囊栏（左右方向键移动选中态 + 点击胶囊插入 + 快捷键提示）
        let fields = if is_cmd { adv::split_shell_fields(&sel_text) } else { Vec::new() };
        let fsel = self.adv.hist_field.min(fields.len().saturating_sub(1));
        let mut capsules = h_flex().flex_wrap().gap_1p5().items_center();
        for (fi, f) in fields.iter().enumerate() {
            let hot = fi == fsel;
            let ftxt = f.clone();
            capsules = capsules.child(
                div()
                    .id(("hist-field-chip", fi))
                    .px_2()
                    .py_0p5()
                    .rounded(theme::RADIUS_SM)
                    .text_xs()
                    .font_family("Cascadia Mono")
                    .cursor_pointer()
                    .bg(if hot { p.accent } else { p.accent.opacity(0.12) })
                    .text_color(if hot { rgb(0xffffff).into() } else { p.accent })
                    .child(f.clone())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.insert_into_command_input(&adv::shell_quote(&ftxt), false, window, cx);
                    })),
            );
        }
        if fields.is_empty() {
            capsules = capsules.child(div().text_xs().text_color(p.text_tertiary).child(if is_cmd { "选中一条命令后在此按字段拆分为胶囊" } else { "点击上方路径或按 Enter 填入终端输入框；Backspace 填入上级目录" }));
        }

        v_flex()
            .w_full()
            .flex_1()
            .min_h_0()
            .child(toolbar)
            .child(list_el)
            .child(
                v_flex()
                    .w_full()
                    .flex_shrink_0()
                    .p_1p5()
                    .px_2()
                    .gap_1()
                    .border_t_1()
                    .border_color(p.divider)
                    .bg(p.sidebar_bg)
                    .child(capsules)
                    .child(div().text_xs().text_color(p.text_tertiary).child(if is_cmd { "按左右方向键选择字段（选中字段高亮），Enter 插入字段到输入框 · Alt+Enter 整条填入 · 点击胶囊直接插入" } else { "按左右方向键 / 点击选择路径，Enter 填入路径输入框，Backspace 上级目录" })),
            )
    }

    // ---------------- 终端内快速输入浮层（路径 / 命令名） ----------------
    pub fn adv_render_popup_overlay(&self, p: &Palette, cx: &mut Context<Self>) -> Option<AnyElement> {
        let kind = self.adv.popup?;
        let on_key = cx.listener(|this, ev: &KeyDownEvent, window, cx| {
            let k = ev.keystroke.key.as_str();
            let shift = ev.keystroke.modifiers.shift;
            if k == "tab" {
                this.toggle_smart_picker(window, cx);
                cx.stop_propagation();
            } else if this.handle_popup_key(k, shift, window, cx) {
                cx.stop_propagation();
            }
        });

        let body: Div = match kind {
            AdvPopup::Path => {
                let mut grid = v_flex().gap_1();
                let mut row = h_flex().flex_wrap().gap_1p5();
                for (i, e) in self.adv.popup_paths.iter().enumerate() {
                    let sel = self.adv.popup_sel == i;
                    row = row.child(
                        div()
                            .id(("path-pick-item", i))
                            .w(px(166.))
                            .px_2()
                            .py_1()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .border_1()
                            .border_color(if sel { rgb(0x6cc5ff) } else { rgb(0x2b3c4d) })
                            .bg(if sel { rgb(0x2c4a66) } else { rgb(0x1d2c3b) })
                            .child(Icon::new(if e.is_dir { L::Folder } else { L::FileText }).size(px(13.)).text_color(if e.is_dir { rgb(0xe3a72f) } else { rgb(0x9fb3c8) }))
                            .child(div().flex_1().min_w_0().text_xs().text_color(rgb(0xe6eff8)).overflow_hidden().whitespace_nowrap().text_ellipsis().child(e.name.clone()))
                            .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                                this.adv.popup_sel = i;
                                this.adv.popup_focus.focus(window, cx);
                                if ev.click_count() >= 2 {
                                    this.pick_path_entry(i, window, cx);
                                } else {
                                    cx.notify();
                                }
                            })),
                    );
                }
                if self.adv.popup_paths.is_empty() {
                    grid = grid.child(div().text_xs().text_color(rgb(0x7e93a6)).child(if self.adv.popup_loading { "读取目录中…" } else { "（该目录为空或无权读取）" }));
                } else {
                    grid = grid.child(row);
                }
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(rgb(0x9fd3ff)).child("快速输入路径（双击进入目录 / 插入文件）"))
                            .child(
                                h_flex()
                                    .gap_1p5()
                                    .child(dark_term_btn("pp-parent", "上级", false).on_click(cx.listener(|this, _, window, cx| {
                                        let parent = adv::parent_remote_path(&this.adv.popup_dir);
                                        this.load_path_picker_dir(parent, window, cx);
                                    })))
                                    .child(dark_term_btn("pp-insert", "插入路径", true).on_click(cx.listener(|this, _, window, cx| this.insert_selected_popup(true, window, cx)))),
                            ),
                    )
                    .child(div().text_xs().text_color(rgb(0x7e93a6)).overflow_hidden().whitespace_nowrap().text_ellipsis().child(format!("目录 {}", self.adv.popup_dir)))
                    .child(div().id("pp-list-scroll").max_h(px(190.)).overflow_y_scroll().child(grid))
                    .child(div().text_xs().text_color(rgb(0x7e93a6)).child("↑↓ 选择 · Enter 进入/插入 · Shift+Enter 直接插入路径 · Backspace 上级目录 · Tab 切换命令 · Esc 关闭"))
            }
            AdvPopup::Cmd => {
                let mut grid = h_flex().flex_wrap().gap_1p5();
                for (i, name) in self.adv.popup_texts.iter().enumerate() {
                    let sel = self.adv.popup_sel == i;
                    grid = grid.child(
                        div()
                            .id(("cmd-pick-item", i))
                            .w(px(96.))
                            .px_2()
                            .py_1()
                            .text_xs()
                            .font_family("Cascadia Mono")
                            .text_color(if sel { rgb(0x15222d) } else { rgb(0xd6e2ec) })
                            .bg(if sel { rgb(0x6cc5ff) } else { rgb(0x1d2c3b) })
                            .rounded(px(4.))
                            .cursor_pointer()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(name.clone())
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.adv.popup_sel = i;
                                this.insert_selected_popup(false, window, cx);
                            })),
                    );
                }
                v_flex()
                    .w_full()
                    .gap_1p5()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(rgb(0x9fd3ff)).child("快速输入命令名称（输入前缀自动匹配）"))
                            .child(dark_term_btn("cp-insert-cmd", "插入选中命令", true).on_click(cx.listener(|this, _, window, cx| this.insert_selected_popup(false, window, cx)))),
                    )
                    .child(div().id("cp-list-scroll").max_h(px(190.)).overflow_y_scroll().child(grid))
                    .child(div().text_xs().text_color(rgb(0x7e93a6)).child("命令输入（↑↓选择、Enter/点击插入、Alt+H 历史、Tab 切换路径、Esc 关闭窗口）"))
            }
        };

        Some(
            div()
                .id("ssh-adv-popup-overlay")
                .absolute()
                .bottom(px(8.))
                .left(px(10.))
                .w(px(590.))
                .max_w(relative(0.95))
                .p_2p5()
                .rounded(px(8.))
                .bg(rgb(0x162431).opacity(0.97))
                .border_1()
                .border_color(rgb(0x3b5a78))
                .track_focus(&self.adv.popup_focus)
                .on_key_down(on_key)
                .on_click(cx.listener(|_, _, _, cx| cx.stop_propagation()))
                .child(body)
                .into_any_element(),
        )
    }
}

fn info_kv(k: &str, v: &str, p: &Palette) -> Div {
    h_flex()
        .w_full()
        .items_start()
        .gap_2()
        .child(div().w(px(88.)).flex_shrink_0().text_xs().text_color(p.text_tertiary).child(k.to_string()))
        .child(div().flex_1().min_w_0().text_xs().font_family("Cascadia Mono").text_color(p.text).child(v.to_string()))
}

fn meter_row(label: &str, used: u64, total: u64, right_txt: String, color: Hsla, p: &Palette) -> Div {
    let frac = if total == 0 { 0.0 } else { (used as f32 / total as f32).clamp(0.0, 1.0) };
    v_flex()
        .w_full()
        .gap_1()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .child(div().text_xs().text_color(p.text).child(label.to_string()))
                .child(div().text_xs().text_color(p.text_secondary).child(right_txt)),
        )
        .child(div().w_full().h(px(7.)).rounded_full().bg(p.hover).child(div().h_full().rounded_full().bg(color).w(relative(frac))))
}

fn fmt_bps_short(v: f64) -> String {
    if v < 1024.0 {
        format!("{v:.0} B/s")
    } else if v < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", v / 1024.0)
    } else if v < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB/s", v / 1024.0 / 1024.0)
    } else {
        format!("{:.2} GB/s", v / 1024.0 / 1024.0 / 1024.0)
    }
}
