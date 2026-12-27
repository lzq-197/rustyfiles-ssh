//! FinalShell 风格的参数化运维命令（「命令」页签）：
//! - 自定义命令名称、所属分类、命令模板与参数名称/参数值，替换旧的写死命令列表；
//! - 模板支持 FinalShell 占位符 `[p#1 名称]`（也可写 `[p#1]`）以及按参数名匹配的 `[名称]`；
//! - 左栏：分类树 + 命令列表（单击选中、双击发送、齿轮编辑），底部显示预览与参数值输入；
//! - 右栏：命令编辑器详情（模板、参数槽、实际生成命令预览）；
//! - 编辑弹窗：名称、分类、多行命令模板、参数1..N 插入按钮、各参数名称/默认值、「末尾添加回车符CR」。
//!
//! 数据持久化在 `%LOCALAPPDATA%\rustyfiles\ssh_quick_commands.json`，参数值修改与编辑保存都会写回磁盘。

use std::collections::{BTreeSet, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::cell::RefCell;
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::prompt::{Body, Button, Kind};

pub const DEFAULT_CATEGORY: &str = "默认分类";
pub const MAX_PARAM_SLOTS: usize = 10;
const QUICK_FILE_NAME: &str = "ssh_quick_commands.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickParam {
    pub name: String,
    pub value: String,
}

impl QuickParam {
    fn named(name: &str, value: &str) -> Self {
        Self { name: name.to_string(), value: value.to_string() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickCommand {
    pub id: String,
    pub category: String,
    pub name: String,
    pub template: String,
    pub params: Vec<QuickParam>,
    /// 末尾添加回车符 CR：true 时「发送」直接执行，false 时填入终端命令输入框待确认。
    pub cr: bool,
}

// ---------------------------------------------------------------------------
// 纯函数：占位符生成、解析、替换、参数槽归一化
// ---------------------------------------------------------------------------

pub fn placeholder_for(slot: usize, param_name: &str) -> String {
    let name = param_name.trim();
    if name.is_empty() {
        format!("[p#{slot}]")
    } else {
        format!("[p#{slot} {name}]")
    }
}

pub fn param_label(cmd: &QuickCommand, idx: usize) -> String {
    cmd.params
        .get(idx)
        .map(|p| p.name.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("参数{}", idx + 1))
}

#[derive(Debug, PartialEq, Eq)]
enum TokenKind {
    PIndex(usize), // 0-based 参数下标
    Named(String),
}

struct TemplateToken {
    range: Range<usize>,
    kind: TokenKind,
}

/// 扫描模板中的 `[p#N ...]` 与 `[名称]` 占位符；普通方括号如 `[0-9]` 或找不到 `]` 的不视为占位符。
fn scan_tokens(template: &str) -> Vec<TemplateToken> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < template.len() {
        let Some(rel_l) = template[pos..].find('[') else { break };
        let start = pos + rel_l;
        let inner_start = start + 1;
        let Some(rel_r) = template[inner_start..].find(']') else { break };
        let inner_end = inner_start + rel_r;
        let next = inner_end + 1;
        let raw_inner = &template[inner_start..inner_end];
        let inner = raw_inner.trim();
        // 内部再含 '[' 说明是嵌套括号（如 [[0-9]]），跳过外层找内层，避免误吞。
        if inner.is_empty() || inner.contains('[') {
            pos = inner_start;
            continue;
        }
        let kind = if let Some(rest) = inner.strip_prefix("p#") {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                None
            } else {
                digits.parse::<usize>().ok().filter(|n| *n >= 1 && *n <= MAX_PARAM_SLOTS).map(|n| TokenKind::PIndex(n - 1))
            }
        } else if inner == "参数" {
            Some(TokenKind::PIndex(0))
        } else if let Some(num_str) = inner.strip_prefix("参数") {
            let as_num = num_str.parse::<usize>().ok().filter(|n| *n >= 1 && *n <= MAX_PARAM_SLOTS);
            match as_num {
                Some(n) => Some(TokenKind::PIndex(n - 1)),
                None => Some(TokenKind::Named(inner.to_string())),
            }
        } else {
            Some(TokenKind::Named(inner.to_string()))
        };
        if let Some(k) = kind {
            out.push(TemplateToken { range: start..next, kind: k });
            pos = next;
        } else {
            pos = inner_start;
        }
    }
    out
}

/// 模板里引用到的参数槽下标（0-based，去重升序）。
pub fn referenced_param_indices(template: &str, params: &[QuickParam]) -> Vec<usize> {
    let mut set = BTreeSet::new();
    for tok in scan_tokens(template) {
        match tok.kind {
            TokenKind::PIndex(i) => {
                set.insert(i);
            }
            TokenKind::Named(ref name) => {
                if let Some((i, _)) = params.iter().enumerate().find(|(_, p)| p.name.trim() == name.as_str() && !name.trim().is_empty()) {
                    set.insert(i);
                }
            }
        }
    }
    set.into_iter().collect()
}

/// 按参数值替换占位符。值为空时顺带吸收一个相邻空格，避免出现 `df -h  ` 或双空格；
/// 参数值本身不做强制加引号，方便用户传 `-R`、`*.conf` 这类参数。找不到对应定义的占位符原样保留。
pub fn render_template(template: &str, params: &[QuickParam]) -> String {
    let tokens = scan_tokens(template);
    if tokens.is_empty() {
        return template.trim().to_string();
    }
    let mut out = String::with_capacity(template.len() + 16);
    let mut cursor = 0;
    for tok in tokens {
        out.push_str(&template[cursor..tok.range.start]);
        let val: Option<&str> = match &tok.kind {
            TokenKind::PIndex(i) => Some(params.get(*i).map(|p| p.value.as_str()).unwrap_or("")),
            TokenKind::Named(name) => params
                .iter()
                .find(|p| !name.is_empty() && p.name.trim() == name.as_str())
                .map(|p| p.value.as_str()),
        };
        let mut next_cursor = tok.range.end;
        match val {
            None => out.push_str(&template[tok.range.clone()]),
            Some(v) => {
                let v_trim = v.trim();
                if v_trim.is_empty() {
                    let rest = &template[next_cursor..];
                    if rest.starts_with(' ') {
                        next_cursor += 1;
                    } else if out.ends_with(' ') {
                        out.pop();
                    }
                } else {
                    out.push_str(v_trim);
                }
            }
        }
        cursor = next_cursor;
    }
    out.push_str(&template[cursor..]);
    out.trim().to_string()
}

/// 在指定字节区间插入参数占位符（可替换选中文本），返回新文本与新光标字节位置。
pub fn insert_param_token_in_text(text: &str, range: Range<usize>, token: &str) -> (String, usize) {
    let mut start = range.start.min(text.len());
    let mut end = range.end.min(text.len()).max(start);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    let mut s = String::with_capacity(text.len() + token.len() + 2);
    s.push_str(&text[..start]);
    s.push_str(token);
    let new_cursor = start + token.len();
    s.push_str(&text[end..]);
    (s, new_cursor)
}

/// 未聚焦模板框时的追加插入：非空且末尾非空白则补一个空格。
pub fn append_param_token_to_text(text: &str, token: &str) -> (String, usize) {
    let mut s = text.trim_end().to_string();
    if !s.is_empty() {
        s.push(' ');
    }
    s.push_str(token);
    let len = s.len();
    (s, len)
}

/// 参数名称修改后，同步模板中对应序号 `[p#N 旧名]` 标签文字（序号不变，代入逻辑不受影响）。
pub fn rename_placeholder_label(template: &str, slot: usize, new_name: &str) -> String {
    if slot == 0 || slot > MAX_PARAM_SLOTS {
        return template.to_string();
    }
    let target = slot - 1;
    let tokens: Vec<(Range<usize>, usize)> = scan_tokens(template)
        .into_iter()
        .filter_map(|t| match t.kind {
            TokenKind::PIndex(i) if i == target => Some((t.range, i)),
            _ => None,
        })
        .collect();
    if tokens.is_empty() {
        return template.to_string();
    }
    let label = placeholder_for(slot, new_name);
    let mut out = String::with_capacity(template.len());
    let mut cursor = 0;
    for (r, _) in tokens {
        out.push_str(&template[cursor..r.start]);
        out.push_str(&label);
        cursor = r.end;
    }
    out.push_str(&template[cursor..]);
    out
}

fn normalize_quick_command(mut cmd: QuickCommand) -> QuickCommand {
    cmd.id = cmd.id.trim().to_string();
    if cmd.id.is_empty() {
        cmd.id = next_quick_id();
    }
    cmd.category = cmd.category.trim().to_string();
    if cmd.category.is_empty() {
        cmd.category = DEFAULT_CATEGORY.to_string();
    }
    cmd.name = cmd.name.trim().to_string();
    for p in &mut cmd.params {
        p.name = p.name.trim().to_string();
        p.value = p.value.trim().to_string();
    }
    // 模板里引用到的参数槽补齐占位定义，保证中间序号不会因缺项而错位。
    let refs = referenced_param_indices(&cmd.template, &cmd.params);
    let max_needed = refs.last().copied().map(|i| i + 1).unwrap_or(0).min(MAX_PARAM_SLOTS);
    while cmd.params.len() < max_needed {
        cmd.params.push(QuickParam::named("", ""));
    }
    if cmd.params.len() > MAX_PARAM_SLOTS {
        cmd.params.truncate(MAX_PARAM_SLOTS);
    }
    cmd
}

// ---------------------------------------------------------------------------
// 预置参数化命令与 JSON 持久化
// ---------------------------------------------------------------------------

fn default_quick_commands() -> Vec<QuickCommand> {
    let raw = vec![
        ("查看权限", DEFAULT_CATEGORY, "ls -ln [p#1 目录]", vec![QuickParam::named("目录", "/opt/application")], true),
        ("磁盘使用", DEFAULT_CATEGORY, "df -h [p#1 挂载点]", vec![QuickParam::named("挂载点", "")], true),
        ("内存详情", DEFAULT_CATEGORY, "free -h", vec![], true),
        ("目录大小排行", DEFAULT_CATEGORY, "du -sh [p#1 目录]/* 2>/dev/null | sort -h | tail -n [p#2 条数]", vec![QuickParam::named("目录", "~"), QuickParam::named("条数", "15")], true),
        ("按CPU查进程", DEFAULT_CATEGORY, "ps aux --sort=-%cpu | head -n [p#1 行数]", vec![QuickParam::named("行数", "15")], true),
        ("查看服务状态", "网络与服务", "systemctl status [p#1 服务名] --no-pager", vec![QuickParam::named("服务名", "ssh")], true),
        ("按端口查监听", "网络与服务", "ss -tlnp 2>/dev/null | grep -E ':[p#1 端口]( |$)' || netstat -tlnp 2>/dev/null | grep -E ':[p#1 端口]( |$)'", vec![QuickParam::named("端口", "22")], true),
        ("查找配置文件", "文件查找", "find [p#1 起始目录] -maxdepth [p#2 深度] -name [p#3 名称模式] 2>/dev/null", vec![QuickParam::named("起始目录", "/etc"), QuickParam::named("深度", "3"), QuickParam::named("名称模式", "*.conf")], true),
    ];
    raw.into_iter()
        .enumerate()
        .map(|(i, (name, cat, tpl, params, cr))| {
            normalize_quick_command(QuickCommand {
                id: format!("qc-default-{i}"),
                category: cat.to_string(),
                name: name.to_string(),
                template: tpl.to_string(),
                params,
                cr,
            })
        })
        .collect()
}

fn quick_file_path() -> Option<PathBuf> {
    // 与 ssh_servers.json 一致：单测环境不写用户真实配置目录。
    if cfg!(test) {
        return None;
    }
    crate::settings::local_data_dir().map(|d| d.join(QUICK_FILE_NAME))
}

pub fn load_quick_commands_from_path(path: &Path) -> Option<Vec<QuickCommand>> {
    let text = std::fs::read_to_string(path).ok()?;
    let items: Vec<QuickCommand> = serde_json::from_str(&text).ok()?;
    Some(items.into_iter().map(normalize_quick_command).collect())
}

pub fn save_quick_commands_to_path(path: &Path, items: &[QuickCommand]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(items).map_err(|e| std::io::Error::other(e.to_string()))?;
    std::fs::write(path, json)
}

struct QuickStore {
    loaded: bool,
    items: Vec<QuickCommand>,
}

static QUICK_STORE: OnceLock<Mutex<QuickStore>> = OnceLock::new();
static QUICK_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_quick_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = QUICK_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("qc-{nanos}-{seq}")
}

fn store_mutex() -> &'static Mutex<QuickStore> {
    QUICK_STORE.get_or_init(|| Mutex::new(QuickStore { loaded: false, items: Vec::new() }))
}

fn ensure_store_loaded_locked(store: &mut QuickStore) {
    if store.loaded {
        return;
    }
    let loaded = quick_file_path().and_then(|p| {
        let existed = p.exists();
        let items = load_quick_commands_from_path(&p);
        if existed && items.is_none() {
            // 文件损坏时不覆盖原文件，先只返回 None 由内存默认模板兜底。
            log::warn!("quick commands file unreadable: {}", p.display());
        }
        items.map(|v| (v, existed))
    });
    match loaded {
        Some((items, _)) => {
            store.items = items;
        }
        None => {
            store.items = default_quick_commands();
            if let Some(p) = quick_file_path() {
                if !p.exists() {
                    if let Err(e) = save_quick_commands_to_path(&p, &store.items) {
                        log::warn!("save default quick commands failed: {e}");
                    }
                }
            }
        }
    }
    store.loaded = true;
}

pub fn list_quick_commands() -> Vec<QuickCommand> {
    let mut guard = store_mutex().lock().unwrap_or_else(|e| e.into_inner());
    ensure_store_loaded_locked(&mut guard);
    guard.items.clone()
}

fn mutate_quick_commands<R>(f: impl FnOnce(&mut Vec<QuickCommand>) -> R) -> R {
    let mut guard = store_mutex().lock().unwrap_or_else(|e| e.into_inner());
    ensure_store_loaded_locked(&mut guard);
    let r = f(&mut guard.items);
    if let Some(p) = quick_file_path() {
        if let Err(e) = save_quick_commands_to_path(&p, &guard.items) {
            log::warn!("save quick commands failed: {e}");
        }
    }
    r
}

fn upsert_quick_command(mut cmd: QuickCommand) -> QuickCommand {
    cmd = normalize_quick_command(cmd);
    mutate_quick_commands(|items| {
        if let Some(slot) = items.iter_mut().find(|c| c.id == cmd.id) {
            *slot = cmd.clone();
        } else {
            items.push(cmd.clone());
        }
    });
    cmd
}

fn delete_quick_command_by_id(id: &str) {
    mutate_quick_commands(|items| items.retain(|c| c.id != id));
}

// ---------------------------------------------------------------------------
// SessionPane 上的「命令」页状态与视图
// ---------------------------------------------------------------------------

pub struct QuickState {
    pub selected_id: Option<String>,
    pub collapsed_cats: HashSet<String>,
    pub param_inputs: Vec<Entity<InputState>>,
    pub syncing_params: bool,
    _subs: Vec<Subscription>,
}

impl QuickState {
    pub fn new(window: &mut Window, cx: &mut Context<SessionPane>) -> Self {
        let items = list_quick_commands();
        let selected_id = items.iter().find(|c| c.category == DEFAULT_CATEGORY).or_else(|| items.first()).map(|c| c.id.clone());
        let mut param_inputs = Vec::with_capacity(MAX_PARAM_SLOTS);
        let mut subs = Vec::new();
        for slot in 0..MAX_PARAM_SLOTS {
            let inp = cx.new(|cx| InputState::new(window, cx).placeholder("参数值"));
            let sub = cx.subscribe_in(&inp, window, move |this: &mut SessionPane, inp, ev: &InputEvent, _, cx| {
                if this.qc.syncing_params {
                    return;
                }
                if !matches!(ev, InputEvent::Change) {
                    return;
                }
                let val = inp.read(cx).value().to_string();
                if let Some(sel_id) = this.qc.selected_id.clone() {
                    mutate_quick_commands(|items| {
                        if let Some(cmd) = items.iter_mut().find(|c| c.id == sel_id) {
                            while cmd.params.len() <= slot && cmd.params.len() < MAX_PARAM_SLOTS {
                                cmd.params.push(QuickParam::named("", ""));
                            }
                            if let Some(p) = cmd.params.get_mut(slot) {
                                p.value = val;
                            }
                        }
                    });
                    cx.notify();
                }
            });
            param_inputs.push(inp);
            subs.push(sub);
        }
        Self { selected_id, collapsed_cats: HashSet::new(), param_inputs, syncing_params: false, _subs: subs }
    }
}

impl SessionPane {
    pub fn qc_init_param_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.sync_quick_param_inputs(window, cx);
    }

    fn selected_quick_command(&self) -> Option<QuickCommand> {
        let items = list_quick_commands();
        if let Some(id) = &self.qc.selected_id {
            if let Some(found) = items.into_iter().find(|c| &c.id == id) {
                return Some(found);
            }
        }
        None
    }

    fn effective_selected_quick(&self) -> Option<QuickCommand> {
        self.selected_quick_command().or_else(|| {
            let items = list_quick_commands();
            items.into_iter().next()
        })
    }

    fn sync_quick_param_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let sel = self.effective_selected_quick();
        self.qc.syncing_params = true;
        for i in 0..self.qc.param_inputs.len() {
            let target = sel
                .as_ref()
                .and_then(|c| c.params.get(i))
                .map(|p| p.value.clone())
                .unwrap_or_default();
            let inp = &self.qc.param_inputs[i];
            if inp.read(cx).value().as_str() != target {
                inp.update(cx, |s, cx| s.set_value(target, window, cx));
            }
        }
        self.qc.syncing_params = false;
    }

    fn select_quick_command(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.qc.selected_id = Some(id);
        self.sync_quick_param_inputs(window, cx);
        cx.notify();
    }

    fn send_quick_command(&mut self, force_input_only: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(cmd) = self.effective_selected_quick() else {
            self.say(C_TERM_INFO, "请先在「命令」页选中一条命令。");
            cx.notify();
            return;
        };
        let rendered = render_template(&cmd.template, &cmd.params);
        if rendered.trim().is_empty() {
            self.say(C_TERM_ERR, format!("命令「{}」展开后为空，请先填写命令模板或参数值。", cmd.name));
            cx.notify();
            return;
        }
        self.qc.selected_id = Some(cmd.id.clone());
        if force_input_only || !cmd.cr {
            self.input.update(cx, |s, cx| s.set_value(rendered, window, cx));
            self.input.read(cx).focus_handle(cx).focus(window, cx);
            self.say(C_TERM_INFO, format!("已填入命令「{}」，可在终端输入行修改后按回车执行。", cmd.name));
            cx.notify();
        } else {
            self.submit_command(rendered, window, cx);
        }
    }

    fn confirm_delete_quick_command(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let items = list_quick_commands();
        let Some(target) = items.iter().find(|c| c.id == id) else { return };
        let cmd_name = target.name.clone();
        let id_owned = id.to_string();
        let answer = crate::prompt::ask("删除命令", format!("确定删除命令「{cmd_name}」？此操作只删除本地保存的命令模板，不影响服务器。"), window, cx);
        let task = cx.spawn_in(window, async move |this, cx| {
            if !answer.await.unwrap_or(false) {
                return;
            }
            let _ = this.update_in(cx, |v, window, cx| {
                delete_quick_command_by_id(&id_owned);
                if v.qc.selected_id.as_deref() == Some(id_owned.as_str()) {
                    v.qc.selected_id = list_quick_commands().first().map(|c| c.id.clone());
                    v.sync_quick_param_inputs(window, cx);
                }
                cx.notify();
            });
        });
        self._tasks.push(task);
    }

    pub fn open_quick_cmd_editor(&mut self, initial: QuickCommand, is_new: bool, window: &mut Window, cx: &mut Context<Self>) {
        let form_slot: Rc<RefCell<Option<Entity<QuickCmdForm>>>> = Rc::default();
        let holder = form_slot.clone();
        let pane_weak = cx.entity().downgrade();
        let msg_title = if is_new { "新建命令".to_string() } else { format!("编辑命令-{}", initial.name) };
        let sub_msg = if is_new {
            Some("支持 [p#1 目录] 或 [目录] 参数占位符；设置参数名称与默认值后，点「发送」按参数动态生成命令。".to_string())
        } else {
            None
        };
        let body: crate::prompt::MakeBody = Box::new(move |_, window, cx| {
            let form = cx.new(|cx| QuickCmdForm::new(initial, pane_weak, window, cx));
            *holder.borrow_mut() = Some(form.clone());
            let form_keys = form.clone();
            let form_enter = form.clone();
            Body {
                view: form.into(),
                has_keys: Rc::new(move |window, cx| form_keys.read(cx).any_input_focused(window, cx)),
                enter: Rc::new(move |_, window, cx| {
                    form_enter.update(cx, |f, cx| f.focus_primary(window, cx));
                }),
            }
        });
        let ok = Button::new("确定", Kind::Primary, move |_, window, cx| {
            let Some(form) = form_slot.borrow().clone() else { return Ok(()) };
            form.update(cx, |f, cx| f.save(window, cx))
        });
        let cancel = Button::new("取消", Kind::Normal, |_, _, _| Ok(()));
        crate::prompt::show_form_sized(msg_title, sub_msg, 650.0, body, vec![ok, cancel], window, cx);
    }

    fn new_quick_command_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let init = QuickCommand {
            id: next_quick_id(),
            category: DEFAULT_CATEGORY.to_string(),
            name: String::new(),
            template: String::new(),
            params: vec![QuickParam::named("", "")],
            cr: true,
        };
        self.open_quick_cmd_editor(init, true, window, cx);
    }

    fn edit_quick_command_dialog(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        let items = list_quick_commands();
        let target = id
            .and_then(|id| items.iter().find(|c| c.id == id).cloned())
            .or_else(|| self.effective_selected_quick());
        if let Some(cmd) = target {
            self.open_quick_cmd_editor(cmd, false, window, cx);
        } else {
            self.new_quick_command_dialog(window, cx);
        }
    }

    fn duplicate_quick_command(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(mut cmd) = self.effective_selected_quick() else {
            self.new_quick_command_dialog(window, cx);
            return;
        };
        cmd.id = next_quick_id();
        cmd.name = format!("{} 副本", cmd.name);
        let saved = upsert_quick_command(cmd);
        self.qc.selected_id = Some(saved.id);
        self.sync_quick_param_inputs(window, cx);
        cx.notify();
    }

    pub fn render_quick_body(&mut self, p: &Palette, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let items = list_quick_commands();
        let selected = self.effective_selected_quick();
        let effective_id = selected.as_ref().map(|c| c.id.clone());

        // ---------------- 左栏：工具条 + 分类树/命令列表 + 底部参数区 ----------------
        let toolbar = h_flex()
            .flex_shrink_0()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .border_b_1()
            .border_color(p.divider)
            .child(quick_small_btn("qc-new-btn", "+ 新建", true, p).on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.new_quick_command_dialog(window, cx);
            })))
            .child(quick_small_btn("qc-edit-btn", "编辑", false, p).on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.edit_quick_command_dialog(None, window, cx);
            })))
            .child(quick_small_btn("qc-dup-btn", "复制", false, p).on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.duplicate_quick_command(window, cx);
            })))
            .child(quick_small_btn("qc-del-btn", "删除", false, p).text_color(p.danger).on_click(cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                if let Some(id) = this.effective_selected_quick().map(|c| c.id) {
                    this.confirm_delete_quick_command(&id, window, cx);
                }
            })));

        // 按首次出现顺序收集分类
        let mut cat_order: Vec<String> = Vec::new();
        for it in &items {
            if !cat_order.contains(&it.category) {
                cat_order.push(it.category.clone());
            }
        }

        let mut list = v_flex().id("qc-tree-list").flex_1().min_h_0().overflow_y_scroll().p_1().gap_0p5();
        if items.is_empty() {
            list = list.child(div().p_4().text_xs().text_color(p.text_tertiary).child("暂无保存的命令，点击左上角「+ 新建」创建第一条参数化命令。"));
        }
        for (ci, cat) in cat_order.iter().enumerate() {
            let collapsed = self.qc.collapsed_cats.contains(cat);
            let count = items.iter().filter(|c| &c.category == cat).count();
            let cat_key = cat.clone();
            list = list.child(
                h_flex()
                    .id(("qc-cat", ci))
                    .items_center()
                    .gap_1()
                    .h(px(24.))
                    .px_1()
                    .rounded(px(3.))
                    .cursor_pointer()
                    .hover(|s| s.bg(p.hover))
                    .child(Icon::new(if collapsed { L::ChevronRight } else { L::ChevronDown }).size(px(12.)).text_color(p.text_tertiary))
                    .child(Icon::new(L::Folder).size(px(13.)).text_color(rgb(0xe3a72f)))
                    .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child(cat.clone()))
                    .child(div().text_xs().text_color(p.text_tertiary).child(format!("({count})")))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.qc.collapsed_cats.contains(&cat_key) {
                            this.qc.collapsed_cats.remove(&cat_key);
                        } else {
                            this.qc.collapsed_cats.insert(cat_key.clone());
                        }
                        cx.notify();
                    })),
            );
            if collapsed {
                continue;
            }
            for (ri, cmd) in items.iter().filter(|c| &c.category == cat).enumerate() {
                let cmd_id = cmd.id.clone();
                let row_cmd_id = cmd.id.clone();
                let sel = effective_id.as_deref() == Some(cmd.id.as_str());
                let name = cmd.name.clone();
                let tpl_preview = cmd.template.replace('\n', " ");
                let has_params = !referenced_param_indices(&cmd.template, &cmd.params).is_empty();
                list = list.child(
                    h_flex()
                        .id(("qc-item", ci * 1000 + ri))
                        .items_center()
                        .gap_2()
                        .h(px(26.))
                        .pl(px(22.))
                        .pr_2()
                        .rounded(px(3.))
                        .cursor_pointer()
                        .bg(if sel { p.selection } else { p.content_bg })
                        .hover(|s| s.bg(if sel { p.selection } else { p.hover }))
                        .child(Icon::new(L::Terminal).size(px(12.)).text_color(if sel { p.accent } else { p.text_tertiary }))
                        .child(
                            div()
                                .max_w(px(130.))
                                .flex_shrink_0()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(if sel { p.accent } else { p.text })
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(name),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .font_family("Cascadia Mono")
                                .text_color(p.text_tertiary)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(tpl_preview),
                        )
                        .when(has_params, |d| d.child(div().text_xs().text_color(p.accent).child("{参数}")))
                        .child(
                            div()
                                .id(("qc-gear", ci * 1000 + ri))
                                .size(px(20.))
                                .flex_shrink_0()
                                .rounded(px(3.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .hover(|s| s.bg(p.pressed))
                                .tooltip(|_, cx| rf_ui::tooltip::text("编辑命令名称、模板与参数", cx))
                                .child(Icon::new(L::Settings).size(px(12.)).text_color(p.text_secondary))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.edit_quick_command_dialog(Some(cmd_id.clone()), window, cx);
                                })),
                        )
                        .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                            if ev.click_count() >= 2 {
                                this.select_quick_command(row_cmd_id.clone(), window, cx);
                                this.send_quick_command(false, window, cx);
                            } else {
                                this.select_quick_command(row_cmd_id.clone(), window, cx);
                            }
                        })),
                );
            }
        }

        // 底部选中命令预览与参数值输入（对齐 FinalShell：命令名 | 模板预览 | 编辑；下方 参数名=参数值）
        let detail_footer = if let Some(cmd) = &selected {
            let rendered = render_template(&cmd.template, &cmd.params);
            let p_indices = referenced_param_indices(&cmd.template, &cmd.params);
            let edit_id = cmd.id.clone();
            let mut param_rows = v_flex().id("qc-param-rows").w_full().gap_0p5().max_h(px(86.)).overflow_y_scroll();
            if p_indices.is_empty() {
                param_rows = param_rows.child(div().text_xs().text_color(p.text_tertiary).py_0p5().child("无动态参数（可直接发送，也可新建带参数的模板）"));
            } else {
                for idx in p_indices {
                    if idx >= self.qc.param_inputs.len() {
                        continue;
                    }
                    let label = param_label(cmd, idx);
                    let inp = self.qc.param_inputs[idx].clone();
                    param_rows = param_rows.child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(86.))
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(p.text_secondary)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .child(label),
                            )
                            .child(
                                div().flex_1().min_w_0().child(
                                    crate::text_menu::input(&inp).filled(px(24.), p.content_bg).border_1().border_color(p.border),
                                ),
                            ),
                    );
                }
            }
            v_flex()
                .flex_shrink_0()
                .w_full()
                .border_t_1()
                .border_color(p.divider)
                .bg(p.content_bg)
                .px_2()
                .py_1()
                .gap_1()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .px_2()
                                .py_0p5()
                                .rounded(px(3.))
                                .bg(p.accent)
                                .text_xs()
                                .text_color(p.accent_text)
                                .flex_shrink_0()
                                .max_w(px(110.))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(cmd.name.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .font_family("Cascadia Mono")
                                .text_color(p.text)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(rendered),
                        )
                        .child(
                            quick_small_btn("qc-footer-edit", "编辑", false, p)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.edit_quick_command_dialog(Some(edit_id.clone()), window, cx);
                                })),
                        ),
                )
                .child(param_rows)
        } else {
            v_flex().flex_shrink_0().border_t_1().border_color(p.divider).p_2().text_xs().text_color(p.text_tertiary).child("选中左侧命令后可在此修改参数值")
        };

        let left_pane = v_flex()
            .w_1_2()
            .h_full()
            .min_w_0()
            .flex_shrink_0()
            .border_r_1()
            .border_color(p.divider)
            .child(toolbar)
            .child(list)
            .child(detail_footer);

        // ---------------- 右栏：命令编辑器详情 + 参数槽实时对照 ----------------
        let editor_body = if let Some(cmd) = &selected {
            let rendered = render_template(&cmd.template, &cmd.params);
            let refs = referenced_param_indices(&cmd.template, &cmd.params);
            let mut params_card = v_flex().w_full().gap_1();
            if refs.is_empty() {
                params_card = params_card.child(div().text_xs().text_color(p.text_tertiary).child("该命令未引用动态参数。"));
            } else {
                for idx in refs {
                    let pname = param_label(cmd, idx);
                    let pval = cmd.params.get(idx).map(|p| p.value.as_str()).unwrap_or("");
                    params_card = params_card.child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .py_1()
                            .rounded(px(3.))
                            .bg(p.hover.opacity(0.5))
                            .child(div().w(px(44.)).flex_shrink_0().text_xs().text_color(p.accent).child(format!("p#{}", idx + 1)))
                            .child(div().w(px(110.)).flex_shrink_0().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text).overflow_hidden().whitespace_nowrap().child(pname))
                            .child(div().flex_1().min_w_0().text_xs().font_family("Cascadia Mono").text_color(p.text_secondary).overflow_hidden().whitespace_nowrap().text_ellipsis().child(if pval.is_empty() { "（空）".to_string() } else { pval.to_string() })),
                    );
                }
            }

            v_flex()
                .id("qc-editor-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_3()
                .gap_2p5()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).text_color(p.text).child(cmd.name.clone()))
                        .child(div().px_1p5().py_0p5().rounded(px(3.)).bg(p.hover).text_xs().text_color(p.text_secondary).child(cmd.category.clone()))
                        .child(div().text_xs().text_color(p.text_tertiary).child(if cmd.cr { "末尾回车CR：直接执行" } else { "末尾回车CR：未勾选（填入命令行）" })),
                )
                .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child("命令模板"))
                .child(
                    div()
                        .w_full()
                        .p_2()
                        .rounded(theme::RADIUS_SM)
                        .border_1()
                        .border_color(p.border)
                        .bg(p.sidebar_bg)
                        .text_xs()
                        .font_family("Cascadia Mono")
                        .text_color(p.text)
                        .child(cmd.template.clone()),
                )
                .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child("参数槽（参数值在左下角实时修改）"))
                .child(params_card)
                .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child("实际生成命令预览"))
                .child(
                    div()
                        .w_full()
                        .p_2()
                        .rounded(theme::RADIUS_SM)
                        .border_1()
                        .border_color(p.accent.opacity(0.45))
                        .bg(p.accent.opacity(0.08))
                        .text_xs()
                        .font_family("Cascadia Mono")
                        .text_color(p.accent)
                        .child(rendered),
                )
                .into_any_element()
        } else {
            v_flex()
                .flex_1()
                .min_h_0()
                .items_center()
                .justify_center()
                .gap_2()
                .text_xs()
                .text_color(p.text_tertiary)
                .child("右侧预览区：选中或新建一条命令后，这里会展示模板、参数与实际生成的命令")
                .into_any_element()
        };

        let editor_header = h_flex()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .h(px(32.))
            .px_3()
            .border_b_1()
            .border_color(p.divider)
            .bg(p.sidebar_bg)
            .child(div().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child("命令编辑器"))
            .child(
                quick_small_btn("qc-editor-new-top", "+ 新建命令", false, p)
                    .on_click(cx.listener(|this, _, window, cx| this.new_quick_command_dialog(window, cx))),
            );

        let right_pane = v_flex()
            .flex_1()
            .h_full()
            .min_w_0()
            .child(editor_header)
            .child(editor_body);

        // ---------------- 最底部发送栏（对应 FinalShell 右下 发送到 [当前会话] [发送]） ----------------
        let cr_toggle = selected.as_ref().map(|c| {
            let cid = c.id.clone();
            let cr_on = c.cr;
            h_flex()
                .id("qc-cr-toggle")
                .items_center()
                .gap_1p5()
                .cursor_pointer()
                .px_1()
                .py_0p5()
                .child(
                    div()
                        .size(px(15.))
                        .rounded(px(3.))
                        .border_1()
                        .border_color(if cr_on { p.accent } else { p.border })
                        .bg(if cr_on { p.accent } else { p.content_bg })
                        .flex()
                        .items_center()
                        .justify_center()
                        .when(cr_on, |d| d.child(Icon::new(L::Check).size(px(10.)).text_color(p.accent_text))),
                )
                .child(div().text_xs().text_color(p.text_secondary).child("末尾添加回车符CR（勾选直接执行，未勾选填入命令行）"))
                .on_click(cx.listener(move |this, _, window, cx| {
                    mutate_quick_commands(|items| {
                        if let Some(cmd) = items.iter_mut().find(|c| c.id == cid) {
                            cmd.cr = !cr_on;
                        }
                    });
                    this.sync_quick_param_inputs(window, cx);
                    cx.notify();
                }))
        });

        let send_bar = h_flex()
            .flex_shrink_0()
            .w_full()
            .items_center()
            .justify_between()
            .px_3()
            .py_1()
            .border_t_1()
            .border_color(p.divider)
            .bg(p.content_bg)
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .text_xs()
                    .text_color(p.text_tertiary)
                    .when_some(cr_toggle, |d, t| d.child(t))
                    .child(div().text_xs().text_color(p.text_tertiary).child("双击命令也可发送")),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(div().text_xs().text_color(p.text_secondary).child("发送到"))
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded(theme::RADIUS_SM)
                            .border_1()
                            .border_color(p.border)
                            .bg(p.hover)
                            .text_xs()
                            .text_color(p.text)
                            .child(format!("当前会话 ({})", self.server.user)),
                    )
                    .child(quick_small_btn("qc-fill-input", "填入命令行", false, p).on_click(cx.listener(|this, _, window, cx| {
                        this.send_quick_command(true, window, cx);
                    })))
                    .child(quick_small_btn("qc-send-btn", "发送", true, p).on_click(cx.listener(|this, _, window, cx| {
                        this.send_quick_command(false, window, cx);
                    }))),
            );

        v_flex()
            .w_full()
            .h_full()
            .min_h_0()
            .child(h_flex().flex_1().min_h_0().child(left_pane).child(right_pane))
            .child(send_bar)
    }
}

fn quick_small_btn(id: impl Into<ElementId>, label: &str, primary: bool, p: &Palette) -> Stateful<Div> {
    div()
        .id(id)
        .px_2()
        .py_0p5()
        .rounded(theme::RADIUS_SM)
        .bg(if primary { p.accent } else { p.hover })
        .text_xs()
        .text_color(if primary { p.accent_text } else { p.text })
        .cursor_pointer()
        .hover(|s| s.opacity(0.85))
        .child(label.to_string())
}

// ---------------------------------------------------------------------------
// 编辑命令弹窗（对齐 FinalShell：名称 / 命令模板 / 插入参数1~N / 参数名称与值 / CR 勾选）
// ---------------------------------------------------------------------------

struct QuickCmdForm {
    edit_id: String,
    pane: WeakEntity<SessionPane>,
    name_input: Entity<InputState>,
    category_input: Entity<InputState>,
    template_input: Entity<InputState>,
    param_name_inputs: Vec<Entity<InputState>>,
    param_value_inputs: Vec<Entity<InputState>>,
    shown_slots: usize,
    cr_on: bool,
    syncing_label: bool,
    _subs: Vec<Subscription>,
}

impl QuickCmdForm {
    fn new(init: QuickCommand, pane: WeakEntity<SessionPane>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let name_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("例如：查看权限");
            s.set_value(&init.name, window, cx);
            s
        });
        let category_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("例如：默认分类");
            s.set_value(&init.category, window, cx);
            s
        });
        let template_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).rows(4).placeholder("例如：ls -ln [p#1 目录]  （也可写 [目录] 或 [p#1]）");
            s.set_value(&init.template, window, cx);
            s
        });

        let refs = referenced_param_indices(&init.template, &init.params);
        let max_ref = refs.last().copied().map(|i| i + 1).unwrap_or(0);
        let mut initial_rows = 5usize.max(max_ref);
        for (i, p) in init.params.iter().enumerate().take(MAX_PARAM_SLOTS) {
            if !p.name.is_empty() || !p.value.is_empty() {
                initial_rows = initial_rows.max(i + 1);
            }
        }
        initial_rows = initial_rows.min(MAX_PARAM_SLOTS);

        let mut param_name_inputs = Vec::with_capacity(MAX_PARAM_SLOTS);
        let mut param_value_inputs = Vec::with_capacity(MAX_PARAM_SLOTS);
        let mut subs = Vec::new();

        // 模板文本或参数值变化时实时刷新预览与行数
        subs.push(cx.subscribe_in(&template_input, window, |this: &mut Self, tpl, ev: &InputEvent, _window, cx| {
            if let InputEvent::Change = ev {
                let text = tpl.read(cx).value().to_string();
                let cur_params = this.collect_params(cx);
                let r = referenced_param_indices(&text, &cur_params);
                if let Some(max_i) = r.last().copied().map(|i| i + 1) {
                    if max_i > this.shown_slots {
                        this.shown_slots = max_i.min(MAX_PARAM_SLOTS);
                    }
                }
                cx.notify();
            }
        }));

        for slot in 0..MAX_PARAM_SLOTS {
            let name_inp = cx.new(|cx| {
                let mut s = InputState::new(window, cx).placeholder(format!("参数{}", slot + 1));
                let v = init.params.get(slot).map(|p| p.name.clone()).unwrap_or_default();
                if !v.is_empty() {
                    s.set_value(v, window, cx);
                }
                s
            });
            let val_inp = cx.new(|cx| {
                let mut s = InputState::new(window, cx).placeholder("参数默认值（执行时可改）");
                let v = init.params.get(slot).map(|p| p.value.clone()).unwrap_or_default();
                if !v.is_empty() {
                    s.set_value(v, window, cx);
                }
                s
            });
            subs.push(cx.subscribe_in(&name_inp, window, move |this: &mut Self, inp, ev: &InputEvent, window, cx| {
                if let InputEvent::Change = ev {
                    if !this.syncing_label {
                        this.syncing_label = true;
                        let pname = inp.read(cx).value().to_string();
                        let cur_tpl = this.template_input.read(cx).value().to_string();
                        let next_tpl = rename_placeholder_label(&cur_tpl, slot + 1, &pname);
                        if next_tpl != cur_tpl {
                            let pos = this.template_input.read(cx).cursor().min(next_tpl.len());
                            this.template_input.update(cx, |s, cx| {
                                s.set_value(next_tpl, window, cx);
                                let safe = snap_char_boundary(s.value().as_str(), pos);
                                s.set_selected_range(safe..safe, cx);
                            });
                        }
                        this.syncing_label = false;
                    }
                    cx.notify();
                }
            }));
            subs.push(cx.subscribe_in(&val_inp, window, |_this: &mut Self, _, ev: &InputEvent, _, cx| {
                if let InputEvent::Change = ev {
                    cx.notify();
                }
            }));
            param_name_inputs.push(name_inp);
            param_value_inputs.push(val_inp);
        }

        Self {
            edit_id: init.id,
            pane,
            name_input,
            category_input,
            template_input,
            param_name_inputs,
            param_value_inputs,
            shown_slots: initial_rows,
            cr_on: init.cr,
            syncing_label: false,
            _subs: subs,
        }
    }

    fn any_input_focused(&self, window: &Window, cx: &App) -> bool {
        let mut all = vec![&self.name_input, &self.category_input, &self.template_input];
        all.extend(self.param_name_inputs.iter());
        all.extend(self.param_value_inputs.iter());
        all.into_iter().any(|i| i.read(cx).focus_handle(cx).is_focused(window))
    }

    fn focus_primary(&self, window: &mut Window, cx: &mut App) {
        self.name_input.read(cx).focus_handle(cx).focus(window, cx);
    }

    fn collect_params(&self, cx: &App) -> Vec<QuickParam> {
        let mut all: Vec<QuickParam> = (0..MAX_PARAM_SLOTS)
            .map(|i| QuickParam {
                name: self.param_name_inputs[i].read(cx).value().trim().to_string(),
                value: self.param_value_inputs[i].read(cx).value().trim().to_string(),
            })
            .collect();
        let tpl = self.template_input.read(cx);
        // 保留长度：至少覆盖模板引用的最大序号，以及所有非空参数行
        let mut refs = BTreeSet::new();
        for t in scan_tokens(tpl.value().as_str()) {
            if let TokenKind::PIndex(i) = t.kind {
                refs.insert(i);
            }
        }
        let mut keep_len = refs.last().copied().map(|i| i + 1).unwrap_or(0);
        for (i, p) in all.iter().enumerate() {
            if !p.name.is_empty() || !p.value.is_empty() {
                keep_len = keep_len.max(i + 1);
            }
        }
        all.truncate(keep_len.min(MAX_PARAM_SLOTS));
        all
    }

    fn insert_param_slot(&mut self, slot: usize, window: &mut Window, cx: &mut Context<Self>) {
        if slot == 0 || slot > MAX_PARAM_SLOTS {
            return;
        }
        if slot > self.shown_slots {
            self.shown_slots = slot;
        }
        let pname = self.param_name_inputs[slot - 1].read(cx).value().to_string();
        let token = placeholder_for(slot, &pname);
        let tpl_state = self.template_input.read(cx);
        let focused = tpl_state.focus_handle(cx).is_focused(window);
        let cur_text = tpl_state.value().to_string();
        let (next, new_cursor) = if focused {
            let r = tpl_state.selected_range();
            insert_param_token_in_text(&cur_text, r, &token)
        } else {
            append_param_token_to_text(&cur_text, &token)
        };
        self.template_input.update(cx, |s, cx| {
            s.set_value(next, window, cx);
            let safe = snap_char_boundary(s.value().as_str(), new_cursor);
            s.set_selected_range(safe..safe, cx);
        });
        self.template_input.read(cx).focus_handle(cx).focus(window, cx);
        cx.notify();
    }

    fn save(&mut self, window: &mut Window, cx: &mut App) -> Result<(), String> {
        let name = self.name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            return Err("请填写命令名称（例如：查看权限）".to_string());
        }
        let category_raw = self.category_input.read(cx).value().trim().to_string();
        let category = if category_raw.is_empty() { DEFAULT_CATEGORY.to_string() } else { category_raw };
        let template = self.template_input.read(cx).value().to_string();
        if template.trim().is_empty() {
            return Err("请填写命令模板内容（例如：ls -ln [p#1 目录]）".to_string());
        }
        let mut params = self.collect_params(cx);
        for p in &mut params {
            p.name = p.name.trim().to_string();
            p.value = p.value.trim().to_string();
        }
        let cmd = normalize_quick_command(QuickCommand {
            id: self.edit_id.clone(),
            category,
            name,
            template,
            params,
            cr: self.cr_on,
        });
        let saved = upsert_quick_command(cmd);
        let selected_id = saved.id.clone();
        if let Some(pane) = self.pane.upgrade() {
            pane.update(cx, |pane, cx| {
                pane.qc.selected_id = Some(selected_id);
                pane.sync_quick_param_inputs(window, cx);
                cx.notify();
            });
        }
        Ok(())
    }
}

fn snap_char_boundary(s: &str, mut pos: usize) -> usize {
    pos = pos.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

impl Render for QuickCmdForm {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let cur_tpl = self.template_input.read(cx).value().to_string();
        let cur_params = self.collect_params(cx);
        let live_preview = render_template(&cur_tpl, &cur_params);

        let field_label = |text: &str| div().w_full().text_xs().font_weight(FontWeight::SEMIBOLD).text_color(p.text_secondary).child(text.to_string());

        let mut param_rows = v_flex().id("qc-form-param-rows").w_full().gap_1().max_h(px(170.)).overflow_y_scroll();
        param_rows = param_rows.child(
            h_flex()
                .items_center()
                .gap_2()
                .px_1()
                .text_xs()
                .text_color(p.text_tertiary)
                .child(div().w(px(46.)).flex_shrink_0().child("槽位"))
                .child(div().w(px(140.)).flex_shrink_0().child("参数名称"))
                .child(div().flex_1().child("参数值（默认值）")),
        );
        for slot in 0..self.shown_slots {
            let name_inp = self.param_name_inputs[slot].clone();
            let val_inp = self.param_value_inputs[slot].clone();
            param_rows = param_rows.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(div().w(px(46.)).flex_shrink_0().text_xs().text_color(p.accent).child(format!("p#{}", slot + 1)))
                    .child(
                        div()
                            .w(px(140.))
                            .flex_shrink_0()
                            .child(crate::text_menu::input(&name_inp).filled(px(26.), p.content_bg).border_1().border_color(p.border)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(crate::text_menu::input(&val_inp).filled(px(26.), p.content_bg).border_1().border_color(p.border)),
                    ),
            );
        }

        let mut insert_row = h_flex().w_full().items_center().gap_1p5();
        insert_row = insert_row.child(div().text_xs().text_color(p.text_secondary).mr_1().child("插入参数(动态生成命令)："));
        for slot in 1..=5 {
            insert_row = insert_row.child(
                quick_small_btn(("qc-ins-param", slot), &format!("参数{slot}"), false, &p)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.insert_param_slot(slot, window, cx);
                    })),
            );
        }
        insert_row = insert_row.child(
            quick_small_btn("qc-ins-more", if self.shown_slots < MAX_PARAM_SLOTS { "更多参数 ▾" } else { "收起额外参数行" }, false, &p)
                .on_click(cx.listener(|this, _, _, cx| {
                    if this.shown_slots < MAX_PARAM_SLOTS {
                        this.shown_slots = (this.shown_slots + 2).min(MAX_PARAM_SLOTS);
                    } else {
                        this.shown_slots = this.shown_slots.clamp(5, 6);
                    }
                    cx.notify();
                })),
        );

        // CR 勾选框
        let cr_box = h_flex()
            .id("qc-form-cr")
            .w_full()
            .items_center()
            .gap_2()
            .cursor_pointer()
            .py_0p5()
            .child(
                div()
                    .size(px(16.))
                    .rounded(px(3.))
                    .border_1()
                    .border_color(if self.cr_on { p.accent } else { p.border })
                    .bg(if self.cr_on { p.accent } else { p.content_bg })
                    .flex()
                    .items_center()
                    .justify_center()
                    .when(self.cr_on, |d| d.child(Icon::new(L::Check).size(px(11.)).text_color(p.accent_text))),
            )
            .child(div().text_xs().text_color(p.text).child("末尾添加回车符CR（勾选：点发送直接执行；不勾选：填入终端命令行待编辑）"))
            .on_click(cx.listener(|this, _, _, cx| {
                this.cr_on = !this.cr_on;
                cx.notify();
            }));

        let cmd_box = div()
            .w_full()
            .p_1()
            .rounded(theme::RADIUS_SM)
            .border_1()
            .border_color(p.border)
            .bg(p.content_bg)
            .child(crate::text_menu::textarea(&self.template_input, &p, None));
        let preview_box = div()
            .w_full()
            .px_2()
            .py_1()
            .rounded(theme::RADIUS_SM)
            .bg(p.hover.opacity(0.6))
            .text_xs()
            .text_color(p.text_secondary)
            .child(format!("生成命令预览：{live_preview}"));

        let mut root = v_flex().w_full().gap_2();
        root = root.child(field_label("名称"));
        root = root.child(crate::prompt::text_box(&self.name_input, false, None, p.border, &p));
        root = root.child(field_label("所属分类（可输入新分类名）"));
        root = root.child(crate::prompt::text_box(&self.category_input, false, None, p.border, &p));
        root = root.child(field_label("命令"));
        root = root.child(cmd_box);
        root = root.child(preview_box);
        root = root.child(insert_row);
        root = root.child(param_rows);
        root = root.child(cr_box);
        root
    }
}

#[cfg(test)]
mod tests {
    use super::{
        append_param_token_to_text, default_quick_commands, insert_param_token_in_text,
        load_quick_commands_from_path, param_label, referenced_param_indices, render_template,
        rename_placeholder_label, save_quick_commands_to_path, QuickCommand, QuickParam, DEFAULT_CATEGORY,
    };

    #[test]
    fn render_index_named_and_flags() {
        let params = vec![QuickParam::named("目录", "/opt/application"), QuickParam::named("参数2", "-maxdepth 2")];
        // 用户原话场景：ls -ln [参数] 搭配参数名「目录」、参数值 /opt/application
        assert_eq!(render_template("ls -ln [参数]", &params), "ls -ln /opt/application");
        assert_eq!(render_template("ls -ln [p#1 目录]", &params), "ls -ln /opt/application");
        assert_eq!(render_template("ls -ln [目录]", &params), "ls -ln /opt/application");
        assert_eq!(render_template("find [p#1] [p#2]", &params), "find /opt/application -maxdepth 2");
        assert_eq!(render_template("ls -ln [p#1目录]", &params), "ls -ln /opt/application");
        // 空格与通配符不强制加引号
        let globs = vec![QuickParam::named("名称模式", "*.conf")];
        assert_eq!(render_template("find /etc -name [p#1 名称模式]", &globs), "find /etc -name *.conf");
    }

    #[test]
    fn empty_param_absorbs_space_and_shell_brackets_untouched() {
        let params = vec![QuickParam::named("挂载点", "")];
        assert_eq!(render_template("df -h [p#1 挂载点]", &params), "df -h");
        assert_eq!(render_template("ls /tmp/[0-9]* [a-z]", &params), "ls /tmp/[0-9]* [a-z]");
        assert_eq!(render_template("grep '[$1]' file", &params), "grep '[$1]' file");
        assert_eq!(render_template("echo [未定义参数]", &params), "echo [未定义参数]");
        // 只有内层合法占位符被替换，嵌套外层不误伤
        assert_eq!(render_template("awk '[$1 == \"[p#1 挂载点]\"]' file", &params).trim(), "awk '[$1 == \"\"]' file");
    }

    #[test]
    fn insert_token_cursor_and_selection_ranges() {
        // 中文按字节偏移：替换选中区间 "目录"（字节 7..13）；非字符边界自动回退不 panic
        let text = "查看 目录";
        let (s, cur) = insert_param_token_in_text(text, 7..13, "[p#1 目录]");
        assert_eq!(s, "查看 [p#1 目录]");
        assert_eq!(cur, 7 + "[p#1 目录]".len());
        let (s2, _) = insert_param_token_in_text(text, 6..7, "X");
        assert_eq!(s2, "查看X目录");
        // 追加逻辑不叠空格
        let (app, end) = append_param_token_to_text("ls -ln ", "[p#1 目录]");
        assert_eq!(app, "ls -ln [p#1 目录]");
        assert_eq!(end, app.len());
        let (app2, _) = append_param_token_to_text("ls -ln", "[p#1 目录]");
        assert_eq!(app2, "ls -ln [p#1 目录]");
    }

    #[test]
    fn rename_label_only_touches_matching_index() {
        let tpl = "[p#1 参数1] [p#2 参数2] [p#10 参数10] [p#1]";
        let next = rename_placeholder_label(tpl, 1, "目录");
        assert_eq!(next, "[p#1 目录] [p#2 参数2] [p#10 参数10] [p#1 目录]");
        // 改名后再代入仍按序号匹配
        let params = vec![QuickParam::named("目录", "/data")];
        assert_eq!(render_template("[p#1 目录]", &params), "/data");
    }

    #[test]
    fn referenced_indices_and_label_fallback() {
        let params = vec![QuickParam::named("", ""), QuickParam::named("行数", "15")];
        assert_eq!(referenced_param_indices("tail -n [p#2 行数] [p#1] [p#2]", &params), vec![0, 1]);
        let cmd = QuickCommand { id: "a".into(), category: DEFAULT_CATEGORY.into(), name: "x".into(), template: "tail -n [p#2]".into(), params, cr: true };
        assert_eq!(param_label(&cmd, 0), "参数1");
        assert_eq!(param_label(&cmd, 1), "行数");
    }

    #[test]
    fn persistence_roundtrip_normalize_and_corrupt_fallback() {
        let base = std::env::temp_dir().join(format!("rf-quick-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&base);
        let file = base.join("quick.json");
        let items = vec![
            QuickCommand { id: "k1".into(), category: "  ".into(), name: "查看权限".into(), template: "ls -ln [p#1 目录]".into(), params: vec![], cr: true },
        ];
        save_quick_commands_to_path(&file, &items).unwrap();
        let loaded = load_quick_commands_from_path(&file).expect("valid json");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].category, DEFAULT_CATEGORY);
        // 引用 p#1 但 params 原本为空时自动补齐参数槽
        assert_eq!(loaded[0].params.len(), 1);
        std::fs::write(&file, "{not valid json").unwrap();
        assert!(load_quick_commands_from_path(&file).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn defaults_render_without_unresolved_placeholders() {
        for cmd in default_quick_commands() {
            let out = render_template(&cmd.template, &cmd.params);
            assert!(!out.is_empty());
            assert!(!out.contains("[p#"), "default template left unresolved token: {out}");
        }
    }
}
