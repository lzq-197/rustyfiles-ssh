//! 简单的本地待办清单：分类分组（内置「未分类」不可删改，删除分类时待办归入未分类）与
//! 按日期设置待办（顶部横向日期条 + 每条待办到期日期/无日期/逾期红标）。
//! 数据持久化于 `<local_data_dir>/todo_items.json`（version=2），原子写入，损坏自动备份 `.bak`。

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::*;
use rf_ui::{FluentBuilder as _, Icon, IconName as L, h_flex, v_flex};
use serde::{Deserialize, Serialize};

use crate::fluent_menu::{self, Item, Menu, MenuIcon};
use crate::prompt;
use crate::theme::{self, Palette};
use crate::workspace::Workspace;

pub const CAT_UNCAT: &str = "c_uncat";
pub const CAT_WORK: &str = "c_work";
pub const CAT_STUDY: &str = "c_study";
pub const ALL_CATS: &str = "all";

pub const CAT_COLORS: [&str; 8] = [
    "#14b8a6", "#f87171", "#3b82f6", "#a855f7", "#f59e0b", "#ec4899", "#64748b", "#22c55e",
];
pub const CAT_COLOR_NAMES: [&str; 8] = [
    "青绿", "珊瑚红", "天蓝", "紫色", "琥珀橙", "玫红", "灰色", "草绿",
];
const DEFAULT_PALETTE: [&str; 5] = ["青绿", "珊瑚红", "天蓝", "紫色", "琥珀橙"];
const DEFAULT_COLOR_IDX: [usize; 5] = [0, 1, 2, 3, 4];

fn hex_hsla(s: &str) -> Hsla {
    let s = s.trim().trim_start_matches('#');
    let v = u32::from_str_radix(s, 16).unwrap_or(0x14b8a6);
    rgb(v).into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Category {
    pub id: String,
    pub name: String,
    pub color: String,
    pub builtin: bool,
}

impl Default for Category {
    fn default() -> Self {
        Self { id: String::new(), name: String::new(), color: CAT_COLORS[0].to_string(), builtin: false }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TodoItem {
    pub id: u64,
    pub text: String,
    pub cat_id: String,
    pub due_date: Option<String>,
    pub done: bool,
    pub created_at: i64,
    pub done_at: Option<i64>,
}

impl Default for TodoItem {
    fn default() -> Self {
        Self {
            id: 0,
            text: String::new(),
            cat_id: CAT_UNCAT.to_string(),
            due_date: None,
            done: false,
            created_at: 0,
            done_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TodoData {
    pub version: u32,
    pub categories: Vec<Category>,
    pub items: Vec<TodoItem>,
    pub next_id: u64,
}

impl Default for TodoData {
    fn default() -> Self {
        Self::new_default()
    }
}

impl TodoData {
    pub fn new_default() -> Self {
        Self {
            version: 2,
            categories: vec![
                Category { id: CAT_UNCAT.to_string(), name: "未分类".to_string(), color: CAT_COLORS[0].to_string(), builtin: true },
                Category { id: CAT_WORK.to_string(), name: "工作".to_string(), color: "#f87171".to_string(), builtin: false },
                Category { id: CAT_STUDY.to_string(), name: "学习".to_string(), color: "#14b8a6".to_string(), builtin: false },
            ],
            items: Vec::new(),
            next_id: 1,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        id
    }

    pub fn has_category(&self, id: &str) -> bool {
        self.categories.iter().any(|c| c.id == id)
    }

    pub fn category(&self, id: &str) -> Option<&Category> {
        self.categories.iter().find(|c| c.id == id)
    }

    pub fn category_color(&self, id: &str) -> String {
        self.category(id).map(|c| c.color.clone()).unwrap_or_else(|| CAT_COLORS[0].to_string())
    }

    pub fn category_name(&self, id: &str) -> String {
        self.category(id).map(|c| c.name.clone()).unwrap_or_else(|| "未分类".to_string())
    }

    pub fn normalize_due(due: Option<String>) -> Result<Option<String>, String> {
        match due {
            None => Ok(None),
            Some(s) if s.trim().is_empty() => Ok(None),
            Some(s) => {
                let s = s.trim().to_string();
                if valid_date(&s) {
                    Ok(Some(s))
                } else {
                    Err(format!("日期格式无效：{s}（应为 YYYY-MM-DD，如 2026-12-28）"))
                }
            }
        }
    }

    pub fn add_category(&mut self, name: &str, color: &str) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("分类名称不能为空".to_string());
        }
        if name.chars().count() > 24 {
            return Err("分类名称最长 24 个字".to_string());
        }
        if self.categories.iter().any(|c| c.name.eq_ignore_ascii_case(name)) {
            return Err(format!("分类「{name}」已存在"));
        }
        let id = format!("cat_{}", self.alloc_id());
        let color = if CAT_COLORS.contains(&color) { color } else { CAT_COLORS[0] }.to_string();
        self.categories.push(Category { id: id.clone(), name: name.to_string(), color, builtin: false });
        Ok(id)
    }

    pub fn rename_category(&mut self, id: &str, name: &str) -> Result<(), String> {
        if id == CAT_UNCAT {
            return Err("「未分类」为内置分类，不可修改名称".to_string());
        }
        let name = name.trim();
        if name.is_empty() {
            return Err("分类名称不能为空".to_string());
        }
        if name.chars().count() > 24 {
            return Err("分类名称最长 24 个字".to_string());
        }
        if self.categories.iter().any(|c| c.id != id && c.name.eq_ignore_ascii_case(name)) {
            return Err(format!("分类「{name}」已存在"));
        }
        match self.categories.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                c.name = name.to_string();
                Ok(())
            }
            None => Err("分类不存在".to_string()),
        }
    }

    pub fn set_category_color(&mut self, id: &str, color: &str) -> Result<(), String> {
        if id == CAT_UNCAT {
            return Err("「未分类」颜色固定".to_string());
        }
        match self.categories.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                c.color = color.to_string();
                Ok(())
            }
            None => Err("分类不存在".to_string()),
        }
    }

    /// 删除分类：相关待办全部改归 `c_uncat`；`c_uncat` 本身不可删除。
    pub fn remove_category(&mut self, id: &str) -> bool {
        if id == CAT_UNCAT {
            return false;
        }
        let before = self.categories.len();
        self.categories.retain(|c| c.id != id);
        if self.categories.len() == before {
            return false;
        }
        for it in &mut self.items {
            if it.cat_id == id {
                it.cat_id = CAT_UNCAT.to_string();
            }
        }
        true
    }

    pub fn set_item_cat(&mut self, item_id: u64, cat_id: &str) -> bool {
        let cat_id = if self.has_category(cat_id) { cat_id } else { CAT_UNCAT };
        if let Some(it) = self.items.iter_mut().find(|i| i.id == item_id) {
            it.cat_id = cat_id.to_string();
            true
        } else {
            false
        }
    }

    pub fn add_item(&mut self, text: &str, cat_id: &str, due_date: Option<String>, now: i64) -> Result<u64, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("待办内容不能为空".to_string());
        }
        let due = Self::normalize_due(due_date)?;
        let cat_id = if self.has_category(cat_id) { cat_id.to_string() } else { CAT_UNCAT.to_string() };
        let id = self.alloc_id();
        self.items.push(TodoItem { id, text: text.to_string(), cat_id, due_date: due, done: false, created_at: now, done_at: None });
        Ok(id)
    }

    pub fn update_item_text_due(&mut self, id: u64, text: &str, due_date: Option<String>) -> Result<(), String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("待办内容不能为空".to_string());
        }
        let due = Self::normalize_due(due_date)?;
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(it) => {
                it.text = text.to_string();
                it.due_date = due;
                Ok(())
            }
            None => Err("待办不存在".to_string()),
        }
    }

    pub fn set_item_due(&mut self, id: u64, due_date: Option<String>) -> Result<(), String> {
        let due = Self::normalize_due(due_date)?;
        match self.items.iter_mut().find(|i| i.id == id) {
            Some(it) => {
                it.due_date = due;
                Ok(())
            }
            None => Err("待办不存在".to_string()),
        }
    }

    pub fn toggle_item(&mut self, id: u64, now: i64) -> bool {
        if let Some(it) = self.items.iter_mut().find(|i| i.id == id) {
            it.done = !it.done;
            it.done_at = if it.done { Some(now) } else { None };
            true
        } else {
            false
        }
    }

    pub fn remove_item(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|i| i.id != id);
        self.items.len() != before
    }

    pub fn clear_completed(&mut self, cat_filter: Option<&str>) -> usize {
        let before = self.items.len();
        self.items.retain(|i| {
            let in_scope = match cat_filter {
                None => true,
                Some(c) => i.cat_id == c,
            };
            !(i.done && in_scope)
        });
        before - self.items.len()
    }

    pub fn unfinished_count(&self) -> usize {
        self.items.iter().filter(|i| !i.done).count()
    }

    pub fn active_count_in_cat(&self, cat_id: &str) -> usize {
        if cat_id == ALL_CATS {
            return self.unfinished_count();
        }
        self.items.iter().filter(|i| !i.done && i.cat_id == cat_id).count()
    }

    pub fn done_count_in_cat(&self, cat_id: &str) -> usize {
        if cat_id == ALL_CATS {
            return self.items.iter().filter(|i| i.done).count();
        }
        self.items.iter().filter(|i| i.done && i.cat_id == cat_id).count()
    }

    pub fn visible_items(&self, cat_sel: &str, day_sel: Option<&str>) -> Vec<TodoItem> {
        let mut v: Vec<TodoItem> = self
            .items
            .iter()
            .filter(|i| (cat_sel == ALL_CATS || i.cat_id == cat_sel) && (day_sel.is_none() || i.due_date.as_deref() == day_sel))
            .cloned()
            .collect();
        v.sort_by(|a, b| match (a.done, b.done) {
            (false, true) => std::cmp::Ordering::Less,
            (true, false) => std::cmp::Ordering::Greater,
            (false, false) => match (&a.due_date, &b.due_date) {
                (Some(da), Some(db)) => da.cmp(db).then(b.id.cmp(&a.id)),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => b.id.cmp(&a.id),
            },
            (true, true) => b.id.cmp(&a.id),
        });
        v
    }

    pub fn ensure_valid(&mut self) {
        self.version = 2;
        if !self.has_category(CAT_UNCAT) {
            self.categories.insert(
                0,
                Category { id: CAT_UNCAT.to_string(), name: "未分类".to_string(), color: CAT_COLORS[0].to_string(), builtin: true },
            );
        }
        if let Some(c) = self.categories.iter_mut().find(|c| c.id == CAT_UNCAT) {
            c.name = "未分类".to_string();
            c.builtin = true;
        }
        for c in &mut self.categories {
            if !CAT_COLORS.contains(&c.color.as_str()) {
                c.color = CAT_COLORS[0].to_string();
            }
        }
        let valid_cat_ids: Vec<String> = self.categories.iter().map(|c| c.id.clone()).collect();
        for it in &mut self.items {
            if !valid_cat_ids.contains(&it.cat_id) {
                it.cat_id = CAT_UNCAT.to_string();
            }
            if let Some(d) = it.due_date.clone() {
                if !valid_date(&d) {
                    it.due_date = None;
                }
            }
        }
        let max_id = self.items.iter().map(|i| i.id).max().unwrap_or(0)
            .max(self.categories.iter().filter_map(|c| c.id.strip_prefix("cat_").and_then(|n| n.parse::<u64>().ok())).max().unwrap_or(0));
        if self.next_id <= max_id {
            self.next_id = max_id + 1;
        }
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &json)?;
        if std::fs::rename(&tmp, path).is_err() {
            std::fs::copy(&tmp, path)?;
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(())
    }

    pub fn load_from(path: &Path) -> Self {
        match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<TodoData>(&bytes) {
                Ok(mut d) => {
                    d.ensure_valid();
                    d
                }
                Err(_) => {
                    let _ = std::fs::copy(path, path.with_extension("json.bak"));
                    Self::new_default()
                }
            },
            Err(_) => Self::new_default(),
        }
    }

    pub fn data_file() -> Option<PathBuf> {
        if cfg!(test) {
            None
        } else {
            crate::settings::local_data_dir().map(|d| d.join("todo_items.json"))
        }
    }

    pub fn load() -> Self {
        match Self::data_file() {
            Some(p) => Self::load_from(&p),
            None => Self::new_default(),
        }
    }

    pub fn save(&self) {
        if let Some(p) = Self::data_file() {
            let _ = self.save_to(&p);
        }
    }
}

// ---- 日期纯函数（Howard Hinnant civil 算法，支持闰年与跨月跨年） ----

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if i != 4 && i != 7 && !ch.is_ascii_digit() {
            return false;
        }
    }
    let y: i64 = s[0..4].parse().unwrap_or(0);
    let m: i64 = s[5..7].parse().unwrap_or(0);
    let d: i64 = s[8..10].parse().unwrap_or(0);
    if !(1900..=2200).contains(&y) || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    let (cy, cm, cd) = civil_from_days(days_from_civil(y, m, d));
    (cy, cm, cd) == (y, m, d)
}

pub fn add_days(date: &str, n: i64) -> Option<String> {
    if !valid_date(date) {
        return None;
    }
    let y: i64 = date[0..4].parse().ok()?;
    let m: i64 = date[5..7].parse().ok()?;
    let d: i64 = date[8..10].parse().ok()?;
    let (cy, cm, cd) = civil_from_days(days_from_civil(y, m, d) + n);
    Some(format!("{:04}-{:02}-{:02}", cy, cm, cd))
}

pub fn today_str() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn md_label(date: &str) -> String {
    let m: u32 = date.get(5..7).and_then(|s| s.parse().ok()).unwrap_or(0);
    let d: u32 = date.get(8..10).and_then(|s| s.parse().ok()).unwrap_or(0);
    format!("{m}月{d}日")
}

pub fn weekday_cn(date: &str) -> &'static str {
    if !valid_date(date) {
        return "";
    }
    let (y, m, d) = (
        date[0..4].parse::<i64>().unwrap_or(1970),
        date[5..7].parse::<i64>().unwrap_or(1),
        date[8..10].parse::<i64>().unwrap_or(1),
    );
    let idx = ((days_from_civil(y, m, d) % 7) + 7) % 7 as i64;
    ["周四", "周五", "周六", "周日", "周一", "周二", "周三"][idx as usize]
}

pub fn day_of_month(date: &str) -> u32 {
    date.get(8..10).and_then(|s| s.parse().ok()).unwrap_or(0)
}

pub fn month_of(date: &str) -> u32 {
    date.get(5..7).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// 到期徽标文字：今天/明天/昨天，其余如「12月30日 周三」。
pub fn rel_label(due: &str, today: &str) -> String {
    if let (Some(d1), Some(d0)) = (date_parts_days(due), date_parts_days(today)) {
        let diff = d1 - d0;
        match diff {
            0 => return "今天".to_string(),
            1 => return "明天".to_string(),
            -1 => return "昨天".to_string(),
            _ => return format!("{} {}", md_label(due), weekday_cn(due)),
        }
    }
    md_label(due)
}

fn date_parts_days(s: &str) -> Option<i64> {
    if !valid_date(s) {
        return None;
    }
    Some(days_from_civil(s[0..4].parse().ok()?, s[5..7].parse().ok()?, s[8..10].parse().ok()?))
}

pub fn is_overdue(due: Option<&str>, today: &str, done: bool) -> bool {
    !done && due.map(|d| valid_date(d) && d < today).unwrap_or(false)
}

// ---- Workspace 集成（页面渲染、输入处理、菜单与弹窗） ----

impl Workspace {
    pub(crate) fn save_todo(&self) {
        self.todo_data.save();
    }

    pub(crate) fn todo_add_from_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.todo_input.read(cx).value().to_string().trim().to_string();
        if text.is_empty() {
            self.todo_input.update(cx, |st, cx| st.focus(window, cx));
            cx.notify();
            return;
        }
        let due_raw = self.todo_due_input.read(cx).value().to_string().trim().to_string();
        let due = if due_raw.is_empty() { None } else { Some(due_raw) };
        let cat_id = self.todo_add_cat.clone();
        match self.todo_data.add_item(&text, &cat_id, due, now_secs()) {
            Ok(_) => {
                self.save_todo();
                self.todo_input.update(cx, |st, cx| {
                    st.set_value("", window, cx);
                    st.focus(window, cx);
                });
                cx.notify();
            }
            Err(msg) => {
                prompt::notice("待办清单", msg, window, cx);
            }
        }
    }

    pub(crate) fn todo_pick_cat_menu(&self, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity().downgrade();
        let items = self
            .todo_data
            .categories
            .iter()
            .map(|c| {
                let me = me.clone();
                let cid = c.id.clone();
                Item::action(
                    c.name.clone(),
                    MenuIcon::Tinted(L::Star, hex_hsla(&c.color)),
                    move |_, cx| {
                        let _ = me.update(cx, |ws, cx| {
                            ws.todo_add_cat = cid.clone();
                            cx.notify();
                        });
                    },
                )
            })
            .collect();
        fluent_menu::show(Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    pub(crate) fn todo_set_due_menu(&self, item_id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let today = today_str();
        let mut items = Vec::new();
        let presets = [
            ("今天".to_string(), add_days(&today, 0).unwrap_or_else(|| today.clone())),
            ("明天".to_string(), add_days(&today, 1).unwrap_or_else(|| today.clone())),
            ("后天".to_string(), add_days(&today, 2).unwrap_or_else(|| today.clone())),
            ("一周后".to_string(), add_days(&today, 7).unwrap_or_else(|| today.clone())),
        ];
        for (label, d) in presets {
            let me = cx.entity().downgrade();
            items.push(Item::action(label, MenuIcon::Lucide(L::CalendarDays), move |_, cx| {
                let _ = me.update(cx, |ws, cx| {
                    let _ = ws.todo_data.set_item_due(item_id, Some(d.clone()));
                    ws.save_todo();
                    cx.notify();
                });
            }));
        }
        {
            let me = cx.entity().downgrade();
            items.push(Item::action("无日期", MenuIcon::Lucide(L::X), move |_, cx| {
                let _ = me.update(cx, |ws, cx| {
                    let _ = ws.todo_data.set_item_due(item_id, None);
                    ws.save_todo();
                    cx.notify();
                });
            }));
        }
        items.push(Item::Separator);
        {
            let me = cx.entity().downgrade();
            let cur = self
                .todo_data
                .items
                .iter()
                .find(|i| i.id == item_id)
                .and_then(|i| i.due_date.clone())
                .unwrap_or_else(|| today.clone());
            items.push(Item::action("指定日期…", MenuIcon::Lucide(L::Calendar), move |window, cx| {
                let me2 = me.clone();
                prompt::show(
                    "设置到期日期",
                    Some("格式 YYYY-MM-DD（留空表示无日期）".to_string()),
                    Some((cur.clone(), "如 2026-12-28".to_string())),
                    vec![
                        prompt::Button::new("确定", prompt::Kind::Primary, move |val, _, cx| {
                            let raw = val.unwrap_or_default().trim().to_string();
                            let due = if raw.is_empty() { None } else { Some(raw) };
                            let r = me2.update(cx, |ws, cx| {
                                let r = ws.todo_data.set_item_due(item_id, due);
                                if r.is_ok() {
                                    ws.save_todo();
                                }
                                cx.notify();
                                r
                            });
                            match r {
                                Ok(Ok(())) => Ok(()),
                                Ok(Err(e)) => Err(e),
                                Err(_) => Ok(()),
                            }
                        }),
                        prompt::Button::cancel(),
                    ],
                    window,
                    cx,
                );
            }));
        }
        fluent_menu::show(Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    pub(crate) fn todo_item_cat_menu(&self, item_id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let me = cx.entity().downgrade();
        let items = self
            .todo_data
            .categories
            .iter()
            .map(|c| {
                let me = me.clone();
                let cid = c.id.clone();
                Item::action(
                    c.name.clone(),
                    MenuIcon::Tinted(L::Star, hex_hsla(&c.color)),
                    move |_, cx| {
                        let _ = me.update(cx, |ws, cx| {
                            ws.todo_data.set_item_cat(item_id, &cid);
                            ws.save_todo();
                            cx.notify();
                        });
                    },
                )
            })
            .collect();
        fluent_menu::show(Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    pub(crate) fn todo_new_category_dialog(&self, window: &mut Window, cx: &mut Context<Self>) {
        let sel = Rc::new(std::cell::Cell::new(0usize));
        let options: Vec<SharedString> = DEFAULT_PALETTE.iter().map(|s| (*s).to_string().into()).collect();
        let choice = prompt::Choice { label: "颜色".into(), options, selected: sel.clone() };
        let me = cx.entity().downgrade();
        prompt::show_with(
            "新建分类",
            None,
            Some(("".to_string(), "输入分类名称".to_string())),
            vec![choice],
            vec![
                prompt::Button::new("创建", prompt::Kind::Primary, move |val, _, cx| {
                    let name = val.unwrap_or_default().trim().to_string();
                    let col = CAT_COLORS[DEFAULT_COLOR_IDX[sel.get().min(4)]];
                    let r = me.update(cx, |ws, cx| {
                        let r = ws.todo_data.add_category(&name, col);
                        if let Ok(cid) = &r {
                            ws.todo_add_cat = cid.clone();
                            ws.save_todo();
                        }
                        cx.notify();
                        r
                    });
                    match r {
                        Ok(Ok(_)) => Ok(()),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Ok(()),
                    }
                }),
                prompt::Button::cancel(),
            ],
            window,
            cx,
        );
    }

    fn todo_rename_category_dialog(&self, cat_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let cid = cat_id.to_string();
        let cur = self.todo_data.category_name(&cid);
        let me = cx.entity().downgrade();
        prompt::show(
            "重命名分类",
            None,
            Some((cur, "输入新名称".to_string())),
            vec![
                prompt::Button::new("确定", prompt::Kind::Primary, move |val, _, cx| {
                    let name = val.unwrap_or_default().trim().to_string();
                    let r = me.update(cx, |ws, cx| {
                        let r = ws.todo_data.rename_category(&cid, &name);
                        if r.is_ok() {
                            ws.save_todo();
                        }
                        cx.notify();
                        r
                    });
                    match r {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Ok(()),
                    }
                }),
                prompt::Button::cancel(),
            ],
            window,
            cx,
        );
    }

    fn todo_confirm_remove_category(&self, cat_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if cat_id == CAT_UNCAT {
            return;
        }
        let cid = cat_id.to_string();
        let name = self.todo_data.category_name(&cid);
        let n = self.todo_data.items.iter().filter(|i| i.cat_id == cid).count();
        let me = cx.entity().downgrade();
        prompt::show(
            format!("删除分类「{name}」？"),
            Some(format!("分类下的 {n} 条待办会自动归入「未分类」，不会被删除。")),
            None,
            vec![
                prompt::Button::new("删除分类", prompt::Kind::Danger, move |_, _, cx| {
                    let _ = me.update(cx, |ws, cx| {
                        ws.todo_data.remove_category(&cid);
                        if ws.todo_cat_sel == cid {
                            ws.todo_cat_sel = ALL_CATS.to_string();
                        }
                        if ws.todo_add_cat == cid {
                            ws.todo_add_cat = CAT_UNCAT.to_string();
                        }
                        ws.save_todo();
                        cx.notify();
                    });
                    Ok(())
                }),
                prompt::Button::cancel(),
            ],
            window,
            cx,
        );
    }

    pub(crate) fn todo_category_context_menu(&self, cat_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let mut items = Vec::new();
        if cat_id == CAT_UNCAT {
            items.push(Item::action("未分类（内置分组，不可删改）", MenuIcon::None, |_, _| {}).enabled(false));
            fluent_menu::show(Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
            return;
        }
        let cid = cat_id.to_string();
        {
            let me = cx.entity().downgrade();
            let c1 = cid.clone();
            items.push(Item::action("重命名分类", MenuIcon::Lucide(L::Pencil), move |w, cx| {
                let _ = me.update(cx, |ws, cx| ws.todo_rename_category_dialog(&c1, w, cx));
            }));
        }
        items.push(Item::Separator);
        for (i, col) in CAT_COLORS.iter().enumerate() {
            let me = cx.entity().downgrade();
            let cid = cid.clone();
            let col_s = (*col).to_string();
            items.push(Item::action(
                format!("颜色：{}", CAT_COLOR_NAMES[i]),
                MenuIcon::Tinted(L::Star, hex_hsla(col)),
                move |_, cx| {
                    let _ = me.update(cx, |ws, cx| {
                        let _ = ws.todo_data.set_category_color(&cid, &col_s);
                        ws.save_todo();
                        cx.notify();
                    });
                },
            ));
        }
        items.push(Item::Separator);
        {
            let me = cx.entity().downgrade();
            let c2 = cid.clone();
            items.push(Item::action("删除分类（待办归入未分类）", MenuIcon::Lucide(L::Trash), move |w, cx| {
                let _ = me.update(cx, |ws, cx| ws.todo_confirm_remove_category(&c2, w, cx));
            }));
        }
        fluent_menu::show(Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    pub(crate) fn todo_manage_menu(&self, window: &mut Window, cx: &mut Context<Self>) {
        let mut items = Vec::new();
        for c in &self.todo_data.categories {
            if c.id == CAT_UNCAT {
                continue;
            }
            let me = cx.entity().downgrade();
            let cid = c.id.clone();
            let label = format!("重命名：{}", c.name);
            items.push(Item::action(label, MenuIcon::Lucide(L::Pencil), move |w, cx| {
                let _ = me.update(cx, |ws, cx| ws.todo_rename_category_dialog(&cid, w, cx));
            }));
        }
        let deletable: Vec<(String, String)> = self
            .todo_data
            .categories
            .iter()
            .filter(|c| c.id != CAT_UNCAT)
            .map(|c| (c.id.clone(), c.name.clone()))
            .collect();
        if !deletable.is_empty() {
            items.push(Item::Separator);
            for (id, name) in deletable {
                let me = cx.entity().downgrade();
                items.push(Item::action(
                    format!("删除：{name}（待办移入未分类）"),
                    MenuIcon::Lucide(L::Trash),
                    move |w, cx| {
                        let _ = me.update(cx, |ws, cx| ws.todo_confirm_remove_category(&id, w, cx));
                    },
                ));
            }
        }
        if items.is_empty() {
            items.push(Item::action("暂无自定义分类，点「新建」创建", MenuIcon::None, |_, _| {}).enabled(false));
        }
        fluent_menu::show(Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    /// 左侧栏底部「待办清单」入口行（带未完成数角标）。
    pub(crate) fn render_todo_sidebar_entry(&self, p: &Palette, rail: bool, cx: &mut Context<Self>) -> AnyElement {
        let on = self.todo_open;
        if rail {
            return h_flex()
                .id("sb-todo-entry-rail")
                .size(px(32.))
                .mx_auto()
                .my(px(2.))
                .justify_center()
                .items_center()
                .rounded(theme::RADIUS_SM)
                .cursor_pointer()
                .when(on, |d| d.bg(p.accent.opacity(0.12)).text_color(p.accent))
                .when(!on, |d| d.text_color(p.text_secondary).hover(|s| s.bg(p.hover)))
                .child(Icon::new(L::ListChecks).size(px(17.)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.todo_data = crate::todo::TodoData::load();
                        this.todo_open = true;
                        cx.notify();
                    }),
                )
                .into_any_element();
        }
        let count = self.todo_data.unfinished_count();
        h_flex()
            .id("sb-todo-entry")
            .h(px(30.))
            .mx_1()
            .px_2()
            .items_center()
            .gap_2()
            .rounded(theme::RADIUS_SM)
            .cursor_pointer()
            .when(on, |d| d.bg(p.accent.opacity(0.12)))
            .when(!on, |d| d.hover(|s| s.bg(p.hover)))
            .child(
                div().flex_shrink_0().text_color(if on { p.accent } else { p.text_secondary })
                    .child(Icon::new(L::ListChecks).size(px(16.))),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_sm()
                    .when(on, |d| d.text_color(p.accent))
                    .when(!on, |d| d.text_color(p.text))
                    .child("待办清单"),
            )
            .when(count > 0, |d| {
                d.child(
                    div()
                        .flex_shrink_0()
                        .px_1p5()
                        .rounded_full()
                        .bg(if on { p.accent.opacity(0.2) } else { p.hover })
                        .text_color(if on { p.accent } else { p.text_secondary })
                        .text_xs()
                        .child(format!("{count}")),
                )
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.todo_open = true;
                    cx.notify();
                }),
            )
            .into_any_element()
    }

    pub(crate) fn render_todo_page(&mut self, p: &Palette, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let today = today_str();
        // 若选中的自定义分类已被删除，自动回退到「全部待办」
        if self.todo_cat_sel != ALL_CATS && !self.todo_data.has_category(&self.todo_cat_sel) {
            self.todo_cat_sel = ALL_CATS.to_string();
        }
        if self.todo_add_cat != CAT_UNCAT && !self.todo_data.has_category(&self.todo_add_cat) {
            self.todo_add_cat = CAT_UNCAT.to_string();
        }

        // 左侧分类面板
        let mut cats = v_flex().id("todo-cat-list").flex_1().min_h_0().overflow_y_scroll().px_2().gap(px(2.));
        {
            let on = self.todo_cat_sel == ALL_CATS;
            let total = self.todo_data.unfinished_count();
            cats = cats.child(
                h_flex()
                    .id("todo-cat-all")
                    .h(px(30.))
                    .px_2()
                    .items_center()
                    .gap_2()
                    .rounded(theme::RADIUS_SM)
                    .cursor_pointer()
                    .when(on, |d| d.bg(p.accent.opacity(0.12)))
                    .when(!on, |d| d.hover(|s| s.bg(p.hover)))
                    .child(
                        div().flex_shrink_0().text_color(if on { p.accent } else { p.text_secondary })
                            .child(Icon::new(L::ListChecks).size(px(14.))),
                    )
                    .child(
                        div().flex_1().min_w_0().text_sm().when(on, |d| d.text_color(p.accent))
                            .when(!on, |d| d.text_color(p.text)).child("全部待办"),
                    )
                    .child(div().text_xs().text_color(p.text_secondary).child(format!("{total}"))),
            );
        }
        for c in &self.todo_data.categories {
            let cid = c.id.clone();
            let cname = c.name.clone();
            let ccol = hex_hsla(&c.color);
            let uncat = cid == CAT_UNCAT;
            let on = self.todo_cat_sel == cid;
            let n = self.todo_data.active_count_in_cat(&cid);
            let dot = if uncat {
                div().size(px(10.)).rounded_full().border_1().border_color(ccol).into_any_element()
            } else {
                div().size(px(10.)).rounded_full().bg(ccol).into_any_element()
            };
            let cid_click = cid.clone();
            let cid_menu = cid.clone();
            cats = cats.child(
                h_flex()
                    .id(SharedString::from(format!("todo-cat-{cid}")))
                    .h(px(30.))
                    .px_2()
                    .items_center()
                    .gap_2()
                    .rounded(theme::RADIUS_SM)
                    .cursor_pointer()
                    .when(on, |d| d.bg(p.accent.opacity(0.12)))
                    .when(!on, |d| d.hover(|s| s.bg(p.hover)))
                    .child(div().w(px(14.)).flex().justify_center().flex_shrink_0().child(dot))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_sm()
                            .when(on, |d| d.text_color(p.accent))
                            .when(!on, |d| d.text_color(p.text))
                            .child(cname),
                    )
                    .child(div().text_xs().text_color(p.text_secondary).child(format!("{n}")))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.todo_cat_sel = cid_click.clone();
                            if cid_click != ALL_CATS {
                                this.todo_add_cat = cid_click.clone();
                            }
                            cx.notify();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.todo_category_context_menu(&cid_menu, window, cx);
                        }),
                    ),
            );
        }

        let left_panel = v_flex()
            .w(px(216.))
            .h_full()
            .flex_shrink_0()
            .bg(p.sidebar_bg)
            .border_r_1()
            .border_color(p.divider)
            .child(
                h_flex()
                    .h(px(48.))
                    .px_3()
                    .items_center()
                    .justify_between()
                    .child(div().text_sm().font_weight(FontWeight::BOLD).text_color(p.text).child("分类"))
                    .child(
                        h_flex()
                            .id("todo-cat-plus")
                            .size(px(26.))
                            .justify_center()
                            .items_center()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .hover(|s| s.bg(p.hover))
                            .text_color(p.text_secondary)
                            .child(Icon::new(L::Plus).size(px(15.)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.todo_new_category_dialog(window, cx);
                                }),
                            ),
                    ),
            )
            .child(cats)
            .child(
                h_flex()
                    .h(px(42.))
                    .px_2()
                    .gap_2()
                    .items_center()
                    .border_t_1()
                    .border_color(p.divider)
                    .child(
                        h_flex()
                            .id("todo-cat-new")
                            .flex_1()
                            .h(px(28.))
                            .justify_center()
                            .items_center()
                            .gap_1()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .hover(|s| s.bg(p.hover))
                            .text_sm()
                            .text_color(p.accent)
                            .child(Icon::new(L::Plus).size(px(14.)))
                            .child("新建")
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.todo_new_category_dialog(window, cx);
                                }),
                            ),
                    )
                    .child(
                        h_flex()
                            .id("todo-cat-manage")
                            .flex_1()
                            .h(px(28.))
                            .justify_center()
                            .items_center()
                            .gap_1()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .hover(|s| s.bg(p.hover))
                            .text_sm()
                            .text_color(p.text_secondary)
                            .child("管理")
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.todo_manage_menu(window, cx);
                                }),
                            ),
                    ),
            );

        // 右侧标题栏
        let title = if self.todo_cat_sel == ALL_CATS {
            "全部待办".to_string()
        } else {
            self.todo_data.category_name(&self.todo_cat_sel)
        };
        let scope_cat = self.todo_cat_sel.clone();
        let visible_for_stats = self.todo_data.visible_items(&scope_cat, None);
        let overdue_n = visible_for_stats
            .iter()
            .filter(|i| is_overdue(i.due_date.as_deref(), &today, i.done))
            .count();
        let pending_n = visible_for_stats.iter().filter(|i| !i.done).count();
        let done_n = self.todo_data.done_count_in_cat(&scope_cat);
        let done_scope = if scope_cat == ALL_CATS { None } else { Some(scope_cat.clone()) };

        let header = h_flex()
            .px_5()
            .pt_3()
            .pb_2()
            .items_center()
            .justify_between()
            .child(
                v_flex()
                    .gap(px(2.))
                    .child(div().text_base().font_weight(FontWeight::BOLD).text_color(p.text).child(title))
                    .child(
                        h_flex()
                            .gap_2()
                            .text_xs()
                            .text_color(p.text_secondary)
                            .child(format!("共 {} 项 · 未完成 {pending_n}", visible_for_stats.len()))
                            .when(overdue_n > 0, |d| {
                                d.child(div().text_color(p.danger).child(format!("· 逾期 {overdue_n}")))
                            }),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        h_flex()
                            .id("todo-clear-done")
                            .h(px(28.))
                            .px_2p5()
                            .items_center()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .text_xs()
                            .text_color(if done_n > 0 { p.text_secondary } else { p.text_tertiary })
                            .when(done_n > 0, |d| d.hover(|s| s.bg(p.hover)))
                            .child(format!("清除已完成 ({done_n})"))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.todo_data.clear_completed(done_scope.as_deref());
                                    this.save_todo();
                                    cx.notify();
                                }),
                            ),
                    )
                    .child(
                        h_flex()
                            .id("todo-close-page")
                            .h(px(28.))
                            .px_2p5()
                            .items_center()
                            .gap_1()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .hover(|s| s.bg(p.hover))
                            .text_xs()
                            .text_color(p.text_secondary)
                            .child(Icon::new(L::X).size(px(13.)))
                            .child("返回文件列表")
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.todo_open = false;
                                    cx.notify();
                                }),
                            ),
                    ),
            );

        // 顶部横向日期条：‹ [全部] 今/日期 x 8 › 右侧日期标签
        let strip_start = add_days(&today, self.todo_day_anchor_offset as i64).unwrap_or_else(|| today.clone());
        let mut strip = h_flex().px_5().py_1().items_center().gap_1p5();
        strip = strip.child(
            h_flex()
                .id("todo-strip-prev")
                .size(px(28.))
                .justify_center()
                .items_center()
                .rounded(theme::RADIUS_SM)
                .cursor_pointer()
                .hover(|s| s.bg(p.hover))
                .text_color(p.text_secondary)
                .child(Icon::new(L::ChevronLeft).size(px(16.)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.todo_day_anchor_offset -= 7;
                        cx.notify();
                    }),
                ),
        );
        {
            let all_on = self.todo_day_sel.is_none();
            strip = strip.child(
                h_flex()
                    .id("todo-strip-all")
                    .h(px(42.))
                    .px_2p5()
                    .justify_center()
                    .items_center()
                    .rounded(px(10.))
                    .cursor_pointer()
                    .text_xs()
                    .when(all_on, |d| d.bg(p.accent).text_color(p.accent_text).font_weight(FontWeight::BOLD))
                    .when(!all_on, |d| d.bg(p.tile_bg).text_color(p.text_secondary).hover(|s| s.bg(p.hover)))
                    .child("全部")
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.todo_day_sel = None;
                            cx.notify();
                        }),
                    ),
            );
        }
        for i in 0..8 {
            let d = add_days(&strip_start, i).unwrap_or_else(|| today.clone());
            let is_today = d == today;
            let selected = self.todo_day_sel.as_deref() == Some(d.as_str());
            let outside_month = month_of(&d) != month_of(&strip_start);
            let has_items = self.todo_data.items.iter().any(|it| !it.done && it.due_date.as_deref() == Some(d.as_str()));
            let has_overdue = self.todo_data.items.iter().any(|it| !it.done && it.due_date.as_deref() == Some(d.as_str()) && d < today);
            let cell_inner = if is_today {
                div()
                    .size(px(28.))
                    .rounded_full()
                    .bg(if selected { p.accent_text } else { p.accent })
                    .text_color(if selected { p.accent } else { p.accent_text })
                    .text_sm()
                    .font_weight(FontWeight::BOLD)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child("今")
                    .into_any_element()
            } else {
                div()
                    .text_sm()
                    .font_weight(if selected { FontWeight::BOLD } else { FontWeight::NORMAL })
                    .when(!selected, |d_el| {
                        if outside_month { d_el.text_color(p.text_tertiary) } else { d_el.text_color(p.text) }
                    })
                    .when(selected, |d_el| d_el.text_color(p.accent_text))
                    .child(format!("{}", day_of_month(&d)))
                    .into_any_element()
            };
            let d_click = d.clone();
            strip = strip.child(
                v_flex()
                    .id(SharedString::from(format!("todo-day-{i}")))
                    .w(px(44.))
                    .h(px(48.))
                    .py_1()
                    .items_center()
                    .justify_between()
                    .rounded(px(10.))
                    .cursor_pointer()
                    .when(selected, |d_el| d_el.bg(p.accent))
                    .when(!selected, |d_el| d_el.hover(|s| s.bg(p.hover)))
                    .child(cell_inner)
                    .child(div().size(px(4.)).rounded_full().when(has_items, |el| {
                        if has_overdue && !selected { el.bg(p.danger) } else if selected { el.bg(p.accent_text) } else { el.bg(p.accent) }
                    }))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            let next_sel = if this.todo_day_sel.as_deref() == Some(d_click.as_str()) {
                                None
                            } else {
                                Some(d_click.clone())
                            };
                            let due_txt = next_sel.clone().unwrap_or_default();
                            this.todo_due_input.update(cx, |st, cx| st.set_value(due_txt, window, cx));
                            this.todo_day_sel = next_sel;
                            cx.notify();
                        }),
                    ),
            );
        }
        strip = strip.child(
            h_flex()
                .id("todo-strip-next")
                .size(px(28.))
                .justify_center()
                .items_center()
                .rounded(theme::RADIUS_SM)
                .cursor_pointer()
                .hover(|s| s.bg(p.hover))
                .text_color(p.text_secondary)
                .child(Icon::new(L::ChevronRight).size(px(16.)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.todo_day_anchor_offset += 7;
                        cx.notify();
                    }),
                ),
        );
        let strip_right_label = match &self.todo_day_sel {
            Some(d) => {
                let rel = if d == &today { "今天".to_string() } else { weekday_cn(d).to_string() };
                format!("{} {}", md_label(d), rel)
            }
            None => format!("{} {}", md_label(&today), "全部日期"),
        };
        strip = strip.child(
            h_flex()
                .ml_auto()
                .items_center()
                .gap_2()
                .child(div().text_sm().font_weight(FontWeight::MEDIUM).text_color(p.text_secondary).child(strip_right_label))
                .when(self.todo_day_anchor_offset != 0, |el| {
                    el.child(
                        h_flex()
                            .id("todo-strip-today-reset")
                            .px_2()
                            .py_1()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .text_xs()
                            .text_color(p.accent)
                            .hover(|s| s.bg(p.accent.opacity(0.1)))
                            .child("回到今天")
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.todo_day_anchor_offset = 0;
                                    this.todo_day_sel = Some(today_str());
                                    cx.notify();
                                }),
                            ),
                    )
                }),
        );

        // 添加栏：分类选择 + 文本输入 + 日期输入 + 今天/明天/无日期快捷按钮 + 添加
        let add_cat_name = self.todo_data.category_name(&self.todo_add_cat);
        let add_cat_col = hex_hsla(&self.todo_data.category_color(&self.todo_add_cat));
        let add_bar = h_flex()
            .px_5()
            .py_2()
            .gap_2()
            .items_center()
            .child(
                h_flex()
                    .id("todo-add-cat-btn")
                    .h(px(34.))
                    .px_2p5()
                    .gap_1p5()
                    .items_center()
                    .flex_shrink_0()
                    .rounded(theme::RADIUS_SM)
                    .bg(p.tile_bg)
                    .border_1()
                    .border_color(p.border)
                    .cursor_pointer()
                    .text_xs()
                    .text_color(p.text)
                    .child(div().size(px(9.)).rounded_full().bg(add_cat_col))
                    .child(add_cat_name)
                    .child(Icon::new(L::ChevronDown).size(px(12.)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.todo_pick_cat_menu(window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(crate::text_menu::input(&self.todo_input).form(p.hover).h(px(34.))),
            )
            .child(
                div()
                    .w(px(146.))
                    .flex_shrink_0()
                    .child(crate::text_menu::input(&self.todo_due_input).form(p.hover).h(px(34.))),
            )
            .child({
                let mut quick = h_flex().gap_1().flex_shrink_0();
                for (lbl, off) in [("今天", Some(0)), ("明天", Some(1)), ("无日期", None)] {
                    quick = quick.child(
                        h_flex()
                            .id(SharedString::from(format!("todo-quick-due-{lbl}")))
                            .h(px(30.))
                            .px_2()
                            .items_center()
                            .rounded(theme::RADIUS_SM)
                            .cursor_pointer()
                            .hover(|s| s.bg(p.hover))
                            .text_xs()
                            .text_color(p.text_secondary)
                            .child(lbl)
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    let v = match off {
                                        Some(n) => add_days(&today_str(), n).unwrap_or_default(),
                                        None => String::new(),
                                    };
                                    this.todo_due_input.update(cx, |st, cx| st.set_value(v, window, cx));
                                }),
                            ),
                    );
                }
                quick
            })
            .child(
                h_flex()
                    .id("todo-add-btn")
                    .h(px(34.))
                    .px_3()
                    .justify_center()
                    .items_center()
                    .gap_1()
                    .flex_shrink_0()
                    .rounded(theme::RADIUS_SM)
                    .bg(p.accent)
                    .text_color(p.accent_text)
                    .text_sm()
                    .cursor_pointer()
                    .child(Icon::new(L::Plus).size(px(14.)))
                    .child("添加")
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.todo_add_from_input(window, cx);
                        }),
                    ),
            );

        // 列表
        let visible = self.todo_data.visible_items(&self.todo_cat_sel, self.todo_day_sel.as_deref());
        let mut list = v_flex()
            .id("todo-items-list")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px_5()
            .pt_2()
            .pb_4()
            .gap_2();

        if visible.is_empty() {
            list = list.child(
                v_flex()
                    .w_full()
                    .py_8()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .text_color(p.text_tertiary)
                    .child(Icon::new(L::ListChecks).size(px(32.)))
                    .child(
                        div().text_sm().child(
                            if self.todo_day_sel.is_some() { "该日期下暂无待办，可在上方添加" } else { "暂无待办事项，在上方输入并回车添加" },
                        ),
                    ),
            );
        } else {
            for item in visible {
                let iid = item.id;
                let due_ref = item.due_date.as_deref();
                let overdue = is_overdue(due_ref, &today, item.done);
                let cat_col = hex_hsla(&self.todo_data.category_color(&item.cat_id));
                let cat_name = self.todo_data.category_name(&item.cat_id);

                let checkbox = div()
                    .size(px(20.))
                    .flex_shrink_0()
                    .rounded(px(5.))
                    .border_1()
                    .border_color(if item.done { p.accent } else { p.text_tertiary })
                    .when(item.done, |el| el.bg(p.accent).text_color(p.accent_text))
                    .flex()
                    .items_center()
                    .justify_center()
                    .when(item.done, |el| el.child(Icon::new(L::Check).size(px(13.))))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.todo_data.toggle_item(iid, now_secs());
                            this.save_todo();
                            cx.notify();
                        }),
                    );

                let due_badge_label = match due_ref {
                    Some(d) if overdue => format!("逾期 · {}", rel_label(d, &today)),
                    Some(d) => rel_label(d, &today),
                    None => "设置日期".to_string(),
                };
                let due_badge = h_flex()
                    .h(px(24.))
                    .px_2()
                    .gap_1()
                    .items_center()
                    .flex_shrink_0()
                    .rounded(theme::RADIUS_SM)
                    .cursor_pointer()
                    .text_xs()
                    .when(overdue, |el| el.bg(p.danger.opacity(0.13)).text_color(p.danger))
                    .when(!overdue && item.due_date.is_some(), |el| el.bg(p.accent.opacity(0.1)).text_color(p.accent))
                    .when(item.due_date.is_none(), |el| {
                        el.border_1().border_color(p.border).text_color(p.text_tertiary).hover(|s| s.bg(p.hover))
                    })
                    .child(Icon::new(L::CalendarDays).size(px(12.)))
                    .child(due_badge_label)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.todo_set_due_menu(iid, window, cx);
                        }),
                    );

                let cat_chip = h_flex()
                    .h(px(24.))
                    .px_1p5()
                    .gap_1()
                    .items_center()
                    .flex_shrink_0()
                    .rounded(theme::RADIUS_SM)
                    .cursor_pointer()
                    .bg(p.hover)
                    .text_xs()
                    .text_color(p.text_secondary)
                    .child(div().size(px(7.)).rounded_full().bg(cat_col))
                    .child(cat_name)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.todo_item_cat_menu(iid, window, cx);
                        }),
                    );

                let done_flag = item.done;
                list = list.child(
                    h_flex()
                        .id(SharedString::from(format!("todo-item-{iid}")))
                        .w_full()
                        .min_h(px(42.))
                        .px_3()
                        .py_1p5()
                        .gap_2p5()
                        .items_center()
                        .rounded(theme::RADIUS)
                        .bg(p.tile_bg)
                        .border_1()
                        .border_color(p.border)
                        .child(checkbox)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_sm()
                                .text_color(if done_flag { p.text_tertiary } else { p.text })
                                .child(item.text.clone()),
                        )
                        .child(cat_chip)
                        .child(due_badge)
                        .child(
                            h_flex()
                                .id(SharedString::from(format!("todo-del-{iid}")))
                                .size(px(26.))
                                .flex_shrink_0()
                                .justify_center()
                                .items_center()
                                .rounded(theme::RADIUS_SM)
                                .cursor_pointer()
                                .text_color(p.text_tertiary)
                                .hover(|s| s.bg(p.hover))
                                .child(Icon::new(L::Trash).size(px(14.)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.todo_data.remove_item(iid);
                                        this.save_todo();
                                        cx.notify();
                                    }),
                                ),
                        ),
                );
            }
        }

        v_flex()
            .size_full()
            .bg(p.content_bg)
            .child(
                h_flex()
                    .size_full()
                    .child(left_panel)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .child(header)
                            .child(strip)
                            .child(div().mx_5().h(px(1.)).bg(p.divider))
                            .child(add_bar)
                            .child(list),
                    ),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        add_days, is_overdue, rel_label, valid_date, weekday_cn, TodoData, TodoItem, ALL_CATS, CAT_UNCAT, CAT_WORK,
    };

    #[test]
    fn date_validity_leap_and_bad_input() {
        assert!(valid_date("2026-12-28"));
        assert!(valid_date("2024-02-29"));
        assert!(!valid_date("2026-02-29"));
        assert!(!valid_date("2026-13-01"));
        assert!(!valid_date("2026-00-10"));
        assert!(!valid_date("2026-01-32"));
        assert!(!valid_date("2026/12/28"));
        assert!(!valid_date("26-12-28"));
    }

    #[test]
    fn add_days_cross_month_year_and_hinnant_roundtrip() {
        assert_eq!(add_days("2026-12-28", 7).as_deref(), Some("2027-01-04"));
        assert_eq!(add_days("2024-02-28", 1).as_deref(), Some("2024-02-29"));
        assert_eq!(add_days("2024-03-01", -1).as_deref(), Some("2024-02-29"));
        assert_eq!(add_days("2026-12-28", -365).as_deref(), Some("2025-12-28"));
        for (d, n, expected) in [
            ("1970-01-01", 365, "1971-01-01"),
            ("2000-02-28", 1, "2000-02-29"),
            ("2100-02-28", 1, "2100-03-01"),
            ("2026-01-01", -1, "2025-12-31"),
        ] {
            assert_eq!(add_days(d, n).as_deref(), Some(expected));
        }
    }

    #[test]
    fn rel_label_weekday_and_overdue_rules() {
        assert_eq!(weekday_cn("2026-12-28"), "周一");
        assert_eq!(rel_label("2026-12-28", "2026-12-28"), "今天");
        assert_eq!(rel_label("2026-12-29", "2026-12-28"), "明天");
        assert_eq!(rel_label("2026-12-27", "2026-12-28"), "昨天");
        assert!(is_overdue(Some("2026-12-27"), "2026-12-28", false));
        assert!(!is_overdue(Some("2026-12-27"), "2026-12-28", true));
        assert!(!is_overdue(Some("2026-12-28"), "2026-12-28", false));
        assert!(!is_overdue(None, "2026-12-28", false));
    }

    #[test]
    fn category_rules_builtin_protect_and_reassign_items() {
        let mut d = TodoData::new_default();
        let iid = d.add_item("写需求", CAT_WORK, None, 100).unwrap();
        assert!(d.rename_category(CAT_UNCAT, "其他").is_err());
        assert!(!d.remove_category(CAT_UNCAT));
        assert!(d.add_category("  ", "#14b8a6").is_err());
        assert!(d.add_category("工作", "#14b8a6").is_err());
        let custom = d.add_category("项目A", "#3b82f6").unwrap();
        assert!(d.add_item("跟进进度", &custom, Some("2026-12-30".into()), 101).is_ok());
        assert_eq!(d.items.iter().filter(|i| i.cat_id == custom).count(), 1);

        assert!(d.remove_category(&custom));
        let moved: Vec<&TodoItem> = d.items.iter().filter(|i| i.text == "跟进进度").collect();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].cat_id, CAT_UNCAT);

        // 删除 c_work 后工作待办也归入未分类
        assert!(d.remove_category(CAT_WORK));
        assert_eq!(d.items.iter().find(|i| i.id == iid).unwrap().cat_id, CAT_UNCAT);
    }

    #[test]
    fn item_rules_due_validation_sort_and_clear_done() {
        let mut d = TodoData::new_default();
        assert!(d.add_item("   ", CAT_WORK, None, 1).is_err());
        assert!(d.add_item("坏日期", CAT_WORK, Some("2026-02-30".into()), 1).is_err());
        let a = d.add_item("无日期任务", "no_such_cat", None, 10).unwrap();
        let b = d.add_item("明天任务", CAT_WORK, Some("2026-12-29".into()), 11).unwrap();
        let c = d.add_item("今天任务", CAT_WORK, Some("2026-12-28".into()), 12).unwrap();
        assert_eq!(d.items.iter().find(|i| i.id == a).unwrap().cat_id, CAT_UNCAT);

        // 未完成按日期排（无日期靠后），已完成沉底
        d.toggle_item(b, 50);
        let vis = d.visible_items(ALL_CATS, None);
        assert_eq!(vis[0].id, c);
        assert_eq!(vis[1].id, a);
        assert!(vis.last().unwrap().done);
        assert_eq!(d.unfinished_count(), 2);

        let only_work_today = d.visible_items(CAT_WORK, Some("2026-12-28"));
        assert_eq!(only_work_today.len(), 1);
        assert_eq!(only_work_today[0].id, c);

        assert!(d.set_item_due(a, Some("2026-12-28".into())).is_ok());
        assert_eq!(d.items.iter().find(|i| i.id == a).unwrap().due_date.as_deref(), Some("2026-12-28"));
        assert!(d.set_item_due(a, Some("bad".into())).is_err());
        assert!(d.update_item_text_due(a, "新标题", None).is_ok());
        assert_eq!(d.items.iter().find(|i| i.id == a).unwrap().text, "新标题");

        assert_eq!(d.clear_completed(Some(CAT_WORK)), 1); // b 是工作分类已完成
        assert!(d.items.iter().all(|i| !(i.id == b)));
        assert!(d.toggle_item(a, 60));
        assert_eq!(d.clear_completed(None), 1);
        assert_eq!(d.items.len(), 1);
    }

    #[test]
    fn persistence_roundtrip_orphan_fix_and_corrupt_backup() {
        let dir = std::env::temp_dir().join(format!("rf-todo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("todo_items.json");

        let mut d = TodoData::new_default();
        d.add_item("持久化测试", CAT_WORK, Some("2027-01-01".into()), 123).unwrap();
        d.save_to(&file).unwrap();
        let loaded = TodoData::load_from(&file);
        assert_eq!(loaded.items.len(), 1);
        assert_eq!(loaded.items[0].text, "持久化测试");
        assert_eq!(loaded.items[0].due_date.as_deref(), Some("2027-01-01"));

        // 孤儿分类与 next_id 自动修复
        let mut raw = loaded.clone();
        raw.items[0].cat_id = "ghost".to_string();
        raw.next_id = 0;
        raw.save_to(&file).unwrap();
        let fixed = TodoData::load_from(&file);
        assert_eq!(fixed.items[0].cat_id, CAT_UNCAT);
        assert!(fixed.next_id > fixed.items[0].id);

        // 损坏文件生成 .bak 并回退默认数据
        std::fs::write(&file, b"{broken json").unwrap();
        let fb = TodoData::load_from(&file);
        assert_eq!(fb.items.len(), 0);
        assert!(file.with_extension("json.bak").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
