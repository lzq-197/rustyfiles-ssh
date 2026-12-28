//! 本地电脑主窗口侧边栏「收藏夹」（驱动器上方）的路径规范化、去重、增删纯逻辑与应用级封装。
//! 存于 `Settings::favorite_places`（Vec<String>），与 SSH 远程收藏夹完全分离。

use std::path::{Path, PathBuf};
use gpui::App;

/// 规范化比较键：统一反斜杠、去掉末尾多余分隔符（保留盘符根如 `C:\` 与裸根 `\`）。
pub fn norm_key(p: &Path) -> String {
    let mut s = p.to_string_lossy().replace('/', "\\").trim().to_string();
    while s.len() > 1 {
        let is_drive_root = s.len() == 3 && s.as_bytes().get(1) == Some(&b':') && s.ends_with('\\');
        if s.ends_with('\\') && !is_drive_root {
            s.pop();
        } else {
            break;
        }
    }
    s
}

pub fn same_path(a: &Path, b: &Path) -> bool {
    norm_key(a).eq_ignore_ascii_case(&norm_key(b))
}

pub fn is_fav(list: &[String], p: &Path) -> bool {
    list.iter().any(|s| same_path(Path::new(s), p))
}

pub fn all_fav(list: &[String], paths: &[PathBuf]) -> bool {
    !paths.is_empty() && paths.iter().all(|p| is_fav(list, p))
}

/// 幂等添加；原本已存在返回 false。
pub fn add_list(list: &mut Vec<String>, p: &Path) -> bool {
    let k = norm_key(p);
    if k.is_empty() || is_fav(list, Path::new(&k)) {
        return false;
    }
    list.push(k);
    true
}

pub fn remove_list(list: &mut Vec<String>, p: &Path) -> bool {
    let before = list.len();
    list.retain(|s| !same_path(Path::new(s), p));
    list.len() != before
}

/// 切换收藏：返回切换后是否处于收藏状态。
pub fn toggle_list(list: &mut Vec<String>, p: &Path) -> bool {
    if remove_list(list, p) {
        false
    } else {
        add_list(list, p);
        true
    }
}

pub fn label_for(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let k = norm_key(p);
            if k.is_empty() { p.to_string_lossy().to_string() } else { k }
        })
}

/// 文件列表右键「添加到收藏夹 / 移出收藏夹」：全部已收藏则全部移出，否则补齐未收藏项。
pub fn toggle_paths_in_app(paths: Vec<PathBuf>, cx: &mut App) {
    let list = &cx.global::<crate::settings::Settings>().favorite_places;
    let remove_all = all_fav(list, &paths);
    crate::settings::update(cx, |s| {
        for p in &paths {
            if remove_all {
                remove_list(&mut s.favorite_places, p);
            } else {
                add_list(&mut s.favorite_places, p);
            }
        }
    });
}

pub fn remove_one_in_app(p: &Path, cx: &mut App) {
    crate::settings::update(cx, |s| {
        remove_list(&mut s.favorite_places, p);
    });
}

pub fn add_many_in_app(paths: Vec<PathBuf>, cx: &mut App) {
    crate::settings::update(cx, |s| {
        for p in &paths {
            add_list(&mut s.favorite_places, p);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_key_keeps_drive_root_strips_trailing() {
        assert_eq!(norm_key(Path::new(r"C:\")), r"C:\");
        assert_eq!(norm_key(Path::new(r"D:\myprojects\")), r"D:\myprojects");
        assert_eq!(norm_key(Path::new("D:/myprojects/rustyfiles/")), r"D:\myprojects\rustyfiles");
        assert!(same_path(Path::new(r"d:\MyProjects"), Path::new(r"D:\myprojects\\")));
    }

    #[test]
    fn add_remove_toggle_dedupe_case_insensitive() {
        let mut l = Vec::new();
        assert!(add_list(&mut l, Path::new(r"D:\work")));
        assert!(!add_list(&mut l, Path::new(r"d:\WORK\")));
        assert_eq!(l.len(), 1);
        assert!(is_fav(&l, Path::new(r"D:\Work")));
        assert!(!toggle_list(&mut l, Path::new(r"D:\WORK")));
        assert_eq!(l.len(), 0);
        assert!(toggle_list(&mut l, Path::new(r"D:\work")));
        assert_eq!(l.len(), 1);
        assert!(remove_list(&mut l, Path::new(r"d:\WORK")));
        assert_eq!(label_for(Path::new(r"D:\work\file.txt")), "file.txt");
        assert_eq!(label_for(Path::new(r"D:\")), r"D:\");
    }
}
