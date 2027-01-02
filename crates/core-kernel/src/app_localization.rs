//! Pure-Rust macOS `.app` / `.prefPane` bundle localization and bilingual alias extraction.
//!
//! Reads `InfoPlist.strings` (UTF-8, UTF-16BE/LE, or `bplist00`) and `Info.plist`
//! (XML or `bplist00`) with a strict 64 KiB per-file read limit and zero external
//! subprocesses.

use sparkflow_core_search::pinyin_initials;
use std::{fs::File, io::Read, path::Path};

/// Strict maximum file size read for any `.strings` or `Info.plist` file (64 KiB).
pub const MAX_LOCALIZATION_FILE_BYTES: u64 = 64 * 1024;

const LOCALIZED_NAME_KEYS: &[&str] =
    &["CFBundleDisplayName", "CFBundleName", "NSPrefPaneIconLabel"];

/// Built-in bilingual & Pinyin alias table for high-frequency macOS system apps,
/// PreferencePanes, and popular Chinese desktop applications.
///
/// Format: `(canonical_stem_lowercase, primary_chinese_name, extra_aliases)`
const BUILTIN_APP_ALIASES: &[(&str, &str, &[&str])] = &[
    ("finder", "访达", &["fd", "fangda", "文件管理器"]),
    (
        "terminal",
        "终端",
        &["zd", "zhongduan", "shell", "cli", "命令行"],
    ),
    (
        "system settings",
        "系统设置",
        &[
            "设置",
            "系统偏好设置",
            "xtsz",
            "sz",
            "xtphsz",
            "preferences",
            "settings",
            "xitongshezhi",
        ],
    ),
    (
        "system preferences",
        "系统偏好设置",
        &["系统设置", "设置", "xtsz", "sz", "preferences", "settings"],
    ),
    ("calculator", "计算器", &["jsq", "jisuanqi", "calc"]),
    (
        "safari",
        "浏览器",
        &["safari浏览器", "llq", "liulanqi", "browser"],
    ),
    ("notes", "备忘录", &["bwl", "beiwanglu", "笔记"]),
    ("calendar", "日历", &["rl", "rili"]),
    (
        "activity monitor",
        "活动监视器",
        &["hdjsq", "huodongjianshiqi", "进程", "任务管理器", "cpu"],
    ),
    ("preview", "预览", &["yl", "yulan", "pdf"]),
    ("wechat", "微信", &["wx", "weixin"]),
    ("mail", "邮件", &["yj", "youjian", "email"]),
    ("messages", "信息", &["xx", "xinxi", "imessage", "短信"]),
    ("photos", "照片", &["zp", "zhaopian", "相册"]),
    ("music", "音乐", &["yy", "yinyue", "itunes"]),
    ("reminders", "提醒事项", &["txsx", "tixing", "待办"]),
    ("contacts", "通讯录", &["txl", "联系人"]),
    ("maps", "地图", &["dt", "ditu"]),
    ("app store", "应用商店", &["yysd", "商店", "store"]),
    ("disk utility", "磁盘工具", &["cpgj", "磁盘", "硬盘"]),
    ("console", "控制台", &["kzt", "日志"]),
    (
        "keychain access",
        "钥匙串访问",
        &["yscfw", "钥匙串", "密码"],
    ),
    ("screenshot", "截屏", &["jp", "jieping", "截图"]),
    ("font book", "字体册", &["ztc", "字体"]),
    ("textedit", "文本编辑", &["wbbj", "记事本"]),
    ("voice memos", "语音备忘录", &["yybwl", "录音"]),
    ("clock", "时钟", &["sz", "闹钟", "计时器"]),
    ("weather", "天气", &["tq", "tianqi"]),
    ("shortcuts", "快捷指令", &["kjzl", "捷径"]),
    ("dictionary", "词典", &["cd", "cidian", "字典"]),
    ("books", "图书", &["ts", "电子书"]),
    ("podcasts", "播客", &["bk"]),
    ("stocks", "股票", &["gp"]),
    (
        "quicktime player",
        "QuickTime 播放器",
        &["录屏", "播放器", "qt"],
    ),
    (
        "visual studio code",
        "VS Code",
        &["vscode", "vsc", "code", "编辑器"],
    ),
    (
        "google chrome",
        "Chrome 浏览器",
        &["chrome", "谷歌浏览器", "浏览器", "ggllq"],
    ),
    ("firefox", "火狐浏览器", &["浏览器", "hh"]),
    ("arc", "Arc 浏览器", &["浏览器"]),
    ("iterm", "iTerm 终端", &["iterm2", "终端", "zd"]),
    ("dingtalk", "钉钉", &["dd", "dingding"]),
    ("feishu", "飞书", &["fs", "feishu", "lark"]),
    ("lark", "飞书", &["fs", "feishu"]),
    ("wecom", "企业微信", &["qywx", "wxwork"]),
    ("wxwork", "企业微信", &["qywx", "wecom"]),
    ("neteasemusic", "网易云音乐", &["wyyyy", "音乐"]),
    ("tencentmeeting", "腾讯会议", &["txhy", "会议"]),
    ("qq", "QQ", &["腾讯", "tx"]),
    // Common macOS PreferencePanes
    ("bluetooth", "蓝牙", &["ly", "lanya", "设置"]),
    ("displays", "显示器", &["xsq", "屏幕", "分辨率", "设置"]),
    ("keyboard", "键盘", &["jp", "jianpan", "快捷键", "设置"]),
    ("sound", "声音", &["sy", "音量", "音频", "设置"]),
    ("network", "网络", &["wl", "wifi", "代理", "设置"]),
    ("battery", "电池", &["dc", "电量", "节能", "设置"]),
    ("appearance", "外观", &["wg", "深色模式", "主题", "设置"]),
    ("dock", "桌面与程序坞", &["程序坞", "桌面", "设置"]),
    ("dateandtime", "日期与时间", &["时间", "时区", "设置"]),
    ("accounts", "用户与群组", &["账户", "用户", "设置"]),
    ("security", "隐私与安全性", &["隐私", "安全", "设置"]),
    ("touchid", "触控 ID 与密码", &["指纹", "密码", "设置"]),
    ("localization", "语言与地区", &["语言", "地区", "设置"]),
    ("extensions", "扩展", &["插件", "设置"]),
    ("notifications", "通知", &["tz", "设置"]),
    (
        "desktopscreeneffectspref",
        "墙纸与屏幕保护",
        &["壁纸", "屏保", "设置"],
    ),
];

/// Metadata extracted for a macOS `.app` or `.prefPane` bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleLocalization {
    pub localized_name: Option<String>,
    pub aliases: Vec<String>,
}

/// Extracts localized display name (from `zh_CN.lproj/InfoPlist.strings`,
/// `zh-Hans.lproj/InfoPlist.strings`, or `Info.plist`) and built-in bilingual
/// + Pinyin aliases for a bundle.
pub fn resolve_bundle_localization(bundle_path: &Path, bundle_stem: &str) -> BundleLocalization {
    let mut localized_name = read_bundle_localized_name(bundle_path);
    let mut aliases = Vec::new();
    let mut push_alias = |value: &str| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return;
        }
        if !aliases
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            aliases.push(trimmed.to_owned());
        }
    };

    let stem_lower = bundle_stem.trim().to_ascii_lowercase();
    let normalized_pref_stem = stem_lower
        .strip_suffix("prefpane")
        .or_else(|| stem_lower.strip_suffix("preferencepane"))
        .unwrap_or(&stem_lower);

    if let Some((_, zh_name, extra)) = BUILTIN_APP_ALIASES
        .iter()
        .find(|&&(key, _, _)| key == stem_lower || key == normalized_pref_stem)
    {
        if localized_name.is_none()
            || localized_name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(bundle_stem))
        {
            localized_name = Some((*zh_name).to_owned());
        }
        push_alias(zh_name);
        for alias in *extra {
            push_alias(alias);
        }
    }

    if let Some(ref localized) = localized_name {
        push_alias(localized);
        let initials = pinyin_initials(localized);
        if !initials.is_empty() {
            push_alias(&initials);
        }
    }

    let stem_initials = pinyin_initials(bundle_stem);
    if !stem_initials.is_empty() {
        push_alias(&stem_initials);
    }

    BundleLocalization {
        localized_name,
        aliases,
    }
}

/// Reads the localized display name from a macOS bundle without spawning any subprocess.
pub fn read_bundle_localized_name(bundle_path: &Path) -> Option<String> {
    let contents = bundle_path.join("Contents");
    let resources = contents.join("Resources");

    for lproj in ["zh_CN.lproj", "zh-Hans.lproj"] {
        let strings_path = resources.join(lproj).join("InfoPlist.strings");
        if let Some(bytes) = read_bounded_file(&strings_path)
            && let Some(name) = parse_strings_or_plist_name(&bytes)
        {
            return Some(name);
        }
    }

    let info_plist_path = contents.join("Info.plist");
    if let Some(bytes) = read_bounded_file(&info_plist_path)
        && let Some(name) = parse_info_plist_name(&bytes)
    {
        return Some(name);
    }

    None
}

fn read_bounded_file(path: &Path) -> Option<Vec<u8>> {
    // Reject symlinks, FIFOs, sockets, and oversized files BEFORE opening to
    // prevent blocking indefinitely on a FIFO or escaping the bundle directory.
    let symlink_meta = std::fs::symlink_metadata(path).ok()?;
    if symlink_meta.file_type().is_symlink()
        || !symlink_meta.file_type().is_file()
        || symlink_meta.len() > MAX_LOCALIZATION_FILE_BYTES
    {
        return None;
    }
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_LOCALIZATION_FILE_BYTES {
        return None;
    }
    let mut buf =
        Vec::with_capacity((metadata.len() as usize).min(MAX_LOCALIZATION_FILE_BYTES as usize));
    let mut limited = file.take(MAX_LOCALIZATION_FILE_BYTES + 1);
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_LOCALIZATION_FILE_BYTES {
        return None;
    }
    Some(buf)
}

/// Parses either a binary plist (`bplist00`) or text `.strings` payload
/// (UTF-8 / UTF-16BE / UTF-16LE) and extracts the display name.
pub fn parse_strings_or_plist_name(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(b"bplist00") {
        return parse_bplist00_name(bytes);
    }
    let text = decode_strings_bytes(bytes)?;
    parse_dot_strings_name(&text)
}

/// Parses an XML or binary `Info.plist` payload and extracts `CFBundleDisplayName`
/// or `CFBundleName`.
pub fn parse_info_plist_name(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(b"bplist00") {
        return parse_bplist00_name(bytes);
    }
    let text = decode_strings_bytes(bytes)?;
    parse_xml_plist_name(&text)
}

/// Decodes UTF-16BE, UTF-16LE, or UTF-8 `.strings` bytes into a Rust `String`.
pub fn decode_strings_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(&bytes[2..], false);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(bytes[3..].to_vec()).ok();
    }
    // Heuristic for BOM-less UTF-16 files.
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let sample = bytes.len().min(64);
        let even_zeros = bytes[..sample]
            .iter()
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        let odd_zeros = bytes[1..sample]
            .iter()
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        let pairs = sample / 2;
        if even_zeros > pairs / 3 && odd_zeros == 0 {
            return decode_utf16(bytes, true);
        }
        if odd_zeros > pairs / 3 && even_zeros == 0 {
            return decode_utf16(bytes, false);
        }
    }
    String::from_utf8(bytes.to_vec()).ok()
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let unit = if big_endian {
            u16::from_be_bytes(*chunk)
        } else {
            u16::from_le_bytes(*chunk)
        };
        units.push(unit);
    }
    String::from_utf16(&units).ok()
}

/// Parses Apple `.strings` text format (`"Key" = "Value";` or `Key = "Value";`).
pub fn parse_dot_strings_name(text: &str) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        skip_strings_ws_and_comments(&chars, &mut i);
        if i >= chars.len() {
            break;
        }
        let Some(key) = parse_strings_token(&chars, &mut i) else {
            i += 1;
            continue;
        };
        skip_strings_ws_and_comments(&chars, &mut i);
        if i >= chars.len() || chars[i] != '=' {
            continue;
        }
        i += 1;
        skip_strings_ws_and_comments(&chars, &mut i);
        let Some(value) = parse_strings_token(&chars, &mut i) else {
            continue;
        };
        skip_strings_ws_and_comments(&chars, &mut i);
        if i < chars.len() && chars[i] == ';' {
            i += 1;
        }
        let trimmed = value.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(priority) = LOCALIZED_NAME_KEYS.iter().position(|&k| k == key)
            && best.as_ref().is_none_or(|(p, _)| priority < *p)
        {
            best = Some((priority, trimmed.to_owned()));
            if priority == 0 {
                break;
            }
        }
    }

    best.map(|(_, value)| value)
}

fn skip_strings_ws_and_comments(chars: &[char], i: &mut usize) {
    while *i < chars.len() {
        if chars[*i].is_whitespace() {
            *i += 1;
        } else if *i + 1 < chars.len() && chars[*i] == '/' && chars[*i + 1] == '/' {
            *i += 2;
            while *i < chars.len() && chars[*i] != '\n' {
                *i += 1;
            }
        } else if *i + 1 < chars.len() && chars[*i] == '/' && chars[*i + 1] == '*' {
            *i += 2;
            while *i + 1 < chars.len() && !(chars[*i] == '*' && chars[*i + 1] == '/') {
                *i += 1;
            }
            if *i + 1 < chars.len() {
                *i += 2;
            }
        } else {
            break;
        }
    }
}

fn parse_strings_token(chars: &[char], i: &mut usize) -> Option<String> {
    if *i >= chars.len() {
        return None;
    }
    if chars[*i] == '"' {
        *i += 1;
        let mut out = String::new();
        while *i < chars.len() {
            let ch = chars[*i];
            *i += 1;
            if ch == '"' {
                return Some(out);
            }
            if ch == '\\' && *i < chars.len() {
                let esc = chars[*i];
                *i += 1;
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'U' | 'u' if *i + 4 <= chars.len() => {
                        let hex: String = chars[*i..*i + 4].iter().collect();
                        if let Ok(code) = u32::from_str_radix(&hex, 16)
                            && let Some(decoded) = char::from_u32(code)
                        {
                            out.push(decoded);
                            *i += 4;
                        } else {
                            out.push(esc);
                        }
                    }
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        None
    } else {
        let start = *i;
        while *i < chars.len()
            && (chars[*i].is_alphanumeric() || matches!(chars[*i], '_' | '.' | '-'))
        {
            *i += 1;
        }
        if *i > start {
            Some(chars[start..*i].iter().collect())
        } else {
            None
        }
    }
}

/// Parses XML `Info.plist` for `CFBundleDisplayName` / `CFBundleName`.
pub fn parse_xml_plist_name(xml: &str) -> Option<String> {
    for &key in LOCALIZED_NAME_KEYS {
        let tag = format!("<key>{key}</key>");
        if let Some(pos) = xml.find(&tag) {
            let after = &xml[pos + tag.len()..];
            let trimmed = after.trim_start();
            if let Some(rest) = trimmed.strip_prefix("<string>")
                && let Some(end) = rest.find("</string>")
            {
                let value = unescape_xml(rest[..end].trim());
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}

fn unescape_xml(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Minimal safe read-only parser for top-level string dictionary entries in
/// Apple binary plists (`bplist00`), bounded to `MAX_LOCALIZATION_FILE_BYTES`.
fn parse_bplist00_name(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return None;
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&object_ref_size) {
        return None;
    }
    let num_objects = u64::from_be_bytes(trailer[8..16].try_into().ok()?) as usize;
    let top_object = u64::from_be_bytes(trailer[16..24].try_into().ok()?) as usize;
    let offset_table_offset = u64::from_be_bytes(trailer[24..32].try_into().ok()?) as usize;

    if num_objects == 0 || num_objects > 4_096 || top_object >= num_objects {
        return None;
    }
    let offset_table_end =
        offset_table_offset.checked_add(num_objects.checked_mul(offset_size)?)?;
    if offset_table_end > bytes.len() - 32 {
        return None;
    }

    let get_offset = |obj_idx: usize| -> Option<usize> {
        if obj_idx >= num_objects {
            return None;
        }
        let pos = offset_table_offset.checked_add(obj_idx.checked_mul(offset_size)?)?;
        read_be_usize(bytes.get(pos..pos + offset_size)?)
    };

    let root_off = get_offset(top_object)?;
    let marker = *bytes.get(root_off)?;
    if (marker & 0xF0) != 0xD0 {
        return None;
    }
    let (count, header_len) = bplist_len(bytes, root_off, marker & 0x0F)?;
    let entries_start = root_off.checked_add(header_len)?;
    let refs_bytes = count.checked_mul(2)?.checked_mul(object_ref_size)?;
    if entries_start.checked_add(refs_bytes)? > offset_table_offset {
        return None;
    }

    let mut best: Option<(usize, String)> = None;
    for entry_idx in 0..count {
        let key_ref_pos = entries_start + entry_idx * object_ref_size;
        let val_ref_pos = entries_start + (count + entry_idx) * object_ref_size;
        let key_ref = read_be_usize(bytes.get(key_ref_pos..key_ref_pos + object_ref_size)?)?;
        let val_ref = read_be_usize(bytes.get(val_ref_pos..val_ref_pos + object_ref_size)?)?;
        let key_off = get_offset(key_ref)?;
        let Some(key_str) = bplist_read_string(bytes, key_off, offset_table_offset) else {
            continue;
        };
        if let Some(priority) = LOCALIZED_NAME_KEYS.iter().position(|&k| k == key_str) {
            let val_off = get_offset(val_ref)?;
            if let Some(val_str) = bplist_read_string(bytes, val_off, offset_table_offset) {
                let trimmed = val_str.trim();
                if !trimmed.is_empty() && best.as_ref().is_none_or(|(p, _)| priority < *p) {
                    best = Some((priority, trimmed.to_owned()));
                    if priority == 0 {
                        break;
                    }
                }
            }
        }
    }
    best.map(|(_, value)| value)
}

fn read_be_usize(slice: &[u8]) -> Option<usize> {
    if slice.is_empty() || slice.len() > 8 {
        return None;
    }
    let mut val = 0_u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    usize::try_from(val).ok()
}

fn bplist_len(bytes: &[u8], offset: usize, low_nibble: u8) -> Option<(usize, usize)> {
    if low_nibble != 0x0F {
        return Some((low_nibble as usize, 1));
    }
    let int_marker = *bytes.get(offset + 1)?;
    if (int_marker & 0xF0) != 0x10 {
        return None;
    }
    let int_byte_len = 1_usize.checked_shl(u32::from(int_marker & 0x0F))?;
    if int_byte_len > 8 {
        return None;
    }
    let len = read_be_usize(bytes.get(offset + 2..offset + 2 + int_byte_len)?)?;
    Some((len, 2 + int_byte_len))
}

fn bplist_read_string(bytes: &[u8], offset: usize, limit: usize) -> Option<String> {
    let marker = *bytes.get(offset)?;
    let kind = marker & 0xF0;
    let (count, header_len) = bplist_len(bytes, offset, marker & 0x0F)?;
    let start = offset.checked_add(header_len)?;
    match kind {
        // ASCII / UTF-8 string
        0x50 | 0x70 => {
            let end = start.checked_add(count)?;
            if end > limit {
                return None;
            }
            String::from_utf8(bytes[start..end].to_vec()).ok()
        }
        // UTF-16BE string
        0x60 => {
            let byte_len = count.checked_mul(2)?;
            let end = start.checked_add(byte_len)?;
            if end > limit {
                return None;
            }
            decode_utf16(&bytes[start..end], true)
        }
        _ => None,
    }
}
