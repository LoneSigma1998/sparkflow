//! macOS Ventura–27 native System Settings deep-link panes with strict URL whitelist validation.

use crate::executor::ActionError;
use crate::executor_validation::validate_system_settings_url;
use sparkflow_core_search::SearchItem;

pub const SYSTEM_SETTINGS_WORKFLOW_PREFIX: &str = "settings:";
pub const SYSTEM_SETTINGS_URL_PREFIX: &str = "x-apple.systempreferences:com.apple.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemSettingsPane {
    pub extension_id: &'static str,
    pub title: &'static str,
    pub keywords: &'static str,
}

impl SystemSettingsPane {
    pub fn workflow_id(&self) -> String {
        format!("{SYSTEM_SETTINGS_WORKFLOW_PREFIX}{}", self.extension_id)
    }

    pub fn deep_link_url(&self) -> String {
        format!("x-apple.systempreferences:{}", self.extension_id)
    }
}

const SYSTEM_SETTINGS_PANES: [SystemSettingsPane; 24] = [
    SystemSettingsPane {
        extension_id: "com.apple.wifi-settings-extension",
        title: "Wi-Fi · 无线局域网",
        keywords: "Wi-Fi wifi wlan 无线局域网 网络 wuxianjuwang wxjyw",
    },
    SystemSettingsPane {
        extension_id: "com.apple.BluetoothSettings",
        title: "Bluetooth · 蓝牙",
        keywords: "Bluetooth 蓝牙 lanya ly",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Sound-Settings.extension",
        title: "Sound · 声音",
        keywords: "Sound audio volume 声音 音量 shengyin sy",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Displays-Settings.extension",
        title: "Displays · 显示器",
        keywords: "Displays monitor screen 显示器 屏幕 xianshiqi xsq",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Appearance-Settings.extension",
        title: "Appearance · 外观",
        keywords: "Appearance theme 外观 主题 waiguan wg",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Wallpaper-Settings.extension",
        title: "Wallpaper · 墙纸",
        keywords: "Wallpaper 墙纸 壁纸 qiangzhi bizhi qz bz",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Keyboard-Settings.extension",
        title: "Keyboard · 键盘",
        keywords: "Keyboard 键盘 输入法 jianpan jp",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Trackpad-Settings.extension",
        title: "Trackpad · 触控板",
        keywords: "Trackpad 触控板 触摸板 chukongban ckb",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Accessibility-Settings.extension",
        title: "Accessibility · 辅助功能",
        keywords: "Accessibility 辅助功能 无障碍 fuzhugongneng fzgn",
    },
    SystemSettingsPane {
        extension_id: "com.apple.settings.PrivacySecurity.extension",
        title: "Privacy & Security · 隐私与安全性",
        keywords: "Privacy Security 隐私与安全性 隐私 安全 yinsi anquan ysyax",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Battery-Settings.extension",
        title: "Battery · 电池",
        keywords: "Battery power 电池 电源 电量 dianchi dc",
    },
    SystemSettingsPane {
        extension_id: "com.apple.LoginItems-Settings.extension",
        title: "Login Items · 登录项",
        keywords: "Login Items 登录项 开机启动 dengluxiang dlx",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Notifications-Settings.extension",
        title: "Notifications · 通知",
        keywords: "Notifications 通知 提醒 tongzhi tz",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Focus-Settings.extension",
        title: "Focus · 专注模式",
        keywords: "Focus dnd 专注模式 勿扰模式 zhuanzhumoshi zzms",
    },
    SystemSettingsPane {
        extension_id: "com.apple.systempreferences.GeneralSettings",
        title: "General · 通用",
        keywords: "General 通用 tongyong ty",
    },
    SystemSettingsPane {
        extension_id: "com.apple.settings.Storage",
        title: "Storage · 存储空间",
        keywords: "Storage disk 存储空间 磁盘 cunchukongjian cckj",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Software-Update-Settings.extension",
        title: "Software Update · 软件更新",
        keywords: "Software Update 软件更新 系统更新 ruanjiangengxin rjgx",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Sharing-Settings.extension",
        title: "Sharing · 共享",
        keywords: "Sharing 共享 gongxiang gx",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Passwords-Settings.extension",
        title: "Passwords · 密码",
        keywords: "Passwords passkey 密码 钥匙串 mima mm",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Touch-ID-Settings.extension",
        title: "Touch ID · 触控 ID 与密码",
        keywords: "Touch ID touchid 触控ID 指纹 chukongid zhiwen zw",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Network-Settings.extension",
        title: "Network · 网络",
        keywords: "Network vpn dns 网络 代理 wangluo wl",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Desktop-Settings.extension",
        title: "Desktop & Dock · 桌面与程序坞",
        keywords: "Desktop Dock 桌面与程序坞 程序坞 zhuomian chengxuwu cxw",
    },
    SystemSettingsPane {
        extension_id: "com.apple.ControlCenter-Settings.extension",
        title: "Control Center · 控制中心",
        keywords: "Control Center 控制中心 菜单栏 kongzhizhongxin kzzx",
    },
    SystemSettingsPane {
        extension_id: "com.apple.Date-Time-Settings.extension",
        title: "Date & Time · 日期与时间",
        keywords: "Date Time 日期与时间 时钟 时区 riqiyushijian rqysj",
    },
];

pub fn all_system_settings_panes() -> &'static [SystemSettingsPane] {
    &SYSTEM_SETTINGS_PANES
}

pub fn find_system_settings_pane(workflow_id: &str) -> Option<&'static SystemSettingsPane> {
    let ext_id = workflow_id
        .trim()
        .strip_prefix(SYSTEM_SETTINGS_WORKFLOW_PREFIX)?;
    SYSTEM_SETTINGS_PANES
        .iter()
        .find(|pane| pane.extension_id == ext_id)
}

/// Resolves a `settings:<extension_id>` workflow ID into a strictly whitelisted
/// `x-apple.systempreferences:com.apple.*` deep-link URL by exact-matching the
/// 24 built-in [`SYSTEM_SETTINGS_PANES`] entries.
pub fn resolve_system_settings_url(workflow_id: &str) -> Result<String, ActionError> {
    let Some(pane) = find_system_settings_pane(workflow_id) else {
        return Err(ActionError::InvalidUrl(
            "system settings workflow_id must match one of the 24 whitelisted panes".into(),
        ));
    };
    validate_system_settings_url(&pane.deep_link_url())
}

/// Builds search items for all 24 macOS System Settings panes.
///
/// `last_used_unix_ms` is intentionally `0` so unused settings panes never outrank
/// real installed applications on empty queries.
pub fn system_settings_search_items() -> Vec<SearchItem> {
    SYSTEM_SETTINGS_PANES
        .iter()
        .map(|pane| {
            let mut item = SearchItem::new(pane.workflow_id(), pane.title, pane.keywords);
            item.source = "settings".into();
            item.last_used_unix_ms = 0;
            item
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_core_search::SearchEngine;
    use std::collections::HashSet;

    #[test]
    fn all_24_panes_have_unique_whitelisted_urls_and_zero_initial_recency() {
        let panes = all_system_settings_panes();
        assert_eq!(panes.len(), 24);
        let mut ids = HashSet::new();
        for pane in panes {
            assert!(
                ids.insert(pane.extension_id),
                "duplicate settings pane id: {}",
                pane.extension_id
            );
            let url = resolve_system_settings_url(&pane.workflow_id())
                .expect("pane deep link must pass whitelist");
            assert!(url.starts_with(SYSTEM_SETTINGS_URL_PREFIX));
        }

        let items = system_settings_search_items();
        assert_eq!(items.len(), 24);
        assert!(items.iter().all(|item| item.last_used_unix_ms == 0));
        assert!(items.iter().all(|item| item.source == "settings"));
    }

    #[test]
    fn bilingual_and_pinyin_aliases_match_expected_panes() {
        let engine = SearchEngine::new(system_settings_search_items(), 32);
        for (query, expected_id) in [
            ("wifi", "settings:com.apple.wifi-settings-extension"),
            ("无线局域网", "settings:com.apple.wifi-settings-extension"),
            ("蓝牙", "settings:com.apple.BluetoothSettings"),
            ("lanya", "settings:com.apple.BluetoothSettings"),
            ("声音", "settings:com.apple.Sound-Settings.extension"),
            ("显示器", "settings:com.apple.Displays-Settings.extension"),
            (
                "隐私",
                "settings:com.apple.settings.PrivacySecurity.extension",
            ),
            ("电池", "settings:com.apple.Battery-Settings.extension"),
            ("触控板", "settings:com.apple.Trackpad-Settings.extension"),
            ("密码", "settings:com.apple.Passwords-Settings.extension"),
            ("touch id", "settings:com.apple.Touch-ID-Settings.extension"),
            ("程序坞", "settings:com.apple.Desktop-Settings.extension"),
            (
                "控制中心",
                "settings:com.apple.ControlCenter-Settings.extension",
            ),
            ("日期", "settings:com.apple.Date-Time-Settings.extension"),
        ] {
            let results = engine.query(query, 5).results;
            assert!(
                results.iter().any(|r| r.item.id == expected_id),
                "query '{query}' should hit {expected_id}, got {:?}",
                results.iter().map(|r| &r.item.id).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn whitelist_rejects_injection_and_non_apple_schemes() {
        assert_eq!(
            resolve_system_settings_url("settings:com.apple.BluetoothSettings")
                .expect("valid pane"),
            "x-apple.systempreferences:com.apple.BluetoothSettings"
        );
        for bad in [
            "settings:com.apple.BluetoothSettings.extension",
            "settings:com.apple.ArbitraryPane",
            "settings:com.evil.Settings",
            "settings:com.apple.",
            "settings:com.apple.foo;rm -rf /",
            "settings:com.apple.foo bar",
            "settings:com.apple.foo?bar=1",
            "settings:com.apple.foo/bar",
            "settings:com.apple..escape",
            "settings:com.apple.foo\nbar",
        ] {
            assert!(
                resolve_system_settings_url(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
