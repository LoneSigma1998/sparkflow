//! Cross-platform geometry, render planning, accessibility, and Windows shell contracts.
//!
//! The pure Rust modules in this crate are deterministic and can be tested on every host.
//! `win32_shell` contains the small `cfg(windows)` adapter that owns native handles.
#![cfg_attr(not(windows), forbid(unsafe_code))]

pub mod layout;
pub mod os_services;
pub mod render_plan;
pub mod uia;

#[cfg(windows)]
mod win32_shell;
#[cfg(not(windows))]
mod win32_shell {
    //! Non-Windows build stub. The real implementation is compiled on Windows only.
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ImeCompositionState {
        pub composing: bool,
        pub started: bool,
        pub committed_return: bool,
        pub committed_escape: bool,
    }

    impl Default for ImeCompositionState {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ImeCompositionState {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                composing: false,
                started: false,
                committed_return: false,
                committed_escape: false,
            }
        }
        pub fn start(&mut self) {
            self.composing = true;
            self.started = true;
            self.committed_return = false;
            self.committed_escape = false;
        }
        pub fn end(&mut self) {
            self.composing = false;
        }
        #[must_use]
        pub fn should_forward_key(&self, key: ImeKey) -> bool {
            !(self.composing && matches!(key, ImeKey::Return | ImeKey::Escape))
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ImeKey {
        Return,
        Escape,
        Other,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Win32ShellConfig {
        pub width: i32,
        pub height: i32,
        pub dpi: u32,
    }
    impl Default for Win32ShellConfig {
        fn default() -> Self {
            Self {
                width: 640,
                height: 420,
                dpi: 96,
            }
        }
    }

    #[derive(Debug, Default)]
    pub struct Win32Shell {
        pub ime: ImeCompositionState,
        pub config: Win32ShellConfig,
    }
    impl Win32Shell {
        pub fn new(config: Win32ShellConfig) -> Self {
            Self {
                ime: ImeCompositionState::new(),
                config,
            }
        }
    }
}

pub use layout::{
    DpiScale, LayoutError, LayoutGeometry, LayoutInput, PixelRect, PlainSurfaceLayout,
    PrimitiveGeometry, SearchGeometry,
};
pub use os_services::{
    ClipboardFormat, ClipboardMonitorPolicy, DpapiEnvelope, DpapiError, DpapiProvider,
    EverythingPlugin, FileSearchBackend, FileSearchError, FileSearchPolicy, FileSearchStrategy,
    FocusRecovery, FocusRecoveryState, FocusTarget, ReadDirectoryChangesSearch, UnsupportedDpapi,
    UsnReadOnlyHelper,
};
pub use render_plan::{
    Color, D2dDrawCommand, DrawTextStyle, NativeControlKind, NativeControlSync, RenderPlan,
    RenderPlanError, compile_render_plan,
};
pub use uia::{UiaControlType, UiaNode, UiaTree, build_uia_tree};
pub use win32_shell::{ImeCompositionState, ImeKey, Win32Shell, Win32ShellConfig};
