//! Protocol fixture tests backed by production serializers and validators.

mod fixtures;
mod platforms;
mod ui;

use std::path::{Path, PathBuf};

pub(super) const PROTOCOLS: [&str; 5] = [
    "workflow-schema",
    "ui-schema",
    "control-plane",
    "plugin-wit",
    "sync-schema",
];

pub(super) fn protocols_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../protocols")
}
