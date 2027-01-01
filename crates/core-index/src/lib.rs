//! Local-first persistence for Sparkflow. SQLite is split by trust and access pattern.
mod blob;
mod clipboard;
mod database;

pub use blob::{BlobError, BlobKind, BlobRef, BlobStore};
pub use clipboard::{
    ClipboardDecision, ClipboardEntry, ClipboardFilter, ClipboardPrivacy, ClipboardSourceFlags,
};
pub use database::{migrate_database, DatabaseError, DatabaseKind, DatabaseSet, SCHEMA_VERSION};
