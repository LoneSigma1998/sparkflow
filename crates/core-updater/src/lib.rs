//! Ed25519 signed auto-updater with anti-downgrade and health-probe rollback.

pub mod manager;
pub mod manifest;

pub use manager::{HealthProbe, UpdateCheckResult, UpdateError, UpdateManager};
pub use manifest::{
    ManifestError, ReleaseArtifact, ReleaseChannel, ReleaseManifest, SemVer, SignedReleaseManifest,
    TargetPlatform, TrustStore,
};

pub const CRATE_NAME: &str = "sparkflow-core-updater";
