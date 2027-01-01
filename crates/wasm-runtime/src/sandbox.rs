use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SandboxError {
    #[error("sandbox path must be absolute: {0}")]
    RelativePath(PathBuf),
    #[error("sandbox limits must be non-zero")]
    ZeroLimit,
    #[error("sandbox path contains a control character")]
    UnsafePath,
}

/// macOS Seatbelt profile inputs. The rendered profile starts with a default
/// deny and only grants read access to runtime files and access to one private
/// Unix socket path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatbeltProfile {
    runtime_paths: Vec<PathBuf>,
    uds_path: PathBuf,
    executable: Option<PathBuf>,
}

impl SeatbeltProfile {
    pub fn new(
        runtime_paths: impl IntoIterator<Item = PathBuf>,
        uds_path: PathBuf,
    ) -> Result<Self, SandboxError> {
        if has_control_character(&uds_path) {
            return Err(SandboxError::UnsafePath);
        }
        if !is_posix_absolute(&uds_path) {
            return Err(SandboxError::RelativePath(uds_path));
        }
        let runtime_paths = runtime_paths.into_iter().collect::<Vec<_>>();
        if runtime_paths.iter().any(|path| has_control_character(path)) {
            return Err(SandboxError::UnsafePath);
        }
        if let Some(path) = runtime_paths.iter().find(|path| !is_posix_absolute(path)) {
            return Err(SandboxError::RelativePath(path.clone()));
        }
        Ok(Self {
            runtime_paths,
            uds_path,
            executable: None,
        })
    }

    /// Builds a profile for a process that must be exec'd by `sandbox-exec`.
    /// The executable is canonicalized by the caller so Seatbelt's literal
    /// path rule remains stable across macOS symlinked system directories.
    pub fn for_executable(
        runtime_paths: impl IntoIterator<Item = PathBuf>,
        uds_path: PathBuf,
        executable: PathBuf,
    ) -> Result<Self, SandboxError> {
        if has_control_character(&executable) {
            return Err(SandboxError::UnsafePath);
        }
        if !is_posix_absolute(&executable) {
            return Err(SandboxError::RelativePath(executable));
        }
        let mut profile = Self::new(runtime_paths, uds_path)?;
        profile.executable = Some(executable);
        Ok(profile)
    }

    pub fn runtime_paths(&self) -> &[PathBuf] {
        &self.runtime_paths
    }

    pub fn uds_path(&self) -> &Path {
        &self.uds_path
    }

    pub fn executable(&self) -> Option<&Path> {
        self.executable.as_deref()
    }

    /// Returns a Seatbelt `.sb` profile with no network or arbitrary filesystem
    /// access. Paths are escaped before being inserted into the profile.
    pub fn render(&self) -> String {
        let mut profile = String::from("(version 1)\n(import \"system.sb\")\n(deny default)\n");
        for path in &self.runtime_paths {
            profile.push_str("(allow file-read* (subpath \"");
            profile.push_str(&escape(path));
            profile.push_str("\"))\n");
        }
        profile.push_str("(allow file-read* (literal \"");
        profile.push_str(&escape(&self.uds_path));
        profile.push_str("\"))\n");
        profile.push_str("(allow file-write* (literal \"");
        profile.push_str(&escape(&self.uds_path));
        profile.push_str("\"))\n");
        // Seatbelt models AF_UNIX connects as a scoped network-outbound rule.
        // Keep the literal path so no internet or arbitrary socket access is
        // granted by this profile.
        profile.push_str("(allow network-outbound (literal \"");
        profile.push_str(&escape(&self.uds_path));
        profile.push_str("\"))\n");
        profile.push_str("(allow network-bind (literal \"");
        profile.push_str(&escape(&self.uds_path));
        profile.push_str("\"))\n");
        if let Some(executable) = &self.executable {
            profile.push_str("(allow process-exec (literal \"");
            profile.push_str(&escape(executable));
            profile.push_str("\"))\n");
            profile.push_str("(allow file-read* (literal \"");
            profile.push_str(&escape(executable));
            profile.push_str("\"))\n");
            profile.push_str("(allow dynamic-code-generation)\n");
        }
        profile
    }
}

fn escape(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn is_posix_absolute(path: &Path) -> bool {
    path.to_string_lossy().starts_with('/')
}

fn has_control_character(path: &Path) -> bool {
    path.to_string_lossy()
        .chars()
        .any(|character| matches!(character, '\0' | '\n' | '\r'))
}

/// Windows Job Object limits. The host applies these values when it creates
/// the worker process. Keeping this data platform-neutral lets policy review
/// run on every build host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobObjectLimits {
    pub process_memory_bytes: u64,
    pub active_process_limit: u32,
    pub process_count_limit: u32,
}

impl JobObjectLimits {
    pub fn new(
        process_memory_bytes: u64,
        active_process_limit: u32,
        process_count_limit: u32,
    ) -> Result<Self, SandboxError> {
        if process_memory_bytes == 0 || active_process_limit == 0 || process_count_limit == 0 {
            return Err(SandboxError::ZeroLimit);
        }
        Ok(Self {
            process_memory_bytes,
            active_process_limit,
            process_count_limit,
        })
    }
}

#[derive(Clone, Debug)]
pub struct SandboxPolicy {
    pub seatbelt: SeatbeltProfile,
    pub job_object: JobObjectLimits,
}

impl SandboxPolicy {
    pub fn new(seatbelt: SeatbeltProfile, job_object: JobObjectLimits) -> Self {
        Self {
            seatbelt,
            job_object,
        }
    }

    pub fn seatbelt_script(&self) -> String {
        self.seatbelt.render()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_is_default_deny_and_scoped_to_runtime_and_socket() {
        let profile = SeatbeltProfile::new(
            [PathBuf::from("/usr/lib/sparkflow")],
            PathBuf::from("/private/tmp/sparkflow.sock"),
        )
        .expect("profile");
        let rendered = profile.render();
        assert!(rendered.contains("(deny default)"));
        assert!(rendered.contains("/usr/lib/sparkflow"));
        assert!(rendered.contains("sparkflow.sock"));
        assert!(
            rendered.contains("(allow network-outbound (literal \"/private/tmp/sparkflow.sock\"))")
        );
        assert!(!rendered.contains("(allow network-outbound)"));
    }

    #[test]
    fn relative_paths_are_rejected() {
        assert!(matches!(
            SeatbeltProfile::new([], PathBuf::from("relative.sock")),
            Err(SandboxError::RelativePath(_))
        ));
    }

    #[test]
    fn seatbelt_paths_reject_profile_injection_controls() {
        assert!(matches!(
            SeatbeltProfile::new([], PathBuf::from("/tmp/bad\npath")),
            Err(SandboxError::UnsafePath)
        ));
        assert!(matches!(
            SeatbeltProfile::new([PathBuf::from("/tmp/bad\0path")], PathBuf::from("/tmp/ok")),
            Err(SandboxError::UnsafePath)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_allows_scoped_read_and_denies_unapproved_file() {
        use std::fs;

        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.is_file() {
            return;
        }
        let directory = tempfile::tempdir().expect("tempdir");
        let allowed_file = directory.path().join("allowed.txt");
        fs::write(&allowed_file, "seatbelt-ok\n").expect("allowed file");
        let directory = fs::canonicalize(directory.path()).expect("canonical directory");
        let allowed_file = fs::canonicalize(allowed_file).expect("canonical file");
        let executable = fs::canonicalize("/bin/cat").expect("canonical cat");
        let profile = SeatbeltProfile::for_executable(
            [directory],
            PathBuf::from("/private/tmp/sparkflow-host.sock"),
            executable,
        )
        .expect("profile")
        .render();
        let allowed = std::process::Command::new(sandbox_exec)
            .args([
                "-p",
                profile.as_str(),
                "/bin/cat",
                allowed_file.to_str().expect("path"),
            ])
            .output()
            .expect("sandbox-exec should start");
        assert!(allowed.status.success());
        assert_eq!(allowed.stdout, b"seatbelt-ok\n");

        let denied = std::process::Command::new(sandbox_exec)
            .args(["-p", profile.as_str(), "/bin/cat", "/etc/hosts"])
            .output()
            .expect("sandbox-exec should start");
        assert!(!denied.status.success());
        assert_ne!(
            denied.status.code(),
            Some(134),
            "sandbox aborted instead of denying"
        );
        assert!(String::from_utf8_lossy(&denied.stderr).contains("Operation not permitted"));
    }
}
