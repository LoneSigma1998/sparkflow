//! Lightweight process metrics used by `sparkflow-bar --measure-rss`.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemorySample {
    pub phys_footprint_bytes: Option<u64>,
    pub resident_size_bytes: Option<u64>,
    pub rss_kb: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderMetrics {
    pub elapsed: Duration,
    pub memory: MemorySample,
}

#[must_use]
pub fn sample_memory() -> MemorySample {
    let (phys_footprint_bytes, resident_size_bytes) = platform_memory().unwrap_or((0, 0));
    MemorySample {
        phys_footprint_bytes: (phys_footprint_bytes != 0).then_some(phys_footprint_bytes),
        resident_size_bytes: (resident_size_bytes != 0).then_some(resident_size_bytes),
        rss_kb: process_rss_kb(),
    }
}

/// Fast, non-blocking macOS `phys_footprint` query using `task_info` without
/// spawning `/bin/ps`. Returns `None` on non-macOS hosts.
#[must_use]
pub fn sample_phys_footprint_bytes() -> Option<u64> {
    platform_memory()
        .map(|(phys, _)| phys)
        .filter(|&bytes| bytes != 0)
}

#[must_use]
pub fn measure_render<F, T>(render: F) -> (T, RenderMetrics)
where
    F: FnOnce() -> T,
{
    let started = Instant::now();
    let output = render();
    (
        output,
        RenderMetrics {
            elapsed: started.elapsed(),
            memory: sample_memory(),
        },
    )
}

#[cfg(target_os = "macos")]
fn platform_memory() -> Option<(u64, u64)> {
    use mach2::kern_return::KERN_SUCCESS;
    use mach2::task;
    use mach2::task_info::{TASK_VM_INFO, task_vm_info};
    use mach2::traps::mach_task_self;
    use mach2::vm_types::natural_t;
    use std::mem::size_of;
    use std::ptr::{addr_of, read_unaligned};

    let mut info = task_vm_info::default();
    let mut count = (size_of::<task_vm_info>() / size_of::<natural_t>()) as u32;
    // mach2 exposes the C task_info call and requires a raw output buffer.
    let result = unsafe {
        task::task_info(
            mach_task_self(),
            TASK_VM_INFO,
            (&mut info as *mut task_vm_info).cast(),
            &mut count,
        )
    };
    if result != KERN_SUCCESS {
        return None;
    }
    let phys_footprint = unsafe { read_unaligned(addr_of!(info.phys_footprint)) };
    let resident_size = unsafe { read_unaligned(addr_of!(info.resident_size)) };
    Some((phys_footprint, resident_size))
}

#[cfg(not(target_os = "macos"))]
fn platform_memory() -> Option<(u64, u64)> {
    None
}

fn process_rss_kb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
        Some(pages.saturating_mul(4096) / 1024)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let output = std::process::Command::new("/bin/ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        String::from_utf8(output.stdout).ok()?.trim().parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn sample_has_a_process_rss_on_supported_hosts() {
        let sample = sample_memory();
        assert!(sample.rss_kb.is_some());
    }

    #[test]
    fn render_metrics_wraps_output_and_elapsed_time() {
        let (value, metrics) = measure_render(|| 42);
        assert_eq!(value, 42);
        assert!(metrics.elapsed >= Duration::ZERO);
    }
}
