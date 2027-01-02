//! Linux kernel read-only query sandbox (Landlock LSM + Seccomp-BPF).
//!
//! Invoked inside `CommandExt::pre_exec` AFTER `PR_SET_NO_NEW_PRIVS` and
//! `RLIMIT_FSIZE = 0`. Every function reachable from `apply_read_only_sandbox`
//! is strictly async-signal-safe: zero heap allocations, zero locks, stack
//! buffers + raw `libc` syscalls only.
//!
//! Defense-in-depth layers:
//! 1. **Landlock (ABI 1..=4+)**: denies all filesystem mutations (writes,
//!    unlinks, mkdir, rename, symlink, truncate on ABI >= 3) everywhere except
//!    `/dev/null`, and denies TCP bind/connect on ABI >= 4.
//! 2. **Seccomp-BPF (`x86_64` and `aarch64`)**: returns `EACCES` for outbound
//!    and inbound socket syscalls (`connect`, `bind`, `listen`, `sendto`,
//!    `sendmsg`, `sendmmsg`) covering TCP/UDP/UDS, plus filesystem-mutating
//!    syscalls (`truncate`, `ftruncate`, `unlink*`, `rmdir`, `mkdir*`,
//!    `rename*`, `chmod`, `fchmod*`, `link*`, `symlink*`, `mknod*`, `creat`)
//!    so mutations and `chmod` remain blocked even when Landlock ABI < 3 or
//!    Landlock is unavailable (`ENOSYS`/`EOPNOTSUPP`).

#![cfg(any(target_os = "linux", test))]

// Landlock UAPI constants (`include/uapi/linux/landlock.h`).
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const LANDLOCK_ABI1_FS_HANDLED: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LandlockRulesetAttr {
    pub(crate) handled_access_fs: u64,
    pub(crate) handled_access_net: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub(crate) struct LandlockPathBeneathAttr {
    pub(crate) allowed_access: u64,
    pub(crate) parent_fd: i32,
}

/// Computes the ABI-matched Landlock ruleset attributes, ruleset struct byte
/// size, `/` read-only access mask, and `/dev/null` write access mask.
pub(crate) const fn landlock_ruleset_spec(abi: i64) -> (LandlockRulesetAttr, usize, u64, u64) {
    let mut handled_fs = LANDLOCK_ABI1_FS_HANDLED;
    if abi >= 2 {
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    let (handled_net, attr_size) = if abi >= 4 {
        (
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
            std::mem::size_of::<LandlockRulesetAttr>(),
        )
    } else {
        (0, std::mem::size_of::<u64>())
    };
    let root_allowed =
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
    let mut dev_null_allowed = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
    if abi >= 3 {
        dev_null_allowed |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    (
        LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        },
        attr_size,
        root_allowed,
        dev_null_allowed,
    )
}

// Seccomp-BPF UAPI constants (`include/uapi/linux/filter.h`, `seccomp.h`, `audit.h`).
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_JMP_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const LINUX_EACCES: u32 = 13;
const SECCOMP_RET_EACCES: u32 = SECCOMP_RET_ERRNO | LINUX_EACCES;

#[allow(dead_code)]
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
#[allow(dead_code)]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
#[allow(dead_code)]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const MAX_BPF_INSNS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SockFilter {
    pub(crate) code: u16,
    pub(crate) jt: u8,
    pub(crate) jf: u8,
    pub(crate) k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Denied syscalls on Linux `x86_64`: all outbound/inbound socket mutation
/// syscalls + filesystem-mutating syscalls (including `chmod`/`fchmod*` which
/// Landlock does not govern, and `truncate`/`unlink*`/`mkdir*`/`rename*` for
/// Landlock ABI < 3 or kernels without Landlock).
#[allow(dead_code)]
const DENIED_SYSCALLS_X86_64: &[u32] = &[
    // Network (TCP, UDP, UDS)
    42,  // connect
    44,  // sendto
    46,  // sendmsg
    49,  // bind
    50,  // listen
    307, // sendmmsg
    // Filesystem mutations
    76,  // truncate
    77,  // ftruncate
    82,  // rename
    83,  // mkdir
    84,  // rmdir
    85,  // creat
    86,  // link
    87,  // unlink
    88,  // symlink
    90,  // chmod
    91,  // fchmod
    133, // mknod
    258, // mkdirat
    259, // mknodat
    263, // unlinkat
    264, // renameat
    265, // linkat
    266, // symlinkat
    268, // fchmodat
    316, // renameat2
    452, // fchmodat2
    // io_uring (bypasses syscall-level network/filesystem filtering)
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
];

/// Denied syscalls on Linux `aarch64` (asm-generic syscall numbering).
#[allow(dead_code)]
const DENIED_SYSCALLS_AARCH64: &[u32] = &[
    // Network (TCP, UDP, UDS)
    200, // bind
    201, // listen
    203, // connect
    206, // sendto
    211, // sendmsg
    269, // sendmmsg
    // Filesystem mutations
    33,  // mknodat
    34,  // mkdirat
    35,  // unlinkat
    36,  // symlinkat
    37,  // linkat
    38,  // renameat
    45,  // truncate
    46,  // ftruncate
    52,  // fchmod
    53,  // fchmodat
    276, // renameat2
    452, // fchmodat2
    // io_uring (bypasses syscall-level network/filesystem filtering)
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
];

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = {
    assert!(libc::SYS_connect == 42);
    assert!(libc::SYS_sendto == 44);
    assert!(libc::SYS_sendmsg == 46);
    assert!(libc::SYS_bind == 49);
    assert!(libc::SYS_listen == 50);
    assert!(libc::SYS_sendmmsg == 307);
    assert!(libc::SYS_truncate == 76);
    assert!(libc::SYS_ftruncate == 77);
    assert!(libc::SYS_rename == 82);
    assert!(libc::SYS_mkdir == 83);
    assert!(libc::SYS_rmdir == 84);
    assert!(libc::SYS_creat == 85);
    assert!(libc::SYS_link == 86);
    assert!(libc::SYS_unlink == 87);
    assert!(libc::SYS_symlink == 88);
    assert!(libc::SYS_chmod == 90);
    assert!(libc::SYS_fchmod == 91);
    assert!(libc::SYS_mknod == 133);
    assert!(libc::SYS_mkdirat == 258);
    assert!(libc::SYS_mknodat == 259);
    assert!(libc::SYS_unlinkat == 263);
    assert!(libc::SYS_renameat == 264);
    assert!(libc::SYS_linkat == 265);
    assert!(libc::SYS_symlinkat == 266);
    assert!(libc::SYS_fchmodat == 268);
    assert!(libc::SYS_renameat2 == 316);
};

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const _: () = {
    assert!(libc::SYS_bind == 200);
    assert!(libc::SYS_listen == 201);
    assert!(libc::SYS_connect == 203);
    assert!(libc::SYS_sendto == 206);
    assert!(libc::SYS_sendmsg == 211);
    assert!(libc::SYS_sendmmsg == 269);
    assert!(libc::SYS_mknodat == 33);
    assert!(libc::SYS_mkdirat == 34);
    assert!(libc::SYS_unlinkat == 35);
    assert!(libc::SYS_symlinkat == 36);
    assert!(libc::SYS_linkat == 37);
    assert!(libc::SYS_renameat == 38);
    assert!(libc::SYS_truncate == 45);
    assert!(libc::SYS_ftruncate == 46);
    assert!(libc::SYS_fchmod == 52);
    assert!(libc::SYS_fchmodat == 53);
    assert!(libc::SYS_renameat2 == 276);
};

/// Builds a stack-only Seccomp-BPF filter program (zero heap allocation).
pub(crate) const fn build_seccomp_filter(
    audit_arch: u32,
    reject_x32: bool,
    denied_syscalls: &[u32],
) -> ([SockFilter; MAX_BPF_INSNS], u16) {
    let mut prog = [bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS); MAX_BPF_INSNS];
    let n = denied_syscalls.len();
    let mut len = 0usize;

    // 1. Verify architecture matches native 64-bit ABI (blocks 32-bit compat bypass).
    prog[len] = bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH_OFFSET);
    len += 1;
    prog[len] = bpf_jump(BPF_JMP_JEQ_K, audit_arch, 1, 0);
    len += 1;
    prog[len] = bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS);
    len += 1;

    // 2. Load syscall number.
    prog[len] = bpf_stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET);
    len += 1;

    // 3. On x86_64, reject x32 ABI syscalls (bit 30 set) so nr table cannot be bypassed.
    if reject_x32 {
        prog[len] = bpf_jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, (n + 1) as u8, 0);
        len += 1;
    }

    // 4. Jump to DENY (located 1 instruction past ALLOW) if syscall is in deny list.
    let mut i = 0;
    while i < n {
        prog[len] = bpf_jump(BPF_JMP_JEQ_K, denied_syscalls[i], (n - i) as u8, 0);
        len += 1;
        i += 1;
    }

    // 5. Default ALLOW, followed by DENY (`EACCES`).
    prog[len] = bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW);
    len += 1;
    prog[len] = bpf_stmt(BPF_RET_K, SECCOMP_RET_EACCES);
    len += 1;

    (prog, len as u16)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::io;

    const ROOT_PATH: &[u8] = b"/\0";
    const DEV_NULL_PATH: &[u8] = b"/dev/null\0";

    /// Async-signal-safe: applies Landlock (if supported by kernel) and
    /// Seccomp-BPF read-only + no-network restrictions inside `pre_exec`.
    ///
    /// Caller MUST have already called `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
    pub(crate) fn apply_read_only_sandbox() -> io::Result<()> {
        let landlock_abi = apply_landlock_read_only()?;
        apply_seccomp_read_only(landlock_abi)
    }

    fn apply_landlock_read_only() -> io::Result<i64> {
        // SAFETY: async-signal-safe raw syscall probing kernel Landlock ABI version.
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        } as i64;
        if abi < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
            ) {
                return Ok(0);
            }
            return Err(err);
        }
        if abi == 0 {
            return Ok(0);
        }

        let (attr, attr_size, root_allowed, dev_null_allowed) = landlock_ruleset_spec(abi);
        // SAFETY: `attr` is stack-allocated and valid for `attr_size` bytes.
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0u32,
            )
        } as i32;
        if ruleset_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        if let Err(err) = add_path_beneath_rule(ruleset_fd, ROOT_PATH, root_allowed, false) {
            unsafe {
                libc::close(ruleset_fd);
            }
            return Err(err);
        }
        if let Err(err) = add_path_beneath_rule(ruleset_fd, DEV_NULL_PATH, dev_null_allowed, true) {
            unsafe {
                libc::close(ruleset_fd);
            }
            return Err(err);
        }

        // SAFETY: `PR_SET_NO_NEW_PRIVS` was set before invoking `apply_read_only_sandbox`.
        let restricted = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
        let restrict_err = (restricted != 0).then(io::Error::last_os_error);
        unsafe {
            libc::close(ruleset_fd);
        }
        if let Some(err) = restrict_err {
            return Err(err);
        }
        Ok(abi)
    }

    fn add_path_beneath_rule(
        ruleset_fd: i32,
        path_nul: &[u8],
        allowed_access: u64,
        allow_missing: bool,
    ) -> io::Result<()> {
        // SAFETY: `path_nul` is a static NUL-terminated C string; `open` is async-signal-safe.
        let path_fd = unsafe {
            libc::open(
                path_nul.as_ptr().cast::<libc::c_char>(),
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if path_fd < 0 {
            let err = io::Error::last_os_error();
            if allow_missing && err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err);
        }
        let rule = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: path_fd,
        };
        // SAFETY: `rule` is a packed `landlock_path_beneath_attr` referencing `path_fd`.
        let added = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        let add_err = (added != 0).then(io::Error::last_os_error);
        unsafe {
            libc::close(path_fd);
        }
        if let Some(err) = add_err {
            return Err(err);
        }
        Ok(())
    }

    fn apply_seccomp_read_only(landlock_abi: i64) -> io::Result<()> {
        #[cfg(target_arch = "x86_64")]
        let (prog, len) = build_seccomp_filter(AUDIT_ARCH_X86_64, true, DENIED_SYSCALLS_X86_64);
        #[cfg(target_arch = "aarch64")]
        let (prog, len) = build_seccomp_filter(AUDIT_ARCH_AARCH64, false, DENIED_SYSCALLS_AARCH64);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            if landlock_abi == 0 {
                return Err(io::Error::from_raw_os_error(libc::ENOSYS));
            }
            return Ok(());
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let _ = landlock_abi;
            let fprog = SockFprog {
                len,
                filter: prog.as_ptr(),
            };
            // SAFETY: `fprog` and `prog` live on stack for the duration of `prctl`;
            // `PR_SET_NO_NEW_PRIVS` was already set.
            let res = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &fprog as *const SockFprog,
                    0,
                    0,
                )
            };
            if res != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::apply_read_only_sandbox;

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let insn = prog[pc];
            pc += 1;
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        SECCOMP_DATA_NR_OFFSET => nr,
                        SECCOMP_DATA_ARCH_OFFSET => arch,
                        other => panic!("unexpected BPF load offset {other}"),
                    };
                }
                BPF_JMP_JEQ_K => {
                    pc += if acc == insn.k {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
                BPF_JMP_JGE_K => {
                    pc += if acc >= insn.k {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
        panic!("BPF program fell off end without RET");
    }

    #[test]
    fn landlock_struct_layouts_and_abi_masks_match_kernel_uapi() {
        assert_eq!(std::mem::size_of::<LandlockRulesetAttr>(), 16);
        assert_eq!(std::mem::size_of::<LandlockPathBeneathAttr>(), 12);

        let (attr1, sz1, root1, null1) = landlock_ruleset_spec(1);
        assert_eq!(sz1, 8);
        assert_eq!(attr1.handled_access_fs, LANDLOCK_ABI1_FS_HANDLED);
        assert_eq!(attr1.handled_access_net, 0);
        assert_eq!(root1 & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_ne!(root1 & LANDLOCK_ACCESS_FS_READ_FILE, 0);
        assert_ne!(root1 & LANDLOCK_ACCESS_FS_READ_DIR, 0);
        assert_ne!(root1 & LANDLOCK_ACCESS_FS_EXECUTE, 0);
        assert_eq!(null1 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_ne!(null1 & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);

        let (attr2, sz2, _, null2) = landlock_ruleset_spec(2);
        assert_eq!(sz2, 8);
        assert_ne!(attr2.handled_access_fs & LANDLOCK_ACCESS_FS_REFER, 0);
        assert_eq!(attr2.handled_access_fs & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_eq!(null2 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        let (attr3, sz3, _, null3) = landlock_ruleset_spec(3);
        assert_eq!(sz3, 8);
        assert_ne!(attr3.handled_access_fs & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_ne!(null3 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_eq!(attr3.handled_access_net, 0);

        let (attr4, sz4, _, null4) = landlock_ruleset_spec(4);
        assert_eq!(sz4, 16);
        assert_eq!(
            attr4.handled_access_net,
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        );
        assert_ne!(null4 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
    }

    #[test]
    fn seccomp_bpf_programs_enforce_arch_network_and_fs_mutations_on_x86_64_and_aarch64() {
        // x86_64 filter verification
        let (x86_prog, x86_len) =
            build_seccomp_filter(AUDIT_ARCH_X86_64, true, DENIED_SYSCALLS_X86_64);
        let x86_slice = &x86_prog[..x86_len as usize];
        assert_eq!(
            eval_bpf(x86_slice, 0x4000_0003, 1),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval_bpf(x86_slice, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 1),
            SECCOMP_RET_EACCES
        );
        for &nr in DENIED_SYSCALLS_X86_64 {
            assert_eq!(
                eval_bpf(x86_slice, AUDIT_ARCH_X86_64, nr),
                SECCOMP_RET_EACCES,
                "x86_64 syscall {nr} must return EACCES"
            );
        }
        for io_uring_nr in [425u32, 426, 427] {
            assert!(DENIED_SYSCALLS_X86_64.contains(&io_uring_nr));
            assert_eq!(
                eval_bpf(x86_slice, AUDIT_ARCH_X86_64, io_uring_nr),
                SECCOMP_RET_EACCES,
                "x86_64 io_uring syscall {io_uring_nr} must return EACCES"
            );
        }
        for allowed in [0u32, 1, 2, 3, 257, 231] {
            // read, write, open, close, openat, exit_group
            assert_eq!(
                eval_bpf(x86_slice, AUDIT_ARCH_X86_64, allowed),
                SECCOMP_RET_ALLOW,
                "x86_64 syscall {allowed} must be allowed"
            );
        }

        // aarch64 filter verification
        let (arm_prog, arm_len) =
            build_seccomp_filter(AUDIT_ARCH_AARCH64, false, DENIED_SYSCALLS_AARCH64);
        let arm_slice = &arm_prog[..arm_len as usize];
        assert_eq!(
            eval_bpf(arm_slice, AUDIT_ARCH_X86_64, 63),
            SECCOMP_RET_KILL_PROCESS
        );
        for &nr in DENIED_SYSCALLS_AARCH64 {
            assert_eq!(
                eval_bpf(arm_slice, AUDIT_ARCH_AARCH64, nr),
                SECCOMP_RET_EACCES,
                "aarch64 syscall {nr} must return EACCES"
            );
        }
        for io_uring_nr in [425u32, 426, 427] {
            assert!(DENIED_SYSCALLS_AARCH64.contains(&io_uring_nr));
            assert_eq!(
                eval_bpf(arm_slice, AUDIT_ARCH_AARCH64, io_uring_nr),
                SECCOMP_RET_EACCES,
                "aarch64 io_uring syscall {io_uring_nr} must return EACCES"
            );
        }
        for allowed in [56u32, 57, 63, 64, 94] {
            // openat, close, read, write, exit_group
            assert_eq!(
                eval_bpf(arm_slice, AUDIT_ARCH_AARCH64, allowed),
                SECCOMP_RET_ALLOW,
                "aarch64 syscall {allowed} must be allowed"
            );
        }
    }
}
