#!/usr/bin/env python3
"""Sparkflow starter plugin: Git Quick Status (Alfred Script Filter v2).

Cross-platform, zero-external-dependency Python 3 implementation compatible with
`python3 -I -B -S`, macOS Seatbelt read-only sandbox, Linux RLIMIT_FSIZE=0, and
Windows Low-Integrity (`S-1-16-4096`) read-only sandbox.
"""

import json
import os
import stat
import sys
import zlib


def emit_json(payload) -> None:
    sys.stdout.buffer.write(
        (json.dumps(payload, ensure_ascii=False) + "\n").encode(
            "utf-8", errors="replace"
        )
    )
    sys.stdout.buffer.flush()


def emit_error(title: str, subtitle: str) -> None:
    payload = {
        "items": [
            {
                "uid": "starter.git-status.error",
                "title": title,
                "subtitle": subtitle,
                "valid": False,
                "autocomplete": ".",
                "text": {"copy": subtitle, "largetype": title},
            }
        ],
        "variables": {"plugin": "starter.git-status", "error": "true"},
    }
    emit_json(payload)
    sys.exit(0)


def resolve_git_binary():
    # Prefer direct native binaries before wrapper shims (e.g. Git for Windows
    # `cmd\git.exe` spawns `mingw64\bin\git.exe`, doubling process startup cost
    # inside the 120ms warm-plugin latency budget).
    candidates = (
        "/Library/Developer/CommandLineTools/usr/bin/git",
        r"C:\Program Files\Git\mingw64\bin\git.exe",
        r"C:\Program Files\Git\mingw32\bin\git.exe",
        r"C:\Program Files (x86)\Git\mingw32\bin\git.exe",
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Program Files (x86)\Git\cmd\git.exe",
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
        "/usr/bin/git",
    )
    for cand in candidates:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    import shutil

    return shutil.which("git")


def _find_git_dirs(target_dir):
    cur = os.path.abspath(target_dir)
    while True:
        dotgit = os.path.join(cur, ".git")
        if os.path.isdir(dotgit):
            return dotgit, dotgit
        if os.path.isfile(dotgit):
            try:
                with open(dotgit, "r", encoding="utf-8", errors="replace") as fh:
                    first = fh.readline().strip()
                if first.startswith("gitdir:"):
                    raw_gd = first[len("gitdir:") :].strip()
                    gd = raw_gd if os.path.isabs(raw_gd) else os.path.normpath(os.path.join(cur, raw_gd))
                    cd = gd
                    cd_file = os.path.join(gd, "commondir")
                    if os.path.isfile(cd_file):
                        with open(cd_file, "r", encoding="utf-8", errors="replace") as cfh:
                            raw_cd = cfh.readline().strip()
                        if raw_cd:
                            cd = raw_cd if os.path.isabs(raw_cd) else os.path.normpath(os.path.join(gd, raw_cd))
                    return gd, cd
            except OSError:
                return None, None
        parent = os.path.dirname(cur)
        if parent == cur:
            return None, None
        cur = parent


def _is_hex_oid(value):
    return len(value) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in value)


def _is_safe_ref_name(ref_name):
    if not ref_name or not ref_name.startswith("refs/"):
        return False
    if ".." in ref_name or "\\" in ref_name or ":" in ref_name or "\x00" in ref_name:
        return False
    parts = ref_name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _decompress_loose_object(obj_path, max_compressed=65536, max_uncompressed=262144):
    try:
        st = os.lstat(obj_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_compressed:
            return None
        with open(obj_path, "rb") as fh:
            compressed = fh.read(max_compressed + 1)
        if len(compressed) > max_compressed:
            return None
        dobj = zlib.decompressobj()
        raw = dobj.decompress(compressed, max_uncompressed)
        if dobj.unconsumed_tail:
            return None
        tail = dobj.flush()
        if not dobj.eof or len(raw) + len(tail) > max_uncompressed:
            return None
        return raw + tail
    except (OSError, zlib.error):
        return None


def _read_ref_oid(gitdir, commondir, ref_name):
    if not _is_safe_ref_name(ref_name):
        return ""
    for base in (gitdir, commondir):
        ref_path = os.path.join(base, *ref_name.split("/"))
        try:
            st = os.lstat(ref_path)
            if stat.S_ISREG(st.st_mode):
                with open(ref_path, "r", encoding="utf-8", errors="replace") as fh:
                    val = fh.readline(256).strip()
                if _is_hex_oid(val):
                    return val.lower()
        except OSError:
            pass
    for base in (commondir, gitdir):
        packed = os.path.join(base, "packed-refs")
        try:
            st = os.lstat(packed)
            if stat.S_ISREG(st.st_mode) and st.st_size <= 1_048_576:
                with open(packed, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if not line or line.startswith(("#", "^")):
                            continue
                        parts = line.strip().split(" ", 1)
                        if len(parts) == 2 and parts[1] == ref_name and _is_hex_oid(parts[0]):
                            return parts[0].lower()
        except OSError:
            pass
    return ""


def try_read_head_commit_fast(target_dir):
    """Read HEAD loose commit metadata in pure Python (<1ms) to avoid a second git spawn."""
    gitdir, commondir = _find_git_dirs(target_dir)
    if not gitdir:
        return None
    head_path = os.path.join(gitdir, "HEAD")
    try:
        st = os.lstat(head_path)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(head_path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.readline(512).strip()
    except OSError:
        return None
    if head.startswith("ref: "):
        ref_name = head[5:].strip()
        if not _is_safe_ref_name(ref_name):
            return None
        oid = _read_ref_oid(gitdir, commondir, ref_name)
    elif _is_hex_oid(head):
        oid = head.lower()
    else:
        return None
    if not oid:
        return None
    for base in (commondir, gitdir):
        obj_path = os.path.join(base, "objects", oid[:2], oid[2:])
        raw = _decompress_loose_object(obj_path)
        if raw is None:
            continue
        if not raw.startswith(b"commit "):
            return None
        nul = raw.find(b"\x00")
        if nul < 0:
            return None
        body = raw[nul + 1 :].decode("utf-8", errors="replace")
        sep = body.find("\n\n")
        hdr_part = body[:sep] if sep >= 0 else body
        tree_oid = ""
        for hline in hdr_part.splitlines():
            if hline.startswith("tree "):
                cand = hline[5:].strip().lower()
                if len(cand) == 40 and _is_hex_oid(cand):
                    tree_oid = cand
                break
        msg = body[sep + 2 :] if sep >= 0 else ""
        subject_lines = []
        for line in msg.splitlines():
            stripped = line.strip()
            if not stripped:
                if subject_lines:
                    break
                continue
            subject_lines.append(stripped)
        subject = " ".join(subject_lines)
        return (oid[:7], oid, subject, tree_oid, gitdir, commondir, head)
    return None


def _read_loose_flat_tree(commondir, tree_oid):
    """Parse a loose root Git tree object when it contains only regular files (<= 64)."""
    if len(tree_oid) != 40:
        return None
    obj_path = os.path.join(commondir, "objects", tree_oid[:2], tree_oid[2:])
    raw = _decompress_loose_object(obj_path)
    if raw is None:
        return None
    if not raw.startswith(b"tree "):
        return None
    nul = raw.find(b"\x00")
    if nul < 0:
        return None
    pos = nul + 1
    end = len(raw)
    entries = {}
    while pos < end:
        sp = raw.find(b" ", pos)
        if sp < 0:
            return None
        mode = raw[pos:sp]
        if mode == b"100644":
            mode_int = 0o100644
        elif mode == b"100755":
            mode_int = 0o100755
        else:
            return None
        name_end = raw.find(b"\x00", sp + 1)
        if name_end < 0 or name_end + 21 > end:
            return None
        name = raw[sp + 1 : name_end].decode("utf-8", errors="surrogateescape")
        oid_bytes = raw[name_end + 1 : name_end + 21]
        entries[name] = (mode_int, oid_bytes)
        if len(entries) > 64:
            return None
        pos = name_end + 21
    return entries


def _read_flat_index_v23(gitdir):
    """Parse a small flat Git index (v2/v3, <= 64 entries, no conflicts, CE_VALID, or subdirs)."""
    idx_path = os.path.join(gitdir, "index")
    try:
        st = os.lstat(idx_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 262144:
            return None
        with open(idx_path, "rb") as fh:
            data = fh.read(262145)
    except OSError:
        return None
    if len(data) < 12 or len(data) > 262144 or data[:4] != b"DIRC":
        return None
    import struct

    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3) or count > 64:
        return None
    pos = 12
    entries = {}
    for _ in range(count):
        if pos + 62 > len(data):
            return None
        mode = struct.unpack(">I", data[pos + 24 : pos + 28])[0]
        if mode not in (0o100644, 0o100755):
            return None
        oid_bytes = data[pos + 40 : pos + 60]
        flags = struct.unpack(">H", data[pos + 60 : pos + 62])[0]
        # Reject CE_VALID (assume-unchanged, 0x8000), CE_EXTENDED (0x4000), and merge stages (0x3000).
        if (flags & 0xF000) != 0:
            return None
        name_start = pos + 62
        name_end = data.find(b"\x00", name_start)
        if name_end < 0:
            return None
        name = data[name_start:name_end].decode("utf-8", errors="surrogateescape")
        if "/" in name or "\\" in name:
            return None
        entries[name] = (mode, oid_bytes)
        entry_len = (name_end - pos) + 1
        pos += (entry_len + 7) & ~7
    return entries


def try_read_fast_git_status(target_dir, fast_commit):
    """Compute exact Git status in pure Python (<1ms) for small flat local repos.

    Falls back to `git status --porcelain=v1 -b` whenever the repository has
    subdirectories, ignore rules, `.gitattributes`, `.DS_Store`, submodules,
    tracking remotes, CRLF conversion, special files (FIFO/device/symlink),
    assume-unchanged (`CE_VALID`), packed trees, index v4, or > 64 entries.
    """
    if fast_commit is None:
        return None
    _, _, _, tree_oid, gitdir, commondir, head = fast_commit
    if gitdir != commondir or not tree_oid:
        return None
    if os.path.dirname(gitdir) != os.path.abspath(target_dir):
        return None
    if not head.startswith("ref: refs/heads/"):
        return None
    ref_name = head[5:].strip()
    if not _is_safe_ref_name(ref_name):
        return None
    branch = ref_name[len("refs/heads/") :]
    if not branch:
        return None
    for fallback_file in (".gitignore", ".gitmodules", ".gitattributes", ".DS_Store"):
        if os.path.lexists(os.path.join(target_dir, fallback_file)):
            return None
    exclude_path = os.path.join(gitdir, "info", "exclude")
    if os.path.isfile(exclude_path):
        try:
            with open(exclude_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        return None
        except OSError:
            return None
    filemode_enabled = os.name != "nt"
    cfg_path = os.path.join(gitdir, "config")
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8", errors="replace") as fh:
                cfg_text = fh.read(65536)
            if f'[branch "{branch}"]' in cfg_text:
                return None
            for cfg_line in cfg_text.splitlines():
                stripped = cfg_line.strip().lower()
                if stripped.startswith("filemode") and "=" in stripped:
                    val = stripped.split("=", 1)[1].strip()
                    if val in ("false", "0", "no", "off"):
                        filemode_enabled = False
                elif stripped.startswith(("excludesfile", "attributesfile", "autocrlf")):
                    return None
        except OSError:
            return None

    head_tree = _read_loose_flat_tree(commondir, tree_oid)
    if head_tree is None:
        return None
    index_entries = _read_flat_index_v23(gitdir)
    if index_entries is None:
        return None

    work_files = {}
    try:
        with os.scandir(target_dir) as it:
            for entry in it:
                if entry.name == ".git":
                    continue
                if entry.name in (".gitignore", ".gitmodules", ".gitattributes", ".DS_Store"):
                    return None
                st = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    return None
                work_files[entry.name] = entry.path
                if len(work_files) > 64:
                    return None
    except OSError:
        return None

    import hashlib

    changed_total = 0
    staged = 0
    unstaged = 0
    untracked = 0
    for name in set(head_tree) | set(index_entries) | set(work_files):
        in_head = name in head_tree
        in_index = name in index_entries
        in_work = name in work_files
        if not in_head and not in_index:
            untracked += 1
            changed_total += 1
            continue
        is_staged = head_tree.get(name) != index_entries.get(name)
        is_unstaged = False
        if in_index:
            idx_mode, idx_oid = index_entries[name]
            if not in_work:
                is_unstaged = True
            else:
                try:
                    st = os.lstat(work_files[name])
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 1_048_576:
                        return None
                    if filemode_enabled:
                        work_mode = 0o100755 if (st.st_mode & stat.S_IXUSR) else 0o100644
                        if work_mode != idx_mode:
                            is_unstaged = True
                    with open(work_files[name], "rb") as fh:
                        content = fh.read(1_048_577)
                    if len(content) > 1_048_576:
                        return None
                except OSError:
                    return None
                blob_sha = hashlib.sha1(
                    f"blob {len(content)}\0".encode("ascii") + content
                ).digest()
                if blob_sha != idx_oid:
                    if b"\r\n" in content:
                        # Delegate CRLF / core.autocrlf comparisons to real git.
                        return None
                    is_unstaged = True
        if is_staged:
            staged += 1
        if is_unstaged:
            unstaged += 1
        if is_staged or is_unstaged:
            changed_total += 1

    return (branch, "local branch", changed_total, staged, unstaged, untracked)


def run_git_queries(git_bin, target_dir, need_log):
    import subprocess
    git_env = dict(os.environ)
    git_env["GIT_CONFIG_NOSYSTEM"] = "1"
    git_env["GIT_ATTR_NOSYSTEM"] = "1"
    base_cmd = [
        git_bin,
        "-C",
        target_dir,
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.preloadindex=false",
    ]

    win_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    if not need_log:
        try:
            proc = subprocess.run(
                [*base_cmd, "-c", "status.renames=false", "status", "--porcelain=v1", "-b"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=git_env,
                creationflags=win_flags,
            )
            status_out = proc.stdout.decode("utf-8", errors="replace") if proc.returncode == 0 else ""
            return status_out, ""
        except OSError:
            return "", ""

    def start(args):
        try:
            return subprocess.Popen(
                [*base_cmd, *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=git_env,
                creationflags=win_flags,
            )
        except OSError:
            return None

    def finish(proc):
        if proc is None:
            return ""
        try:
            out, _ = proc.communicate()
            return out.decode("utf-8", errors="replace") if proc.returncode == 0 else ""
        except OSError:
            return ""

    p_status = start(["-c", "status.renames=false", "status", "--porcelain=v1", "-b"])
    p_log = start(["log", "-1", "--format=%h\t%H\t%s"])
    return finish(p_status), finish(p_log)


def main() -> None:
    # When invoked via Sparkflow Enter/action execution (SPARKFLOW_GRANT_ID set),
    # return the authorized selected Git argument directly without re-scanning.
    if os.environ.get("SPARKFLOW_GRANT_ID"):
        arg = sys.argv[1] if len(sys.argv) > 1 else ""
        sys.stdout.buffer.write((arg + "\n").encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()
        return

    query = (sys.argv[1] if len(sys.argv) > 1 else "").strip()
    target_dir = "."
    if query:
        if query == "~":
            target_dir = os.environ.get("HOME") or os.environ.get("USERPROFILE") or "."
        elif query.startswith("~/"):
            home = os.environ.get("HOME") or os.environ.get("USERPROFILE") or ""
            target_dir = os.path.join(home, query[2:]) if home else "."
        elif os.path.isdir(query):
            target_dir = query
        elif (
            query.startswith(("/", "./", "../", "\\"))
            or (len(query) >= 3 and query[1] == ":" and query[2] in ("/", "\\"))
        ):
            emit_error("Directory not found", f"Path does not exist: {query}")
        else:
            target_dir = "."

    if not os.path.isdir(target_dir):
        emit_error("Directory not found", f"Path does not exist: {target_dir}")

    fast_commit = try_read_head_commit_fast(target_dir)
    fast_status = try_read_fast_git_status(target_dir, fast_commit)

    branch = ""
    tracking = ""
    changed_total = 0
    staged = 0
    unstaged = 0
    untracked = 0
    log_out = ""

    if fast_status is not None:
        branch, tracking, changed_total, staged, unstaged, untracked = fast_status
    else:
        git_bin = resolve_git_binary()
        if not git_bin:
            emit_error("Git not found", "Install git or ensure it is available on PATH")
        status_out, log_out = run_git_queries(git_bin, target_dir, need_log=fast_commit is None)
        for raw_line in status_out.splitlines():
            line = raw_line.rstrip("\r")
            if not line:
                continue
            if line.startswith("## "):
                hdr = line[3:]
                if hdr.startswith("No commits yet on "):
                    branch = hdr[len("No commits yet on ") :]
                    tracking = "unborn branch"
                elif hdr.startswith("Initial commit on "):
                    branch = hdr[len("Initial commit on ") :]
                    tracking = "unborn branch"
                elif hdr == "HEAD (no branch)":
                    branch = "HEAD (detached)"
                    tracking = "detached HEAD"
                elif "..." in hdr:
                    b, rest = hdr.split("...", 1)
                    branch = b
                    tracking = f"tracking {rest}"
                else:
                    branch = hdr
                    tracking = "local branch"
            elif line.startswith("?? "):
                changed_total += 1
                untracked += 1
            elif len(line) >= 2:
                changed_total += 1
                x, y = line[0], line[1]
                if x not in (" ", "?"):
                    staged += 1
                if y not in (" ", "?"):
                    unstaged += 1

    if not branch:
        emit_error(
            "Not a Git repository",
            "Pass a repository path or run inside a Git working tree",
        )

    commit_hash = ""
    commit_full_hash = ""
    commit_subject = ""
    if fast_commit is not None:
        commit_hash, commit_full_hash, commit_subject = fast_commit[:3]
    else:
        first_log = log_out.splitlines()[0].rstrip("\r") if log_out.strip() else ""
        if first_log:
            parts = first_log.split("\t", 2)
            if len(parts) == 3:
                commit_hash, commit_full_hash, commit_subject = parts

    if changed_total == 0:
        changes_title = "Working tree clean"
        changes_sub = "0 staged · 0 modified · 0 untracked"
        changes_arg = "clean"
    elif changed_total == 1:
        changes_title = "1 changed file"
        changes_sub = f"{staged} staged · {unstaged} modified · {untracked} untracked"
        changes_arg = f"{changes_title} ({changes_sub})"
    else:
        changes_title = f"{changed_total} changed files"
        changes_sub = f"{staged} staged · {unstaged} modified · {untracked} untracked"
        changes_arg = f"{changes_title} ({changes_sub})"
    changes_compact = f"staged={staged} modified={unstaged} untracked={untracked}"

    if commit_hash:
        commit_title = f"{commit_hash} {commit_subject}"
        commit_sub = "Latest commit · Enter short SHA · ⌘ full SHA · ⌥ branch"
        commit_arg = commit_hash
        commit_auto = commit_hash
        commit_valid = True
        commit_large = f"{commit_full_hash} — {commit_subject}"
    else:
        commit_title = "No commits yet"
        commit_sub = f"Repository has no commits on {branch}"
        commit_arg = ""
        commit_auto = target_dir
        commit_valid = False
        commit_large = f"No commits yet on {branch}"

    payload = {
        "items": [
            {
                "uid": "starter.git-status.branch",
                "title": f"Branch: {branch}",
                "subtitle": f"{tracking} · Enter copy branch · ⌘ git checkout · ⌥ branch + tracking",
                "arg": branch,
                "autocomplete": branch,
                "valid": True,
                "text": {
                    "copy": branch,
                    "largetype": f"Branch: {branch} ({tracking})",
                },
                "mods": {
                    "cmd": {
                        "subtitle": "⌘Enter: copy git checkout command",
                        "arg": f"git checkout {branch}",
                        "valid": True,
                    },
                    "alt": {
                        "subtitle": "⌥Enter: copy branch + tracking status",
                        "arg": f"{branch} ({tracking})",
                        "valid": True,
                    },
                    "ctrl": {
                        "subtitle": "⌃Enter: copy repository path",
                        "arg": target_dir,
                        "valid": True,
                    },
                },
            },
            {
                "uid": "starter.git-status.changes",
                "title": changes_title,
                "subtitle": f"{changes_sub} · Enter summary · ⌘ compact counts · ⌥ branch",
                "arg": changes_arg,
                "autocomplete": target_dir,
                "valid": True,
                "text": {
                    "copy": changes_arg,
                    "largetype": f"{changes_title} — {changes_sub}",
                },
                "mods": {
                    "cmd": {
                        "subtitle": "⌘Enter: copy compact status counts",
                        "arg": changes_compact,
                        "valid": True,
                    },
                    "alt": {
                        "subtitle": "⌥Enter: copy branch name",
                        "arg": branch,
                        "valid": True,
                    },
                    "ctrl": {
                        "subtitle": "⌃Enter: copy git status command",
                        "arg": "git status --short --branch",
                        "valid": True,
                    },
                },
            },
            {
                "uid": "starter.git-status.commit",
                "title": commit_title,
                "subtitle": commit_sub,
                "arg": commit_arg,
                "autocomplete": commit_auto,
                "valid": commit_valid,
                "text": {
                    "copy": commit_arg,
                    "largetype": commit_large,
                },
                "mods": {
                    "cmd": {
                        "subtitle": "⌘Enter: copy full commit SHA",
                        "arg": commit_full_hash,
                        "valid": commit_valid,
                    },
                    "alt": {
                        "subtitle": "⌥Enter: copy branch name",
                        "arg": branch,
                        "valid": True,
                    },
                    "ctrl": {
                        "subtitle": "⌃Enter: copy commit subject",
                        "arg": commit_subject,
                        "valid": commit_valid,
                    },
                },
            },
        ],
        "variables": {
            "plugin": "starter.git-status",
            "branch": branch,
            "target": target_dir,
        },
    }
    emit_json(payload)


if __name__ == "__main__":
    main()
