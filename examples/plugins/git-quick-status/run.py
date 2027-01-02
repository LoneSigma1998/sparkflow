#!/usr/bin/env python3
"""Sparkflow starter plugin: Git Quick Status (Alfred Script Filter v2).

Cross-platform, zero-external-dependency Python 3 implementation compatible with
`python3 -I -B -S`, macOS Seatbelt read-only sandbox, Linux RLIMIT_FSIZE=0, and
Windows Low-Integrity (`S-1-16-4096`) read-only sandbox.
"""

import json
import os
import shutil
import subprocess
import sys


def emit_json(payload) -> None:
    sys.stdout.buffer.write(
        (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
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
    candidates = (
        "/Library/Developer/CommandLineTools/usr/bin/git",
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Program Files (x86)\Git\cmd\git.exe",
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
        "/usr/bin/git",
    )
    for cand in candidates:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("git")


def run_git_parallel(git_bin, target_dir):
    def start(args):
        try:
            return subprocess.Popen(
                [git_bin, "-C", target_dir, "--no-optional-locks", *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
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

    p_status = start(["status", "--porcelain=v1", "-b"])
    p_log = start(["log", "-1", "--format=%h\t%H\t%s"])
    return finish(p_status), finish(p_log)


def main() -> None:
    # When invoked via Sparkflow Enter/action execution (SPARKFLOW_GRANT_ID set),
    # return the authorized selected Git argument directly without re-scanning.
    if os.environ.get("SPARKFLOW_GRANT_ID"):
        arg = sys.argv[1] if len(sys.argv) > 1 else ""
        sys.stdout.write(arg + "\n")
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

    git_bin = resolve_git_binary()
    if not git_bin:
        emit_error("Git not found", "Install git or ensure it is available on PATH")

    status_out, log_out = run_git_parallel(git_bin, target_dir)

    branch = ""
    tracking = ""
    changed_total = 0
    staged = 0
    unstaged = 0
    untracked = 0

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
