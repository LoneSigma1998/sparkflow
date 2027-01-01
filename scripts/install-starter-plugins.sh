#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
SOURCE_DIR="$REPO_ROOT/examples/plugins"

if [[ -n "${SPARKFLOW_DATA_DIR:-}" ]]; then
  TARGET_DIR="${SPARKFLOW_DATA_DIR%/}/plugins"
else
  TARGET_DIR="${HOME}/.local/share/sparkflow/plugins"
fi

VERIFY=0
PLUGINS=("git-quick-status" "timestamp-converter" "uuid-generator")

usage() {
  cat <<'EOF'
Usage: install-starter-plugins.sh [--target <dir>] [--verify] [--help]

Install Sparkflow starter plugins into the Sparkflow plugins directory.

Options:
  --target <dir>  Destination directory (default: $SPARKFLOW_DATA_DIR/plugins
                  or ~/.local/share/sparkflow/plugins)
  --verify        Run offline smoke checks and validate Alfred Script Filter
                  JSON output and declarative package metadata after install
  -h, --help      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: --target requires a non-empty directory argument" >&2
        exit 2
      fi
      TARGET_DIR="$2"
      shift 2
      ;;
    --target=*)
      TARGET_DIR="${1#--target=}"
      if [[ -z "$TARGET_DIR" ]]; then
        echo "error: --target requires a non-empty directory argument" >&2
        exit 2
      fi
      shift
      ;;
    --verify)
      VERIFY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! -d "$SOURCE_DIR" ]]; then
  echo "error: starter plugins source directory not found: $SOURCE_DIR" >&2
  exit 1
fi

mkdir -p "$TARGET_DIR"

for plugin in "${PLUGINS[@]}"; do
  src="$SOURCE_DIR/$plugin"
  dst="$TARGET_DIR/$plugin"
  if [[ ! -d "$src" ]]; then
    echo "error: missing starter plugin source: $src" >&2
    exit 1
  fi
  rm -rf "$dst"
  mkdir -p "$dst"
  for file in "$src"/*; do
    base="$(basename "$file")"
    [[ "$base" == ".DS_Store" ]] && continue
    if [[ -L "$file" ]]; then
      echo "error: symlinks are not allowed in starter plugin package: $file" >&2
      exit 1
    fi
    cp "$file" "$dst/$base"
  done
  if [[ -f "$dst/run.sh" ]]; then
    chmod 0755 "$dst/run.sh"
  fi
  if [[ -f "$dst/run.py" ]]; then
    chmod 0755 "$dst/run.py"
  fi
  echo "installed: $plugin -> $dst"
done

if [[ "$VERIFY" -eq 0 ]]; then
  exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required for --verify" >&2
  exit 1
fi

python3 - "$TARGET_DIR" "$REPO_ROOT" <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

target_dir = sys.argv[1]
repo_root = sys.argv[2]

ALLOWED_TOP_KEYS = {"items", "rerun", "variables", "skipknowledge", "cache"}
ALLOWED_ITEM_KEYS = {
    "uid", "title", "subtitle", "arg", "autocomplete", "valid",
    "match", "type", "icon", "mods", "text", "quicklookurl", "variables",
}
ALLOWED_TEXT_KEYS = {"copy", "largetype"}


def validate_alfred_json(raw_stdout, label, min_items=1):
    try:
        data = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{label}: invalid JSON: {exc}\nstdout={raw_stdout!r}")
    if not isinstance(data, dict):
        raise AssertionError(f"{label}: top-level JSON must be an object")
    extra_top = set(data.keys()) - ALLOWED_TOP_KEYS
    if extra_top:
        raise AssertionError(f"{label}: unknown top-level Alfred keys: {sorted(extra_top)}")
    items = data.get("items")
    if not isinstance(items, list) or len(items) < min_items:
        raise AssertionError(f"{label}: expected at least {min_items} items, got {items!r}")
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise AssertionError(f"{label}: item[{idx}] must be an object")
        extra = set(item.keys()) - ALLOWED_ITEM_KEYS
        if extra:
            raise AssertionError(f"{label}: item[{idx}] has unknown Alfred keys: {sorted(extra)}")
        if not isinstance(item.get("title"), str) or not item["title"]:
            raise AssertionError(f"{label}: item[{idx}] missing non-empty string title")
        if "subtitle" in item and item["subtitle"] is not None and not isinstance(item["subtitle"], str):
            raise AssertionError(f"{label}: item[{idx}].subtitle must be string")
        if "valid" in item and item["valid"] is not None and not isinstance(item["valid"], bool):
            raise AssertionError(f"{label}: item[{idx}].valid must be bool")
        if "arg" in item and item["arg"] is not None:
            arg = item["arg"]
            if not (isinstance(arg, str) or (isinstance(arg, list) and all(isinstance(x, str) for x in arg))):
                raise AssertionError(f"{label}: item[{idx}].arg must be string or string[]")
        if "text" in item and item["text"] is not None:
            text_obj = item["text"]
            if not isinstance(text_obj, dict) or (set(text_obj.keys()) - ALLOWED_TEXT_KEYS):
                raise AssertionError(f"{label}: item[{idx}].text invalid: {text_obj!r}")
    return data


def validate_script_plugin_json(plugin_dir, expected_id, expected_keyword, expected_script):
    manifest_path = os.path.join(plugin_dir, "plugin.json")
    with open(manifest_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    required = {"id", "name", "keyword", "script", "interpreter", "timeout_ms"}
    if set(meta.keys()) != required:
        raise AssertionError(f"{manifest_path}: expected keys {sorted(required)}, got {sorted(meta.keys())}")
    assert meta["id"] == expected_id, f"unexpected id: {meta['id']}"
    assert meta["keyword"] == expected_keyword, f"unexpected keyword: {meta['keyword']}"
    assert meta["script"] == expected_script, f"unexpected script: {meta['script']}"
    assert isinstance(meta["timeout_ms"], int) and 1 <= meta["timeout_ms"] <= 120
    return meta


# 1. Verify git-quick-status
gs_dir = os.path.join(target_dir, "git-quick-status")
gs_meta = validate_script_plugin_json(gs_dir, "starter.git-status", "gs", "run.sh")
gs_script = os.path.join(gs_dir, gs_meta["script"])
assert os.access(gs_script, os.X_OK), f"{gs_script} must be executable"

git_target = repo_root if os.path.exists(os.path.join(repo_root, ".git")) else None
temp_git_dir = None
try:
    if git_target is None:
        temp_git_dir = tempfile.mkdtemp(prefix="sparkflow-gs-verify-")
        subprocess.run(["git", "-C", temp_git_dir, "init", "-q"], check=True)
        subprocess.run(["git", "-C", temp_git_dir, "config", "user.name", "Sparkflow"], check=True)
        subprocess.run(["git", "-C", temp_git_dir, "config", "user.email", "verify@sparkflow.local"], check=True)
        with open(os.path.join(temp_git_dir, "README.txt"), "w", encoding="utf-8") as fh:
            fh.write("ok\n")
        subprocess.run(["git", "-C", temp_git_dir, "add", "README.txt"], check=True)
        subprocess.run(["git", "-C", temp_git_dir, "commit", "-q", "-m", "initial commit"], check=True)
        git_target = temp_git_dir

    gs_res = subprocess.run(
        [gs_meta["interpreter"], gs_script, git_target],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    gs_data = validate_alfred_json(gs_res.stdout, "git-quick-status", min_items=3)
    assert gs_data["items"][0]["title"].startswith("Branch: "), gs_data["items"][0]
    assert gs_data["items"][2]["valid"] is True, gs_data["items"][2]
finally:
    if temp_git_dir is not None:
        import shutil
        shutil.rmtree(temp_git_dir, ignore_errors=True)
print("verified: git-quick-status (3 Alfred items)")

# 2. Verify timestamp-converter
ts_dir = os.path.join(target_dir, "timestamp-converter")
ts_meta = validate_script_plugin_json(ts_dir, "starter.timestamp", "ts", "run.py")
ts_script = os.path.join(ts_dir, ts_meta["script"])
assert os.access(ts_script, os.X_OK), f"{ts_script} must be executable"

for query, expected_sec, expected_ms, expected_iso in [
    ("", None, None, None),
    ("now", None, None, None),
    ("1700000000", "1700000000", "1700000000000", "2023-11-14T22:13:20Z"),
    ("2026-01-01T00:00:00Z", "1767225600", "1767225600000", "2026-01-01T00:00:00Z"),
]:
    cmd = [ts_meta["interpreter"], ts_script] + ([query] if query else [])
    ts_res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=5)
    ts_data = validate_alfred_json(ts_res.stdout, f"timestamp-converter({query!r})", min_items=4)
    assert len(ts_data["items"]) == 4
    if expected_sec is not None:
        assert ts_data["items"][0]["arg"] == expected_sec
        assert ts_data["items"][1]["arg"] == expected_ms
        assert ts_data["items"][2]["arg"] == expected_iso
print("verified: timestamp-converter (4 Alfred items across empty/now/epoch/ISO-8601)")

# 3. Verify uuid-generator (declarative package + script smoke check)
uuid_dir = os.path.join(target_dir, "uuid-generator")
with open(os.path.join(uuid_dir, "manifest.json"), "r", encoding="utf-8") as fh:
    pkg_manifest = json.load(fh)
expected_manifest_keys = {
    "id", "name", "version", "publisher_id",
    "canonical_workflow_hash", "dependency_lock_hash", "artifact_sha256",
    "capabilities", "entitlement_product", "min_core_version",
}
if set(pkg_manifest.keys()) != expected_manifest_keys:
    raise AssertionError(
        f"uuid-generator manifest.json key mismatch: {sorted(pkg_manifest.keys())}"
    )
assert os.path.isfile(os.path.join(uuid_dir, "workflow.toml"))
assert os.path.isfile(os.path.join(uuid_dir, "dependency.lock"))

uuid_script = os.path.join(uuid_dir, "run.py")
assert os.access(uuid_script, os.X_OK), f"{uuid_script} must be executable"
uuid_res = subprocess.run(
    ["python3", uuid_script, "sparkflow"],
    capture_output=True,
    text=True,
    check=True,
    timeout=5,
)
uuid_data = validate_alfred_json(uuid_res.stdout, "uuid-generator", min_items=3)
assert re.fullmatch(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
    uuid_data["items"][0]["arg"],
), f"invalid UUID v4: {uuid_data['items'][0]['arg']}"
assert re.fullmatch(r"[0-9a-z]{12}", uuid_data["items"][1]["arg"])
expected_sha = hashlib.sha256(b"sparkflow").hexdigest()
assert uuid_data["items"][2]["arg"] == expected_sha
print("verified: uuid-generator (declarative manifest + UUID v4 / Short ID / SHA-256)")
PY
