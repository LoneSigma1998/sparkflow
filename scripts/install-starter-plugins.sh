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
PLUGINS=(
  "git-quick-status"
  "timestamp-converter"
  "uuid-generator"
  "smart-dev-tools"
  "wasm-unit-converter"
)

usage() {
  cat <<'EOF'
Usage: install-starter-plugins.sh [--target <dir>] [--verify] [--help]

Install all 5 Sparkflow starter plugins into the Sparkflow plugins directory.

Options:
  --target <dir>  Destination directory (default: $SPARKFLOW_DATA_DIR/plugins
                  or ~/.local/share/sparkflow/plugins)
  --verify        Run offline smoke checks and validate Alfred Script Filter v2
                  JSON outputs, declarative workflow metadata, and WASM package
                  integrity after install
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
import base64
import hashlib
import json
import os
import re
import shutil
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
ALLOWED_MOD_KEYS = {"cmd", "alt", "ctrl", "shift", "fn"}
ALLOWED_MOD_FIELDS = {"subtitle", "arg", "valid", "variables"}


def validate_alfred_arg(arg, label):
    if not (isinstance(arg, str) or (isinstance(arg, list) and all(isinstance(x, str) for x in arg))):
        raise AssertionError(f"{label}: arg must be string or string[], got {arg!r}")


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
    if "variables" in data and data["variables"] is not None and not isinstance(data["variables"], dict):
        raise AssertionError(f"{label}: top-level variables must be an object")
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
        if "autocomplete" in item and item["autocomplete"] is not None and not isinstance(item["autocomplete"], str):
            raise AssertionError(f"{label}: item[{idx}].autocomplete must be string")
        if "quicklookurl" in item and item["quicklookurl"] is not None and not isinstance(item["quicklookurl"], str):
            raise AssertionError(f"{label}: item[{idx}].quicklookurl must be string")
        if "variables" in item and item["variables"] is not None and not isinstance(item["variables"], dict):
            raise AssertionError(f"{label}: item[{idx}].variables must be object")
        if "arg" in item and item["arg"] is not None:
            validate_alfred_arg(item["arg"], f"{label}: item[{idx}]")
        if "text" in item and item["text"] is not None:
            text_obj = item["text"]
            if not isinstance(text_obj, dict) or (set(text_obj.keys()) - ALLOWED_TEXT_KEYS):
                raise AssertionError(f"{label}: item[{idx}].text invalid: {text_obj!r}")
            for tk, tv in text_obj.items():
                if tv is not None and not isinstance(tv, str):
                    raise AssertionError(f"{label}: item[{idx}].text.{tk} must be string")
        if "mods" in item and item["mods"] is not None:
            mods_obj = item["mods"]
            if not isinstance(mods_obj, dict) or (set(mods_obj.keys()) - ALLOWED_MOD_KEYS):
                raise AssertionError(f"{label}: item[{idx}].mods invalid: {mods_obj!r}")
            for mk, mv in mods_obj.items():
                if not isinstance(mv, dict) or (set(mv.keys()) - ALLOWED_MOD_FIELDS):
                    raise AssertionError(f"{label}: item[{idx}].mods.{mk} invalid: {mv!r}")
                if "subtitle" in mv and mv["subtitle"] is not None and not isinstance(mv["subtitle"], str):
                    raise AssertionError(f"{label}: item[{idx}].mods.{mk}.subtitle must be string")
                if "valid" in mv and mv["valid"] is not None and not isinstance(mv["valid"], bool):
                    raise AssertionError(f"{label}: item[{idx}].mods.{mk}.valid must be bool")
                if "arg" in mv and mv["arg"] is not None:
                    validate_alfred_arg(mv["arg"], f"{label}: item[{idx}].mods.{mk}")
                if "variables" in mv and mv["variables"] is not None and not isinstance(mv["variables"], dict):
                    raise AssertionError(f"{label}: item[{idx}].mods.{mk}.variables must be object")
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


# 1. Verify git-quick-status (Alfred v2 mods + text.copy + autocomplete)
gs_dir = os.path.join(target_dir, "git-quick-status")
gs_meta = validate_script_plugin_json(gs_dir, "starter.git-status", "gs", "run.py")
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
        [sys.executable, "-I", "-B", "-S", gs_script, git_target],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    gs_data = validate_alfred_json(gs_res.stdout, "git-quick-status", min_items=3)
    assert gs_data["items"][0]["title"].startswith("Branch: "), gs_data["items"][0]
    branch_name = gs_data["items"][0]["arg"]
    commit_item = gs_data["items"][2]
    assert commit_item["valid"] is True, commit_item
    assert re.fullmatch(r"[0-9a-f]{40}", commit_item["mods"]["cmd"]["arg"]), commit_item["mods"]["cmd"]
    assert commit_item["mods"]["alt"]["arg"] == branch_name, commit_item["mods"]["alt"]
    assert commit_item["text"]["copy"] == commit_item["arg"]
    assert commit_item["autocomplete"] == commit_item["arg"]
finally:
    if temp_git_dir is not None:
        shutil.rmtree(temp_git_dir, ignore_errors=True)
print("verified: git-quick-status (3 Alfred v2 items + full SHA cmd mod + branch alt mod)")

# 2. Verify timestamp-converter (Alfred v2 mods + text.copy + autocomplete)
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
    for it in ts_data["items"]:
        assert "cmd" in it["mods"] and "alt" in it["mods"] and "ctrl" in it["mods"]
        assert it["text"]["copy"] == it["arg"]
        assert it["autocomplete"] == it["arg"]
    if expected_sec is not None:
        assert ts_data["items"][0]["arg"] == expected_sec
        assert ts_data["items"][1]["arg"] == expected_ms
        assert ts_data["items"][2]["arg"] == expected_iso
        assert ts_data["items"][0]["mods"]["cmd"]["arg"] == expected_iso
        assert ts_data["items"][0]["mods"]["alt"]["arg"] == expected_ms
print("verified: timestamp-converter (4 Alfred v2 items + ISO/ms mods across empty/now/epoch/ISO-8601)")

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

# 4. Verify smart-dev-tools (flagship Alfred Script Filter v2 plugin)
dev_dir = os.path.join(target_dir, "smart-dev-tools")
dev_meta = validate_script_plugin_json(dev_dir, "starter.dev-tools", "dev", "run.py")
dev_script = os.path.join(dev_dir, dev_meta["script"])
assert os.access(dev_script, os.X_OK), f"{dev_script} must be executable"


def run_dev(query):
    cmd = [dev_meta["interpreter"], dev_script] + ([query] if query else [])
    res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=5)
    data = validate_alfred_json(res.stdout, f"smart-dev-tools({query!r})", min_items=1)
    assert data.get("variables", {}).get("plugin") == "starter.dev-tools"
    for item in data["items"]:
        assert "mods" in item and {"cmd", "alt", "ctrl"}.issubset(item["mods"].keys())
        assert "text" in item and "copy" in item["text"] and "largetype" in item["text"]
        assert "autocomplete" in item
        assert "variables" in item
        assert "quicklookurl" in item
    return data


menu_data = run_dev("")
assert len(menu_data["items"]) == 5
assert [it["autocomplete"] for it in menu_data["items"]] == ["b64 ", "url ", "jwt ", "json ", "color "]
assert all(it["valid"] is False for it in menu_data["items"])

b64_enc = run_dev("b64 hello sparkflow")
assert any(it["arg"] == "aGVsbG8gc3BhcmtmbG93" for it in b64_enc["items"])
b64_dec = run_dev("b64 aGVsbG8gc3BhcmtmbG93")
assert b64_dec["items"][0]["uid"] == "starter.dev-tools.b64.decode"
assert b64_dec["items"][0]["arg"] == "hello sparkflow"

url_data = run_dev("url hello world&mode=fast")
assert url_data["items"][0]["arg"] == "hello%20world%26mode%3Dfast"
url_dec = run_dev("url hello%20sparkflow")
assert url_dec["items"][1]["arg"] == "hello sparkflow"

# Offline synthetic JWT (expired sample token, zero network)
jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
jwt_pay = base64.urlsafe_b64encode(b'{"sub":"dev-user","iss":"sparkflow.local","exp":1700000000}').decode("ascii").rstrip("=")
jwt_sig = "offline_synthetic_sig_value_for_redaction"
jwt_data = run_dev(f"jwt {jwt_hdr}.{jwt_pay}.{jwt_sig}")
assert len(jwt_data["items"]) == 3
assert "EXPIRED" in jwt_data["items"][0]["title"]
assert "dev-user" in jwt_data["items"][0]["arg"]
assert jwt_sig not in jwt_data["items"][2]["title"], "JWT signature must be redacted"
assert "redacted" in jwt_data["items"][2]["title"]

json_data = run_dev('json {"b":1,"a":[2,3]}')
assert len(json_data["items"]) == 3
assert json_data["items"][1]["arg"] == '{"b":1,"a":[2,3]}'
assert json_data["items"][0]["mods"]["cmd"]["arg"] == '{"b":1,"a":[2,3]}'

color_hex = run_dev("color #ff5733")
assert color_hex["items"][0]["arg"] == "#FF5733"
assert color_hex["items"][0]["mods"]["cmd"]["arg"] == "#ff5733"
assert color_hex["items"][1]["arg"] == "rgb(255, 87, 51)"
assert color_hex["items"][2]["arg"].startswith("hsl(")
color_rgb = run_dev("color rgb(255, 87, 51)")
assert color_rgb["items"][0]["arg"] == "#FF5733"
print("verified: smart-dev-tools (menu/autocomplete + b64/url/jwt/json/color + Alfred v2 mods/text/variables/quicklookurl)")

# 5. Verify wasm-unit-converter (real WASM binary + strict PluginManifest + workflow.toml)
wasm_dir = os.path.join(target_dir, "wasm-unit-converter")
wasm_bin_path = os.path.join(wasm_dir, "plugin.wasm")
wasm_wat_path = os.path.join(wasm_dir, "plugin.wat")
wasm_manifest_path = os.path.join(wasm_dir, "manifest.json")
wasm_workflow_path = os.path.join(wasm_dir, "workflow.toml")
wasm_lock_path = os.path.join(wasm_dir, "dependency.lock")

for required_path in (wasm_bin_path, wasm_wat_path, wasm_manifest_path, wasm_workflow_path, wasm_lock_path):
    assert os.path.isfile(required_path), f"missing required WASM plugin file: {required_path}"

with open(wasm_bin_path, "rb") as fh:
    wasm_bytes = fh.read()
assert wasm_bytes[:8] == b"\x00asm\x01\x00\x00\x00", "plugin.wasm missing valid WASM v1 magic header"
assert len(wasm_bytes) > 128, f"plugin.wasm unexpectedly tiny ({len(wasm_bytes)} bytes)"
for export_name in (b"memory", b"alloc", b"query", b"execute"):
    assert export_name in wasm_bytes, f"plugin.wasm missing expected export symbol {export_name!r}"

with open(wasm_manifest_path, "r", encoding="utf-8") as fh:
    wasm_manifest = json.load(fh)
expected_sdk_keys = {"id", "version", "signer", "capabilities", "quota"}
if set(wasm_manifest.keys()) != expected_sdk_keys:
    raise AssertionError(f"wasm-unit-converter manifest.json key mismatch: {sorted(wasm_manifest.keys())}")
assert wasm_manifest["id"] == "starter.wasm-unit-converter"
assert re.fullmatch(r"\d+\.\d+\.\d+", wasm_manifest["version"])
assert isinstance(wasm_manifest["signer"], str) and wasm_manifest["signer"]
assert wasm_manifest["capabilities"] == [], "wasm-unit-converter must declare zero dangerous capabilities"

quota = wasm_manifest["quota"]
expected_quota_keys = {
    "max-memory-bytes",
    "max-fuel",
    "max-output-bytes",
    "max-duration-ms",
    "max-concurrent-requests",
}
if set(quota.keys()) != expected_quota_keys:
    raise AssertionError(f"wasm-unit-converter quota keys must use WIT kebab-case: {sorted(quota.keys())}")
assert 0 < quota["max-memory-bytes"] <= 64 * 1024 * 1024
assert 0 < quota["max-fuel"] <= 50_000_000
assert 0 < quota["max-output-bytes"] <= 262_144
assert 0 < quota["max-duration-ms"] <= 120
assert 0 < quota["max-concurrent-requests"] <= 32

with open(wasm_lock_path, "rb") as fh:
    lock_sha = hashlib.sha256(fh.read()).hexdigest()
with open(wasm_workflow_path, "r", encoding="utf-8") as fh:
    wf_text = fh.read()
assert f'dependencies_lock_hash = "{lock_sha}"' in wf_text, "workflow.toml dependencies_lock_hash mismatch"
assert 'value = "unit"' in wf_text, "workflow.toml missing keyword trigger 'unit'"
print(f"verified: wasm-unit-converter (plugin.wasm {len(wasm_bytes)}B + valid PluginManifest + workflow.toml + dependency.lock)")
PY
