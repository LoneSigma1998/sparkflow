#!/usr/bin/env bash
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

usage() {
  cat <<'EOF'
Usage: build-app-bundle.sh [OPTIONS]

Package compiled Sparkflow binaries into a standard macOS Sparkflow.app bundle.
By default outputs to <repo>/target/bundle/Sparkflow.app and never modifies /Applications or $HOME.

Options:
  --bin-dir <dir>         Directory containing compiled binaries (default: <repo>/target/release)
  --out-dir <dir>         Output directory for Sparkflow.app (default: <repo>/target/bundle)
  --version <semver>      Bundle version string (default: Cargo.toml workspace version or 0.1.0)
  --studio-web-dir <dir>  Built Studio frontend dir (default: <repo>/apps/sparkflow-studio/web/dist)
  --ad-hoc-sign           Sign bundle locally via `codesign --force --deep --sign -`
  --dry-run               Validate inputs and print planned actions without writing files
  -h, --help              Show this help message
EOF
}

detect_workspace_version() {
  local cargo_toml="$REPO_ROOT/Cargo.toml"
  if [[ -f "$cargo_toml" ]]; then
    local parsed
    parsed="$(awk '
      /^\[workspace\.package\]/ { in_section = 1; next }
      /^\[/ { in_section = 0 }
      in_section && /^version[[:space:]]*=/ {
        gsub(/^version[[:space:]]*=[[:space:]]*"/, "")
        gsub(/".*$/, "")
        print
        exit
      }
    ' "$cargo_toml")"
    if [[ -n "$parsed" ]]; then
      printf '%s' "$parsed"
      return 0
    fi
  fi
  printf '%s' "0.1.0"
}

xml_escape() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  s="${s//\'/&apos;}"
  printf '%s' "$s"
}

BIN_DIR="$REPO_ROOT/target/release"
OUT_DIR="$REPO_ROOT/target/bundle"
VERSION="$(detect_workspace_version)"
STUDIO_WEB_DIR="$REPO_ROOT/apps/sparkflow-studio/web/dist"
AD_HOC_SIGN=0
DRY_RUN=0

while (($#)); do
  case "$1" in
    --bin-dir)
      [[ $# -ge 2 ]] || { echo "error: --bin-dir requires a value" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --bin-dir=*)
      BIN_DIR="${1#*=}"
      shift
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a value" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --out-dir=*)
      OUT_DIR="${1#*=}"
      shift
      ;;
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires a value" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --studio-web-dir)
      [[ $# -ge 2 ]] || { echo "error: --studio-web-dir requires a value" >&2; exit 2; }
      STUDIO_WEB_DIR="$2"
      shift 2
      ;;
    --studio-web-dir=*)
      STUDIO_WEB_DIR="${1#*=}"
      shift
      ;;
    --ad-hoc-sign)
      AD_HOC_SIGN=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$BIN_DIR" || -z "$OUT_DIR" ]]; then
  echo "error: --bin-dir and --out-dir cannot be empty" >&2
  exit 2
fi
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "error: invalid semver version: $VERSION" >&2
  exit 2
fi
if [[ ! -d "$BIN_DIR" ]]; then
  echo "error: binary directory does not exist: $BIN_DIR" >&2
  exit 1
fi

OUT_DIR="${OUT_DIR%/}"
if [[ -z "$OUT_DIR" || "$OUT_DIR" == "/" ]]; then
  echo "error: refusing unsafe --out-dir: $OUT_DIR" >&2
  exit 2
fi

MAIN_BINARY="sparkflow-bar"
HELPER_BINARIES=(
  "sparkflow-wasm-host"
  "sparkflow-script-host"
  "sparkflow-helper"
  "sparkflow-studio"
)
ALL_BINARIES=("$MAIN_BINARY" "${HELPER_BINARIES[@]}")

for bin in "${ALL_BINARIES[@]}"; do
  src="$BIN_DIR/$bin"
  if [[ ! -f "$src" || -L "$src" ]]; then
    echo "error: required regular binary missing: $src" >&2
    exit 1
  fi
done

HAS_STUDIO_WEB=0
if [[ -d "$STUDIO_WEB_DIR" && -f "$STUDIO_WEB_DIR/index.html" && ! -L "$STUDIO_WEB_DIR" ]]; then
  HAS_STUDIO_WEB=1
fi

APP_PATH="$OUT_DIR/Sparkflow.app"

if [[ "$DRY_RUN" -eq 1 ]]; then
  cat <<EOF
[dry-run] Sparkflow.app build plan:
  app_bundle:      $APP_PATH
  bundle_id:       com.sparkflow.bar
  version:         $VERSION
  bin_dir:         $BIN_DIR
  main_binary:     $APP_PATH/Contents/MacOS/$MAIN_BINARY
  helpers_dir:     $APP_PATH/Contents/Helpers (${HELPER_BINARIES[*]})
  sibling_compat:  $APP_PATH/Contents/MacOS (${HELPER_BINARIES[*]})
  studio_web:      $([[ "$HAS_STUDIO_WEB" -eq 1 ]] && printf '%s -> %s/Contents/Resources/studio-web' "$STUDIO_WEB_DIR" "$APP_PATH" || printf 'not present (skipped)')
  icon:            $APP_PATH/Contents/Resources/AppIcon.icns (generated when python3 + iconutil available)
  ad_hoc_sign:     $([[ "$AD_HOC_SIGN" -eq 1 ]] && echo "enabled" || echo "disabled")
EOF
  exit 0
fi

generate_app_icon() {
  local icns_out="$1"
  if ! command -v python3 >/dev/null 2>&1 || ! command -v iconutil >/dev/null 2>&1; then
    echo "warning: python3 or iconutil unavailable; skipping AppIcon.icns generation" >&2
    return 1
  fi

  local tmp_dir
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/sparkflow-icon.XXXXXX")"
  local iconset_dir="$tmp_dir/AppIcon.iconset"
  local master_png="$tmp_dir/icon_512.png"
  mkdir -p "$iconset_dir"

  if ! python3 - "$master_png" <<'PY'
import math
import struct
import sys
import zlib

out_path = sys.argv[1]
size = 256
cx = (size - 1) / 2.0
cy = (size - 1) / 2.0
half = size * 0.44
radius = size * 0.20

def clamp01(v):
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)

def lerp(a, b, t):
    return a + (b - a) * t

def smoothstep(e0, e1, x):
    t = clamp01((x - e0) / (e1 - e0))
    return t * t * (3.0 - 2.0 * t)

def sd_rounded_box(px, py, bx, by, r):
    qx = abs(px) - bx + r
    qy = abs(py) - by + r
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r

def sd_spark_diamond(nx, ny):
    # Minimalist Plain Surface four-point geometric star/spark in normalized [-1, 1] coords
    ax = abs(nx)
    ay = abs(ny)
    # Superellipse |x|^p + |y|^p <= r^p with p = 0.62 creates a sharp luminous spark
    val = (ax ** 0.64) + (ay ** 0.64)
    return val - 0.70

rows = []
for y in range(size):
    row = bytearray()
    row.append(0)  # PNG filter type 0
    py = y - cy
    ny_bg = y / (size - 1)
    for x in range(size):
        px = x - cx
        d_box = sd_rounded_box(px, py, half, half, radius)
        alpha_box = 1.0 - smoothstep(-1.0, 1.0, d_box)
        if alpha_box <= 0.001:
            row.extend((0, 0, 0, 0))
            continue

        # Obsidian dark surface gradient (#1C202B -> #11131A)
        r = lerp(28.0, 17.0, ny_bg)
        g = lerp(32.0, 19.0, ny_bg)
        b = lerp(43.0, 26.0, ny_bg)

        # Subtle inner radial glow behind the spark
        dist_center = math.hypot(px, py) / (size * 0.45)
        glow = max(0.0, 1.0 - dist_center) ** 2.2
        r = lerp(r, 46.0, glow * 0.45)
        g = lerp(g, 92.0, glow * 0.45)
        b = lerp(b, 196.0, glow * 0.45)

        # Crisp 2px geometric rim border
        rim = 1.0 - smoothstep(0.0, 2.2, abs(d_box + 1.5))
        r = lerp(r, 78.0, rim * 0.55)
        g = lerp(g, 92.0, rim * 0.55)
        b = lerp(b, 118.0, rim * 0.55)

        # Central geometric spark glyph
        nx = px / (size * 0.28)
        ny = py / (size * 0.28)
        d_spark = sd_spark_diamond(nx, ny)
        spark_cov = 1.0 - smoothstep(-0.04, 0.04, d_spark)
        if spark_cov > 0.001:
            t_col = clamp01(0.5 + 0.5 * (nx * 0.35 + ny * 0.65))
            sr = lerp(248.0, 96.0, t_col)
            sg = lerp(250.0, 165.0, t_col)
            sb = lerp(252.0, 250.0, t_col)
            r = lerp(r, sr, spark_cov)
            g = lerp(g, sg, spark_cov)
            b = lerp(b, sb, spark_cov)

        row.extend((
            int(round(clamp01(r / 255.0) * 255.0)),
            int(round(clamp01(g / 255.0) * 255.0)),
            int(round(clamp01(b / 255.0) * 255.0)),
            int(round(clamp01(alpha_box) * 255.0)),
        ))
    rows.append(bytes(row))

raw = b"".join(rows)

def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")
with open(out_path, "wb") as f:
    f.write(png)
PY
  then
    rm -rf "$tmp_dir"
    echo "warning: failed to render base icon PNG; skipping AppIcon.icns" >&2
    return 1
  fi

  local entries=(
    "icon_16x16.png:16"
    "icon_16x16@2x.png:32"
    "icon_32x32.png:32"
    "icon_32x32@2x.png:64"
    "icon_128x128.png:128"
    "icon_128x128@2x.png:256"
    "icon_256x256.png:256"
    "icon_256x256@2x.png:512"
    "icon_512x512.png:512"
    "icon_512x512@2x.png:1024"
  )

  if command -v sips >/dev/null 2>&1; then
    for entry in "${entries[@]}"; do
      local fname="${entry%%:*}"
      local dim="${entry##*:}"
      if [[ "$dim" == "256" ]]; then
        cp "$master_png" "$iconset_dir/$fname"
      else
        if ! sips -z "$dim" "$dim" "$master_png" --out "$iconset_dir/$fname" >/dev/null 2>&1; then
          rm -rf "$tmp_dir"
          echo "warning: sips resize failed for $fname; skipping AppIcon.icns" >&2
          return 1
        fi
      fi
    done
  else
    cp "$master_png" "$iconset_dir/icon_256x256.png"
  fi

  if iconutil -c icns "$iconset_dir" -o "$icns_out" >/dev/null 2>&1; then
    rm -rf "$tmp_dir"
    return 0
  fi

  rm -rf "$tmp_dir"
  echo "warning: iconutil failed to build AppIcon.icns; continuing without icon" >&2
  return 1
}

mkdir -p "$OUT_DIR"
rm -rf "$APP_PATH"
mkdir -p \
  "$APP_PATH/Contents/MacOS" \
  "$APP_PATH/Contents/Helpers" \
  "$APP_PATH/Contents/Resources"

# Install main launcher binary into Contents/MacOS/
install -m 0755 "$BIN_DIR/$MAIN_BINARY" "$APP_PATH/Contents/MacOS/$MAIN_BINARY"

# Install isolated companion hosts into Contents/Helpers/ AND retain regular-file
# sibling copies in Contents/MacOS/ because sparkflow-bar rejects symlinks during
# same-directory companion lookup.
for helper in "${HELPER_BINARIES[@]}"; do
  install -m 0755 "$BIN_DIR/$helper" "$APP_PATH/Contents/Helpers/$helper"
  install -m 0755 "$BIN_DIR/$helper" "$APP_PATH/Contents/MacOS/$helper"
done

STUDIO_WEB_BUNDLED=false
if [[ "$HAS_STUDIO_WEB" -eq 1 ]]; then
  mkdir -p "$APP_PATH/Contents/Resources/studio-web"
  cp -R -P "$STUDIO_WEB_DIR/." "$APP_PATH/Contents/Resources/studio-web/"
  STUDIO_WEB_BUNDLED=true
fi

ICON_GENERATED=false
ICON_PLIST_ENTRY=""
if generate_app_icon "$APP_PATH/Contents/Resources/AppIcon.icns"; then
  ICON_GENERATED=true
  ICON_PLIST_ENTRY="  <key>CFBundleIconFile</key><string>AppIcon</string>"
fi

printf 'APPL????' > "$APP_PATH/Contents/PkgInfo"

ESCAPED_VERSION="$(xml_escape "$VERSION")"
cat > "$APP_PATH/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleDisplayName</key><string>Sparkflow</string>
  <key>CFBundleExecutable</key><string>sparkflow-bar</string>
  <key>CFBundleIdentifier</key><string>com.sparkflow.bar</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Sparkflow</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${ESCAPED_VERSION}</string>
  <key>CFBundleVersion</key><string>${ESCAPED_VERSION}</string>
${ICON_PLIST_ENTRY}
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>Sparkflow uses Apple Events to inspect the active window, restore focus, and run user-approved system automation workflows (Sparkflow 需要 Apple Events 权限以读取当前窗口、恢复焦点并执行用户授权的系统自动化工作流).</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
  <key>NSSupportsAutomaticGraphicsSwitching</key><true/>
</dict>
</plist>
EOF

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$APP_PATH/Contents/Info.plist" >/dev/null
fi

AD_HOC_SIGNED=false
if [[ "$AD_HOC_SIGN" -eq 1 ]]; then
  if [[ "$(uname -s)" == "Darwin" ]] && command -v codesign >/dev/null 2>&1; then
    AD_HOC_SIGNED=true
  else
    echo "warning: --ad-hoc-sign requested but codesign is unavailable on $(uname -s)" >&2
  fi
fi

cat > "$APP_PATH/Contents/Resources/bundle-metadata.json" <<EOF
{
  "product": "Sparkflow",
  "bundle_id": "com.sparkflow.bar",
  "version": "${VERSION}",
  "executable": "sparkflow-bar",
  "helpers": [
    "sparkflow-wasm-host",
    "sparkflow-script-host",
    "sparkflow-helper",
    "sparkflow-studio"
  ],
  "studio_web_bundled": ${STUDIO_WEB_BUNDLED},
  "icon_generated": ${ICON_GENERATED},
  "ad_hoc_signed": ${AD_HOC_SIGNED}
}
EOF

if [[ "$AD_HOC_SIGNED" == "true" ]]; then
  for helper in "${HELPER_BINARIES[@]}"; do
    codesign --force --sign - "$APP_PATH/Contents/Helpers/$helper" >/dev/null 2>&1
    codesign --force --sign - "$APP_PATH/Contents/MacOS/$helper" >/dev/null 2>&1
  done
  codesign --force --deep --sign - --identifier "com.sparkflow.bar" "$APP_PATH" >/dev/null 2>&1
  codesign --verify --deep --strict "$APP_PATH" >/dev/null 2>&1
fi

echo "Built Sparkflow.app bundle at: $APP_PATH (version=$VERSION, icon=$ICON_GENERATED, studio_web=$STUDIO_WEB_BUNDLED, signed=$AD_HOC_SIGNED)"
