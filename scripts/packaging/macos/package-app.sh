#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: package-app.sh --bin-dir DIR --out-dir DIR --version SEMVER [--signer PATH] [--dry-run] [--create-dmg]
EOF
  exit 2
}

BIN_DIR=""
OUT_DIR=""
VERSION=""
SIGNER=""
DRY_RUN=0
CREATE_DMG=0
while (($#)); do
  case "$1" in
    --bin-dir) [[ $# -ge 2 ]] || usage; BIN_DIR=$2; shift 2 ;;
    --out-dir) [[ $# -ge 2 ]] || usage; OUT_DIR=$2; shift 2 ;;
    --version) [[ $# -ge 2 ]] || usage; VERSION=$2; shift 2 ;;
    --signer) [[ $# -ge 2 ]] || usage; SIGNER=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --create-dmg) CREATE_DMG=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$BIN_DIR" && -n "$OUT_DIR" && -n "$VERSION" ]] || usage
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || { echo "invalid semver: $VERSION" >&2; exit 2; }
[[ -d "$BIN_DIR" ]] || { echo "binary directory does not exist: $BIN_DIR" >&2; exit 1; }

OUT_DIR="${OUT_DIR%/}"
[[ -n "$OUT_DIR" ]] || OUT_DIR="/"
mkdir -p "$OUT_DIR"
APP="$OUT_DIR/Sparkflow.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

BINARIES=(sparkflow-bar sparkflow-helper sparkflow-wasm-host sparkflow-script-host sparkflow-studio)
for name in "${BINARIES[@]}"; do
  source="$BIN_DIR/$name"
  [[ -f "$source" ]] || { echo "required binary missing: $source" >&2; exit 1; }
  install -m 0755 "$source" "$APP/Contents/MacOS/$name"
done

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleDisplayName</key><string>Sparkflow</string>
  <key>CFBundleExecutable</key><string>sparkflow-bar</string>
  <key>CFBundleIdentifier</key><string>com.sparkflow.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Sparkflow</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
</dict>
</plist>
EOF

# Metadata is intentionally plain JSON so it can be inspected and signed offline.
cat > "$APP/Contents/Resources/release-metadata.json" <<EOF
{
  "product": "Sparkflow",
  "platform": "macos",
  "architecture": "universal",
  "version": "$VERSION",
  "binaries": ["sparkflow-bar", "sparkflow-helper", "sparkflow-wasm-host", "sparkflow-script-host", "sparkflow-studio"],
  "dry_run": $([[ "$DRY_RUN" -eq 1 ]] && echo true || echo false)
}
EOF

# Checksums are rooted at --out-dir, excluding the checksum file itself.
CHECKSUMS="$OUT_DIR/checksums.sha256"
TMP_CHECKSUMS="$CHECKSUMS.tmp.$$"
: > "$TMP_CHECKSUMS"
while IFS= read -r file; do
  rel=${file#"$OUT_DIR"/}
  [[ "$rel" == "checksums.sha256" || "$rel" == "checksums.sha256.tmp."* ]] && continue
  digest=$(shasum -a 256 "$file" | awk '{print $1}')
  printf '%s  %s\n' "$digest" "$rel" >> "$TMP_CHECKSUMS"
done < <(find "$OUT_DIR" -type f -print | LC_ALL=C sort)
sort -k2,2 "$TMP_CHECKSUMS" > "$CHECKSUMS"
rm -f "$TMP_CHECKSUMS"

if [[ -n "$SIGNER" ]]; then
  [[ -x "$SIGNER" ]] || { echo "signer is not executable: $SIGNER" >&2; exit 1; }
  SIGNING_DIR=$(mktemp -d "${TMPDIR:-/tmp}/sparkflow-package-signing.XXXXXX")
  KEY_DIR=""
  ENVELOPE="${TMPDIR:-/tmp}/sparkflow-release-signature.$$.json"
  cleanup_signing() {
    rm -rf "$SIGNING_DIR"
    [[ -z "$KEY_DIR" ]] || rm -rf "$KEY_DIR"
    rm -f "$ENVELOPE"
  }
  trap cleanup_signing EXIT
  cp "$APP/Contents/Resources/release-metadata.json" "$SIGNING_DIR/release-metadata.json"
  cp "$CHECKSUMS" "$SIGNING_DIR/checksums.sha256"
  cat > "$SIGNING_DIR/manifest.json" <<EOF
{"id":"sparkflow-desktop","name":"Sparkflow Desktop","version":"$VERSION","publisher_id":"sparkflow","canonical_workflow_hash":"","dependency_lock_hash":"","artifact_sha256":"","capabilities":[],"entitlement_product":null,"min_core_version":"$VERSION"}
EOF
  printf '[workflow]\nname = "sparkflow-desktop"\nversion = "%s"\n' "$VERSION" > "$SIGNING_DIR/workflow.toml"
  printf 'sparkflow-release = "%s"\n' "$VERSION" > "$SIGNING_DIR/dependency.lock"
  PRIVATE_KEY="${SPARKFLOW_PACKAGE_SIGNING_KEY:-}"
  PUBLIC_KEY="${SPARKFLOW_PACKAGE_SIGNING_PUBLIC_KEY:-}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    # Keep generated keys outside the signed staging tree. The signer envelope contains
    # payload bytes, so placing a key beside release metadata would leak it into the
    # release artifact even though the temporary directory is removed afterwards.
    KEY_DIR=$(mktemp -d "${TMPDIR:-/tmp}/sparkflow-package-signing-key.XXXXXX")
    PRIVATE_KEY="$KEY_DIR/private.key"
    PUBLIC_KEY="$KEY_DIR/public.key"
    "$SIGNER" keygen "$PRIVATE_KEY" "$PUBLIC_KEY"
  else
    [[ -n "$PRIVATE_KEY" && -n "$PUBLIC_KEY" ]] || {
      echo "non-dry-run signing requires SPARKFLOW_PACKAGE_SIGNING_KEY and SPARKFLOW_PACKAGE_SIGNING_PUBLIC_KEY" >&2
      exit 1
    }
    [[ -f "$PRIVATE_KEY" && -f "$PUBLIC_KEY" ]] || { echo "configured signing key files are missing" >&2; exit 1; }
  fi
  "$SIGNER" sign "$SIGNING_DIR" "$PRIVATE_KEY" "ed25519:sparkflow-release" "$ENVELOPE"
  "$SIGNER" verify "$ENVELOPE" "$SIGNING_DIR" "$PUBLIC_KEY"
  cp "$ENVELOPE" "$APP/Contents/Resources/release-signature.json"
fi

if [[ "$CREATE_DMG" -eq 1 ]]; then
  command -v hdiutil >/dev/null 2>&1 || { echo "--create-dmg requires hdiutil on macOS" >&2; exit 1; }
  DMG="$OUT_DIR/Sparkflow-$VERSION.dmg"
  rm -f "$DMG"
  hdiutil create -volname "Sparkflow $VERSION" -srcfolder "$APP" -ov -format UDZO "$DMG" >/dev/null
  # Add the DMG to the manifest after creation, keeping checksum generation deterministic.
  digest=$(shasum -a 256 "$DMG" | awk '{print $1}')
  printf '%s  %s\n' "$digest" "$(basename "$DMG")" >> "$CHECKSUMS"
  sort -k2,2 "$CHECKSUMS" -o "$CHECKSUMS"
fi

printf 'Packaged %s\n' "$APP"
