#!/usr/bin/env bash
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true

LABEL="com.sparkflow.bar"
PLIST_NAME="${LABEL}.plist"

usage() {
  cat <<'EOF'
Usage: login-item.sh <ACTION> [OPTIONS]

Manage the Sparkflow macOS LaunchAgent (`com.sparkflow.bar.plist`) for login startup.
No files in ~/Library/LaunchAgents are touched unless explicitly requested without --dry-run.

Actions (mutually exclusive):
  --status                    Report whether com.sparkflow.bar.plist is installed and valid
  --install <app-path>        Generate and install com.sparkflow.bar.plist for Sparkflow.app (or binary)
  --uninstall                 Remove com.sparkflow.bar.plist (and unload if active)

Options:
  --launch-agents-dir <dir>   Override LaunchAgents directory (for isolated tests; skips launchctl)
  --data-dir <dir>            Optional --data-dir forwarded to sparkflow-bar
  --plugins-dir <dir>         Optional --plugins-dir forwarded to sparkflow-bar
  --hotkey <combo>            Optional --hotkey forwarded to sparkflow-bar
  --dry-run                   Validate arguments and print planned actions without modifying anything
  --json                      Emit machine-readable JSON output
  -h, --help                  Show this help message
EOF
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

xml_unescape() {
  local s="$1"
  local out=""
  while [[ "$s" == *"&"* ]]; do
    out+="${s%%&*}"
    s="${s#*&}"
    case "$s" in
      amp\;*)  out+="&";  s="${s#amp;}" ;;
      lt\;*)   out+="<";  s="${s#lt;}" ;;
      gt\;*)   out+=">";  s="${s#gt;}" ;;
      quot\;*) out+="\""; s="${s#quot;}" ;;
      apos\;*) out+="'";  s="${s#apos;}" ;;
      *)       out+="&" ;;
    esac
  done
  out+="$s"
  printf '%s' "$out"
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

abs_path() {
  local target="$1"
  if [[ -d "$target" ]]; then
    (cd "$target" && pwd -P)
  else
    local dir base
    dir="$(dirname "$target")"
    base="$(basename "$target")"
    if [[ -d "$dir" ]]; then
      printf '%s/%s' "$(cd "$dir" && pwd -P)" "$base"
    else
      printf '%s' "$target"
    fi
  fi
}

ACTION=""
APP_PATH=""
LAUNCH_AGENTS_DIR=""
CUSTOM_LAUNCH_AGENTS_DIR=0
DATA_DIR=""
PLUGINS_DIR=""
HOTKEY=""
DRY_RUN=0
JSON_OUT=0

set_action() {
  if [[ -n "$ACTION" ]]; then
    echo "error: actions --status, --install, and --uninstall are mutually exclusive" >&2
    exit 2
  fi
  ACTION="$1"
}

while (($#)); do
  case "$1" in
    --status)
      set_action "status"
      shift
      ;;
    --install)
      [[ $# -ge 2 ]] || { echo "error: --install requires <app-path>" >&2; exit 2; }
      set_action "install"
      APP_PATH="$2"
      shift 2
      ;;
    --install=*)
      set_action "install"
      APP_PATH="${1#*=}"
      shift
      ;;
    --uninstall)
      set_action "uninstall"
      shift
      ;;
    --launch-agents-dir)
      [[ $# -ge 2 ]] || { echo "error: --launch-agents-dir requires a directory path" >&2; exit 2; }
      LAUNCH_AGENTS_DIR="$2"
      CUSTOM_LAUNCH_AGENTS_DIR=1
      shift 2
      ;;
    --launch-agents-dir=*)
      LAUNCH_AGENTS_DIR="${1#*=}"
      CUSTOM_LAUNCH_AGENTS_DIR=1
      shift
      ;;
    --data-dir)
      [[ $# -ge 2 ]] || { echo "error: --data-dir requires a directory path" >&2; exit 2; }
      DATA_DIR="$2"
      shift 2
      ;;
    --data-dir=*)
      DATA_DIR="${1#*=}"
      shift
      ;;
    --plugins-dir)
      [[ $# -ge 2 ]] || { echo "error: --plugins-dir requires a directory path" >&2; exit 2; }
      PLUGINS_DIR="$2"
      shift 2
      ;;
    --plugins-dir=*)
      PLUGINS_DIR="${1#*=}"
      shift
      ;;
    --hotkey)
      [[ $# -ge 2 ]] || { echo "error: --hotkey requires a key combination" >&2; exit 2; }
      HOTKEY="$2"
      shift 2
      ;;
    --hotkey=*)
      HOTKEY="${1#*=}"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --json)
      JSON_OUT=1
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

if [[ -z "$ACTION" ]]; then
  echo "error: specify one of --status, --install <app-path>, or --uninstall" >&2
  usage >&2
  exit 2
fi

if [[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 0 ]]; then
  if [[ -z "${HOME:-}" ]]; then
    echo "error: HOME is unset and --launch-agents-dir was not provided" >&2
    exit 1
  fi
  LAUNCH_AGENTS_DIR="${HOME%/}/Library/LaunchAgents"
fi

LAUNCH_AGENTS_DIR="${LAUNCH_AGENTS_DIR%/}"
if [[ -z "$LAUNCH_AGENTS_DIR" || "$LAUNCH_AGENTS_DIR" == "/" ]]; then
  echo "error: invalid --launch-agents-dir" >&2
  exit 2
fi

PLIST_PATH="$LAUNCH_AGENTS_DIR/$PLIST_NAME"

check_launchctl_loaded() {
  if [[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 1 || "$(uname -s)" != "Darwin" ]] || ! command -v launchctl >/dev/null 2>&1; then
    echo "skipped"
    return 0
  fi
  if launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
    echo "loaded"
  else
    echo "unloaded"
  fi
}

case "$ACTION" in
  status)
    installed=false
    valid_plist=false
    program=""
    if [[ -f "$PLIST_PATH" ]]; then
      installed=true
      if command -v plutil >/dev/null 2>&1; then
        if plutil -lint "$PLIST_PATH" >/dev/null 2>&1; then
          valid_plist=true
        fi
      else
        if grep -q "<string>${LABEL}</string>" "$PLIST_PATH"; then
          valid_plist=true
        fi
      fi
      program="$(awk '
        /<key>ProgramArguments<\/key>/ { in_args = 1; next }
        in_args && /<string>/ {
          line = $0
          sub(/.*<string>/, "", line)
          sub(/<\/string>.*/, "", line)
          print line
          exit
        }
      ' "$PLIST_PATH" || true)"
      program="$(xml_unescape "$program")"
    fi
    launchctl_state="$(check_launchctl_loaded)"
    if [[ "$JSON_OUT" -eq 1 ]]; then
      printf '{"action":"status","label":"%s","plist_path":"%s","installed":%s,"valid_plist":%s,"program":"%s","launchctl":"%s","isolated":%s}\n' \
        "$LABEL" "$(json_escape "$PLIST_PATH")" "$installed" "$valid_plist" \
        "$(json_escape "$program")" "$launchctl_state" \
        "$([[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 1 ]] && echo true || echo false)"
    else
      echo "label:       $LABEL"
      echo "plist_path:  $PLIST_PATH"
      echo "installed:   $installed"
      echo "valid_plist: $valid_plist"
      echo "program:     ${program:-<none>}"
      echo "launchctl:   $launchctl_state"
    fi
    ;;

  install)
    if [[ -z "$APP_PATH" ]]; then
      echo "error: --install requires a non-empty path" >&2
      exit 2
    fi
    RESOLVED_APP="$(abs_path "$APP_PATH")"
    if [[ "$RESOLVED_APP" == *.app ]]; then
      EXECUTABLE_PATH="$RESOLVED_APP/Contents/MacOS/sparkflow-bar"
    else
      EXECUTABLE_PATH="$RESOLVED_APP"
    fi

    if [[ ! -f "$EXECUTABLE_PATH" || ! -x "$EXECUTABLE_PATH" ]]; then
      echo "error: Sparkflow executable not found or not executable: $EXECUTABLE_PATH" >&2
      exit 1
    fi

    PROG_ARGS=("$EXECUTABLE_PATH" "--resident")
    if [[ -n "$DATA_DIR" ]]; then
      PROG_ARGS+=("--data-dir" "$(abs_path "$DATA_DIR")")
    fi
    if [[ -n "$PLUGINS_DIR" ]]; then
      PROG_ARGS+=("--plugins-dir" "$(abs_path "$PLUGINS_DIR")")
    fi
    if [[ -n "$HOTKEY" ]]; then
      PROG_ARGS+=("--hotkey" "$HOTKEY")
    fi

    PROG_ARGS_XML=""
    for arg in "${PROG_ARGS[@]}"; do
      PROG_ARGS_XML+="    <string>$(xml_escape "$arg")</string>"$'\n'
    done

    if [[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 1 ]]; then
      LOG_DIR="$(abs_path "$LAUNCH_AGENTS_DIR")/Logs"
    else
      LOG_DIR="${HOME%/}/Library/Logs/Sparkflow"
    fi
    LOG_DIR="${LOG_DIR%/}"
    STDOUT_LOG="$LOG_DIR/sparkflow-bar.stdout.log"
    STDERR_LOG="$LOG_DIR/sparkflow-bar.stderr.log"

    PLIST_CONTENT="$(cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
${PROG_ARGS_XML%$'\n'}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>StandardOutPath</key>
  <string>$(xml_escape "$STDOUT_LOG")</string>
  <key>StandardErrorPath</key>
  <string>$(xml_escape "$STDERR_LOG")</string>
</dict>
</plist>
EOF
)"

    if [[ "$DRY_RUN" -eq 1 ]]; then
      if [[ "$JSON_OUT" -eq 1 ]]; then
        printf '{"action":"install","dry_run":true,"label":"%s","plist_path":"%s","executable":"%s","log_dir":"%s","isolated":%s}\n' \
          "$LABEL" "$(json_escape "$PLIST_PATH")" "$(json_escape "$EXECUTABLE_PATH")" \
          "$(json_escape "$LOG_DIR")" \
          "$([[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 1 ]] && echo true || echo false)"
      else
        echo "[dry-run] Would write LaunchAgent plist to: $PLIST_PATH"
        echo "[dry-run] Executable: $EXECUTABLE_PATH"
        echo "[dry-run] Log dir: $LOG_DIR (mode 0700)"
        printf '%s\n' "$PLIST_CONTENT"
      fi
      exit 0
    fi

    if [[ -L "$LOG_DIR" ]]; then
      echo "error: refusing symlink log directory: $LOG_DIR" >&2
      exit 1
    fi
    mkdir -p "$LAUNCH_AGENTS_DIR"
    mkdir -p "$LOG_DIR"
    chmod 0700 "$LOG_DIR"
    printf '%s\n' "$PLIST_CONTENT" > "$PLIST_PATH"
    chmod 0644 "$PLIST_PATH"

    if command -v plutil >/dev/null 2>&1; then
      plutil -lint "$PLIST_PATH" >/dev/null
    fi

    launchctl_result="skipped"
    if [[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 0 && "$(uname -s)" == "Darwin" ]] && command -v launchctl >/dev/null 2>&1; then
      domain="gui/$(id -u)"
      launchctl bootout "$domain/$LABEL" >/dev/null 2>&1 || true
      if launchctl bootstrap "$domain" "$PLIST_PATH" >/dev/null 2>&1; then
        launchctl_result="bootstrapped"
      else
        launchctl_result="bootstrap_deferred"
      fi
    fi

    if [[ "$JSON_OUT" -eq 1 ]]; then
      printf '{"action":"install","dry_run":false,"label":"%s","plist_path":"%s","executable":"%s","log_dir":"%s","launchctl":"%s","isolated":%s}\n' \
        "$LABEL" "$(json_escape "$PLIST_PATH")" "$(json_escape "$EXECUTABLE_PATH")" \
        "$(json_escape "$LOG_DIR")" \
        "$launchctl_result" "$([[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 1 ]] && echo true || echo false)"
    else
      echo "Installed LaunchAgent: $PLIST_PATH (executable=$EXECUTABLE_PATH, log_dir=$LOG_DIR, launchctl=$launchctl_result)"
    fi
    ;;

  uninstall)
    existed=false
    [[ -f "$PLIST_PATH" ]] && existed=true

    if [[ "$DRY_RUN" -eq 1 ]]; then
      if [[ "$JSON_OUT" -eq 1 ]]; then
        printf '{"action":"uninstall","dry_run":true,"label":"%s","plist_path":"%s","existed":%s,"isolated":%s}\n' \
          "$LABEL" "$(json_escape "$PLIST_PATH")" "$existed" \
          "$([[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 1 ]] && echo true || echo false)"
      else
        echo "[dry-run] Would remove LaunchAgent plist: $PLIST_PATH (existed=$existed)"
      fi
      exit 0
    fi

    launchctl_result="skipped"
    if [[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 0 && "$(uname -s)" == "Darwin" ]] && command -v launchctl >/dev/null 2>&1; then
      domain="gui/$(id -u)"
      if launchctl bootout "$domain/$LABEL" >/dev/null 2>&1; then
        launchctl_result="booted_out"
      else
        launchctl_result="not_loaded"
      fi
    fi

    removed=false
    if [[ -f "$PLIST_PATH" ]]; then
      rm -f "$PLIST_PATH"
      removed=true
    fi

    if [[ "$JSON_OUT" -eq 1 ]]; then
      printf '{"action":"uninstall","dry_run":false,"label":"%s","plist_path":"%s","removed":%s,"launchctl":"%s","isolated":%s}\n' \
        "$LABEL" "$(json_escape "$PLIST_PATH")" "$removed" "$launchctl_result" \
        "$([[ "$CUSTOM_LAUNCH_AGENTS_DIR" -eq 1 ]] && echo true || echo false)"
    else
      echo "Uninstalled LaunchAgent: $PLIST_PATH (removed=$removed, launchctl=$launchctl_result)"
    fi
    ;;
esac
