#!/bin/sh
set -eu

# When invoked via Sparkflow Enter/action execution (SPARKFLOW_GRANT_ID set),
# return the authorized selected Git argument directly without re-scanning the repo.
if [ -n "${SPARKFLOW_GRANT_ID:-}" ]; then
  printf '%s\n' "${1:-}"
  exit 0
fi

# Escape JSON string into global $ESC with zero subshell forks.
json_escape() {
  ESC="$1"
  case "$ESC" in
    *\\*|*\"*|*'	'*)
      val="$ESC"
      ESC=""
      while [ -n "$val" ]; do
        c="${val%"${val#?}"}"
        val="${val#?}"
        case "$c" in
          \\) ESC="${ESC}\\\\" ;;
          \") ESC="${ESC}\\\"" ;;
          '	') ESC="${ESC}\\t" ;;
          *) ESC="${ESC}${c}" ;;
        esac
      done
      ;;
  esac
}

emit_error() {
  json_escape "$1"; err_title="$ESC"
  json_escape "$2"; err_sub="$ESC"
  printf '{"items":[{"uid":"starter.git-status.error","title":"%s","subtitle":"%s","valid":false,"autocomplete":".","text":{"copy":"%s","largetype":"%s"}}],"variables":{"plugin":"starter.git-status","error":"true"}}\n' \
    "$err_title" "$err_sub" "$err_sub" "$err_title"
  exit 0
}

query="${1:-}"
query="${query#"${query%%[![:space:]]*}"}"
query="${query%"${query##*[![:space:]]}"}"

target_dir="."
if [ -n "$query" ]; then
  case "$query" in
    "~")
      target_dir="${HOME:-.}"
      ;;
    "~/"*)
      target_dir="${HOME:-}/${query#~/}"
      ;;
    *)
      if [ -d "$query" ]; then
        target_dir="$query"
      else
        case "$query" in
          /*|./*|../*)
            emit_error "Directory not found" "Path does not exist: $query"
            ;;
          *)
            target_dir="."
            ;;
        esac
      fi
      ;;
  esac
fi

if [ ! -d "$target_dir" ]; then
  emit_error "Directory not found" "Path does not exist: $target_dir"
fi

# Prefer direct platform git binary when present to avoid xcrun shim overhead on macOS
# and strict controlled-PATH misses under Windows sparkflow-script-host.
GIT="git"
if [ -x /Library/Developer/CommandLineTools/usr/bin/git ]; then
  GIT="/Library/Developer/CommandLineTools/usr/bin/git"
elif [ -x "/c/Program Files/Git/cmd/git.exe" ]; then
  GIT="/c/Program Files/Git/cmd/git.exe"
elif [ -x "C:/Program Files/Git/cmd/git.exe" ]; then
  GIT="C:/Program Files/Git/cmd/git.exe"
elif ! command -v git >/dev/null 2>&1; then
  emit_error "Git not found" "Install git or ensure it is available on PATH"
fi

raw=$(
  "$GIT" -C "$target_dir" --no-optional-locks status --porcelain=v1 -b 2>/dev/null || true
  "$GIT" -C "$target_dir" --no-optional-locks log -1 --format='@SF_COMMIT@%h	%H	%s' 2>/dev/null || true
)

branch=""
tracking=""
changed_total=0
staged=0
unstaged=0
untracked=0
commit_hash=""
commit_full_hash=""
commit_subject=""

# Iterate lines via pure POSIX parameter expansion (zero heredoc temp files,
# compatible with macOS Seatbelt read-only sandbox and RLIMIT_FSIZE=0).
nl='
'
rest_raw="${raw}${nl}"
while [ -n "$rest_raw" ]; do
  line="${rest_raw%%"$nl"*}"
  rest_raw="${rest_raw#*"$nl"}"
  line="${line%}"
  [ -n "$line" ] || continue
  case "$line" in
    "@SF_COMMIT@"*)
      payload="${line#@SF_COMMIT@}"
      commit_hash="${payload%%	*}"
      rest_commit="${payload#*	}"
      commit_full_hash="${rest_commit%%	*}"
      commit_subject="${rest_commit#*	}"
      ;;
    "## "*)
      hdr="${line#\#\# }"
      case "$hdr" in
        "No commits yet on "*)
          branch="${hdr#No commits yet on }"
          tracking="unborn branch"
          ;;
        "Initial commit on "*)
          branch="${hdr#Initial commit on }"
          tracking="unborn branch"
          ;;
        "HEAD (no branch)")
          branch="HEAD (detached)"
          tracking="detached HEAD"
          ;;
        *"..."*)
          branch="${hdr%%...*}"
          tracking="tracking ${hdr#*...}"
          ;;
        *)
          branch="$hdr"
          tracking="local branch"
          ;;
      esac
      ;;
    "?? "*)
      changed_total=$((changed_total + 1))
      untracked=$((untracked + 1))
      ;;
    *)
      changed_total=$((changed_total + 1))
      x="${line%"${line#?}"}"
      rest="${line#?}"
      y="${rest%"${rest#?}"}"
      if [ "$x" != " " ] && [ "$x" != "?" ]; then
        staged=$((staged + 1))
      fi
      if [ "$y" != " " ] && [ "$y" != "?" ]; then
        unstaged=$((unstaged + 1))
      fi
      ;;
  esac
done

if [ -z "$branch" ]; then
  emit_error "Not a Git repository" "Pass a repository path or run inside a Git working tree"
fi

if [ "$changed_total" -eq 0 ]; then
  changes_title="Working tree clean"
  changes_sub="0 staged · 0 modified · 0 untracked"
  changes_arg="clean"
elif [ "$changed_total" -eq 1 ]; then
  changes_title="1 changed file"
  changes_sub="$staged staged · $unstaged modified · $untracked untracked"
  changes_arg="$changes_title ($changes_sub)"
else
  changes_title="$changed_total changed files"
  changes_sub="$staged staged · $unstaged modified · $untracked untracked"
  changes_arg="$changes_title ($changes_sub)"
fi
changes_compact="staged=$staged modified=$unstaged untracked=$untracked"

if [ -n "$commit_hash" ]; then
  commit_title="$commit_hash $commit_subject"
  commit_sub="Latest commit · Enter short SHA · ⌘ full SHA · ⌥ branch"
  commit_arg="$commit_hash"
  commit_auto="$commit_hash"
  commit_valid="true"
  commit_large="$commit_full_hash — $commit_subject"
else
  commit_title="No commits yet"
  commit_sub="Repository has no commits on $branch"
  commit_arg=""
  commit_full_hash=""
  commit_subject=""
  commit_auto="$target_dir"
  commit_valid="false"
  commit_large="No commits yet on $branch"
fi

json_escape "Branch: $branch"; j_branch_title="$ESC"
json_escape "$tracking · Enter copy branch · ⌘ git checkout · ⌥ branch + tracking"; j_branch_sub="$ESC"
json_escape "$branch"; j_branch_arg="$ESC"
json_escape "Branch: $branch ($tracking)"; j_branch_large="$ESC"
json_escape "git checkout $branch"; j_branch_cmd="$ESC"
json_escape "$branch ($tracking)"; j_branch_alt="$ESC"
json_escape "$target_dir"; j_target="$ESC"

json_escape "$changes_title"; j_changes_title="$ESC"
json_escape "$changes_sub · Enter summary · ⌘ compact counts · ⌥ branch"; j_changes_sub="$ESC"
json_escape "$changes_arg"; j_changes_arg="$ESC"
json_escape "$changes_title — $changes_sub"; j_changes_large="$ESC"
json_escape "$changes_compact"; j_changes_compact="$ESC"

json_escape "$commit_title"; j_commit_title="$ESC"
json_escape "$commit_sub"; j_commit_sub="$ESC"
json_escape "$commit_arg"; j_commit_arg="$ESC"
json_escape "$commit_full_hash"; j_commit_full="$ESC"
json_escape "$commit_subject"; j_commit_subject="$ESC"
json_escape "$commit_auto"; j_commit_auto="$ESC"
json_escape "$commit_large"; j_commit_large="$ESC"

printf '{"items":[{"uid":"starter.git-status.branch","title":"%s","subtitle":"%s","arg":"%s","autocomplete":"%s","valid":true,"text":{"copy":"%s","largetype":"%s"},"mods":{"cmd":{"subtitle":"⌘Enter: copy git checkout command","arg":"%s","valid":true},"alt":{"subtitle":"⌥Enter: copy branch + tracking status","arg":"%s","valid":true},"ctrl":{"subtitle":"⌃Enter: copy repository path","arg":"%s","valid":true}}},{"uid":"starter.git-status.changes","title":"%s","subtitle":"%s","arg":"%s","autocomplete":"%s","valid":true,"text":{"copy":"%s","largetype":"%s"},"mods":{"cmd":{"subtitle":"⌘Enter: copy compact status counts","arg":"%s","valid":true},"alt":{"subtitle":"⌥Enter: copy branch name","arg":"%s","valid":true},"ctrl":{"subtitle":"⌃Enter: copy git status command","arg":"git status --short --branch","valid":true}}},{"uid":"starter.git-status.commit","title":"%s","subtitle":"%s","arg":"%s","autocomplete":"%s","valid":%s,"text":{"copy":"%s","largetype":"%s"},"mods":{"cmd":{"subtitle":"⌘Enter: copy full commit SHA","arg":"%s","valid":%s},"alt":{"subtitle":"⌥Enter: copy branch name","arg":"%s","valid":true},"ctrl":{"subtitle":"⌃Enter: copy commit subject","arg":"%s","valid":%s}}}],"variables":{"plugin":"starter.git-status","branch":"%s","target":"%s"}}\n' \
  "$j_branch_title" "$j_branch_sub" "$j_branch_arg" "$j_target" "$j_branch_arg" "$j_branch_large" "$j_branch_cmd" "$j_branch_alt" "$j_target" \
  "$j_changes_title" "$j_changes_sub" "$j_changes_arg" "$j_target" "$j_changes_arg" "$j_changes_large" "$j_changes_compact" "$j_branch_arg" \
  "$j_commit_title" "$j_commit_sub" "$j_commit_arg" "$j_commit_auto" "$commit_valid" "$j_commit_arg" "$j_commit_large" "$j_commit_full" "$commit_valid" "$j_branch_arg" "$j_commit_subject" "$commit_valid" \
  "$j_branch_arg" "$j_target"
