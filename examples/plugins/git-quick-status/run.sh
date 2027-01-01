#!/bin/sh
set -eu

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
  printf '{"items":[{"uid":"starter.git-status.error","title":"%s","subtitle":"%s","valid":false}]}\n' \
    "$err_title" "$err_sub"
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

# Prefer Apple CommandLineTools git directly when present to avoid /usr/bin/git xcrun shim overhead.
GIT="git"
if [ -x /Library/Developer/CommandLineTools/usr/bin/git ]; then
  GIT="/Library/Developer/CommandLineTools/usr/bin/git"
elif ! command -v git >/dev/null 2>&1; then
  emit_error "Git not found" "Install git or ensure it is available on PATH"
fi

raw=$(
  "$GIT" -C "$target_dir" status --porcelain=v1 -b 2>/dev/null &
  p1=$!
  "$GIT" -C "$target_dir" log -1 --format='@SF_COMMIT@%h	%s' 2>/dev/null &
  p2=$!
  wait "$p1" 2>/dev/null || true
  wait "$p2" 2>/dev/null || true
)

branch=""
tracking=""
changed_total=0
staged=0
unstaged=0
untracked=0
commit_hash=""
commit_subject=""

while IFS= read -r line; do
  [ -n "$line" ] || continue
  case "$line" in
    "@SF_COMMIT@"*)
      payload="${line#@SF_COMMIT@}"
      commit_hash="${payload%%	*}"
      commit_subject="${payload#*	}"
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
done <<EOF
$raw
EOF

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

if [ -n "$commit_hash" ]; then
  commit_title="$commit_hash $commit_subject"
  commit_sub="Latest commit · Enter to copy short SHA"
  commit_arg="$commit_hash"
  commit_valid="true"
else
  commit_title="No commits yet"
  commit_sub="Repository has no commits on $branch"
  commit_arg=""
  commit_valid="false"
fi

json_escape "Branch: $branch"; j_branch_title="$ESC"
json_escape "$tracking · Enter to copy branch name"; j_branch_sub="$ESC"
json_escape "$branch"; j_branch_arg="$ESC"

json_escape "$changes_title"; j_changes_title="$ESC"
json_escape "$changes_sub"; j_changes_sub="$ESC"
json_escape "$changes_arg"; j_changes_arg="$ESC"

json_escape "$commit_title"; j_commit_title="$ESC"
json_escape "$commit_sub"; j_commit_sub="$ESC"
json_escape "$commit_arg"; j_commit_arg="$ESC"

printf '{"items":[{"uid":"starter.git-status.branch","title":"%s","subtitle":"%s","arg":"%s","valid":true,"text":{"copy":"%s","largetype":"%s"}},{"uid":"starter.git-status.changes","title":"%s","subtitle":"%s","arg":"%s","valid":true,"text":{"copy":"%s","largetype":"%s"}},{"uid":"starter.git-status.commit","title":"%s","subtitle":"%s","arg":"%s","valid":%s,"text":{"copy":"%s","largetype":"%s"}}]}\n' \
  "$j_branch_title" "$j_branch_sub" "$j_branch_arg" "$j_branch_arg" "$j_branch_arg" \
  "$j_changes_title" "$j_changes_sub" "$j_changes_arg" "$j_changes_arg" "$j_changes_arg" \
  "$j_commit_title" "$j_commit_sub" "$j_commit_arg" "$commit_valid" "$j_commit_arg" "$j_commit_title"
