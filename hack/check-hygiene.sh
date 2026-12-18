#!/usr/bin/env bash
# Enforce the workload-free repository hygiene contract and prohibit attribution trailers.
# Portable across bash 3.2+ (macOS default) and Linux bash.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="${1:-$(cd "${script_dir}/.." && pwd)}"

if [ ! -d "$root" ]; then
  printf 'check-hygiene: target directory not found: %s\n' "$root" >&2
  exit 2
fi

# Split literals ensure this checker never embeds raw banned strings itself, so external
# repository-wide greps report zero matches while this script catches every banned token.
banned_tokens=(
  "dry""dock"
  "dry""dock-au""th"
  "bell""hop"
  "hmet""calfew"
  "ka""gent"
  "at""e\.dev"
  "at""e-sys""tem"
  "at""elet"
  "at""enet"
  "agent""gateway"
  "rust""fs"
  "anthro""pic"
  "bed""rock"
  "open""ai"
  "oll""ama"
  "clau""de"
  "co""dex"
  "post""gres"
  "gvi""sor"
  "run""sc"
)

attribution_patterns=(
  "Co-""Authored-""By:"
  "Gener""ated ""with"
)

join_by_pipe() {
  local IFS='|'
  printf '%s' "$*"
}

pattern="$(join_by_pipe "${banned_tokens[@]}" "${attribution_patterns[@]}")"

list_repo_files() {
  if git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "$root" ls-files -z --cached --others --exclude-standard
  else
    (
      cd "$root"
      find . \( -path './.git' -o -path './.workstreams' \) -prune -o -type f -print0
    )
  fi
}

failed=0
while IFS= read -r -d '' rel; do
  rel="${rel#./}"
  case "$rel" in
    .git/*|.git|.workstreams/*|.workstreams)
      continue
      ;;
  esac

  full="${root}/${rel}"
  if [ ! -f "$full" ] || [ -L "$full" ]; then
    continue
  fi

  matches=""
  if matches="$(LC_ALL=C grep -n -i -I -E -- "$pattern" "$full")"; then
    while IFS= read -r line; do
      printf 'HYGIENE_VIOLATION: %s:%s\n' "$rel" "$line" >&2
    done <<< "$matches"
    failed=1
  fi
done < <(list_repo_files)

if [ "$failed" -ne 0 ]; then
  exit 1
fi

printf 'CLEAN_OK\n'
