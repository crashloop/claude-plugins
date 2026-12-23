#!/usr/bin/env bash
# cleanup: remove todo-loop leftovers whose work is already on origin/main.
#
# Usage: cleanup.sh [--dry-run] <projects-dir> [worktree-dir...]
#   With worktree dirs: clean those (per item, after its push). Without: sweep every linked
#   worktree of every repo directly under <projects-dir>.
# A worktree is removed only when its HEAD is in origin/main and `git status` is empty
# (untracked files count); its branch and ~/.cache/loop-tmp/<name> go with it. Anything
# else is listed as kept. Stopped containers labelled todo-loop are removed too.
set -u
dry=""
[ "${1:-}" = "--dry-run" ] && { dry=1; shift; }
[ $# -ge 1 ] || { echo "usage: cleanup.sh [--dry-run] <projects-dir> [worktree-dir...]" >&2; exit 2; }
root=$(readlink -f "$1"); shift
fetched=" "

run() { if [ -n "$dry" ]; then echo "  would: $*"; else "$@"; fi; }

clean_one() {
  local wt=$1 common main branch
  [ -e "$wt/.git" ] || { echo "skip $wt: not a worktree"; return; }
  common=$(git -C "$wt" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || return
  main=$(dirname "$common")
  [ "$(readlink -f "$wt")" = "$(readlink -f "$main")" ] && return  # never the main checkout
  case "$fetched" in *" $main "*) ;; *) git -C "$main" fetch -q origin; fetched="$fetched$main " ;; esac
  if ! git -C "$wt" merge-base --is-ancestor HEAD origin/main 2>/dev/null; then
    echo "kept $wt: commits not on origin/main"; return
  fi
  if [ -n "$(git -C "$wt" status --porcelain 2>/dev/null)" ]; then
    echo "kept $wt: local changes"; return
  fi
  branch=$(git -C "$wt" symbolic-ref --quiet --short HEAD)
  echo "remove $wt${branch:+ (branch $branch)}"
  run git -C "$main" worktree remove --force "$wt"  # --force: submodule worktrees need it
  [ -n "$branch" ] && run git -C "$main" branch -q -D "$branch"
  run rm -rf "$HOME/.cache/loop-tmp/$(basename "$wt")"
}

if [ $# -gt 0 ]; then
  for wt in "$@"; do clean_one "$(readlink -f "$wt")"; done
else
  for repo in "$root"/*/; do
    [ -d "$repo/.git" ] || continue  # main checkouts only; linked worktrees have a .git file
    git -C "$repo" worktree prune
    git -C "$repo" worktree list --porcelain | awk '/^worktree /{print substr($0, 10)}' | tail -n +2 |
      while read -r wt; do clean_one "$wt"; done
  done
fi
if command -v docker >/dev/null; then
  ids=$(docker ps -aq --filter label=todo-loop --filter status=exited)
  [ -n "$ids" ] && run docker rm $ids >/dev/null
fi
exit 0
