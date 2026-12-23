#!/usr/bin/env bash
# Self-check for scripts/cleanup.sh on throwaway repos.
set -u
cleanup=$(dirname "$(readlink -f "$0")")/../scripts/cleanup.sh
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi; }
g() { git -c user.email=t@t -c user.name=t "$@"; }

git init -q --bare "$tmp/origin.git"
mkdir "$tmp/proj"; g clone -q "$tmp/origin.git" "$tmp/proj/app" 2>/dev/null
cd "$tmp/proj/app" && g commit -q --allow-empty -m base && g push -q origin HEAD:main
g fetch -q origin
g worktree add -q -b merged ../app-1 origin/main
g worktree add -q -b unmerged ../app-2 origin/main && g -C ../app-2 commit -q --allow-empty -m wip
g worktree add -q -b dirty ../app-3 origin/main && touch ../app-3/notes.txt
mkdir -p "$HOME/.cache/loop-tmp/app-1"

"$cleanup" --dry-run "$tmp/proj" >/dev/null
check "dry run removes nothing" "$(git worktree list | wc -l | tr -d ' ')" 4
"$cleanup" "$tmp/proj" >/dev/null
check "merged worktree removed" "$(test -d ../app-1 && echo present || echo gone)" gone
check "its branch deleted" "$(git branch --list merged | wc -l | tr -d ' ')" 0
check "its temp dir deleted" "$(test -d "$HOME/.cache/loop-tmp/app-1" && echo present || echo gone)" gone
check "unmerged worktree kept" "$(test -d ../app-2 && echo present || echo gone)" present
check "worktree with untracked file kept" "$(test -d ../app-3 && echo present || echo gone)" present
g -C ../app-2 push -q origin HEAD:main && rm ../app-3/notes.txt
"$cleanup" "$tmp/proj" ../app-2 >/dev/null
check "named worktree removed once pushed" "$(test -d ../app-2 && echo present || echo gone)" gone
check "other worktree untouched by a named run" "$(test -d ../app-3 && echo present || echo gone)" present
exit $fail
