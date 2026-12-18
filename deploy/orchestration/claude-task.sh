#!/usr/bin/env bash
# Run Claude Code non-interactively in ~/kc-core-platform with the project's fixed permissions
# (.claude/settings.json: dontAsk mode + kc-guard hook). Usage: claude-task.sh "instructions"
set -euo pipefail
REPO="$HOME/kc-core-platform"
BRANCH=$(git -C "$REPO" branch --show-current)
case "$BRANCH" in kc/dev|main|master|"") echo "claude-task: run on a kc/<task> branch (current: ${BRANCH:-detached})" >&2; exit 2;; esac
cd "$REPO"
exec claude -p "$1

Rules: work only inside this repository, on the current branch $BRANCH. Run the relevant tests.
Commit your changes with a clear message. Do not push, merge or switch branches. Finish with a short
summary in Spanish: files changed, tests run and their result." --permission-mode dontAsk --output-format text
