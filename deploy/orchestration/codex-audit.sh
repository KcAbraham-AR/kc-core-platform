#!/usr/bin/env bash
# Codex as read-only auditor: reviews the current branch's diff against kc/dev and reports findings.
# Never edits: sandbox is read-only. Usage: codex-audit.sh [base-branch] > findings.md
set -euo pipefail
REPO="$HOME/kc-core-platform"
BASE="${1:-kc/dev}"
BRANCH=$(git -C "$REPO" branch --show-current)
case "$BRANCH" in kc/dev|main|master|"") echo "codex-audit: run on a kc/<task> branch (current: ${BRANCH:-detached})" >&2; exit 2;; esac
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
codex exec --sandbox read-only --cd "$REPO" --ephemeral --output-last-message "$OUT" \
"You are a code auditor. Do not modify any file. Review only the changes on branch $BRANCH relative to $BASE
(run: git diff $BASE...HEAD and git log --oneline $BASE..HEAD). Report correctness bugs, security problems
(secrets, unsafe commands, permission changes) and broken docs or config. Answer in Spanish, Markdown, with this shape:
## Veredicto
APROBADO or CAMBIOS_REQUERIDOS
## Hallazgos
- [severidad alta|media|baja] archivo:linea — problema — cómo corregirlo
(write 'Sin hallazgos' if none)." > /dev/null
cat "$OUT"
