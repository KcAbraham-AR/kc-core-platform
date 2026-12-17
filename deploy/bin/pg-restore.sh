#!/usr/bin/env bash
# Restore a dump into kc-core-postgres. Stop kc-core-platform.service first.
# Usage: pg-restore.sh /srv/ai-lab/backups/kc-core-platform/paperclip-YYYYmmdd-HHMMSS.dump
set -euo pipefail
f="${1:?dump file}"
if systemctl --user is-active --quiet kc-core-platform.service; then
  echo "stop kc-core-platform.service first: systemctl --user stop kc-core-platform.service" >&2; exit 1
fi
docker exec -i kc-core-postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner' < "$f"
echo "restored $f"
