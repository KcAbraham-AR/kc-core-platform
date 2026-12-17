#!/usr/bin/env bash
# Daily compressed pg_dump of the kc-core-postgres container. Keeps the newest 14.
set -euo pipefail
DEST="${KC_BACKUP_DIR:-/srv/ai-lab/backups/kc-core-platform}"
KEEP="${KC_BACKUP_KEEP:-14}"
umask 077
mkdir -p "$DEST"
ts=$(date +%Y%m%d-%H%M%S)
out="$DEST/paperclip-$ts.dump"
# custom format (-Fc) is compressed; credentials come from the container's own env
docker exec kc-core-postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc -Z 6' > "$out.partial"
# verify the archive is readable before keeping it
docker exec -i kc-core-postgres pg_restore --list < "$out.partial" > /dev/null
mv "$out.partial" "$out"
ls -1t "$DEST"/paperclip-*.dump | tail -n +$((KEEP + 1)) | xargs -r rm -f
echo "backup ok: $out ($(stat -c %s "$out") bytes)"
