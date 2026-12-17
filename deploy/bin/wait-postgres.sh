#!/usr/bin/env bash
# Wait (up to 120 s) until the kc-core-postgres container accepts connections; start it if it is stopped.
set -u
for i in $(seq 1 60); do
  state=$(docker inspect -f '{{.State.Status}}' kc-core-postgres 2>/dev/null || echo missing)
  [ "$state" = exited ] || [ "$state" = created ] && docker start kc-core-postgres >/dev/null
  docker exec kc-core-postgres pg_isready -q -U paperclip 2>/dev/null && exit 0
  sleep 2
done
echo "kc-core-postgres not ready (state: $state)" >&2
exit 1
