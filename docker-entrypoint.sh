#!/bin/sh
set -e

uid="${PUID:-1000}"
gid="${PGID:-1000}"

if [ "$(id -u)" = 0 ]; then
  find /data \( ! -user "$uid" -o ! -group "$gid" \) -exec chown -h "$uid:$gid" {} +
  exec su-exec "$uid:$gid" ./gatekeeper "$@"
fi
exec ./gatekeeper "$@"
