#!/bin/sh
set -e

uid="${PUID:-10001}"
gid="${PGID:-10001}"

if [ "$(id -u)" = 0 ]; then
  find /data \( ! -user "$uid" -o ! -group "$gid" \) -exec chown -h "$uid:$gid" {} +
  exec su-exec "$uid:$gid" ./gatekeeper "$@"
fi
exec ./gatekeeper "$@"
